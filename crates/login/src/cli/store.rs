//! One login on disk, shared by every process of its user.
//!
//! The file holds both tokens. The access token is kept there because each
//! command is a new process: most of them only read the file, and a read
//! takes no lock, makes nothing and writes nothing. Every change is made under
//! a lock of its own (`<name>.lock`) and replaces the file whole.
//!
//! The format, the file's name and the lock are shared with programs in other
//! languages. The README describes them; the golden tests below hold them.

use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions, TryLockError};
use std::io::{self, ErrorKind, Read, Seek, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::clock::from_unix;
use super::id_token::Account;
use super::ClientConfig;
use crate::text::is_token_text;
use crate::Secret;

/// A login as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoredLogin {
    pub config: ClientConfig,
    pub account: Account,
    pub access_token: Secret,
    /// When the access token ends, in Unix seconds by this machine's clock.
    pub expires_at: u64,
    pub refresh_token: Secret,
}

#[derive(Serialize, Deserialize)]
struct Persisted {
    version: u32,
    /// What the login is for: the app's own name for it.
    profile: String,
    issuer: String,
    client_id: String,
    scope: String,
    /// Empty when none was asked for.
    resource: String,
    account: Account,
    access_token: String,
    expires_at: u64,
    refresh_token: String,
}

const VERSION: u32 = 1;

/// The most of a file that is read. The tokens come from one answer of at most
/// 256 KiB, so whatever is written here can be read again.
const MAX_FILE: u64 = 1024 * 1024;

/// What a rotated login may be larger by.
const HEADROOM: usize = 16 * 1024;

/// How often a waiting process asks for the lock again.
const POLL: Duration = Duration::from_millis(20);

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    #[error("{}: {error}", path.display())]
    Io { path: PathBuf, error: io::Error },
    /// The file is there and is not to be trusted, or can't be read as a
    /// login. Signing in again replaces it.
    #[error("{} {why}", path.display())]
    Unusable { path: PathBuf, why: String },
    #[error("another process has been changing the login for too long ({} is locked)", .0.display())]
    Locked(PathBuf),
}

/// Where one profile's login lives. A write goes to a fresh 0600 file in the
/// same 0700 directory, is synced, and is renamed over the old one, so a
/// reader or a crash sees the old login or the new one, never half of either.
#[derive(Debug, Clone)]
pub struct LoginFile {
    profile: String,
    path: PathBuf,
}

impl LoginFile {
    /// The login of `profile` in `dir`, a directory for logins alone (others
    /// are shut out of it). `profile` is any text that tells the app's logins
    /// apart, such as the address of the server each is for, or a name the
    /// person chose; the file is named after it.
    pub fn new(dir: impl Into<PathBuf>, profile: impl Into<String>) -> Self {
        let profile = profile.into();
        let path = dir.into().join(format!("{}.json", file_stem(&profile)));
        Self { profile, path }
    }

    /// The login of one client at one issuer: `"<issuer> <client id>"` is the
    /// profile, the name slauth's own token script uses, so that a script and
    /// a command given the same directory share one sign-in.
    pub fn for_client(dir: impl Into<PathBuf>, config: &ClientConfig) -> Self {
        Self::new(dir, format!("{} {}", config.issuer(), config.client_id()))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn dir(&self) -> &Path {
        self.path.parent().expect("made by joining a directory")
    }

    pub(crate) fn has_directory(&self) -> bool {
        self.dir().exists()
    }

    /// A rename or a removal lasts through a crash once the directory is
    /// synced. It has happened either way, so a file system that can't do that
    /// has not failed.
    fn sync_dir(&self) {
        if let Err(err) = File::open(self.dir()).and_then(|dir| dir.sync_all()) {
            tracing::warn!("a change to the login may not outlast a crash: {err}");
        }
    }

    fn io(&self, error: io::Error) -> StoreError {
        StoreError::Io {
            path: self.path.clone(),
            error,
        }
    }

    fn unusable(&self, why: impl Into<String>) -> StoreError {
        StoreError::Unusable {
            path: self.path.clone(),
            why: why.into(),
        }
    }

    /// Read the login, to use it.
    pub(crate) fn read(&self) -> Result<Option<StoredLogin>, StoreError> {
        // As ssh treats a private key: a token others could have read is
        // refused rather than used.
        self.open(0o077)
    }

    /// Nothing about the file is trusted until it has been opened, so that
    /// what was checked is what is read. It is refused if its mode has any of
    /// `forbidden`.
    fn open(&self, forbidden: u32) -> Result<Option<StoredLogin>, StoreError> {
        let file = match open_options().read(true).open(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            // The same error can be about a directory above it.
            Err(err) if is_symlink(&err) && self.path.is_symlink() => {
                return Err(self.unusable("is a symbolic link"));
            }
            // The file's own mode, and not that of a directory above it, which
            // would keep its metadata from being read too.
            Err(err)
                if err.kind() == ErrorKind::PermissionDenied
                    && fs::symlink_metadata(&self.path).is_ok_and(|found| !found.is_dir()) =>
            {
                return Err(self.unusable("can't be read, by its mode or its owner"));
            }
            Err(err) => return Err(self.io(err)),
        };
        let found = file.metadata().map_err(|err| self.io(err))?;
        // A new login can't be renamed over it, as it can over all else here.
        if found.is_dir() {
            return Err(self.io(ErrorKind::IsADirectory.into()));
        }
        if !found.is_file() {
            return Err(self.unusable("is not a file"));
        }
        if !is_ours(&found) {
            return Err(self.unusable("belongs to another user"));
        }
        let mode = found.permissions().mode() & 0o777;
        if mode & forbidden != 0 {
            let why = format!("can be read or changed by others (mode {mode:o}, not 600)");
            return Err(self.unusable(why));
        }
        let mut text = Vec::new();
        let read = file.take(MAX_FILE + 1).read_to_end(&mut text);
        read.map_err(|err| self.io(err))?;
        if text.len() as u64 > MAX_FILE {
            return Err(self.unusable("is too large for a login"));
        }
        let login = self.parse(&text).map_err(|why| self.unusable(why))?;
        Ok(Some(login))
    }

    fn parse(&self, text: &[u8]) -> Result<StoredLogin, String> {
        let not_a_login = |why: String| format!("is not a login: {why}");
        let stored: Persisted = serde_json::from_slice(text)
            .map_err(|err| not_a_login(crate::text::json_error(&err)))?;
        if stored.version != VERSION {
            return Err(format!("has an unknown version, {}", stored.version));
        }
        if stored.profile != self.profile {
            return Err("holds another profile's login".into());
        }
        if !is_token_text(&stored.access_token) || !is_token_text(&stored.refresh_token) {
            return Err(not_a_login("a token is damaged".into()));
        }
        if from_unix(stored.expires_at).is_none() {
            return Err(not_a_login("its expiry is not a time".into()));
        }
        let config =
            ClientConfig::new(stored.issuer, stored.client_id, stored.scope).and_then(|config| {
                match stored.resource.as_str() {
                    "" => Ok(config),
                    resource => config.with_resource(resource),
                }
            });
        Ok(StoredLogin {
            // Without the error's own text, which quotes the setting.
            config: config.map_err(|_| not_a_login("its client is not one".into()))?,
            account: stored
                .account
                .checked()
                .map_err(|why| not_a_login(why.into()))?,
            access_token: Secret::new(stored.access_token),
            expires_at: stored.expires_at,
            refresh_token: Secret::new(stored.refresh_token),
        })
    }

    /// Take the lock every change is made under: an exclusive `flock`, waited
    /// for up to `timeout`. It belongs to the open file, so it ends with the
    /// process: a crash leaves a lock file, never a lock.
    pub(crate) async fn lock(&self, timeout: Duration) -> Result<LockedLogin<'_>, StoreError> {
        make_private(self.dir())?;
        let path = self.path.with_extension("lock");
        let failed = |error| StoreError::Io {
            path: path.clone(),
            error,
        };
        let lock = open_options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(failed)?;
        let found = lock.metadata().map_err(failed)?;
        if !found.is_file() || !is_ours(&found) {
            return Err(failed(not_ours("it is not a lock file of this user's")));
        }
        // A strict umask takes away the owner's own access too, and then no
        // other process could ever open it: the file is never replaced.
        if found.permissions().mode() & 0o777 != 0o600 {
            let private = Permissions::from_mode(0o600);
            lock.set_permissions(private).map_err(failed)?;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(TryLockError::Error(err)) => return Err(failed(err)),
                Err(TryLockError::WouldBlock) if tokio::time::Instant::now() >= deadline => {
                    return Err(StoreError::Locked(path));
                }
                Err(TryLockError::WouldBlock) => tokio::time::sleep(POLL).await,
            }
        }
        let locked = LockedLogin { file: self, lock };
        locked.sweep();
        Ok(locked)
    }
}

/// The login while this process alone may change it.
pub(crate) struct LockedLogin<'a> {
    file: &'a LoginFile,
    lock: File,
}

impl Drop for LockedLogin<'_> {
    fn drop(&mut self) {
        // Closing alone is not enough: a child being started has the file
        // open too until it execs. The file itself stays: another process may
        // have it open and be about to lock it.
        let _ = self.lock.unlock();
    }
}

impl LockedLogin<'_> {
    pub fn read(&self) -> Result<Option<StoredLogin>, StoreError> {
        self.file.read()
    }

    /// Read the login only to have the provider end it. One that others could
    /// read is too open to be used, and has to be ended all the more. One that
    /// they could write is not read for this either: it may be their words, and
    /// it says which provider is asked.
    pub fn read_to_end_it(&self) -> Result<Option<StoredLogin>, StoreError> {
        self.file.open(0o022)
    }

    /// Make room for the next login before anything is spent on getting it:
    /// a disk that is full, or a directory that can't be written, fails here.
    /// A check made in time, not a promise: a file system that copies on write
    /// can still run out at the commit.
    pub fn reserve(&self) -> Result<Reserved<'_>, StoreError> {
        let present = fs::symlink_metadata(&self.file.path).map_or(0, |found| found.len());
        let room = present.min(MAX_FILE) as usize + HEADROOM;
        let path = self
            .file
            .path
            .with_extension(format!("{:016x}.tmp", rand::random::<u64>()));
        let made = open_options().write(true).create_new(true).open(&path);
        let out = made.map_err(|err| self.file.io(err))?;
        // From here on a failure takes the file away again.
        let mut reserved = Reserved {
            login: self,
            path,
            out,
        };
        reserved.fill(room).map_err(|err| self.file.io(err))?;
        Ok(reserved)
    }

    /// Take away what a process that was killed half-way left behind. Only
    /// the lock's holder has such a file, so any that is there is nobody's.
    fn sweep(&self) {
        let Some(stem) = self.file.path.file_stem() else {
            return;
        };
        let prefix = format!("{}.", stem.to_string_lossy());
        let dir = self.file.dir();
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(&prefix) && name.ends_with(".tmp") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// Remove the login; succeeds when there is none.
    pub fn delete(&self) -> Result<(), StoreError> {
        match fs::remove_file(&self.file.path) {
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(self.file.io(err)),
            Ok(()) => {
                self.file.sync_dir();
                Ok(())
            }
        }
    }
}

/// A file that is already on the disk, with room for a login in it.
pub(crate) struct Reserved<'a> {
    login: &'a LockedLogin<'a>,
    path: PathBuf,
    out: File,
}

impl Reserved<'_> {
    fn fill(&mut self, room: usize) -> io::Result<()> {
        // Whatever the umask made of it.
        self.out.set_permissions(Permissions::from_mode(0o600))?;
        self.out.write_all(&vec![b' '; room])?;
        self.out.sync_all()
    }

    /// Put `login` in the place of the one there was.
    pub fn commit(mut self, login: &StoredLogin) -> Result<(), StoreError> {
        let file = self.login.file;
        let stored = Persisted {
            version: VERSION,
            profile: file.profile.clone(),
            issuer: login.config.issuer().into(),
            client_id: login.config.client_id().into(),
            scope: login.config.scope().into(),
            resource: login.config.resource().unwrap_or_default().into(),
            account: login.account.clone(),
            access_token: login.access_token.expose().into(),
            expires_at: login.expires_at,
            refresh_token: login.refresh_token.expose().into(),
        };
        let json = serde_json::to_vec_pretty(&stored).expect("strings and numbers serialize");
        if json.len() as u64 > MAX_FILE {
            // Not `Unusable`, which is about the login that is there.
            let vast = "the login is too large to store";
            return Err(file.io(io::Error::new(ErrorKind::InvalidData, vast)));
        }
        self.replace(&json).map_err(|err| file.io(err))
    }

    fn replace(&mut self, json: &[u8]) -> io::Result<()> {
        let path = &self.login.file.path;
        self.out.rewind()?;
        self.out.write_all(json)?;
        self.out.set_len(json.len() as u64)?;
        self.out.sync_all()?;
        fs::rename(&self.path, path)?;
        self.login.file.sync_dir();
        Ok(())
    }
}

impl Drop for Reserved<'_> {
    fn drop(&mut self) {
        // Gone already when it became the login.
        let _ = fs::remove_file(&self.path);
    }
}

/// Private to this user, and never through a symbolic link. `NONBLOCK`: a pipe
/// planted there would otherwise be waited for without end.
fn open_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .mode(0o600)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    options
}

fn is_symlink(err: &io::Error) -> bool {
    err.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error())
}

fn is_ours(found: &Metadata) -> bool {
    found.uid() == rustix::process::geteuid().as_raw()
}

/// Signing in again doesn't mend it, so it is no [`StoreError::Unusable`].
fn not_ours(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}

/// Make `dir`, and what is missing above it, for this user alone. It is for
/// logins alone, so one that others can enter is tightened, not refused. One
/// that belongs to somebody else is: its owner could swap the files in it.
fn make_private(dir: &Path) -> Result<(), StoreError> {
    let failed = |error| StoreError::Io {
        path: dir.to_path_buf(),
        error,
    };
    let made = DirBuilder::new().recursive(true).mode(0o700).create(dir);
    made.map_err(failed)?;
    // Through the open directory, so that what is checked is what is changed.
    let open = File::open(dir).map_err(failed)?;
    let found = open.metadata().map_err(failed)?;
    if !is_ours(&found) {
        return Err(failed(not_ours("it belongs to another user")));
    }
    if found.permissions().mode() & 0o077 != 0 {
        let private = Permissions::from_mode(0o700);
        open.set_permissions(private).map_err(failed)?;
    }
    Ok(())
}

/// A file name for `profile`: its letters and digits to read, and a hash to
/// tell apart what they leave out.
fn file_stem(profile: &str) -> String {
    let digest = Sha256::digest(profile.as_bytes());
    let hash: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    let words: Vec<&str> = profile
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let readable: String = words.join("-").chars().take(80).collect();
    format!("{readable}-{hash}").to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Duration = Duration::ZERO;

    fn login(refresh: &str) -> StoredLogin {
        let config = ClientConfig::new(
            "https://auth.example",
            "app-cli",
            "openid email offline_access",
        );
        StoredLogin {
            config: config
                .unwrap()
                .with_resource("https://app.example/api")
                .unwrap(),
            account: Account {
                subject: "u-1".into(),
                email: None,
                name: Some("Ada".into()),
            },
            access_token: Secret::new("at-secret"),
            expires_at: 1_766_700_000,
            refresh_token: Secret::new(refresh),
        }
    }

    async fn save(file: &LoginFile, login: &StoredLogin) {
        let locked = file.lock(NOW).await.unwrap();
        locked.reserve().unwrap().commit(login).unwrap();
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn names(dir: &Path) -> Vec<String> {
        let entries = fs::read_dir(dir).unwrap();
        let mut names: Vec<_> = entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn unusable(file: &LoginFile) -> String {
        match file.read() {
            Err(StoreError::Unusable { why, .. }) => why,
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_login_is_private_whole_and_round_trips() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("app/logins");
        let file = LoginFile::new(&dir, "https://app.example");
        assert_eq!(file.read().unwrap(), None);
        assert!(!dir.exists(), "a read makes nothing");
        save(&file, &login("rt-1")).await;
        save(&file, &login("rt-2")).await;
        assert_eq!(file.read().unwrap(), Some(login("rt-2")));
        assert_eq!((mode(file.path()), mode(&dir)), (0o600, 0o700));
        let stem = file.path().file_stem().unwrap().to_str().unwrap();
        let expected = [format!("{stem}.json"), format!("{stem}.lock")];
        assert_eq!(names(&dir), expected, "no temporary file is left");

        let mut plain = login("rt-3");
        plain.config = ClientConfig::new("https://auth.example", "app-cli", "openid").unwrap();
        save(&file, &plain).await;
        assert_eq!(file.read().unwrap(), Some(plain), "without a resource");

        let locked = file.lock(NOW).await.unwrap();
        locked.delete().unwrap();
        locked.delete().unwrap();
        assert_eq!(file.read().unwrap(), None);
    }

    /// Version 1 as falconer's first command line and slauth's token script
    /// write it. A change here signs people out, or parts the script from the
    /// commands it shares a sign-in with.
    #[tokio::test]
    async fn the_format_and_the_names_are_the_shared_ones() {
        let golden = r#"{
  "version": 1,
  "profile": "https://app.example",
  "issuer": "https://auth.example",
  "client_id": "app-cli",
  "scope": "openid email offline_access",
  "resource": "https://app.example/api",
  "account": {
    "sub": "u-1",
    "email": null,
    "name": "Ada"
  },
  "access_token": "at-secret",
  "expires_at": 1766700000,
  "refresh_token": "rt-1"
}"#;
        let dir = tempfile::tempdir().unwrap();
        let file = LoginFile::new(dir.path(), "https://app.example");
        save(&file, &login("rt-1")).await;
        assert_eq!(fs::read_to_string(file.path()).unwrap(), golden);
        // A later writer may say more.
        let more = golden.replacen('{', r#"{"added": [1],"#, 1);
        fs::write(file.path(), more).unwrap();
        assert_eq!(file.read().unwrap(), Some(login("rt-1")));

        // Made with Python's hashlib and re, as the script does.
        for (profile, name) in GOLDEN_NAMES {
            let path = LoginFile::new("/d", profile).path().to_owned();
            assert_eq!(path, Path::new("/d").join(name), "{profile}");
        }
        let client = LoginFile::for_client("/d", &login("rt").config);
        let same = LoginFile::new("/d", "https://auth.example app-cli");
        assert_eq!(client.path(), same.path());
    }

    const GOLDEN_NAMES: [(&str, &str); 4] = [
        (
            "https://app.example",
            "https-app-example-2bf585a6.json",
        ),
        (
            "https://auth.example app-cli",
            "https-auth-example-app-cli-83760d44.json",
        ),
        (
            "Work Account",
            "work-account-f9b8d8a5.json",
        ),
        (
            "https://id.example.com/Zoë-long/Zoë-long/Zoë-long/Zoë-long/Zoë-long/Zoë-long/Zoë-long/Zoë-long/Zoë-long/Zoë-long/Zoë-long/Zoë-long/",
            "https-id-example-com-zo-long-zo-long-zo-long-zo-long-zo-long-zo-long-zo-long-zo--87d63fa7.json",
        ),
    ];

    #[tokio::test]
    async fn a_loose_directory_is_tightened_and_a_loose_file_refused() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
        let file = LoginFile::new(dir.path(), "a");
        save(&file, &login("rt-1")).await;
        assert_eq!(mode(dir.path()), 0o700);
        for loose in [0o640, 0o604, 0o620, 0o644] {
            fs::set_permissions(file.path(), Permissions::from_mode(loose)).unwrap();
            assert!(unusable(&file).contains(&format!("mode {loose:o}")));
            let locked = file.lock(NOW).await.unwrap();
            // To end it, unless they could have written it.
            match locked.read_to_end_it() {
                Ok(found) => assert_eq!((found, loose & 0o022), (Some(login("rt-1")), 0)),
                Err(_) => assert_eq!(loose, 0o620),
            }
        }
    }

    /// Signing in again replaces it, so it is no matter for `Io`.
    #[tokio::test]
    async fn a_login_its_owner_may_not_read_is_unusable() {
        assert!(
            !rustix::process::geteuid().is_root(),
            "root may read anything: run this as another user"
        );
        let top = tempfile::tempdir().unwrap();
        let dir = top.path().join("logins");
        let file = LoginFile::new(&dir, "a");
        save(&file, &login("rt-1")).await;
        fs::set_permissions(file.path(), Permissions::from_mode(0o000)).unwrap();
        assert!(unusable(&file).contains("can't be read"));
        save(&file, &login("rt-2")).await;
        assert_eq!(file.read().unwrap(), Some(login("rt-2")));

        // Nor does it mend a directory that can't be entered, or one here.
        fs::set_permissions(top.path(), Permissions::from_mode(0o000)).unwrap();
        let above = file.read();
        fs::set_permissions(top.path(), Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(above, Err(StoreError::Io { .. })), "{above:?}");
        fs::remove_file(file.path()).unwrap();
        fs::create_dir(file.path()).unwrap();
        fs::set_permissions(file.path(), Permissions::from_mode(0o000)).unwrap();
        let in_its_place = file.read();
        assert!(matches!(in_its_place, Err(StoreError::Io { .. })));
    }

    #[tokio::test]
    async fn only_a_plain_file_of_a_sane_size_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let (real, file) = (
            LoginFile::new(dir.path(), "a"),
            LoginFile::new(dir.path(), "b"),
        );
        save(&real, &login("rt-1")).await;
        std::os::unix::fs::symlink(real.path(), file.path()).unwrap();
        assert_eq!(unusable(&file), "is a symbolic link");
        // Signing in again puts a file in its place, and leaves the other be.
        save(&file, &login("rt-2")).await;
        assert_eq!(file.read().unwrap(), Some(login("rt-2")));
        assert_eq!(real.read().unwrap(), Some(login("rt-1")));

        let round = dir.path().join("round");
        std::os::unix::fs::symlink(&round, &round).unwrap();
        let nowhere = LoginFile::new(&round, "a").read();
        assert!(matches!(nowhere, Err(StoreError::Io { .. })), "{nowhere:?}");

        fs::remove_file(file.path()).unwrap();
        fs::create_dir(file.path()).unwrap();
        // Not `Unusable`: signing in again doesn't mend it.
        match file.read() {
            Err(StoreError::Io { error, .. }) => assert_eq!(error.kind(), ErrorKind::IsADirectory),
            other => panic!("{other:?}"),
        }
        fs::remove_dir(file.path()).unwrap();

        let made = std::process::Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(file.path())
            .status();
        assert!(made.unwrap().success());
        assert_eq!(unusable(&file), "is not a file", "and it did not wait");

        fs::write(real.path(), vec![b' '; MAX_FILE as usize + 1]).unwrap();
        assert!(unusable(&real).contains("too large"));
        // Nor is one written that could not be read.
        let mut vast = login("rt-3");
        vast.account.name = Some("x".repeat(MAX_FILE as usize));
        save(&file, &login("rt-2")).await;
        let locked = file.lock(NOW).await.unwrap();
        let refused = locked.reserve().unwrap().commit(&vast);
        assert!(matches!(refused, Err(StoreError::Io { .. })), "{refused:?}");
        assert_eq!(file.read().unwrap(), Some(login("rt-2")));
    }

    #[tokio::test]
    async fn a_file_that_is_not_this_login_is_refused_and_not_quoted() {
        let dir = tempfile::tempdir().unwrap();
        let file = LoginFile::new(dir.path(), "a");
        save(&file, &login("rt-canary")).await;
        let good = fs::read_to_string(file.path()).unwrap();
        for (from, to, why) in [
            (r#""version": 1"#, r#""version": 2"#, "unknown version, 2"),
            (r#""profile": "a""#, r#""profile": "b""#, "another profile"),
            ("https://auth", "http://rt-canary", "its client is not one"),
            ("rt-canary", "rt-canary\\n", "a token is damaged"),
            ("1766700000", "18446744073709551615", "not a time"),
            ("1766700000", r#""rt-canary""#, "unexpected shape"),
            ("u-1", r"u-\u001b1", "no account's id"),
            ("}", "", "is not a login"),
        ] {
            assert!(good.contains(from), "{from}");
            fs::write(file.path(), good.replace(from, to)).unwrap();
            let error = file.read().unwrap_err().to_string();
            assert!(error.contains(why), "{to}: {error}");
            assert!(!error.contains("canary"), "{error}");
        }
        // Another program may not have cleaned what is only for reading.
        fs::write(file.path(), good.replace("Ada", r"A\u001b[2Jda")).unwrap();
        let read = file.read().unwrap().unwrap();
        assert_eq!(read.account.name.as_deref(), Some("A[2Jda"));
    }

    #[tokio::test]
    async fn a_place_that_cannot_be_written_fails_before_the_commit() {
        let dir = tempfile::tempdir().unwrap();
        let file = LoginFile::new(dir.path().join("logins"), "a");
        save(&file, &login("rt-1")).await;
        let locked = file.lock(NOW).await.unwrap();
        let logins = dir.path().join("logins");
        fs::set_permissions(&logins, Permissions::from_mode(0o500)).unwrap();
        if rustix::process::geteuid().is_root() {
            panic!("root writes anywhere: run the tests as a user");
        }
        assert!(locked.reserve().is_err());
        fs::set_permissions(&logins, Permissions::from_mode(0o700)).unwrap();
        assert_eq!(file.read().unwrap(), Some(login("rt-1")));

        fs::remove_file(file.path().with_extension("lock")).unwrap();
        fs::create_dir(file.path().with_extension("lock")).unwrap();
        assert!(file.lock(NOW).await.is_err(), "not a lock file");

        let under_a_file = LoginFile::new(file.path().join("x"), "a");
        assert!(under_a_file.lock(NOW).await.is_err());
    }

    #[test]
    fn what_belongs_to_somebody_else_is_not_used() {
        // Root's, on every system this runs on.
        let roots = Path::new("/usr");
        assert!(!is_ours(&fs::metadata(roots).unwrap()));
        let before = mode(roots);
        match make_private(roots) {
            // Not `Unusable`: signing in again doesn't mend it.
            Err(err @ StoreError::Io { .. }) => assert!(err.to_string().contains("another user")),
            other => panic!("{other:?}"),
        }
        assert_eq!(mode(roots), before);
    }

    #[tokio::test]
    async fn an_unused_reservation_and_a_dead_process_leave_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let file = LoginFile::new(dir.path(), "a");
        let other = LoginFile::new(dir.path(), "b");
        let locked = file.lock(NOW).await.unwrap();
        drop(locked.reserve().unwrap());
        assert_eq!(names(dir.path()).len(), 1, "the lock file alone");

        let orphan = file.path().with_extension("0123.tmp");
        let not_ours = other.path().with_extension("0123.tmp");
        fs::write(&orphan, "x").unwrap();
        fs::write(&not_ours, "x").unwrap();
        drop(locked);
        let _locked = file.lock(NOW).await.unwrap();
        assert!(!orphan.exists());
        assert!(not_ours.exists(), "its lock is another's");
    }

    #[tokio::test]
    async fn one_holder_at_a_time_and_the_next_waits() {
        let dir = tempfile::tempdir().unwrap();
        let file = LoginFile::new(dir.path(), "a");
        let first = file.lock(NOW).await.unwrap();
        assert!(matches!(file.lock(NOW).await, Err(StoreError::Locked(_))));
        assert!(LoginFile::new(dir.path(), "b").lock(NOW).await.is_ok());

        let waiting = tokio::spawn({
            let file = file.clone();
            async move { file.lock(Duration::from_secs(10)).await.map(drop) }
        });
        tokio::time::sleep(POLL * 3).await;
        assert!(!waiting.is_finished());
        drop(first);
        waiting.await.unwrap().unwrap();
    }

    /// The umask is the whole process's, so this starts itself again to have
    /// one of its own: the strictest, which leaves the owner nothing.
    #[tokio::test]
    async fn the_lock_file_can_be_opened_again_whatever_the_umask() {
        const DIR: &str = "STRIDELABS_LOGIN_TEST_UMASK_DIR";
        let name = "the_lock_file_can_be_opened_again_whatever_the_umask";
        let Some(dir) = std::env::var_os(DIR) else {
            let dir = tempfile::tempdir().unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([name, "--nocapture"])
                .env(DIR, dir.path())
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{said}");
            assert_eq!(names(dir.path()).len(), 2, "it did run");
            return;
        };
        let _ = rustix::process::umask(rustix::fs::Mode::from_bits_truncate(0o777));
        let file = LoginFile::new(dir, "https://app.example");
        save(&file, &login("rt-1")).await;
        save(&file, &login("rt-2")).await;
        assert_eq!(file.read().unwrap(), Some(login("rt-2")));
        let lock = file.path().with_extension("lock");
        assert_eq!((mode(file.path()), mode(&lock)), (0o600, 0o600));
    }
}
