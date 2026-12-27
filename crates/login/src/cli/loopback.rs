//! The RFC 8252 loopback redirect listener.
//!
//! Binds `127.0.0.1`, on any free port unless the app names one (never `0.0.0.0`, `[::1]` or `localhost`, which can
//! resolve elsewhere) and keeps accepting until a `GET /callback` arrives whose
//! `state` matches. Everything else is answered and ignored, so a browser's
//! preconnect socket, a `/favicon.ico` request or another local program
//! probing the port never consumes the sign-in. At the connection limit the
//! oldest socket that has not sent a request head makes room, so idle sockets
//! cannot keep the browser's callback out.
//!
//! `state` travels in the authorize URL, which other local users may see in
//! the opener's argv; with it they could end a sign-in early with a forged
//! `error=` callback (a nuisance: PKCE still keeps them from using a code).

use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};

use super::pages::{Page, Pages};
use super::sign_in::{received, why_denied, CallbackError};
use crate::redirect::Expected;
use crate::Secret;

const CALLBACK_PATH: &str = "/callback";

/// How long the listener waits, and what it answers the browser with. The
/// defaults suit slauth, whose sign-ins live 30 minutes: a sign-up, a password
/// reset or a second step in the browser can take a while.
#[derive(Debug, Clone)]
pub struct ListenerOptions {
    /// The whole wait, from bind to the matching callback.
    timeout: Duration,
    /// Per connection: a socket that sends no complete request head in this
    /// time is dropped (a browser preconnect).
    read_timeout: Duration,
    /// Connections served at once. At the limit, the oldest one that has not
    /// sent its request head is closed to make room.
    max_connections: usize,
    pages: Pages,
}

impl ListenerOptions {
    pub fn new(pages: Pages) -> Self {
        Self {
            timeout: Duration::from_secs(30 * 60),
            read_timeout: Duration::from_secs(5),
            max_connections: 32,
            pages,
        }
    }

    /// Wait this long for the browser instead of 30 minutes.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

pub(crate) fn redirect_uri(port: u16) -> String {
    format!("http://127.0.0.1:{port}{CALLBACK_PATH}")
}

/// A port nothing listens on, a moment ago.
pub(crate) async fn free_port() -> io::Result<u16> {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    Ok(listener.local_addr()?.port())
}

/// A bound listener and the `redirect_uri` that reaches it.
#[derive(Debug)]
pub(crate) struct LoopbackListener {
    listener: TcpListener,
    redirect_uri: String,
}

impl LoopbackListener {
    /// On `port`, or on any free one for 0.
    pub async fn bind(port: u16) -> io::Result<Self> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await?;
        let redirect_uri = redirect_uri(listener.local_addr()?.port());
        Ok(Self {
            listener,
            redirect_uri,
        })
    }

    /// `http://127.0.0.1:<port>/callback`: send it in the authorize request
    /// and again, byte-identical, in the code exchange.
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Serve until the callback for this sign-in arrives, then close. Returns
    /// the code, or the OP's error when it redirected back with one.
    pub async fn wait(
        self,
        expected: &Expected,
        options: &ListenerOptions,
    ) -> Result<Secret, CallbackError> {
        let expected = Arc::new(expected.clone());
        let pages = Arc::new(options.pages.clone());
        let (outcome_tx, mut outcome_rx) = mpsc::channel(1);
        let mut connections = JoinSet::new();
        // Accept order, and whether each connection has sent its head.
        let mut open: VecDeque<(AbortHandle, Arc<AtomicBool>)> = VecDeque::new();
        let deadline = tokio::time::sleep(options.timeout);
        tokio::pin!(deadline);
        // Dropping `connections` on return aborts every connection still open.
        loop {
            tokio::select! {
                () = &mut deadline => return Err(CallbackError::Timeout(options.timeout)),
                Some(outcome) = outcome_rx.recv() => return outcome,
                accepted = self.listener.accept() => {
                    let stream = match accepted {
                        Ok((stream, _peer)) => stream,
                        Err(err) if is_per_connection(&err) => continue,
                        Err(err) => return Err(CallbackError::Io(err)),
                    };
                    open.retain(|(handle, _)| !handle.is_finished());
                    if open.len() >= options.max_connections {
                        let idle = open.iter().position(|(_, heard)| !heard.load(Ordering::SeqCst));
                        match idle.and_then(|at| open.remove(at)) {
                            Some((handle, _)) => {
                                tracing::debug!("loopback listener: connection limit reached, closing the oldest idle one");
                                handle.abort();
                            }
                            // Every slot is answering a request and about to free up.
                            None => continue,
                        }
                    }
                    let (expected, pages, tx) = (expected.clone(), pages.clone(), outcome_tx.clone());
                    let read_timeout = options.read_timeout;
                    let heard = Arc::new(AtomicBool::new(false));
                    let heard_in_task = heard.clone();
                    let handle = connections.spawn(async move {
                        if let Some(outcome) = serve(stream, &expected, &pages, read_timeout, &heard_in_task).await {
                            // Only the first outcome is read; a full channel
                            // means one is already on its way.
                            let _ = tx.try_send(outcome);
                        }
                    });
                    open.push_back((handle, heard));
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    }
}

fn is_per_connection(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
    )
}

const MAX_HEAD: usize = 8 * 1024;

/// One connection: read the request head, answer it, and report the outcome
/// when it is the callback for this sign-in.
async fn serve<S>(
    mut stream: S,
    expected: &Expected,
    pages: &Pages,
    read_timeout: Duration,
    heard: &AtomicBool,
) -> Option<Result<Secret, CallbackError>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let head = match tokio::time::timeout(read_timeout, read_head(&mut stream)).await {
        Ok(Ok(Some(head))) => head,
        // A preconnect that never spoke, a closed socket or an oversized head.
        Ok(Ok(None)) | Ok(Err(_)) | Err(_) => return None,
    };
    heard.store(true, Ordering::SeqCst);
    let (page, outcome) = route(&head, expected, pages);
    if let Err(err) = write_page(&mut stream, &page).await {
        tracing::debug!("loopback listener: could not answer the browser: {err}");
    }
    outcome
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Option<String>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = find(&buf, b"\r\n\r\n") {
            buf.truncate(end);
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        if buf.len() > MAX_HEAD {
            return Ok(None);
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn route(
    head: &str,
    expected: &Expected,
    pages: &Pages,
) -> (Page, Option<Result<Secret, CallbackError>>) {
    let request_line = head.lines().next().unwrap_or_default();
    let mut parts = request_line.split(' ');
    let (method, target) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != CALLBACK_PATH {
        return (pages.not_found(), None);
    }
    if method != "GET" {
        return (pages.not_this_sign_in(), None);
    }
    let Some(outcome) = received(expected, query) else {
        return (pages.not_this_sign_in(), None);
    };
    let page = match &outcome {
        Ok(_) => pages.received(),
        Err(CallbackError::Denied) => {
            let why = why_denied(expected, query);
            pages.failed("access_denied", why.as_ref().map(Secret::expose))
        }
        Err(CallbackError::Authorization { error, description }) => {
            pages.failed(error, description.as_ref().map(Secret::expose))
        }
        Err(CallbackError::OtherIssuer) => {
            pages.failed("wrong_issuer", Some("Another server answered."))
        }
        Err(_) => pages.failed(
            "missing_code",
            Some("The sign-in came back without a code."),
        ),
    };
    (page, Some(outcome))
}

async fn write_page<S: AsyncWrite + Unpin>(stream: &mut S, page: &Page) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\n\
         Connection: close\r\n\r\n",
        page.status,
        page.reason,
        page.body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(page.body.as_bytes()).await?;
    stream.flush().await?;
    stream.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pages() -> Pages {
        Pages::new("Test App")
    }

    fn expected() -> Expected {
        Expected {
            state: Secret::new("state-abcdefgh"),
            issuer: "https://auth.example".into(),
            names_itself: false,
        }
    }

    fn outcome(head: &str) -> (u16, Option<Result<Secret, CallbackError>>) {
        let (page, outcome) = route(head, &expected(), &pages());
        (page.status, outcome)
    }

    #[test]
    fn the_matching_callback_yields_the_code() {
        let (status, result) =
            outcome("GET /callback?code=c-1&state=state-abcdefgh HTTP/1.1\r\nHost: x");
        assert_eq!(status, 200);
        assert_eq!(result.unwrap().unwrap().expose(), "c-1");
    }

    #[test]
    fn other_requests_are_answered_and_ignored() {
        for (head, want) in [
            ("GET /favicon.ico HTTP/1.1", 404),
            ("GET / HTTP/1.1", 404),
            ("GET /callback?code=c&state=wrong-state HTTP/1.1", 400),
            ("GET /callback?code=c HTTP/1.1", 400),
            (
                "GET /callback?code=c&state=state-abcdefgh&state=state-abcdefgh HTTP/1.1",
                400,
            ),
            ("POST /callback?code=c&state=state-abcdefgh HTTP/1.1", 400),
            ("GET /callbackx?code=c&state=state-abcdefgh HTTP/1.1", 404),
            ("garbage", 404),
        ] {
            let (status, result) = outcome(head);
            assert_eq!(status, want, "{head}");
            assert!(result.is_none(), "{head} must not end the sign-in");
        }
    }

    #[tokio::test]
    async fn idle_sockets_at_the_limit_cannot_keep_the_callback_out() {
        let listener = LoopbackListener::bind(0).await.unwrap();
        let addr = listener.listener.local_addr().unwrap();
        let options = ListenerOptions {
            read_timeout: Duration::from_secs(600),
            max_connections: 4,
            ..ListenerOptions::new(pages())
        };
        let wait = tokio::spawn(async move { listener.wait(&expected(), &options).await });
        let mut idle = Vec::new();
        for _ in 0..8 {
            idle.push(tokio::net::TcpStream::connect(addr).await.unwrap());
        }
        let mut browser = tokio::net::TcpStream::connect(addr).await.unwrap();
        browser
            .write_all(b"GET /callback?code=c-1&state=state-abcdefgh HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut answer = String::new();
        browser.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        let code = tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .expect("the callback ended the wait")
            .unwrap()
            .unwrap();
        assert_eq!(code.expose(), "c-1");
    }

    #[test]
    fn an_op_error_with_the_right_state_ends_the_sign_in() {
        let (status, result) = outcome(
            "GET /callback?error=server_error&error_description=No+thanks&state=state-abcdefgh HTTP/1.1",
        );
        assert_eq!(status, 200);
        match result.unwrap() {
            Err(CallbackError::Authorization { error, description }) => {
                assert_eq!(error, "server_error");
                assert_eq!(description.unwrap().expose(), "No thanks");
            }
            other => panic!("unexpected {other:?}"),
        }
        let (_, result) =
            outcome("GET /callback?error=access_denied&state=state-abcdefgh HTTP/1.1");
        assert!(matches!(result.unwrap(), Err(CallbackError::Denied)));
        let (_, result) = outcome("GET /callback?state=state-abcdefgh HTTP/1.1");
        assert!(matches!(result.unwrap(), Err(CallbackError::MissingCode)));
        let (_, result) = outcome(
            "GET /callback?code=c&state=state-abcdefgh&iss=https%3A%2F%2Fother.example HTTP/1.1",
        );
        assert!(matches!(result.unwrap(), Err(CallbackError::OtherIssuer)));
    }
}
