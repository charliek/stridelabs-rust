use aws_lc_rs::encoding::AsRawBytes as _;
use aws_lc_rs::signature::{
    EcdsaSigningAlgorithm, PqdsaSigningAlgorithm, UnparsedPublicKey,
    ECDSA_P256K1_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, ML_DSA_44,
    ML_DSA_65_SIGNING, ML_DSA_87_SIGNING,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::Value;

use super::*;

const CLIENT: &str = "my-app-server";
const ISSUER: &str = "https://auth.example.com";

/// RFC 8037 appendix A's Ed25519 key, as PKCS#8 v1, and its thumbprint (A.3).
const RFC8037_KEY: &str = "MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g";
const RFC8037_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
const RFC8037_THUMBPRINT: &str = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";

/// A throwaway P-256 key made for this test and used nowhere else, its public
/// coordinates and its thumbprint, both worked out with OpenSSL and Python.
const P256_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgWIYxVP8+af07Jp+15AQUar1qnnMd5A08WjEQAEoAYL6hRANCAAR4Kk0tkjrtgFGZkwT8xXR3bvF9Z2l3VfAKbjHDLInjkIg9TLhc2/gi8HvC4xLFv2hIeIxKGVdhvF2LRA/VLutJ";
const P256_X: &str = "eCpNLZI67YBRmZME_MV0d27xfWdpd1XwCm4xwyyJ45A";
const P256_Y: &str = "iD1MuFzb-CLwe8LjEsW_aEh4jEoZV2G8XYtED9Uu60k";
const P256_THUMBPRINT: &str = "SHXMjwRPGoB0jLfhdNz4OxtH_RX-LDMoAot3Tr_3ntU";

/// RFC 9964 appendix A.1's ML-DSA-44 key, whose seed is 32 zero octets, in
/// RFC 9881's seed form, put together by hand. The RFC gives its thumbprint as
/// its `kid`.
const RFC9964_KEY: &str =
    "MDQCAQAwCwYJYIZIAWUDBAMRBCKAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const RFC9964_THUMBPRINT: &str = "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o";

/// RFC 9881 appendix C.1.1.1's ML-DSA-44 key, as the RFC prints it: the seed
/// is the octets 0 to 31.
const RFC9881_KEY: &str =
    "MDQCAQAwCwYJYIZIAWUDBAMRBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";

fn pem(label: &str, base64: &str) -> String {
    let mut pem = format!("-----BEGIN {label}-----\n");
    for line in base64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("ASCII"));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

fn signer(key: &str) -> AssertionSigner {
    AssertionSigner::from_pkcs8_pem(CLIENT, ISSUER, &pem("PRIVATE KEY", key)).expect("a key")
}

fn refusal(pem: &str) -> AssertionSignerError {
    AssertionSigner::from_pkcs8_pem(CLIENT, ISSUER, pem).expect_err("not a key this signs with")
}

/// The header and claims of `assertion`, its signature verified by another
/// implementation (jsonwebtoken) with `key`.
fn verified(assertion: &ClientAssertion, alg: Algorithm, key: &DecodingKey) -> (Value, Value) {
    let mut validation = Validation::new(alg);
    validation.set_audience(&[ISSUER]);
    let claims = jsonwebtoken::decode::<Value>(assertion.as_str(), key, &validation)
        .expect("the signature, exp and aud verify")
        .claims;
    let header = assertion.as_str().split('.').next().expect("a header");
    let header = URL_SAFE_NO_PAD.decode(header).expect("base64url");
    (serde_json::from_slice(&header).expect("JSON"), claims)
}

fn ed25519_public() -> DecodingKey {
    DecodingKey::from_ed_components(RFC8037_X).expect("an x")
}

#[test]
fn an_ed25519_assertion_is_the_one_slauth_expects() {
    let signer = signer(RFC8037_KEY);
    assert_eq!(signer.thumbprint(), RFC8037_THUMBPRINT);
    assert_eq!(signer.algorithm(), AssertionAlgorithm::EdDsa);

    let assertion = signer.sign().expect("signs");
    let (header, claims) = verified(&assertion, Algorithm::EdDSA, &ed25519_public());

    assert_eq!(
        header,
        json!({"alg": "EdDSA", "typ": "client-authentication+jwt", "kid": RFC8037_THUMBPRINT})
    );
    // Sorted here: serde_json keeps insertion order when another crate in the
    // build turns `preserve_order` on.
    let members: std::collections::BTreeSet<&str> = claims
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        members,
        ["aud", "exp", "iat", "iss", "jti", "sub"]
            .into_iter()
            .collect()
    );
    assert_eq!(claims["iss"], CLIENT);
    assert_eq!(claims["sub"], CLIENT);
    assert_eq!(claims["aud"], ISSUER, "the issuer alone, as a string");
    let (iat, exp) = (claims["iat"].as_u64(), claims["exp"].as_u64());
    assert_eq!(exp, iat.map(|iat| iat + 60));
}

#[test]
fn a_p256_assertion_is_the_one_slauth_expects() {
    let signer = signer(P256_KEY);
    assert_eq!(signer.thumbprint(), P256_THUMBPRINT);
    assert_eq!(signer.algorithm(), AssertionAlgorithm::Es256);

    let assertion = signer.sign().expect("signs");
    let public = DecodingKey::from_ec_components(P256_X, P256_Y).expect("a point");
    let (header, claims) = verified(&assertion, Algorithm::ES256, &public);

    assert_eq!(
        header,
        json!({"alg": "ES256", "typ": "client-authentication+jwt", "kid": P256_THUMBPRINT})
    );
    assert_eq!(claims["sub"], CLIENT);
}

/// Whether the signature of `jws` is the published `public` key's over its
/// first two segments, as they stand.
fn ml_dsa_verifies(jws: &str, public: &str) -> bool {
    let (signed, signature) = jws.rsplit_once('.').expect("a signature");
    let signature = URL_SAFE_NO_PAD.decode(signature).expect("base64url");
    let public = URL_SAFE_NO_PAD.decode(public).expect("base64url");
    UnparsedPublicKey::new(&ML_DSA_44, public)
        .verify(signed.as_bytes(), &signature)
        .is_ok()
}

#[test]
fn an_ml_dsa_44_assertion_is_the_one_slauth_expects() {
    let signer = signer(RFC9964_KEY);
    assert_eq!(signer.thumbprint(), RFC9964_THUMBPRINT);
    assert_eq!(signer.algorithm(), AssertionAlgorithm::MlDsa44);

    // The public half comes from the RFC, not from the signer.
    let published: Value =
        serde_json::from_str(include_str!("../../testdata/rfc9964_ml_dsa_44.json")).expect("JSON");
    let public = published["jwk"]["pub"].as_str().expect("a pub");
    let assertion = signer.sign().expect("signs");
    assert!(ml_dsa_verifies(assertion.as_str(), public));

    let segments: Vec<&str> = assertion.as_str().split('.').collect();
    let read = |segment: &str| -> Value {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).expect("base64url")).expect("JSON")
    };
    assert_eq!(
        read(segments[0]),
        json!({
            "alg": "ML-DSA-44",
            "typ": "client-authentication+jwt",
            "kid": RFC9964_THUMBPRINT,
        })
    );
    let claims = read(segments[1]);
    assert_eq!(
        (&claims["iss"], &claims["sub"], &claims["aud"]),
        (&json!(CLIENT), &json!(CLIENT), &json!(ISSUER))
    );
    let (iat, exp) = (claims["iat"].as_u64(), claims["exp"].as_u64());
    assert_eq!(exp, iat.map(|iat| iat + 60));

    // One bit of the signature, and one of what it is over.
    for at in [segments[0].len() + 1, assertion.as_str().len() - 9] {
        let mut changed = assertion.as_str().as_bytes().to_vec();
        changed[at] = if changed[at] == b'A' { b'B' } else { b'A' };
        let changed = String::from_utf8(changed).expect("ASCII");
        assert!(!ml_dsa_verifies(&changed, public), "byte {at}");
    }
}

/// The three forms of RFC 9881 §6: slauth writes the seed, and OpenSSL the
/// seed with the expanded key.
#[test]
fn an_ml_dsa_44_key_reads_in_each_form_it_is_written_in() {
    let seed: Vec<u8> = (0..32).collect();
    let pair = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &seed).expect("a seed");
    let written = pair.to_pkcs8v1().expect("writes");
    assert_eq!(STANDARD.encode(written.as_ref()), RFC9881_KEY);
    let expected = signer(RFC9881_KEY);

    let expanded = pair.private_key().as_raw_bytes().expect("expands");
    let expanded = tlv(0x04, expanded.as_ref());
    let both = |seed: &[u8]| tlv(0x30, &[&[0x04, 0x20], seed, &expanded].concat());
    let read = |key: &[u8]| {
        AssertionSigner::from_pkcs8_der(CLIENT, ISSUER, &ml_dsa_44_pkcs8(key))
            .map(|signer| signer.thumbprint().to_owned())
    };
    for key in [&both(&seed), &expanded] {
        assert_eq!(read(key).as_deref(), Ok(expected.thumbprint()));
    }
    // Which of the two would be meant can't be known.
    assert_eq!(
        read(&both(&[7; 32])),
        Err(AssertionSignerError::UnsupportedKey)
    );
}

/// `PrivateKeyInfo { 0, id-ml-dsa-44, OCTET STRING key }`, for a `key` whose
/// length needs two bytes.
fn ml_dsa_44_pkcs8(key: &[u8]) -> Vec<u8> {
    let algorithm = [
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
    ];
    let info = [&[0x02, 0x01, 0x00], &algorithm[..], &tlv(0x04, key)].concat();
    tlv(0x30, &info)
}

#[test]
fn every_assertion_has_a_jti_of_its_own() {
    let signer = signer(RFC8037_KEY);
    // The same second, so only the `jti` can differ.
    let jtis: std::collections::BTreeSet<String> = (0..100)
        .map(|_| {
            let assertion = signer.sign_at(1_760_000_000).expect("signs");
            let claims = assertion.as_str().split('.').nth(1).expect("claims");
            let claims: Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).expect("base64url"))
                    .expect("JSON");
            claims["jti"].as_str().expect("a string").to_owned()
        })
        .collect();
    assert_eq!(jtis.len(), 100);
    // 16 bytes in base64url.
    assert!(jtis.iter().all(|jti| jti.len() == 22), "{jtis:?}");
}

#[test]
fn the_form_fields_are_rfc_7523s() {
    let assertion = signer(RFC8037_KEY).sign().expect("signs");
    assert_eq!(
        assertion.form_params(),
        [
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            ),
            ("client_assertion", assertion.as_str()),
        ]
    );
}

#[test]
fn a_pem_reads_with_text_around_it_and_any_line_endings() {
    let plain = pem("PRIVATE KEY", RFC8037_KEY);
    for pem in [
        format!("A dev key, public by design.\n\n{plain}\ntrailing text\n"),
        plain.replace('\n', "\r\n"),
        plain.lines().map(|line| format!("  {line} \n")).collect(),
        plain.trim_end().to_owned(),
    ] {
        let signer = AssertionSigner::from_pkcs8_pem(CLIENT, ISSUER, &pem).expect(&pem);
        assert_eq!(signer.thumbprint(), RFC8037_THUMBPRINT);
    }
}

#[test]
fn a_pkcs8_v2_ed25519_key_reads_too() {
    let v2 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("a key");
    AssertionSigner::from_pkcs8_der(CLIENT, ISSUER, v2.as_ref()).expect("v2");
}

#[test]
fn what_is_not_one_pem_block_is_refused() {
    let plain = pem("PRIVATE KEY", RFC8037_KEY);
    for (case, text) in [
        ("empty", String::new()),
        ("bare base64", RFC8037_KEY.to_owned()),
        ("a path", "/run/secrets/client-key.pem".to_owned()),
        ("two keys", format!("{plain}{plain}")),
        ("no end", plain.replace("-----END PRIVATE KEY-----", "")),
        ("not base64", pem("PRIVATE KEY", "!!!!")),
    ] {
        assert_eq!(refusal(&text), AssertionSignerError::Pem, "{case}");
    }
}

#[test]
fn another_kind_of_block_is_refused_as_not_pkcs8() {
    for label in [
        "EC PRIVATE KEY",
        "RSA PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "PUBLIC KEY",
        "CERTIFICATE",
    ] {
        assert_eq!(
            refusal(&pem(label, RFC8037_KEY)),
            AssertionSignerError::NotPkcs8,
            "{label}"
        );
    }
}

#[test]
fn a_key_of_another_curve_or_a_damaged_one_is_refused() {
    let ec = |algorithm: &'static EcdsaSigningAlgorithm| {
        let key = EcdsaKeyPair::generate_pkcs8(algorithm, &SystemRandom::new()).expect("a key");
        STANDARD.encode(key.as_ref())
    };
    let ml_dsa = |algorithm: &'static PqdsaSigningAlgorithm| {
        let key = PqdsaKeyPair::generate(algorithm).expect("a key");
        STANDARD.encode(key.to_pkcs8v1().expect("writes").as_ref())
    };
    // RSA in PKCS#8: the committed test key is PKCS#1, so wrap its DER.
    let pkcs1: String = include_str!("../../testdata/test_signing_key.pem")
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let rsa = rsa_pkcs8(&STANDARD.decode(pkcs1).expect("base64"));
    aws_lc_rs::rsa::KeyPair::from_pkcs8(&rsa).expect("the RSA fixture is a sound key");
    let truncated = |key: &str| key[..key.len() - 4].to_owned();
    for (case, key) in [
        ("P-384", ec(&ECDSA_P384_SHA384_FIXED_SIGNING)),
        ("secp256k1", ec(&ECDSA_P256K1_SHA256_FIXED_SIGNING)),
        ("RSA", STANDARD.encode(rsa)),
        ("ML-DSA-65", ml_dsa(&ML_DSA_65_SIGNING)),
        ("ML-DSA-87", ml_dsa(&ML_DSA_87_SIGNING)),
        ("truncated", truncated(RFC8037_KEY)),
        ("truncated ML-DSA-44", truncated(RFC9881_KEY)),
        ("empty", String::new()),
    ] {
        assert_eq!(
            refusal(&pem("PRIVATE KEY", &key)),
            AssertionSignerError::UnsupportedKey,
            "{case}"
        );
    }
}

/// `PrivateKeyInfo { 0, rsaEncryption, OCTET STRING pkcs1 }`, for a `pkcs1`
/// whose lengths need two bytes (any 2048-bit key's).
fn rsa_pkcs8(pkcs1: &[u8]) -> Vec<u8> {
    let algorithm = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let info = [&[0x02, 0x01, 0x00], &algorithm[..], &tlv(0x04, pkcs1)].concat();
    tlv(0x30, &info)
}

/// One DER element whose length needs two bytes.
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = u16::try_from(value.len()).expect("fits").to_be_bytes();
    [&[tag, 0x82, len[0], len[1]], value].concat()
}

#[test]
fn the_client_id_and_issuer_are_bounded() {
    let build = |client: &str, issuer: &str| {
        AssertionSigner::from_pkcs8_pem(client, issuer, &pem("PRIVATE KEY", RFC8037_KEY)).err()
    };
    assert_eq!(build(&"a".repeat(255), ISSUER), None);
    assert_eq!(
        build(&"a".repeat(256), ISSUER),
        Some(AssertionSignerError::ClientId)
    );
    assert_eq!(build("", ISSUER), Some(AssertionSignerError::ClientId));
    assert_eq!(build(CLIENT, ""), Some(AssertionSignerError::Issuer));
}

/// No rendering of anything here holds the private key (in any of the forms
/// it could be printed in) or a signed assertion.
#[test]
fn nothing_renders_the_key_or_an_assertion() {
    // Where each key's 32-byte secret, its last octets, begins.
    for (key, at) in [(RFC8037_KEY, 16), (RFC9881_KEY, 22)] {
        let der = STANDARD.decode(key).expect("base64");
        let seed = &der[at..];
        assert_eq!(seed.len(), 32);
        let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
        let secrets = [
            // From the first whole group of the seed's own.
            key[at.div_ceil(3) * 4..].to_owned(),
            STANDARD.encode(seed).trim_end_matches('=').to_owned(),
            URL_SAFE_NO_PAD.encode(seed),
            hex,
            // `{seed:?}` without its brackets.
            format!("{:?}", &seed[..8]).replace(['[', ']'], ""),
        ];
        let clean = |text: &str| {
            for secret in &secrets {
                assert!(!text.contains(secret.as_str()), "leaked {secret:?}: {text}");
            }
        };

        let signer = signer(key);
        let debug = format!("{signer:?} {signer:#?}");
        clean(&debug);
        assert!(debug.contains(signer.thumbprint()), "{debug}");
        assert!(debug.contains(CLIENT), "{debug}");

        let assertion = signer.sign().expect("signs");
        let debug = format!("{assertion:?}");
        assert_eq!(debug, "ClientAssertion(<redacted>)");
        clean(assertion.as_str());

        // The same seed as a key of a size that is refused.
        let other_size = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).expect("a seed");
        let other_size = STANDARD.encode(other_size.to_pkcs8v1().expect("writes").as_ref());

        // Each refusal of a text holding the key.
        let plain = pem("PRIVATE KEY", key);
        for text in [
            key.to_owned(),
            format!("{plain}{plain}"),
            pem("EC PRIVATE KEY", key),
            pem("PRIVATE KEY", &format!("{key}!")),
            // The outer SEQUENCE's tag damaged.
            pem("PRIVATE KEY", &key.replacen('M', "A", 1)),
            pem("PRIVATE KEY", &other_size),
        ] {
            let err = refusal(&text);
            clean(&format!("{err} {err:?}"));
        }
    }
}

#[test]
fn an_issuer_that_carries_a_credential_is_redacted() {
    let signer = AssertionSigner::from_pkcs8_pem(
        CLIENT,
        "https://user:SECRET@auth.example.com",
        &pem("PRIVATE KEY", RFC8037_KEY),
    )
    .expect("a key");
    assert!(!format!("{signer:?}").contains("SECRET"));
}
