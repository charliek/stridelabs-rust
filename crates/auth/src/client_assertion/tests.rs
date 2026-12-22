use aws_lc_rs::signature::{
    EcdsaSigningAlgorithm, ECDSA_P256K1_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING,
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
    // RSA in PKCS#8: the committed test key is PKCS#1, so wrap its DER.
    let pkcs1: String = include_str!("../../testdata/test_signing_key.pem")
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let rsa = rsa_pkcs8(&STANDARD.decode(pkcs1).expect("base64"));
    aws_lc_rs::rsa::KeyPair::from_pkcs8(&rsa).expect("the RSA fixture is a sound key");
    let truncated = &RFC8037_KEY[..RFC8037_KEY.len() - 4];
    for (case, key) in [
        ("P-384", ec(&ECDSA_P384_SHA384_FIXED_SIGNING)),
        ("secp256k1", ec(&ECDSA_P256K1_SHA256_FIXED_SIGNING)),
        ("RSA", STANDARD.encode(rsa)),
        ("truncated", truncated.to_owned()),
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
    let tlv = |tag: u8, value: &[u8]| {
        let len = u16::try_from(value.len()).expect("fits").to_be_bytes();
        [&[tag, 0x82, len[0], len[1]], value].concat()
    };
    let algorithm = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let info = [&[0x02, 0x01, 0x00], &algorithm[..], &tlv(0x04, pkcs1)].concat();
    tlv(0x30, &info)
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
    let der = STANDARD.decode(RFC8037_KEY).expect("base64");
    let seed = &der[16..];
    let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    let secrets = [
        RFC8037_KEY[24..].to_owned(),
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

    let signer = signer(RFC8037_KEY);
    let debug = format!("{signer:?} {signer:#?}");
    clean(&debug);
    assert!(debug.contains(RFC8037_THUMBPRINT), "{debug}");
    assert!(debug.contains(CLIENT), "{debug}");

    let assertion = signer.sign().expect("signs");
    let debug = format!("{assertion:?}");
    assert_eq!(debug, "ClientAssertion(<redacted>)");
    clean(assertion.as_str());

    // Each refusal of a text holding the key.
    let plain = pem("PRIVATE KEY", RFC8037_KEY);
    for text in [
        RFC8037_KEY.to_owned(),
        format!("{plain}{plain}"),
        pem("EC PRIVATE KEY", RFC8037_KEY),
        pem("PRIVATE KEY", &format!("{RFC8037_KEY}!")),
        // The outer SEQUENCE's tag damaged.
        pem("PRIVATE KEY", &RFC8037_KEY.replacen("MC4", "AC4", 1)),
    ] {
        let err = refusal(&text);
        clean(&format!("{err} {err:?}"));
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
