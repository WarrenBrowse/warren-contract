//! Replays the golden vector `tests/fixtures/signed_issuer_directory_v1.json`.
//!
//! The signing preimage of the issuer directory envelope is frozen: warren-api
//! signs it and every exit verifies it, so a change to the field order or to
//! how the directory text is embedded must fail here before it splits the
//! fleet from its API. The key is synthetic (a fixed seed).

use ed25519_dalek::SigningKey;
use warren_discovery_core::{sign_issuer_directory, verify_signed_issuer_directory};

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/signed_issuer_directory_v1.json"
);

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    #[serde(rename = "_comment")]
    _comment: String,
    server_seed_hex: String,
    path: String,
    directory: String,
    signed_at: u64,
    envelope: String,
}

fn vector() -> Vector {
    let raw = std::fs::read_to_string(PATH).expect("vector file present");
    serde_json::from_str(&raw).expect("vector parses")
}

fn server_key(seed_hex: &str) -> SigningKey {
    let seed: [u8; 32] = hex::decode(seed_hex)
        .expect("seed hex")
        .try_into()
        .expect("32-byte seed");
    SigningKey::from_bytes(&seed)
}

#[test]
fn signing_reproduces_the_frozen_envelope_byte_for_byte() {
    let v = vector();
    let signed = sign_issuer_directory(
        &v.path,
        v.directory.clone(),
        &server_key(&v.server_seed_hex),
        v.signed_at,
    );
    assert_eq!(
        serde_json::to_string(&signed).expect("serialize"),
        v.envelope,
        "the signed envelope is a frozen wire format"
    );
}

#[test]
fn the_frozen_envelope_verifies_and_yields_the_directory_text() {
    let v = vector();
    let pin = hex::encode(server_key(&v.server_seed_hex).verifying_key().as_bytes());
    let verified =
        verify_signed_issuer_directory(&v.envelope, &v.path, &[&pin]).expect("frozen envelope");
    assert_eq!(verified.directory, v.directory);
    assert_eq!(verified.signed_at, v.signed_at);
}
