//! Replays the shared golden vector `vectors/pf_attribution_v3.json`: the
//! attribution tag that seals an account id of either kind, the kind bound by
//! the AEAD associated data. The file comes from the vectors repo's
//! standard-library reference, itself checked against the libsodium bytes of
//! `pf_attribution.json`: a mismatch here is a wire regression in this code,
//! never a reason to edit the vector.

use ed25519_dalek::{SigningKey, VerifyingKey};
use warren_contract::pf_attribution::{
    ACCEPTED_TAG_VERSIONS, AccountKind, AttributionTag, AttributionTagError, DOMAIN_V3,
    EntitlementEnvelope, TAG_LEN, TAG_VERSION_V3, aad_v3, signing_preimage_v3,
};

#[derive(serde::Deserialize)]
struct Vector {
    version: u32,
    domain_utf8: String,
    tag_version: u8,
    accepted_tag_versions: Vec<u8>,
    kinds: Kinds,
    tag_len: usize,
    keys: Keys,
    tags: Vec<Tag>,
    envelope: Envelope,
    invalid_tags: Vec<InvalidTag>,
    // Read only by the `seal` replays below.
    #[cfg_attr(not(feature = "seal"), allow(dead_code))]
    openings: Vec<Opening>,
}

#[derive(serde::Deserialize)]
struct Kinds {
    legacy: u8,
    keyset: u8,
}

#[derive(serde::Deserialize)]
struct Keys {
    #[cfg_attr(not(feature = "seal"), allow(dead_code))]
    k_enc_hex: String,
    k_sign_seed_hex: String,
    verifying_key_hex: String,
}

#[derive(serde::Deserialize)]
struct Tag {
    name: String,
    version: u8,
    kind: u8,
    epoch: u64,
    nonce_hex: String,
    #[cfg_attr(not(feature = "seal"), allow(dead_code))]
    account_id_hex: String,
    aad_hex: String,
    ciphertext_hex: String,
    signing_preimage_hex: String,
    signature_hex: String,
    tag_hex: String,
}

#[derive(serde::Deserialize)]
struct Envelope {
    token_hex: String,
    tag_hex: String,
    envelope_hex: String,
}

#[derive(serde::Deserialize)]
struct InvalidTag {
    name: String,
    tag_hex: String,
    verifying_key_hex: String,
    expect: String,
}

#[cfg_attr(not(feature = "seal"), allow(dead_code))]
#[derive(serde::Deserialize)]
struct Opening {
    name: String,
    tag_hex: String,
    k_enc_hex: String,
    expect: Option<Opened>,
}

#[cfg_attr(not(feature = "seal"), allow(dead_code))]
#[derive(serde::Deserialize)]
struct Opened {
    kind: u8,
    account_id_hex: String,
}

fn vector() -> Vector {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/vectors/pf_attribution_v3.json"
    );
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("read {path} ({e}); run `git submodule update --init vectors`"));
    serde_json::from_str(&raw).expect("pf_attribution_v3.json parses")
}

fn bytes<const N: usize>(hex_str: &str) -> [u8; N] {
    hex::decode(hex_str)
        .expect("vector hex")
        .try_into()
        .expect("vector field length")
}

fn verifying_key(hex_str: &str) -> VerifyingKey {
    VerifyingKey::from_bytes(&bytes(hex_str)).expect("vector verifying key")
}

fn kind(code: u8) -> AccountKind {
    AccountKind::ALL
        .into_iter()
        .find(|kind| kind.code() == code)
        .unwrap_or_else(|| panic!("no account kind {code}"))
}

fn tag_error_name(e: &AttributionTagError) -> &'static str {
    match e {
        AttributionTagError::WrongLength { .. } => "wrong_length",
        AttributionTagError::UnsupportedVersion(_) => "unsupported_version",
        AttributionTagError::BadSignature => "bad_signature",
        other => panic!("no vector outcome for {other:?}"),
    }
}

#[test]
fn constants_match_the_frozen_layout() {
    let v = vector();
    assert_eq!(v.version, 3);
    assert_eq!(DOMAIN_V3, v.domain_utf8.as_bytes());
    assert_eq!(TAG_VERSION_V3, v.tag_version);
    assert_eq!(ACCEPTED_TAG_VERSIONS.as_slice(), v.accepted_tag_versions);
    assert_eq!(AccountKind::Legacy.code(), v.kinds.legacy);
    assert_eq!(AccountKind::KeySet.code(), v.kinds.keyset);
    assert_eq!(TAG_LEN, v.tag_len, "v3 keeps the v1 length and envelope");
}

#[test]
fn every_vector_tag_parses_verifies_and_lays_out_its_aad_and_preimage() {
    let v = vector();
    let key = verifying_key(&v.keys.verifying_key_hex);
    assert_eq!(
        hex::encode(
            SigningKey::from_bytes(&bytes(&v.keys.k_sign_seed_hex))
                .verifying_key()
                .as_bytes()
        ),
        v.keys.verifying_key_hex
    );
    for t in &v.tags {
        let nonce = bytes(&t.nonce_hex);
        let ciphertext = bytes(&t.ciphertext_hex);
        assert_eq!(
            hex::encode(aad_v3(t.epoch, kind(t.kind))),
            t.aad_hex,
            "{}: the aad binds version, epoch and kind",
            t.name
        );
        assert_eq!(
            hex::encode(signing_preimage_v3(t.epoch, &nonce, &ciphertext)),
            t.signing_preimage_hex,
            "{}: the preimage names no kind",
            t.name
        );
        let raw: [u8; TAG_LEN] = bytes(&t.tag_hex);
        let tag = AttributionTag::from_bytes(&raw).expect("a v3 tag parses");
        assert_eq!(tag.version(), t.version);
        assert_eq!(tag.epoch(), t.epoch);
        assert_eq!(hex::encode(tag.signature()), t.signature_hex);
        assert_eq!(hex::encode(tag.signing_preimage()), t.signing_preimage_hex);
        tag.verify(&key)
            .unwrap_or_else(|e| panic!("{}: an exit verifies it: {e}", t.name));
    }
}

#[test]
fn every_invalid_tag_is_refused_with_its_pinned_outcome() {
    let v = vector();
    for case in &v.invalid_tags {
        let raw = hex::decode(&case.tag_hex).expect("vector hex");
        let outcome = AttributionTag::from_bytes(&raw)
            .and_then(|tag| tag.verify(&verifying_key(&case.verifying_key_hex)));
        let err = outcome.expect_err(&format!("{} must be refused", case.name));
        assert_eq!(tag_error_name(&err), case.expect, "case {}", case.name);
    }
}

#[test]
fn the_envelope_carries_a_v3_tag_unchanged() {
    let v = vector();
    let raw = hex::decode(&v.envelope.envelope_hex).expect("vector hex");
    let envelope = EntitlementEnvelope::parse(&raw).expect("an envelope with a v3 tag parses");
    assert_eq!(hex::encode(envelope.token()), v.envelope.token_hex);
    assert_eq!(hex::encode(envelope.tag().as_bytes()), v.envelope.tag_hex);
    assert_eq!(envelope.encode().as_slice(), raw.as_slice());
}

#[cfg(feature = "seal")]
mod seal {
    use super::*;
    use warren_contract::pf_attribution::{seal_account, seal_account_with_nonce};
    use warren_contract::ss58::AccountAddress;

    fn address(kind: AccountKind, id: [u8; 32]) -> AccountAddress {
        match kind {
            AccountKind::Legacy => AccountAddress::Legacy(id),
            AccountKind::KeySet => AccountAddress::KeySet(id),
        }
    }

    #[test]
    fn sealing_the_vector_inputs_reproduces_every_vector_tag() {
        let v = vector();
        let signing = SigningKey::from_bytes(&bytes(&v.keys.k_sign_seed_hex));
        for t in &v.tags {
            let tag = seal_account_with_nonce(
                &bytes(&v.keys.k_enc_hex),
                &signing,
                t.epoch,
                &bytes(&t.nonce_hex),
                &address(kind(t.kind), bytes(&t.account_id_hex)),
            );
            assert_eq!(
                hex::encode(tag.as_bytes()),
                t.tag_hex,
                "{}: the API mints exactly the reference's bytes",
                t.name
            );
        }
    }

    #[test]
    fn every_opening_reaches_its_pinned_account_and_kind() {
        let v = vector();
        for case in &v.openings {
            let tag =
                AttributionTag::from_bytes(&bytes::<TAG_LEN>(&case.tag_hex)).expect("tag parses");
            let opened = tag.open(&bytes(&case.k_enc_hex));
            match &case.expect {
                Some(expect) => {
                    let opened = opened.unwrap_or_else(|e| panic!("{}: opens: {e}", case.name));
                    assert_eq!(
                        opened.address(),
                        address(kind(expect.kind), bytes(&expect.account_id_hex)),
                        "{}",
                        case.name
                    );
                }
                None => assert!(
                    matches!(opened, Err(AttributionTagError::Undecryptable)),
                    "{} must not open",
                    case.name
                ),
            }
        }
    }

    #[test]
    fn seal_account_draws_a_fresh_nonce_and_opens_to_its_account() {
        let v = vector();
        let signing = SigningKey::from_bytes(&bytes(&v.keys.k_sign_seed_hex));
        let k_enc = bytes(&v.keys.k_enc_hex);
        let account = AccountAddress::KeySet([0x5c; 32]);
        let first = seal_account(&k_enc, &signing, 9, &account);
        let second = seal_account(&k_enc, &signing, 9, &account);
        assert_ne!(first.nonce(), second.nonce());
        for tag in [&first, &second] {
            tag.verify(&signing.verifying_key()).expect("verifies");
            assert_eq!(tag.open(&k_enc).expect("opens").address(), account);
        }
    }
}
