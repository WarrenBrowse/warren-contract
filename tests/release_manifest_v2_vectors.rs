//! Replays `vectors/release_manifest_v2.json`: the exit release manifest `/2`
//! beside its frozen `/1` form under both modes of a verifier, and the
//! wclaude update manifest `/2` with its detached signature set. The signer
//! of each reproduces the vector's signature byte for byte from its seed and
//! hedging bytes.

use serde_json::Value;
use warren_contract::dto::{AdminCreateReleaseRequest, RegisterExitResponse};
use warren_contract::release::{
    ReleaseAcceptance, ReleaseAnchor, ReleaseError, ReleaseManifest, ReleaseTerms, SignerError,
    WclaudeManifestError, parse_anchor_file, release_signing_key, sign_release_manifest_v2,
    sign_wclaude_manifest, verify_release_manifest_under, verify_wclaude_manifest,
};
use warrenguard_suite::signature::{AnchorKey, HolderSeed, KeyPurpose, SigningKey};

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/vectors/release_manifest_v2.json"
    );
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("read {path}: {e}; run `git submodule update --init vectors`"));
    serde_json::from_str(&text).expect("vector JSON")
}

fn hex32(value: &Value) -> [u8; 32] {
    hex::decode(value.as_str().expect("hex string"))
        .expect("hex")
        .try_into()
        .expect("32 bytes")
}

fn anchor_keys(anchor: &Value) -> Vec<AnchorKey> {
    let text: String = anchor
        .as_array()
        .expect("anchor list")
        .iter()
        .map(|k| {
            format!(
                "{} {}\n",
                k["alg"].as_str().expect("alg"),
                k["public_key_hex"].as_str().expect("key")
            )
        })
        .collect();
    parse_anchor_file(&text)
        .expect("anchor file")
        .into_iter()
        .map(|key| AnchorKey {
            key,
            purpose: KeyPurpose::Objects,
        })
        .collect()
}

fn signer(section: &Value, class: &'static str) -> (SigningKey, [u8; 32]) {
    let seed = HolderSeed::from_bytes(hex32(&section["signer"]["seed_hex"]));
    let key = release_signing_key(&seed, class).expect("derive");
    assert_eq!(
        hex::encode(key.public_key().as_bytes()),
        section["signer"]["public_key_hex"].as_str().expect("pk"),
        "the signer key derives from its seed under its class"
    );
    (key, hex32(&section["signer"]["rnd_hex"]))
}

fn refusal_kind(error: &ReleaseError) -> (&'static str, Option<String>) {
    match error {
        ReleaseError::Json(_) => ("invalid_json", None),
        ReleaseError::InputTooLarge { .. } => ("too_large", None),
        ReleaseError::UnsupportedVersion { .. } => ("unsupported_version", None),
        ReleaseError::LegacyFormRefused => ("legacy_form", None),
        ReleaseError::SignerPubkeyMismatch { .. } | ReleaseError::NoLegacyPin => {
            ("signer_mismatch", None)
        }
        ReleaseError::InvalidHex | ReleaseError::PubkeyNotOnCurve => ("invalid_hex", None),
        ReleaseError::BadSignature => ("bad_signature", None),
        ReleaseError::MalformedSignatures => ("malformed_signatures", None),
        ReleaseError::Uncovered(refusal) => ("uncovered", Some(refusal.to_string())),
        _ => ("unexpected", None),
    }
}

#[test]
fn every_exit_release_case_returns_its_verdict_in_both_modes() {
    let v = vector();
    let section = &v["exit_release"];
    let anchor = ReleaseAnchor::new(
        Some(section["legacy_pin_hex"].as_str().expect("pin").to_owned()),
        anchor_keys(&section["anchor"]),
    );
    for case in section["cases"].as_array().expect("cases") {
        let name = case["name"].as_str().expect("name");
        let json = case["manifest_json"].as_str().expect("json");
        for (mode, acceptance) in [
            ("either", ReleaseAcceptance::EitherForm),
            ("set_required", ReleaseAcceptance::SignatureSetRequired),
        ] {
            let want = &case[mode];
            match verify_release_manifest_under(json, &anchor, acceptance) {
                Ok(release) => {
                    let accepted = &want["accepted"];
                    assert!(accepted.is_object(), "{name} {mode}: accepted, want {want}");
                    assert_eq!(
                        release.release_version, accepted["release_version"],
                        "{name}"
                    );
                    assert_eq!(release.channel, accepted["channel"], "{name}");
                    assert_eq!(release.binary_sha256_hex, accepted["binary_sha256_hex"]);
                    assert_eq!(release.binary_size, accepted["binary_size"], "{name}");
                    assert_eq!(release.generation, accepted["generation"], "{name}");
                    assert_eq!(release.signed_at, accepted["signed_at"], "{name}");
                    assert_eq!(release.expires_at, accepted["expires_at"], "{name}");
                }
                Err(error) => {
                    let (kind, reason) = refusal_kind(&error);
                    assert_eq!(want["refused"], kind, "{name} {mode}: {error}");
                    assert_eq!(
                        want.get("reason").and_then(Value::as_str),
                        reason.as_deref(),
                        "{name} {mode}"
                    );
                }
            }
        }
    }
}

#[test]
fn the_exit_release_signer_reproduces_the_vector_signature() {
    let v = vector();
    let section = &v["exit_release"];
    let (key, rnd) = signer(section, "release_signer");
    let fields = &section["fields"];
    let terms = ReleaseTerms {
        release_version: fields["release_version"].as_str().expect("v").to_owned(),
        channel: fields["channel"].as_str().expect("c").to_owned(),
        binary_sha256_hex: fields["binary_sha256_hex"].as_str().expect("h").to_owned(),
        binary_size: fields["binary_size"].as_u64().expect("s"),
        generation: fields["generation"].as_u64().expect("g"),
        signed_at: fields["signed_at"].as_u64().expect("t"),
        expires_at: fields["expires_at"].as_u64().expect("e"),
    };
    let manifest = sign_release_manifest_v2(&terms, &[(&key, rnd)]).expect("sign");
    assert_eq!(
        serde_json::to_string(&manifest).expect("json"),
        section["cases"][0]["manifest_json"].as_str().expect("json"),
        "the signed manifest is the vector's, byte for byte"
    );
    assert_eq!(
        manifest.signatures[0].sig_hex,
        section["signature_hex"].as_str().expect("sig")
    );
}

#[test]
fn every_wclaude_manifest_case_returns_its_verdict() {
    let v = vector();
    let section = &v["wclaude_update"];
    let keys = anchor_keys(&section["anchor"]);
    for case in section["cases"].as_array().expect("cases") {
        let name = case["name"].as_str().expect("name");
        let manifest = hex::decode(case["manifest_hex"].as_str().expect("hex")).expect("hex");
        let got =
            verify_wclaude_manifest(&manifest, case["sigset_json"].as_str().expect("set"), &keys);
        let want = &case["verdict"];
        match got {
            Ok(()) => assert_eq!(want, "accepted", "{name}"),
            Err(error) => {
                let (kind, reason) = match &error {
                    WclaudeManifestError::Json(_) => ("invalid_json", None),
                    WclaudeManifestError::MalformedSignatures => ("malformed_signatures", None),
                    WclaudeManifestError::Uncovered(r) => ("uncovered", Some(r.to_string())),
                    _ => ("unexpected", None),
                };
                assert_eq!(want["refused"], kind, "{name}: {error}");
                assert_eq!(
                    want.get("reason").and_then(Value::as_str),
                    reason.as_deref(),
                    "{name}"
                );
            }
        }
    }
}

#[test]
fn the_wclaude_manifest_signer_reproduces_the_vector_signature() {
    let v = vector();
    let section = &v["wclaude_update"];
    let (key, rnd) = signer(section, "wclaude_manifest_signer");
    let case = &section["cases"][0];
    let manifest = hex::decode(case["manifest_hex"].as_str().expect("hex")).expect("hex");
    let set = sign_wclaude_manifest(&manifest, &[(&key, rnd)]).expect("sign");
    assert_eq!(set, case["sigset_json"].as_str().expect("set"));
}

#[test]
fn an_anchor_file_line_without_a_key_is_refused_and_an_unknown_suite_skipped() {
    assert!(parse_anchor_file("mldsa87_ecdsa_p384_sha512\n").is_err());
    assert!(parse_anchor_file("mldsa87_ecdsa_p384_sha512 zz\n").is_err());
    assert!(parse_anchor_file("mldsa87_ecdsa_p384_sha512 00\n").is_err());
    assert_eq!(
        parse_anchor_file("# comment\n\nfalcon_1024 00\n").map(|keys| keys.len()),
        Ok(0)
    );
}

fn case_json<'a>(v: &'a Value, name: &str) -> &'a str {
    v["exit_release"]["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("case {name}"))["manifest_json"]
        .as_str()
        .expect("json")
}

#[test]
fn a_heartbeat_carries_either_form_and_a_v1_reads_back_byte_for_byte() {
    let v = vector();
    for name in [
        "the_frozen_v1_form_by_the_legacy_pin",
        "a_set_by_the_anchor_key_verifies",
    ] {
        let json = case_json(&v, name);
        let manifest = ReleaseManifest::from_json(json).expect("parse");
        let fields = &v["exit_release"]["fields"];
        assert_eq!(
            manifest.release_version(),
            fields["release_version"],
            "{name}"
        );
        assert_eq!(manifest.generation(), fields["generation"], "{name}");
        let response = RegisterExitResponse {
            update: Some(manifest),
            ..RegisterExitResponse::default()
        };
        let wire = serde_json::to_string(&response).expect("json");
        assert_eq!(wire, format!("{{\"update\":{json}}}"), "{name}");
        let back: RegisterExitResponse = serde_json::from_str(&wire).expect("parse back");
        assert_eq!(back.update, response.update, "{name}");
    }
}

#[test]
fn a_manifest_of_another_version_is_refused_by_both_readers() {
    let v = vector();
    let json = case_json(&v, "a_set_by_the_anchor_key_verifies").replacen(
        "\"version\":2",
        "\"version\":3",
        1,
    );
    assert!(matches!(
        ReleaseManifest::from_json(&json),
        Err(ReleaseError::UnsupportedVersion { got: 3 })
    ));
    assert!(
        serde_json::from_str::<AdminCreateReleaseRequest>(&format!("{{\"manifest\":{json}}}"))
            .is_err()
    );
}

#[test]
fn a_signer_refuses_a_key_class_label_outside_the_rule() {
    let seed = HolderSeed::from_bytes([7; 32]);
    assert!(matches!(
        release_signing_key(&seed, "Release Signer"),
        Err(SignerError::Key(_))
    ));
}
