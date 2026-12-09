//! Replays `vectors/signed_envelope_v1.json` through the `/v3` fallback rule
//! and `vectors/succession_v1.json` through the anchor follower of
//! `warren_contract::v3_read`.

use serde_json::Value;
use warren_contract::envelope::{EnvelopeError, EnvelopeTrust, verify_document};
use warren_contract::product::AnchorSuccessionChain;
use warren_contract::v3_read::{
    FollowError, Followed, FollowedAnchor, StickyRead, V3Read, V3Refusal, V3Seen, read_v3,
    read_v3_sticky,
};
use warrenguard_suite::signature::{
    AnchorKey, KeyPurpose, PublicKey, SignatureSet, SuccessionError, TrustAnchor, UncoveredReason,
};
use warrenguard_suite::{PolicyRow, SigAlg, SigPolicy};

fn vector(name: &str) -> Value {
    let path = format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("read {path} (run `git submodule update --init vectors` once)"));
    serde_json::from_str(&raw).expect("the vector parses")
}

fn text(v: &Value) -> &str {
    v.as_str().expect("a string")
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(text(v)).expect("hex")
}

fn keys(keys: &Value) -> Vec<AnchorKey> {
    keys.as_array()
        .expect("a key list")
        .iter()
        .map(|k| {
            let alg = SigAlg::from_text_id(text(&k["alg"])).expect("a known suite");
            AnchorKey {
                key: PublicKey::decode(alg, &bytes(&k["public_key_hex"])).expect("a valid key"),
                purpose: match text(&k["purpose"]) {
                    "objects" => KeyPurpose::Objects,
                    "succession_only" => KeyPurpose::SuccessionOnly,
                    other => panic!("unknown purpose {other}"),
                },
            }
        })
        .collect()
}

fn anchor(value: &Value) -> TrustAnchor {
    TrustAnchor::new(
        bytes(&value["subject_hex"]),
        value["generation"].as_u64().expect("a generation"),
        keys(&value["keys"]),
    )
}

fn row(row: &Value) -> PolicyRow {
    let ids = |field: &str| -> Vec<&str> {
        row[field]
            .as_array()
            .expect("a list")
            .iter()
            .map(text)
            .collect()
    };
    if text(&row["policy"]) == "curve25519_legacy" {
        assert!(ids("retired").is_empty());
        return PolicyRow::frozen_legacy(
            ids("accepted")
                .into_iter()
                .map(|id| SigAlg::from_text_id(id).expect("a known suite"))
                .collect(),
        );
    }
    PolicyRow::from_text_ids(
        text(&row["policy"]),
        &ids("offered"),
        &ids("accepted"),
        &ids("retired"),
    )
    .expect("a valid row")
}

fn reason(reason: &UncoveredReason) -> &'static str {
    match reason {
        UncoveredReason::NoSignature => "no_signature",
        UncoveredReason::BadSignature(_) => "bad_signature",
        UncoveredReason::SuiteNotAccepted(_) => "suite_not_accepted",
        UncoveredReason::FamilyRetired(_) => "family_retired",
    }
}

fn envelope_verdict(error: &EnvelopeError) -> String {
    match error {
        EnvelopeError::SchemaMismatch => "schema_mismatch".to_owned(),
        EnvelopeError::MalformedSignatures => "malformed_signatures".to_owned(),
        EnvelopeError::Json(_) => "json".to_owned(),
        EnvelopeError::Refused(refusal) => format!("refused:{}", reason(&refusal.reason)),
        other => format!("other:{other}"),
    }
}

/// The outcome of a chain that moved the anchor and was refused nowhere.
const ADVANCED: Followed = Followed {
    advanced: true,
    refusal: None,
};

/// The outcome of a chain that moved nothing and was refused nowhere.
const UNCHANGED: Followed = Followed {
    advanced: false,
    refusal: None,
};

fn refused(advanced: bool, refusal: FollowError) -> Followed {
    Followed {
        advanced,
        refusal: Some(refusal),
    }
}

/// The succession file: its start anchor, its statements by name, and the
/// subject every statement of the main chain names.
struct Succession {
    file: Value,
}

impl Succession {
    fn load() -> Self {
        let file = vector("succession_v1.json");
        assert_eq!(text(&file["schema"]), "succession/v1");
        Self { file }
    }

    fn cases(&self) -> &[Value] {
        self.file["cases"].as_array().expect("cases")
    }

    fn case(&self, name: &str) -> &Value {
        self.cases()
            .iter()
            .find(|case| text(&case["name"]) == name)
            .unwrap_or_else(|| panic!("no case {name}"))
    }

    fn subject(&self) -> String {
        let start = &self.case("a_three_generation_chain_replays_to_the_current_key_set")["start"];
        String::from_utf8(bytes(&start["subject_hex"])).expect("a text subject")
    }

    fn chain(&self, links: &[&str]) -> AnchorSuccessionChain {
        let statements = self.file["signed_statements"]
            .as_object()
            .expect("statements");
        AnchorSuccessionChain {
            subject: self.subject(),
            statements_hex: links
                .iter()
                .map(|link| text(&statements[*link]).to_owned())
                .collect(),
        }
    }

    /// A follower holding the start anchor of the three-generation case
    /// (generation 0) under its row.
    fn follower(&self) -> FollowedAnchor {
        let case = self.case("a_three_generation_chain_replays_to_the_current_key_set");
        FollowedAnchor::new(anchor(&case["start"]), row(&case["row"]), row(&case["row"]))
    }

    /// [`Self::follower`] after it followed `links`.
    fn follower_at(&self, links: &[&str]) -> FollowedAnchor {
        let mut followed = self.follower();
        assert_eq!(followed.apply_chain(&self.chain(links)), ADVANCED);
        followed
    }
}

#[test]
fn every_signed_envelope_answered_200_is_verified_or_refused_never_a_fallback() {
    let data = vector("signed_envelope_v1.json");
    let schema = text(&data["expected_schema"]);
    for case in data["cases"].as_array().expect("cases") {
        let name = text(&case["name"]);
        let trust = EnvelopeTrust {
            anchor: TrustAnchor::new(b"warren/vectors/anchor".to_vec(), 1, keys(&data["anchor"])),
            row: row(&case["row"]),
        };
        let read = read_v3(200, text(&case["envelope_json"]), |raw| {
            verify_document::<Value>(raw, schema, &trust)
        });
        let got = match read {
            V3Read::Verified(_) => "ok".to_owned(),
            V3Read::Refused(V3Refusal::Document(e)) => envelope_verdict(&e),
            V3Read::Refused(other) => panic!("{name}: a 200 refused as {other:?}"),
            V3Read::FallBack => panic!("{name}: a 200 fell back to the legacy route"),
        };
        assert_eq!(got, text(&case["verdict"]), "{name}");
    }
}

#[test]
fn only_a_verified_signed_envelope_marks_its_route_and_a_later_404_there_is_refused() {
    let data = vector("signed_envelope_v1.json");
    let schema = text(&data["expected_schema"]);
    let route = "/v3/exits";
    let mut forged_seen = 0;
    let mut verified_seen = 0;
    for case in data["cases"].as_array().expect("cases") {
        let name = text(&case["name"]);
        let trust = EnvelopeTrust {
            anchor: TrustAnchor::new(b"warren/vectors/anchor".to_vec(), 1, keys(&data["anchor"])),
            row: row(&case["row"]),
        };
        let mut seen = V3Seen::new();
        let read = read_v3_sticky(&mut seen, route, 200, text(&case["envelope_json"]), |raw| {
            verify_document::<Value>(raw, schema, &trust)
        });
        let later: StickyRead<(), ()> = read_v3_sticky(&mut seen, route, 404, "", |_| {
            panic!("a 404 has no document")
        });
        if text(&case["verdict"]) == "ok" {
            verified_seen += 1;
            assert!(matches!(read.read, V3Read::Verified(_)), "{name}");
            assert!(read.marked, "{name}");
            assert_eq!(seen.persisted(), vec![route.to_owned()], "{name}");
            assert!(
                matches!(later.read, V3Read::Refused(V3Refusal::Withdrawn)),
                "{name}: {:?}",
                later.read
            );
        } else {
            forged_seen += 1;
            assert!(
                matches!(read.read, V3Read::Refused(V3Refusal::Document(_))),
                "{name}"
            );
            assert!(!read.marked, "{name}");
            assert!(seen.persisted().is_empty(), "{name}");
            assert!(matches!(later.read, V3Read::FallBack), "{name}");
        }
    }
    assert!(verified_seen > 0 && forged_seen > 0);
}

#[test]
fn a_200_whose_body_is_not_an_envelope_is_refused() {
    let data = vector("signed_envelope_v1.json");
    let trust = EnvelopeTrust {
        anchor: TrustAnchor::new(b"warren/vectors/anchor".to_vec(), 1, keys(&data["anchor"])),
        row: PolicyRow::new(
            SigPolicy::Hybrid,
            vec![SigAlg::ANCHOR],
            vec![SigAlg::ANCHOR],
            Vec::new(),
        )
        .expect("a row"),
    };
    let read = read_v3(200, "<html>captive portal</html>", |raw| {
        verify_document::<Value>(raw, text(&data["expected_schema"]), &trust)
    });
    assert!(
        matches!(
            read,
            V3Read::Refused(V3Refusal::Document(EnvelopeError::Json(_)))
        ),
        "{read:?}"
    );
}

#[test]
fn the_follower_reaches_the_anchor_of_every_succession_case() {
    let vectors = Succession::load();
    assert!(vectors.cases().len() >= 16);
    for case in vectors.cases() {
        let name = text(&case["name"]);
        let links: Vec<&str> = case["chain"]
            .as_array()
            .expect("a chain")
            .iter()
            .map(text)
            .collect();
        let mut followed =
            FollowedAnchor::new(anchor(&case["start"]), row(&case["row"]), row(&case["row"]));
        let got = followed.apply_chain(&vectors.chain(&links)).refusal;
        let expected = match text(&case["verdict"]) {
            "valid" => None,
            // A follower reads the whole published chain, oldest first, so a
            // statement at or below the generation it holds is the past of
            // that chain, skipped as `AnchorTable::follow` skips it.
            "refused" if text(&case["refusal"]) == "stale_generation" => None,
            "refused" => Some(text(&case["refusal"]).to_owned()),
            other => panic!("unknown verdict {other}"),
        };
        match (got, expected) {
            (None, None) => {}
            (Some(FollowError::Succession(refusal)), Some(want)) => {
                assert_eq!(refusal.to_string(), want, "{name}");
            }
            (got, want) => panic!("{name}: got {got:?}, want {want:?}"),
        }
        assert_eq!(followed.anchor(), &anchor(&case["reached"]), "{name}");
    }
}

#[test]
fn a_reached_generation_is_kept_and_a_shorter_chain_is_refused_as_a_rollback() {
    let vectors = Succession::load();
    let mut followed = vectors.follower_at(&["st1", "st2", "st3"]);
    let reached = followed.anchor().clone();
    assert_eq!(reached.generation(), 3);

    assert_eq!(
        followed.apply_chain(&vectors.chain(&["st1", "st2", "st3"])),
        UNCHANGED,
        "the same chain again moves nothing"
    );
    for shorter in [&["st1", "st2"][..], &["st1"], &[]] {
        assert_eq!(
            followed.apply_chain(&vectors.chain(shorter)),
            refused(false, FollowError::Rollback { held: 3 }),
            "{shorter:?}"
        );
    }
    assert_eq!(followed.anchor(), &reached, "a rollback changes nothing");
    assert_eq!(followed.persisted(), vectors.chain(&["st1", "st2", "st3"]));
}

#[test]
fn a_chain_whose_newest_statement_is_garbage_is_still_a_rollback() {
    // The newest entry names no generation a follower can trust: the chain
    // is judged on the statements it verified, which this one drops.
    let vectors = Succession::load();
    let mut followed = vectors.follower_at(&["st1", "st2", "st3"]);
    let mut chain = vectors.chain(&["st1"]);
    chain.statements_hex.push("00".repeat(40));
    assert_eq!(
        followed.apply_chain(&chain),
        refused(false, FollowError::Rollback { held: 3 })
    );
    assert_eq!(followed.generation(), 3);
}

#[test]
fn another_statement_for_the_generation_held_is_a_fork() {
    let vectors = Succession::load();
    let mut followed = vectors.follower_at(&["st1"]);
    assert_eq!(
        followed.apply_chain(&vectors.chain(&["tampered"])),
        refused(false, FollowError::Fork { generation: 1 })
    );
    assert_eq!(followed.generation(), 1);
    // The same statement under other signatures names the same key set.
    assert_eq!(
        followed.apply_chain(&vectors.chain(&["st1_composite_only"])),
        UNCHANGED
    );
}

#[test]
fn another_statement_below_the_generation_held_is_a_fork() {
    let vectors = Succession::load();
    let mut followed = vectors.follower_at(&["st1", "st2", "st3"]);
    assert_eq!(
        followed.apply_chain(&vectors.chain(&["tampered", "st2", "st3"])),
        refused(false, FollowError::Fork { generation: 1 })
    );
    assert_eq!(followed.generation(), 3);
    assert_eq!(followed.persisted(), vectors.chain(&["st1", "st2", "st3"]));

    let mut restored = vectors.follower();
    assert_eq!(
        restored.restore(&vectors.chain(&["st1", "st2", "st3"])),
        ADVANCED
    );
    assert_eq!(
        restored.apply_chain(&vectors.chain(&["tampered", "st2", "st3"])),
        refused(false, FollowError::Fork { generation: 1 }),
        "a restored state is held as firmly as a fetched one"
    );
}

#[test]
fn two_statements_for_one_generation_in_one_chain_are_a_fork() {
    let vectors = Succession::load();
    let mut followed = vectors.follower();
    assert_eq!(
        followed.apply_chain(&vectors.chain(&["st1", "tampered"])),
        refused(false, FollowError::Fork { generation: 1 })
    );
    assert_eq!(followed.generation(), 0, "nothing is applied");
}

#[test]
fn a_build_shipping_a_later_generation_counts_held_statements_from_it() {
    // Production builds ship generation 1, so the statements held start
    // at generation 2: the fork and rollback checks index from there.
    let vectors = Succession::load();
    let case = vectors.case("a_client_two_generations_behind_replays_both_statements");
    let mut followed =
        FollowedAnchor::new(anchor(&case["start"]), row(&case["row"]), row(&case["row"]));
    assert_eq!(followed.generation(), 1);
    assert_eq!(
        followed.apply_chain(&vectors.chain(&["st2", "st3"])),
        ADVANCED
    );
    assert_eq!(
        followed.apply_chain(&vectors.chain(&["st1", "st2", "st3"])),
        UNCHANGED
    );
    assert_eq!(
        followed.apply_chain(&vectors.chain(&["st2"])),
        refused(false, FollowError::Rollback { held: 3 })
    );
    assert_eq!(followed.persisted(), vectors.chain(&["st2", "st3"]));
}

#[test]
fn a_valid_prefix_before_a_statement_this_build_cannot_decode_is_kept() {
    let vectors = Succession::load();
    let mut followed = vectors.follower();
    assert_eq!(
        followed.apply_chain(&vectors.chain(&["st1", "st2", "bad_key"])),
        refused(true, FollowError::Succession(SuccessionError::Malformed))
    );
    assert_eq!(followed.generation(), 2);
    assert_eq!(followed.persisted(), vectors.chain(&["st1", "st2"]));

    let mut chain = vectors.chain(&["st1"]);
    chain.statements_hex.push("not hex".to_owned());
    let mut followed = vectors.follower();
    assert_eq!(
        followed.apply_chain(&chain),
        refused(true, FollowError::Succession(SuccessionError::Malformed))
    );
    assert_eq!(followed.generation(), 1);
}

#[test]
fn a_chain_refused_midway_keeps_the_generations_verified_before_it() {
    let vectors = Succession::load();
    let mut followed = vectors.follower();
    assert_eq!(
        followed.apply_chain(&vectors.chain(&["st1", "st3"])),
        refused(
            true,
            FollowError::Succession(SuccessionError::GenerationGap)
        )
    );
    assert_eq!(followed.generation(), 1);
    assert_eq!(followed.persisted(), vectors.chain(&["st1"]));
}

#[test]
fn a_legacy_succession_row_moves_nothing_even_on_an_empty_chain() {
    let vectors = Succession::load();
    let case = vectors.case("a_statement_under_the_legacy_policy_is_refused");
    let mut followed =
        FollowedAnchor::new(anchor(&case["start"]), row(&case["row"]), row(&case["row"]));
    let legacy = refused(
        false,
        FollowError::Succession(SuccessionError::LegacyPolicy),
    );
    assert_eq!(followed.apply_chain(&vectors.chain(&[])), legacy);
    assert_eq!(followed.restore(&vectors.chain(&[])), legacy);
}

#[test]
fn the_persisted_form_restores_the_reached_anchor_offline() {
    let vectors = Succession::load();
    let online = vectors.follower_at(&["st1", "st2", "st3"]);
    let stored = serde_json::to_string(&online.persisted()).expect("serializes");

    let mut restarted = vectors.follower();
    let persisted: AnchorSuccessionChain = serde_json::from_str(&stored).expect("parses");
    assert_eq!(restarted.restore(&persisted), ADVANCED);
    assert_eq!(restarted.anchor(), online.anchor());
    assert_eq!(restarted.persisted(), online.persisted());
}

#[test]
fn a_persisted_form_below_a_later_shipped_generation_keeps_the_shipped_anchor() {
    let vectors = Succession::load();
    let case = vectors.case("a_client_two_generations_behind_replays_both_statements");
    let shipped = anchor(&case["start"]);
    assert_eq!(shipped.generation(), 1);
    let mut followed = FollowedAnchor::new(shipped.clone(), row(&case["row"]), row(&case["row"]));
    assert_eq!(followed.restore(&vectors.chain(&["st1"])), UNCHANGED);
    assert_eq!(followed.anchor(), &shipped);
    assert_eq!(followed.persisted(), vectors.chain(&[]));
}

#[test]
fn a_damaged_persisted_form_keeps_what_verified_before_the_damage() {
    let vectors = Succession::load();
    let mut followed = vectors.follower();
    assert_eq!(
        followed.restore(&vectors.chain(&["st1", "st3"])),
        refused(
            true,
            FollowError::Succession(SuccessionError::GenerationGap)
        )
    );
    assert_eq!(followed.generation(), 1);
}

#[test]
fn a_chain_or_a_persisted_form_of_another_anchor_is_refused() {
    let vectors = Succession::load();
    let mut followed = vectors.follower();
    let mut chain = vectors.chain(&["st1"]);
    chain.subject = "warren/beta/server".to_owned();
    let mismatch = refused(false, FollowError::SubjectMismatch);
    assert_eq!(followed.apply_chain(&chain), mismatch);
    assert_eq!(followed.restore(&chain), mismatch);
    assert_eq!(followed.generation(), 0);
}

#[test]
fn a_statement_that_is_not_hex_is_malformed() {
    let vectors = Succession::load();
    let mut followed = vectors.follower();
    let chain = AnchorSuccessionChain {
        subject: vectors.subject(),
        statements_hex: vec!["not hex".to_owned()],
    };
    let malformed = refused(false, FollowError::Succession(SuccessionError::Malformed));
    assert_eq!(followed.apply_chain(&chain), malformed);
    assert_eq!(followed.restore(&chain), malformed);
}

#[test]
fn the_trust_verifies_documents_under_the_generation_reached() {
    let vectors = Succession::load();
    for case in vectors.file["objects"].as_array().expect("objects") {
        let name = text(&case["name"]);
        let start = vectors.case("a_three_generation_chain_replays_to_the_current_key_set");
        let mut followed = FollowedAnchor::new(
            anchor(&start["start"]),
            row(&start["row"]),
            row(&case["row"]),
        );
        assert_eq!(followed.apply_chain(&vectors.chain(&["st1"])), ADVANCED);
        assert_eq!(followed.anchor(), &anchor(&case["anchor"]), "{name}");
        let trust = followed.trust();
        let set = SignatureSet::decode(&bytes(&case["set_hex"])).expect(name);
        let got = trust
            .anchor
            .verify_object(&trust.row, &bytes(&case["body_hex"]), &set);
        match text(&case["verdict"]) {
            "valid" => assert_eq!(got, Ok(()), "{name}"),
            "refused" => assert!(got.is_err(), "{name}"),
            other => panic!("unknown verdict {other}"),
        }
    }
}
