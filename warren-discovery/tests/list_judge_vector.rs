//! Replays the shared golden vector `vectors/list_judge_v2.json`.
//!
//! The list judge decides which exits a fresh selection may dial, and the
//! TypeScript SDK and the vectors repo's own reference reimplement it from
//! this file. Replaying the same file through the Rust `ListJudge` and
//! `ListVersion` pins the rule's home to the corpus too, so a change to the
//! rule here fails beside the other implementations instead of drifting
//! away from them. Every key in the file is synthetic.
//!
//! The vector structs deny unknown fields and every enumerated value is a
//! closed enum, so a case carrying a dimension this replay does not know
//! fails to parse rather than being judged without it.

use warren_discovery_core::{
    Candidacy, ListJudge, ListVersion, NodeMarks, STALE_MARK_MAX_AGE_SECS,
};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/list_judge_v2.json");

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    schema: String,
    #[serde(rename = "_comment")]
    _comment: String,
    stale_mark_max_age_secs: u64,
    candidacy_semantics: std::collections::BTreeMap<Verdict, Semantics>,
    cases: Vec<JudgeCase>,
    list_version_cases: Vec<VersionCase>,
}

#[derive(serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Semantics {
    may_dial: bool,
    serves_a_return: bool,
}

#[derive(serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum Verdict {
    Candidate,
    Unknown,
    Withdrawn,
}

impl From<Candidacy> for Verdict {
    fn from(candidacy: Candidacy) -> Self {
        match candidacy {
            Candidacy::Candidate => Verdict::Candidate,
            Candidacy::Unknown => Verdict::Unknown,
            Candidacy::Withdrawn => Verdict::Withdrawn,
        }
    }
}

#[derive(serde::Deserialize, Clone, Copy, Default)]
#[serde(rename_all = "snake_case")]
enum Spelling {
    #[default]
    Lower,
    Upper,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct JudgeCase {
    name: String,
    directory_keys_hex: Vec<String>,
    list: Vec<ListEntry>,
    list_age_secs: Option<u64>,
    list_expired: bool,
    expect: Vec<Expectation>,
    #[serde(default)]
    spell_list_keys: Spelling,
    #[serde(default)]
    evicted_keys_hex: Vec<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ListEntry {
    key_hex: String,
    active: bool,
    weight: u64,
    stale: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Expectation {
    key_hex: String,
    candidacy: Verdict,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct VersionCase {
    name: String,
    candidate: Version,
    held: Option<Version>,
    is_newer: bool,
}

#[derive(serde::Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
struct Version {
    generation: u64,
    signed_at: u64,
}

impl From<Version> for ListVersion {
    fn from(v: Version) -> Self {
        ListVersion {
            generation: v.generation,
            signed_at: v.signed_at,
        }
    }
}

fn raw() -> String {
    std::fs::read_to_string(PATH)
        .expect("read vectors/list_judge_v2.json (run `git submodule update --init vectors` once)")
}

fn vector() -> Vector {
    serde_json::from_str(&raw()).expect("parse vectors/list_judge_v2.json")
}

/// The number of entries of the top-level array `field`, counted on the
/// untyped JSON so the count does not depend on the typed parse.
fn entries_in_file(field: &str) -> usize {
    let value: serde_json::Value = serde_json::from_str(&raw()).expect("parse as JSON");
    value[field]
        .as_array()
        .unwrap_or_else(|| panic!("{field} is an array"))
        .len()
}

fn key(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str)
        .unwrap_or_else(|_| panic!("key {hex_str} is hex"))
        .try_into()
        .unwrap_or_else(|_| panic!("key {hex_str} is 32 bytes"))
}

fn spelled(hex_str: &str, spelling: Spelling) -> String {
    match spelling {
        Spelling::Lower => hex_str.to_owned(),
        Spelling::Upper => hex_str.to_uppercase(),
    }
}

#[test]
fn the_vector_pins_this_crates_stale_window_and_candidacy_semantics() {
    let v = vector();

    assert_eq!(v.schema, "list_judge/v2");
    assert_eq!(v.stale_mark_max_age_secs, STALE_MARK_MAX_AGE_SECS);
    let semantics: Vec<(Verdict, Semantics)> = [
        Candidacy::Candidate,
        Candidacy::Unknown,
        Candidacy::Withdrawn,
    ]
    .into_iter()
    .map(|c| {
        (
            c.into(),
            Semantics {
                may_dial: c.may_dial(),
                serves_a_return: c.serves_a_return(),
            },
        )
    })
    .collect();
    assert!(
        semantics.into_iter().eq(v.candidacy_semantics),
        "candidacy_semantics must be what Candidacy::may_dial and serves_a_return answer, for exactly the three verdicts"
    );
}

#[test]
fn every_list_judge_case_gives_the_vectors_verdict() {
    let v = vector();
    let mut replayed = 0usize;
    let mut mismatches = Vec::new();

    for case in &v.cases {
        let judge = ListJudge::new(
            case.directory_keys_hex.iter().map(|k| key(k)),
            case.list.iter().map(|entry| {
                (
                    key(&spelled(&entry.key_hex, case.spell_list_keys)),
                    NodeMarks {
                        active: entry.active,
                        weight: entry.weight,
                        stale: entry.stale,
                    },
                )
            }),
            case.list_age_secs.unwrap_or(u64::MAX),
            case.list_expired,
        )
        .with_evicted(
            &case
                .evicted_keys_hex
                .iter()
                .map(|k| warrenguard_wire::WarrenPubkey::from_bytes(key(k)))
                .collect::<Vec<_>>(),
        );
        assert!(!case.expect.is_empty(), "{} asks about no key", case.name);
        for expectation in &case.expect {
            let got = Verdict::from(judge.candidacy(&key(&expectation.key_hex)));
            if got != expectation.candidacy {
                mismatches.push(format!(
                    "{}: key {}..: vector {:?}, rust {:?}",
                    case.name,
                    &expectation.key_hex[..8],
                    expectation.candidacy,
                    got
                ));
            }
        }
        replayed += 1;
    }

    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    assert_eq!(replayed, entries_in_file("cases"), "every case replayed");
}

#[test]
fn every_list_version_case_gives_the_vectors_ordering() {
    let v = vector();
    let mut replayed = 0usize;
    let mut mismatches = Vec::new();

    for case in &v.list_version_cases {
        let got = ListVersion::from(case.candidate).is_newer_than(case.held.map(Into::into));
        if got != case.is_newer {
            mismatches.push(format!(
                "{}: vector is_newer {}, rust {}",
                case.name, case.is_newer, got
            ));
        }
        replayed += 1;
    }

    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    assert_eq!(
        replayed,
        entries_in_file("list_version_cases"),
        "every case replayed"
    );
}
