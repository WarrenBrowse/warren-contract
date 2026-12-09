//! Replays the wire form of `vectors/client_floor_v1.json` (the shared
//! `warren-vectors` submodule): every `client_floor` member a client reads
//! and every member the server serves parses into [`ClientFloorV3`] and
//! serializes back to the same bytes. What a client does with each member
//! is replayed by the engine (`warrenguard-transport`), what the server
//! serves from its variables by warren-api.

use serde::Deserialize;
use warren_discovery_core::ClientFloorV3;

#[derive(Deserialize)]
struct File {
    schema: String,
    member: String,
    cases: Vec<Case>,
    server: Vec<ServerCase>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    documents: Vec<Document>,
}

#[derive(Deserialize)]
struct Document {
    client_floor_json: Option<String>,
    outcome: std::collections::BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct ServerCase {
    name: String,
    client_floor_json: Option<String>,
}

fn load() -> File {
    let path = format!(
        "{}/../vectors/client_floor_v1.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("read vectors/client_floor_v1.json: {e}; run `git submodule update --init`")
    });
    serde_json::from_str(&raw).expect("parse client_floor_v1.json")
}

fn round_trip(text: &str, at: &str) -> ClientFloorV3 {
    let member: ClientFloorV3 = serde_json::from_str(text).unwrap_or_else(|e| panic!("{at}: {e}"));
    assert_eq!(
        serde_json::to_string(&member).expect("serialize"),
        text,
        "{at}: the member serializes back to the same bytes"
    );
    member
}

#[test]
fn every_client_floor_member_round_trips_byte_for_byte() {
    let file = load();
    assert_eq!(file.schema, "client_floor/v1");
    assert_eq!(file.member, "client_floor");
    assert!(!file.cases.is_empty());
    for case in &file.cases {
        for (index, document) in case.documents.iter().enumerate() {
            let at = format!("{} document {index}", case.name);
            let Some(text) = &document.client_floor_json else {
                continue;
            };
            let member = round_trip(text, &at);
            for (field, present) in [
                ("min_seal_suite", member.min_seal_suite.is_some()),
                ("min_tls_kx", member.min_tls_kx.is_some()),
            ] {
                let absent = document.outcome.get(field).map(String::as_str) == Some("absent");
                assert_eq!(
                    present, !absent,
                    "{at}: {field} carried exactly when not absent"
                );
            }
        }
    }
}

#[test]
fn every_member_the_server_serves_is_non_empty_and_round_trips() {
    let file = load();
    assert!(!file.server.is_empty());
    for case in &file.server {
        if let Some(text) = &case.client_floor_json {
            assert!(!round_trip(text, &case.name).is_empty(), "{}", case.name);
        }
    }
}
