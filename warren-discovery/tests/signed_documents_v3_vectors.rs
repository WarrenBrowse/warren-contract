//! Replays the golden vectors of the signed documents `/v3`:
//! `signed_envelope_v1.json`, `relays_v3.json`, `route_kem_signature_v2.json`
//! and `multihop_directory_v3.json`. The CRL file is replayed by warren-core,
//! which owns the CRL body type.

use serde_json::Value;
use warren_contract::dto::RouteAdmissionInfo;
use warren_contract::route_kem_v2::{self, RouteKemKeyV2Error};
use warren_discovery_core::envelope::envelope_message;
use warren_discovery_core::suite_types::{
    AnchorKey, ChainV3Error, JsonSetEntry, KeyPurpose, NodeDescriptorV3, PolicyRow, PublicKey,
    SigAlg, SignatureSet, TrustAnchor, TypedKey, UncoveredReason,
};
use warren_discovery_core::{
    EnvelopeError, EnvelopeTrust, RelayListV3Error, SignedEnvelope, verify_relay_list_v3,
};
use warrenguard_multihop::directory_chain_v3::{
    node_list_v3_payload, operational_cert_v3_payload, verify_operational_cert_v3,
};

fn vector(name: &str) -> Value {
    let path = format!("{}/../vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("read {path} (run `git submodule update --init vectors` once)"));
    serde_json::from_str(&raw).expect("the vector parses")
}

fn text(v: &Value) -> &str {
    v.as_str().expect("a string")
}

fn index(v: &Value) -> usize {
    usize::try_from(v.as_u64().expect("an index")).expect("a small index")
}

fn anchor(keys: &Value) -> TrustAnchor {
    let keys = keys
        .as_array()
        .expect("an anchor")
        .iter()
        .map(|k| {
            let alg = SigAlg::from_text_id(text(&k["alg"])).expect("a known suite");
            let raw = hex::decode(text(&k["public_key_hex"])).expect("hex");
            AnchorKey {
                key: PublicKey::decode(alg, &raw).expect("a valid key"),
                purpose: match text(&k["purpose"]) {
                    "objects" => KeyPurpose::Objects,
                    "succession_only" => KeyPurpose::SuccessionOnly,
                    other => panic!("unknown purpose {other}"),
                },
            }
        })
        .collect();
    TrustAnchor::new(b"warren/vectors/anchor".to_vec(), 1, keys)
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
    PolicyRow::from_text_ids(
        text(&row["policy"]),
        &ids("offered"),
        &ids("accepted"),
        &ids("retired"),
    )
    .expect("a valid row")
}

fn trust(data: &Value, case_row: &Value) -> EnvelopeTrust {
    EnvelopeTrust {
        anchor: anchor(&data["anchor"]),
        row: row(case_row),
    }
}

fn reason(reason: &UncoveredReason) -> &'static str {
    match reason {
        UncoveredReason::NoSignature => "no_signature",
        UncoveredReason::BadSignature(_) => "bad_signature",
        UncoveredReason::SuiteNotAccepted(_) => "suite_not_accepted",
        UncoveredReason::FamilyRetired(_) => "family_retired",
    }
}

fn envelope_verdict(error: EnvelopeError) -> String {
    match error {
        EnvelopeError::SchemaMismatch => "schema_mismatch".to_owned(),
        EnvelopeError::MalformedSignatures => "malformed_signatures".to_owned(),
        EnvelopeError::Json(_) => "json".to_owned(),
        EnvelopeError::Refused(refusal) => format!("refused:{}", reason(&refusal.reason)),
        other => format!("other:{other}"),
    }
}

#[test]
fn signed_envelope_v1_message_and_verdicts() {
    let data = vector("signed_envelope_v1.json");
    let message = &data["message"];
    assert_eq!(
        hex::encode(envelope_message(
            text(&message["schema"]),
            text(&message["body"])
        )),
        text(&message["message_hex"])
    );
    let schema = text(&data["expected_schema"]);
    for case in data["cases"].as_array().expect("cases") {
        let got = match SignedEnvelope::parse(text(&case["envelope_json"]))
            .and_then(|e| e.verify(schema, &trust(&data, &case["row"])).map(drop))
        {
            Ok(()) => "ok".to_owned(),
            Err(e) => envelope_verdict(e),
        };
        assert_eq!(got, text(&case["verdict"]), "{}", text(&case["name"]));
    }
}

#[test]
fn relays_v3_verdicts_and_the_verified_list() {
    let data = vector("relays_v3.json");
    for case in data["cases"].as_array().expect("cases") {
        let result =
            verify_relay_list_v3(text(&case["envelope_json"]), &trust(&data, &case["row"]));
        let got = match result {
            Ok(list) => {
                assert_eq!(Some(list.generation), data["body"]["generation"].as_u64());
                assert_eq!(Some(list.expires_at), data["body"]["expires_at"].as_u64());
                "ok".to_owned()
            }
            Err(RelayListV3Error::Envelope(e)) => envelope_verdict(e),
            Err(other) => format!("other:{other}"),
        };
        assert_eq!(got, text(&case["verdict"]), "{}", text(&case["name"]));
    }
}

#[test]
fn route_kem_signature_v2_verdicts() {
    let data = vector("route_kem_signature_v2.json");
    let trust = trust(&data, &data["row"]);
    for case in data["cases"].as_array().expect("cases") {
        let info: RouteAdmissionInfo =
            serde_json::from_str(text(&case["route_admission_json"])).expect("a block");
        let now = case["now"].as_u64().expect("a time");
        let got = match route_kem_v2::verify(&info, &trust, now) {
            Ok(()) => "ok".to_owned(),
            Err(RouteKemKeyV2Error::Unsigned) => "unsigned".to_owned(),
            Err(RouteKemKeyV2Error::KeyMismatch) => "key_mismatch".to_owned(),
            Err(RouteKemKeyV2Error::Expired) => "expired".to_owned(),
            Err(RouteKemKeyV2Error::Envelope(e)) => envelope_verdict(e),
            Err(other) => format!("other:{other}"),
        };
        assert_eq!(got, text(&case["verdict"]), "{}", text(&case["name"]));
    }
}

fn typed_keys(keys: &Value) -> Vec<TypedKey> {
    keys.as_array()
        .expect("keys")
        .iter()
        .map(|k| TypedKey {
            id: u16::try_from(k["id"].as_u64().expect("an id")).expect("a u16 id"),
            public_key: hex::decode(text(&k["public_key_hex"])).expect("hex"),
        })
        .collect()
}

fn node(item: &Value) -> NodeDescriptorV3 {
    NodeDescriptorV3 {
        node_id: hex::decode(text(&item["node_id_hex"]))
            .expect("hex")
            .try_into()
            .expect("16 bytes"),
        identity_keys: typed_keys(&item["identity_keys"]),
        seal_keys: typed_keys(&item["seal_keys"]),
        dns_disabled: item["dns_disabled"].as_bool().expect("a bool"),
        asn: u32::try_from(item["asn"].as_u64().expect("an asn")).expect("a u32 asn"),
        country: text(&item["country"]).to_owned(),
    }
}

fn set(entries: &Value) -> SignatureSet {
    let entries: Vec<JsonSetEntry> = serde_json::from_value(entries.clone()).expect("entries");
    SignatureSet::from_json_entries(&entries).expect("a set")
}

#[test]
fn multihop_directory_v3_payloads_and_verdicts() {
    let data = vector("multihop_directory_v3.json");
    let operational_keys = typed_keys(&data["operational_keys"]);
    assert_eq!(
        hex::encode(operational_cert_v3_payload(&operational_keys)),
        text(&data["operational_cert_payload_hex"])
    );
    let items = data["nodes"].as_array().expect("nodes");
    let nodes: Vec<NodeDescriptorV3> = items.iter().map(node).collect();
    for (item, node) in items.iter().zip(&nodes) {
        assert_eq!(
            hex::encode(node.relay_payload()),
            text(&item["relay_payload_hex"])
        );
        assert_eq!(
            hex::encode(node.exit_payload()),
            text(&item["exit_payload_hex"])
        );
        assert_eq!(
            hex::encode(node.attestation_payload()),
            text(&item["attestation_payload_hex"])
        );
        assert_eq!(hex::encode(node.digest()), text(&item["digest_hex"]));
    }
    let mut digests: Vec<_> = nodes.iter().map(NodeDescriptorV3::digest).collect();
    let by_index = digests.clone();
    digests.sort_unstable();
    assert_eq!(
        hex::encode(node_list_v3_payload(&digests)),
        text(&data["node_list_payload_hex"])
    );
    let row = row(&data["row"]);
    let cert = set(&data["operational_cert"]);
    let list = set(&data["node_list_signatures"]);
    for case in data["cases"].as_array().expect("cases") {
        let root = anchor(case.get("root_anchor").unwrap_or(&data["root_anchor"]));
        let mut served: Vec<NodeDescriptorV3> = case["served"]
            .as_array()
            .expect("served")
            .iter()
            .map(|i| nodes[index(i)].clone())
            .collect();
        if let Some(replacement) = case.get("replace_first_node") {
            served[0] = node(replacement);
        }
        let omitted: Vec<_> = case["omitted"]
            .as_array()
            .expect("omitted")
            .iter()
            .map(|i| by_index[index(i)])
            .collect();
        let got = match verify_operational_cert_v3(&root, &row, &operational_keys, &cert) {
            Err(ChainV3Error::OperationalCertificate(_)) => "operational_certificate_refused",
            Err(other) => panic!("{other}"),
            Ok(keys) => {
                assert!(keys.legacy_key().is_some(), "the legacy key is certified");
                match keys.verify_node_list(&row, &served, &omitted, &list) {
                    Ok(()) => "ok",
                    Err(ChainV3Error::DuplicateNode) => "duplicate_node",
                    Err(ChainV3Error::NodeList(_)) => "node_list_refused",
                    Err(other) => panic!("{other}"),
                }
            }
        };
        assert_eq!(got, text(&case["verdict"]), "{}", text(&case["name"]));
    }
}
