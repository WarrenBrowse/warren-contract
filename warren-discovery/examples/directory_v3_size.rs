//! Measures the `/v3` multi-hop directory against the `/v2` one for a fleet
//! of 6, 50 and 200 dual-role nodes with ML-KEM keys, as the beta fleet
//! serves them, and the cost of verifying it.
//!
//! ```text
//! cargo run --release -p warren-discovery-core --example directory_v3_size -- <out dir>
//! ```
//!
//! Writes `v2_<n>.json`, `v3_<n>.json` and `v3_per_node_<n>.json` (the
//! chain with three composite signatures per node, the layout decision D9
//! rejected) into the output directory, so their compressed sizes can be
//! taken with `gzip -9`; prints the uncompressed sizes and the verification
//! times.

use std::net::SocketAddr;
use std::time::Instant;

use ed25519_dalek::Signer as _;
use warren_discovery_core::suite_types::{HolderSeed, KeyClass, KeyPurpose, SigAlg, SigningKey};
use warren_discovery_core::{
    DirectoryTrustV3, EnvelopeTrust, MultiHopDirectoryDraft, NodeEntry, mint_chain_v3,
    redact_exit_endpoints, sign_directory_draft, sign_directory_v3, verify_multihop_directory_any,
    verify_multihop_directory_v3,
};
use warrenguard_multihop::{
    ExitDescriptorSigned, ExitId, MLKEM768_ENCAPS_KEY_LEN, RelayDescriptorSigned,
    exit_descriptor_signing_payload_pq, relay_descriptor_signing_payload, sign_node_attestation,
};
use warrenguard_suite::signature::{AnchorKey, TrustAnchor};
use warrenguard_suite::{PolicyRow, SigPolicy};

const NOW: u64 = 1_800_000_000;
const ROUNDS: u32 = 20;

fn random_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|_| rand::random::<u8>()).collect()
}

fn node(op: &ed25519_dalek::SigningKey, index: usize) -> NodeEntry {
    let tag = u8::try_from(index % 250).unwrap_or(0);
    let endpoint: SocketAddr = format!("198.51.{}.{tag}:443", index / 250)
        .parse()
        .expect("an address");
    let relay_id: [u8; 16] = random_bytes(16).try_into().expect("16 bytes");
    let identity = ed25519_dalek::SigningKey::from_bytes(&rand::random())
        .verifying_key()
        .to_bytes();
    let x25519: [u8; 32] = rand::random();
    let mlkem = random_bytes(MLKEM768_ENCAPS_KEY_LEN);
    let exit_id = ExitId::from_bytes(relay_id);
    let country = "RO";
    let asn = 200_000 + u32::try_from(index).unwrap_or(0);
    NodeEntry {
        relay: RelayDescriptorSigned {
            relay_id,
            relay_ed25519_pubkey: identity,
            endpoint,
            endpoint_v6: None,
            cover_domain: Some("cdn.example.net".to_owned()),
            tcp_fallback: true,
            signature: op
                .sign(&relay_descriptor_signing_payload(&relay_id, &identity))
                .to_bytes(),
        },
        exit: ExitDescriptorSigned {
            exit_id,
            exit_ed25519_pubkey: identity,
            exit_x25519_multihop_pubkey: x25519,
            endpoint: Some(endpoint),
            cover_domain: Some("cdn.example.net".to_owned()),
            signature: op
                .sign(&exit_descriptor_signing_payload_pq(
                    exit_id, &x25519, true, &mlkem,
                ))
                .to_bytes(),
            dns_disabled: true,
            exit_mlkem768_pubkey: Some(mlkem),
        },
        country: country.to_owned(),
        city: "Bucharest".to_owned(),
        asn,
        weight: 100,
        attestation_hex: hex::encode(sign_node_attestation(
            op, &relay_id, &identity, asn, country,
        )),
        edge_cert_sha256: Some(hex::encode(random_bytes(32))),
    }
}

fn composite(class: &'static str) -> SigningKey {
    SigningKey::derive(
        &HolderSeed::from_bytes(rand::random()),
        KeyClass::new(class).expect("a class"),
        SigAlg::ANCHOR,
        KeyPurpose::Objects,
    )
    .expect("a composite key")
}

fn trust(key: &SigningKey) -> EnvelopeTrust {
    EnvelopeTrust {
        anchor: TrustAnchor::new(
            b"warren/size/anchor".to_vec(),
            1,
            vec![AnchorKey {
                key: key.public_key().clone(),
                purpose: key.purpose(),
            }],
        ),
        row: PolicyRow::new(
            SigPolicy::Hybrid,
            vec![SigAlg::ANCHOR],
            vec![SigAlg::ANCHOR],
            Vec::new(),
        )
        .expect("a row"),
    }
}

fn mean_micros(mut run: impl FnMut()) -> u128 {
    let start = Instant::now();
    for _ in 0..ROUNDS {
        run();
    }
    start.elapsed().as_micros() / u128::from(ROUNDS)
}

fn main() {
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "target/directory_v3_size".to_owned());
    std::fs::create_dir_all(&out).expect("output directory");
    let (root_legacy, op_legacy, server_legacy) = (
        ed25519_dalek::SigningKey::from_bytes(&rand::random()),
        ed25519_dalek::SigningKey::from_bytes(&rand::random()),
        ed25519_dalek::SigningKey::from_bytes(&rand::random()),
    );
    let (root, op, server) = (
        composite("root"),
        composite("operational"),
        composite("server"),
    );
    let composite_signature_hex =
        hex::encode(op.sign(b"probe", &rand::random()).expect("signs")).len();
    println!(
        "composite signature: {} hex characters",
        composite_signature_hex
    );
    println!("nodes\tv2 bytes\tv3 bytes\tv3 per-node bytes\tv2 verify us\tv3 verify us");
    for count in [6usize, 50, 200] {
        let nodes: Vec<NodeEntry> = (0..count).map(|i| node(&op_legacy, i)).collect();
        let chain = mint_chain_v3(
            &nodes,
            Vec::new(),
            &op_legacy.verifying_key(),
            &[(&root, rand::random())],
            &[(&op, rand::random())],
        )
        .expect("a chain");
        let draft = MultiHopDirectoryDraft {
            nodes: nodes.clone(),
            operational_pubkey_hex: hex::encode(op_legacy.verifying_key().as_bytes()),
            operational_cert_hex: hex::encode(warrenguard_multihop::sign_operational_cert(
                &root_legacy,
                &op_legacy.verifying_key(),
            )),
            generation: 1,
            chain_v3: Some(chain),
        };
        let client_nodes = redact_exit_endpoints(&draft.nodes);
        let v2_draft = MultiHopDirectoryDraft {
            nodes: client_nodes.clone(),
            ..draft.clone()
        };
        let v2 = serde_json::to_string(
            &sign_directory_draft(&v2_draft, &server_legacy, NOW, NOW + 60).expect("v2"),
        )
        .expect("json");
        let v3 = serde_json::to_string(
            &sign_directory_v3(&draft, client_nodes, &[&server], NOW, NOW + 60).expect("v3"),
        )
        .expect("json");

        // The layout D9 weighs against: the same body with three composite
        // signatures (relay, exit, attestation) of the operational key on
        // every node, in hex, beside the node.
        let mut per_node: serde_json::Value = serde_json::from_str(&v3).expect("json");
        let mut body: serde_json::Value =
            serde_json::from_str(per_node["body"].as_str().expect("a body")).expect("json");
        for entry in body["nodes"].as_array_mut().expect("nodes") {
            let signatures: Vec<String> = (0..3u8)
                .map(|part| hex::encode(op.sign(&[part], &rand::random()).expect("signs")))
                .collect();
            entry["composite_signatures_hex"] = serde_json::json!(signatures);
        }
        per_node["body"] = serde_json::Value::String(body.to_string());
        let per_node = per_node.to_string();

        std::fs::write(format!("{out}/v2_{count}.json"), &v2).expect("write");
        std::fs::write(format!("{out}/v3_{count}.json"), &v3).expect("write");
        std::fs::write(format!("{out}/v3_per_node_{count}.json"), &per_node).expect("write");

        let server_pin = hex::encode(server_legacy.verifying_key().as_bytes());
        let root_pin = hex::encode(root_legacy.verifying_key().as_bytes());
        let v2_micros = mean_micros(|| {
            verify_multihop_directory_any(&v2, &[&server_pin], &[&root_pin]).expect("v2 verifies");
        });
        let trust_v3 = DirectoryTrustV3 {
            server: trust(&server),
            root: trust(&root),
        };
        let v3_micros = mean_micros(|| {
            let verified = verify_multihop_directory_v3(&v3, &trust_v3).expect("v3 verifies");
            assert_eq!(verified.directory.nodes.len(), count);
        });
        println!(
            "{count}\t{}\t{}\t{}\t{v2_micros}\t{v3_micros}",
            v2.len(),
            v3.len(),
            per_node.len()
        );
    }
    println!(
        "ML-DSA-87 verifications per /v3 directory: 3 (server envelope, operational \
         certificate, node list), whatever the node count"
    );
}
