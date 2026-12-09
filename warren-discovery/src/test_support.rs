//! Keys, anchors and nodes for the unit tests of the signature-set formats.

use std::net::SocketAddr;

use ed25519_dalek::Signer as _;
use warren_contract::envelope::EnvelopeTrust;
use warrenguard_multihop::{
    ExitDescriptorSigned, ExitId, MLKEM768_ENCAPS_KEY_LEN, RelayDescriptorSigned,
    exit_descriptor_signing_payload_pq, relay_descriptor_signing_payload, sign_node_attestation,
};
use warrenguard_suite::signature::{
    AnchorKey, HolderSeed, KeyClass, KeyPurpose, SigningKey, TrustAnchor,
};
use warrenguard_suite::{Family, PolicyRow, SigAlg, SigPolicy};

use crate::NodeEntry;

/// A key of `alg` derived from a seed of `seed` bytes under `class`.
pub(crate) fn suite_key(class: &'static str, alg: SigAlg, seed: u8) -> SigningKey {
    SigningKey::derive(
        &HolderSeed::from_bytes([seed; 32]),
        KeyClass::new(class).expect("a class"),
        alg,
        KeyPurpose::Objects,
    )
    .expect("a derivable suite")
}

/// The anchor suite key of `class`.
pub(crate) fn composite(class: &'static str, seed: u8) -> SigningKey {
    suite_key(class, SigAlg::ANCHOR, seed)
}

/// A legacy Ed25519 key as a signature-set signer.
pub(crate) fn legacy(seed: u8) -> SigningKey {
    SigningKey::from_key_material(SigAlg::Ed25519Legacy, KeyPurpose::Objects, &[seed; 32])
        .expect("an Ed25519 seed")
}

/// The hybrid row of the shipped anchors, offering `offered`.
pub(crate) fn hybrid_row(offered: &[SigAlg]) -> PolicyRow {
    PolicyRow::new(
        SigPolicy::Hybrid,
        offered.to_vec(),
        offered.to_vec(),
        Vec::new(),
    )
    .expect("a hybrid row")
}

/// The anchor row of the shipped table with `retired` families retired.
pub(crate) fn retiring_row(retired: &[Family]) -> PolicyRow {
    PolicyRow::new(
        SigPolicy::Hybrid,
        vec![SigAlg::ANCHOR],
        vec![SigAlg::ANCHOR],
        retired.to_vec(),
    )
    .expect("a hybrid row")
}

/// An anchor over `keys` under `row`.
pub(crate) fn trust_in(keys: &[&SigningKey], row: PolicyRow) -> EnvelopeTrust {
    EnvelopeTrust {
        anchor: TrustAnchor::new(
            b"warren/test/anchor".to_vec(),
            1,
            keys.iter()
                .map(|key| AnchorKey {
                    key: key.public_key().clone(),
                    purpose: key.purpose(),
                })
                .collect(),
        ),
        row,
    }
}

/// An anchor over `keys` under the shipped hybrid row.
pub(crate) fn trust(keys: &[&SigningKey]) -> EnvelopeTrust {
    trust_in(keys, hybrid_row(&[SigAlg::ANCHOR]))
}

fn mlkem_key(tag: u8) -> Vec<u8> {
    (0..MLKEM768_ENCAPS_KEY_LEN)
        .map(|i| (i % 251) as u8 ^ tag)
        .collect()
}

/// A dual-role node whose `/v2` descriptors (PQ exit context) and
/// attestation are signed by `op`.
pub(crate) fn node(op: &ed25519_dalek::SigningKey, tag: u8, country: &str, asn: u32) -> NodeEntry {
    let endpoint: SocketAddr = format!("198.51.100.{tag}:443").parse().expect("an address");
    let relay_id = [tag; 16];
    let identity = [tag.wrapping_add(1); 32];
    let relay = RelayDescriptorSigned {
        relay_id,
        relay_ed25519_pubkey: identity,
        endpoint,
        endpoint_v6: None,
        cover_domain: None,
        tcp_fallback: false,
        signature: op
            .sign(&relay_descriptor_signing_payload(&relay_id, &identity))
            .to_bytes(),
    };
    let x25519 = [tag.wrapping_add(2); 32];
    let mlkem = mlkem_key(tag);
    let exit_id = ExitId::from_bytes(relay_id);
    let exit = ExitDescriptorSigned {
        exit_id,
        exit_ed25519_pubkey: identity,
        exit_x25519_multihop_pubkey: x25519,
        endpoint: Some(endpoint),
        cover_domain: None,
        signature: op
            .sign(&exit_descriptor_signing_payload_pq(
                exit_id, &x25519, false, &mlkem,
            ))
            .to_bytes(),
        dns_disabled: false,
        exit_mlkem768_pubkey: Some(mlkem),
    };
    NodeEntry {
        relay,
        exit,
        country: country.to_owned(),
        city: "City".to_owned(),
        asn,
        weight: 100,
        attestation_hex: hex::encode(sign_node_attestation(
            op, &relay_id, &identity, asn, country,
        )),
        edge_cert_sha256: None,
    }
}
