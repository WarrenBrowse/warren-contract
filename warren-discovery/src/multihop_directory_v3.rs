//! The multi-hop directory on the `/v3` routes: a [`SignedEnvelope`] of
//! schema [`schema::MULTIHOP_DIRECTORY_V3`] whose body carries the `/v2`
//! nodes and the chain of `warrenguard_multihop::directory_chain_v3`.
//!
//! # Trust
//!
//! 1. The server envelope, a signature set under the server anchor: it
//!    covers every byte of the body, the unsigned overlays (`weight`,
//!    `city`, the edge pin, the relay endpoints) included.
//! 2. The operational certificate: the root anchor's signature set over the
//!    operational key set. That set holds the composite operational key and
//!    the Ed25519 operational key of the `/v2` descriptors.
//! 3. The node list: the operational composite signature over the sorted
//!    digests of every node, each digest over the node's relay, exit and
//!    attestation payloads in their `/v3` contexts (the node's identity key
//!    set, its seal suite list with the keys, its DNS bit, AS and country).
//!
//! Every node also carries its `/v2` descriptors and their Ed25519
//! signatures, checked under the certified Ed25519 operational key, so the
//! output is the same [`VerifiedMultiHopDirectory`] the `/v2` verifier
//! returns and every dial path that re-verifies a descriptor keeps working.
//! A node whose `/v2` signatures fail is dropped and counted, as on `/v2`; a
//! node list whose composite signature fails refuses the whole directory.
//!
//! The digest of a node is computed from its `/v2` descriptors (identity,
//! X25519 key, ML-KEM key, DNS bit) plus the keys of `extra_identity_keys`
//! and `extra_seal_keys`, so the body does not repeat a key the descriptor
//! already carries; a later identity or seal suite arrives in those two
//! lists, covered by the node list signature from its first day.
//!
//! # Size
//!
//! One composite signature covers the whole node list (decision D9): the
//! chain costs three signature sets per directory, not three per node. The
//! measured sizes are in `examples/directory_v3_size.rs`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use warren_contract::envelope::{EnvelopeError, EnvelopeTrust, SignedEnvelope, schema};
use warren_contract::product::{Anchor, AnchorTableError, Environment, UnprovisionedAnchor};
use warrenguard_multihop::directory_chain_v3::{
    ChainV3Error, NODE_DIGEST_LEN, NodeDescriptorV3, NodeDigest, OperationalKeySet, TypedKey,
    node_list_v3_payload, operational_cert_v3_payload, sign_v3_payload, typed_public_key,
    verify_operational_cert_v3,
};
use warrenguard_suite::signature::{Hedge, JsonSetEntry, KeyPurpose, SignatureSet, SigningKey};

use crate::envelope::sign_envelope;
use crate::multihop_directory::{
    DirectoryError, MultiHopDirectoryDraft, NodeEntry, VerifiedMultiHopDirectory,
    check_edge_cert_pins, node_fully_vouched,
};

/// The client-facing `/v3` directory: exit endpoints redacted, as on
/// [`crate::MULTIHOP_DIRECTORY_PATH_V2`].
pub const MULTIHOP_DIRECTORY_PATH_V3: &str = "/v3/multihop/directory";

/// The relay-facing `/v3` directory an exit loads its pool from, exit
/// endpoints included, behind the same authentication as `/v1`.
pub const MULTIHOP_RELAY_DIRECTORY_PATH_V3: &str = "/v3/multihop/directory/relay";

/// A key named by its registry id, in JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonTypedKey {
    /// The registry id (`SigAlg` for an identity or operational key,
    /// `KemSuite` for a seal key).
    pub id: u16,
    /// The encoded public key, lowercase hex.
    pub public_key_hex: String,
}

impl From<&TypedKey> for JsonTypedKey {
    fn from(key: &TypedKey) -> Self {
        Self {
            id: key.id,
            public_key_hex: hex::encode(&key.public_key),
        }
    }
}

impl JsonTypedKey {
    fn decode(&self) -> Result<TypedKey, DirectoryV3Error> {
        Ok(TypedKey {
            id: self.id,
            public_key: hex::decode(&self.public_key_hex)
                .map_err(|_| DirectoryV3Error::MalformedKey)?,
        })
    }
}

fn decode_keys(keys: &[JsonTypedKey]) -> Result<Vec<TypedKey>, DirectoryV3Error> {
    keys.iter().map(JsonTypedKey::decode).collect()
}

/// The keys of one node beyond those its `/v2` descriptors carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeExtrasV3 {
    /// The node id (relay id and exit id), 32 lowercase hex.
    pub node_id_hex: String,
    /// Identity keys of suites the `/v2` descriptor has no field for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_keys: Vec<JsonTypedKey>,
    /// Seal keys of suites the `/v2` descriptor has no field for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seal_keys: Vec<JsonTypedKey>,
}

/// The `/v3` chain an offline mint attaches to a [`MultiHopDirectoryDraft`]
/// ([`MultiHopDirectoryDraft::chain_v3`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryChainV3 {
    /// The operational key set the root certifies.
    pub operational_keys: Vec<JsonTypedKey>,
    /// The root's signature set over [`operational_cert_v3_payload`].
    pub operational_cert: Vec<JsonSetEntry>,
    /// The operational signature set over the digests of every node of the
    /// draft.
    pub node_list_signatures: Vec<JsonSetEntry>,
    /// The extra keys of the nodes that have any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_extras: Vec<NodeExtrasV3>,
}

/// One node of a `/v3` directory: the `/v2` node and its extra keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeEntryV3 {
    /// The node with its `/v2` descriptors and the server's overlays.
    pub node: NodeEntry,
    /// Identity keys of suites the `/v2` descriptor has no field for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_identity_keys: Vec<JsonTypedKey>,
    /// Seal keys of suites the `/v2` descriptor has no field for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_seal_keys: Vec<JsonTypedKey>,
}

/// The floors the operator asks every client to dial at, carried in the
/// `/v3` body under the server envelope's signature.
///
/// Both members are optional and an absent one keeps the client's own floor.
/// The contract only carries them: a client verifies the directory, then
/// raises its floors from these members and never lowers them, refusing
/// alone a member it cannot read (an unknown suite id, an unknown name) so
/// the rest of the directory stays usable. The node list's operational
/// signature does not cover the member, which the server sets from its own
/// configuration; the server anchor's envelope does, as it covers every
/// byte of the body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientFloorV3 {
    /// The weakest seal suite, by its `KemSuite` registry id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_seal_suite: Option<u16>,
    /// The weakest TLS key exchange, by its key-exchange floor name
    /// (`classical`, `hybrid`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_tls_kx: Option<String>,
}

impl ClientFloorV3 {
    /// Whether the floor carries no member; a server serves no
    /// `client_floor` at all then.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.min_seal_suite.is_none() && self.min_tls_kx.is_none()
    }
}

/// The body of a [`schema::MULTIHOP_DIRECTORY_V3`] envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiHopDirectoryV3 {
    /// The nodes served.
    pub nodes: Vec<NodeEntryV3>,
    /// Digests (64 lowercase hex) of the nodes of the signed list this copy
    /// leaves out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted_hex: Vec<String>,
    /// The operational key set the root certifies.
    pub operational_keys: Vec<JsonTypedKey>,
    /// The root's signature set over the operational key set.
    pub operational_cert: Vec<JsonSetEntry>,
    /// The operational signature set over the node list.
    pub node_list_signatures: Vec<JsonSetEntry>,
    /// Monotonic content version (anti-rollback).
    pub generation: u64,
    /// Unix seconds the envelope was signed.
    pub signed_at: u64,
    /// Unix seconds after which the directory is stale (anti-freeze).
    pub expires_at: u64,
    /// The floors the operator asks clients to dial at; absent while the
    /// server sets none, so such a body is the one served before the member
    /// existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_floor: Option<ClientFloorV3>,
}

/// Why a `/v3` directory is refused or cannot be minted.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DirectoryV3Error {
    /// The server envelope is refused.
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// A link of the chain does not verify, or a node's keys disagree with
    /// its `/v2` descriptors.
    #[error(transparent)]
    Chain(#[from] ChainV3Error),
    /// A structural check shared with `/v2` (a malformed edge pin).
    #[error(transparent)]
    Directory(#[from] DirectoryError),
    /// A key, a digest or a signature set field is not well-formed hex.
    #[error("malformed key, digest or signature set in the directory")]
    MalformedKey,
    /// The certified operational key set holds no Ed25519 key, which the
    /// `/v2` descriptors of every node are signed with.
    #[error("operational key set holds no legacy operational key")]
    NoLegacyOperationalKey,
    /// The draft carries no `/v3` chain.
    #[error("the directory draft carries no /v3 chain")]
    NoChain,
    /// A served node is not one of the draft's, or differs from it in a
    /// field the node list signature covers.
    #[error("a served node is not in the signed node list")]
    NodeNotInList,
}

/// What a `/v3` directory verifier trusts: the server anchor for the
/// envelope and the root anchor for the operational certificate. The node
/// list is held to the root's row.
#[derive(Debug, Clone)]
pub struct DirectoryTrustV3 {
    /// The server anchor and its document row.
    pub server: EnvelopeTrust,
    /// The multi-hop root anchor and its row.
    pub root: EnvelopeTrust,
}

/// Why a build has no `/v3` directory trust for an environment.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DirectoryTrustError {
    /// The environment has no anchor of this kind.
    #[error(transparent)]
    Unprovisioned(#[from] UnprovisionedAnchor),
    /// The anchor table does not parse.
    #[error(transparent)]
    Table(#[from] AnchorTableError),
    /// The anchor holds only its legacy keys: no document of a set can
    /// verify under it, so the caller reads `/v2`.
    #[error("the {0} anchor has no current object key")]
    NoCurrentKey(&'static str),
}

impl DirectoryTrustV3 {
    /// The trust a build ships for `env`: the server and root anchors of
    /// its typed table at the shipped generation.
    ///
    /// # Errors
    ///
    /// [`DirectoryTrustError`], [`DirectoryTrustError::NoCurrentKey`] for
    /// an anchor whose table has no current key signing objects.
    pub fn shipped(env: Environment) -> Result<Self, DirectoryTrustError> {
        let trust = |anchor: Anchor| -> Result<EnvelopeTrust, DirectoryTrustError> {
            let trust = EnvelopeTrust::shipped(&env.anchor_table(anchor)?)?;
            if trust
                .anchor
                .keys()
                .iter()
                .all(|key| key.purpose != KeyPurpose::Objects)
            {
                return Err(DirectoryTrustError::NoCurrentKey(anchor.name()));
            }
            Ok(trust)
        };
        Ok(Self {
            server: trust(Anchor::ServerKey)?,
            root: trust(Anchor::MultihopRoot)?,
        })
    }
}

/// A verified `/v3` directory.
#[derive(Debug, Clone)]
pub struct VerifiedMultiHopDirectoryV3 {
    /// The nodes in the `/v2` verified form. Its `operational_pubkey` is the
    /// certified Ed25519 operational key.
    pub directory: VerifiedMultiHopDirectory,
    /// What the chain vouches for about each node of
    /// `directory.nodes`, in the same order.
    pub descriptors: Vec<NodeDescriptorV3>,
    /// The certified operational key set.
    pub operational_keys: OperationalKeySet,
}

impl VerifiedMultiHopDirectoryV3 {
    /// The node list descriptor of the node `exit_id`, which carries the
    /// seal suites it offers ([`NodeDescriptorV3::seal_offer`]).
    #[must_use]
    pub fn descriptor(&self, exit_id: &[u8; 16]) -> Option<&NodeDescriptorV3> {
        self.descriptors.iter().find(|d| d.node_id == *exit_id)
    }
}

fn decode_extras(
    identity: &[JsonTypedKey],
    seal: &[JsonTypedKey],
) -> Result<(Vec<TypedKey>, Vec<TypedKey>), DirectoryV3Error> {
    Ok((decode_keys(identity)?, decode_keys(seal)?))
}

/// The descriptor the node list vouches for: the node's `/v2` descriptors
/// with its extra keys appended.
fn descriptor_of(
    node: &NodeEntry,
    extra_identity: Vec<TypedKey>,
    extra_seal: Vec<TypedKey>,
) -> Result<NodeDescriptorV3, DirectoryV3Error> {
    let mut descriptor =
        NodeDescriptorV3::from_v2(&node.relay, &node.exit, node.asn, &node.country)?;
    descriptor.identity_keys.extend(extra_identity);
    descriptor.seal_keys.extend(extra_seal);
    Ok(descriptor)
}

fn decode_set(entries: &[JsonSetEntry]) -> Result<SignatureSet, DirectoryV3Error> {
    SignatureSet::from_json_entries(entries).map_err(|_| DirectoryV3Error::MalformedKey)
}

fn decode_digest(hex_str: &str) -> Result<NodeDigest, DirectoryV3Error> {
    let mut digest = [0u8; NODE_DIGEST_LEN];
    hex::decode_to_slice(hex_str, &mut digest).map_err(|_| DirectoryV3Error::MalformedKey)?;
    Ok(digest)
}

/// Verify a `/v3` directory under `trust`.
///
/// Freshness (`generation` monotonicity, `expires_at`) stays with the
/// caller, as on `/v2`.
///
/// # Errors
///
/// [`DirectoryV3Error`]: the directory is refused as a whole.
pub fn verify_multihop_directory_v3(
    raw: &str,
    trust: &DirectoryTrustV3,
) -> Result<VerifiedMultiHopDirectoryV3, DirectoryV3Error> {
    let body: MultiHopDirectoryV3 =
        SignedEnvelope::parse(raw)?.open(schema::MULTIHOP_DIRECTORY_V3, &trust.server)?;
    let nodes: Vec<NodeEntry> = body.nodes.iter().map(|n| n.node.clone()).collect();
    check_edge_cert_pins(&nodes)?;

    let operational_keys = verify_operational_cert_v3(
        &trust.root.anchor,
        &trust.root.row,
        &decode_keys(&body.operational_keys)?,
        &decode_set(&body.operational_cert)?,
    )?;
    let legacy = *operational_keys
        .legacy_key()
        .ok_or(DirectoryV3Error::NoLegacyOperationalKey)?;

    let descriptors = body
        .nodes
        .iter()
        .map(|entry| {
            let (identity, seal) =
                decode_extras(&entry.extra_identity_keys, &entry.extra_seal_keys)?;
            descriptor_of(&entry.node, identity, seal)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let omitted = body
        .omitted_hex
        .iter()
        .map(|digest| decode_digest(digest))
        .collect::<Result<Vec<_>, _>>()?;
    operational_keys.verify_node_list(
        &trust.root.row,
        &descriptors,
        &omitted,
        &decode_set(&body.node_list_signatures)?,
    )?;

    let mut kept = Vec::with_capacity(nodes.len());
    let mut kept_descriptors = Vec::with_capacity(nodes.len());
    let mut dropped = 0usize;
    for (node, descriptor) in nodes.into_iter().zip(descriptors) {
        if node_fully_vouched(&legacy, &node) {
            kept.push(node);
            kept_descriptors.push(descriptor);
        } else {
            dropped += 1;
        }
    }
    Ok(VerifiedMultiHopDirectoryV3 {
        directory: VerifiedMultiHopDirectory {
            operational_pubkey: legacy,
            nodes: kept,
            generation: body.generation,
            signed_at: body.signed_at,
            expires_at: body.expires_at,
            dropped,
            client_floor: body.client_floor,
        },
        descriptors: kept_descriptors,
        operational_keys,
    })
}

/// Why a directory body of either form is refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DirectoryBodyError {
    /// A `/v1` or `/v2` body refused.
    #[error(transparent)]
    V2(#[from] DirectoryError),
    /// A `/v3` envelope refused.
    #[error(transparent)]
    V3(#[from] DirectoryV3Error),
    /// A `/v3` envelope reached a verifier that holds no composite anchor.
    #[error("a /v3 directory needs the composite anchors")]
    NoV3Trust,
}

/// Verify a directory body as a cache that keeps the last copy holds it: a
/// signature-set envelope (a body with a `schema` member) under `trust_v3`,
/// any other body as `/v1` or `/v2` under the Ed25519 pins. The form is
/// read from the body and never selects a weaker check: an envelope is
/// verified only under the composite anchors.
///
/// # Errors
///
/// [`DirectoryBodyError`].
pub fn verify_multihop_directory_body(
    raw: &str,
    expected_server_pubkeys: &[&str],
    expected_root_pubkeys: &[&str],
    trust_v3: Option<&DirectoryTrustV3>,
) -> Result<VerifiedMultiHopDirectory, DirectoryBodyError> {
    #[derive(Deserialize)]
    struct Form {
        schema: Option<serde::de::IgnoredAny>,
    }
    let envelope = raw.len() <= crate::envelope::MAX_VERIFY_INPUT_LEN
        && serde_json::from_str::<Form>(raw).is_ok_and(|form| form.schema.is_some());
    if envelope {
        let trust = trust_v3.ok_or(DirectoryBodyError::NoV3Trust)?;
        return Ok(verify_multihop_directory_v3(raw, trust)?.directory);
    }
    Ok(crate::multihop_directory::verify_multihop_directory_any(
        raw,
        expected_server_pubkeys,
        expected_root_pubkeys,
    )?)
}

fn extras_of<'a>(chain: &'a DirectoryChainV3, node: &NodeEntry) -> Option<&'a NodeExtrasV3> {
    let id = hex::encode(node.relay.relay_id);
    chain
        .node_extras
        .iter()
        .find(|extra| extra.node_id_hex == id)
}

fn draft_descriptor(
    chain: &DirectoryChainV3,
    node: &NodeEntry,
) -> Result<NodeDescriptorV3, DirectoryV3Error> {
    let (identity, seal) = match extras_of(chain, node) {
        Some(extra) => decode_extras(&extra.identity_keys, &extra.seal_keys)?,
        None => (Vec::new(), Vec::new()),
    };
    descriptor_of(node, identity, seal)
}

/// Mint the `/v3` chain over `nodes` offline: the root certifies
/// `operational` (the composite keys) together with the Ed25519
/// `legacy_operational` key of the `/v2` descriptors, and the composite
/// operational keys sign the node list. Each signer comes with its 32
/// hedging bytes.
///
/// # Errors
///
/// [`DirectoryV3Error::Chain`] for a node whose `/v2` descriptors name two
/// nodes or a signer its backend refuses.
pub fn mint_chain_v3(
    nodes: &[NodeEntry],
    node_extras: Vec<NodeExtrasV3>,
    legacy_operational: &ed25519_dalek::VerifyingKey,
    root: &[(&SigningKey, Hedge)],
    operational: &[(&SigningKey, Hedge)],
) -> Result<DirectoryChainV3, DirectoryV3Error> {
    let mut keys: Vec<TypedKey> = operational
        .iter()
        .map(|(key, _)| typed_public_key(key))
        .collect();
    keys.push(TypedKey {
        id: warrenguard_suite::SigAlg::FROZEN_FORMATS.id(),
        public_key: legacy_operational.as_bytes().to_vec(),
    });
    let certificate = sign_v3_payload(&operational_cert_v3_payload(&keys), root)?;
    let mut chain = DirectoryChainV3 {
        operational_keys: keys.iter().map(JsonTypedKey::from).collect(),
        operational_cert: certificate.to_json_entries(),
        node_list_signatures: Vec::new(),
        node_extras,
    };
    let digests = nodes
        .iter()
        .map(|node| draft_descriptor(&chain, node).map(|d| d.digest()))
        .collect::<Result<Vec<_>, _>>()?;
    chain.node_list_signatures =
        sign_v3_payload(&node_list_v3_payload(&digests), operational)?.to_json_entries();
    Ok(chain)
}

/// Wrap the `/v3` chain of `draft` around `served` (the nodes this copy
/// carries, after the server's overlays and redactions) in a server
/// envelope signed by `server`. The draft's nodes that `served` leaves out
/// are named by their digests.
///
/// # Errors
///
/// [`DirectoryV3Error::NoChain`] for a draft without a `/v3` chain,
/// [`DirectoryV3Error::NodeNotInList`] for a served node the chain does not
/// cover, [`DirectoryV3Error::Directory`] for a malformed edge pin,
/// [`DirectoryV3Error::Envelope`] if a server key refuses.
pub fn sign_directory_v3(
    draft: &MultiHopDirectoryDraft,
    served: Vec<NodeEntry>,
    server: &[&SigningKey],
    signed_at: u64,
    expires_at: u64,
) -> Result<SignedEnvelope, DirectoryV3Error> {
    let body = directory_v3_body(draft, served, None, signed_at, expires_at)?;
    Ok(sign_envelope(schema::MULTIHOP_DIRECTORY_V3, body, server)?)
}

/// The body [`sign_directory_v3`] signs, as JSON text, for a server that
/// signs it through its own envelope cache, carrying `client_floor` when it
/// holds a member. An empty or absent floor serves no `client_floor`.
///
/// # Errors
///
/// As [`sign_directory_v3`], but for the signing.
pub fn directory_v3_body(
    draft: &MultiHopDirectoryDraft,
    served: Vec<NodeEntry>,
    client_floor: Option<&ClientFloorV3>,
    signed_at: u64,
    expires_at: u64,
) -> Result<String, DirectoryV3Error> {
    let chain = draft.chain_v3.as_ref().ok_or(DirectoryV3Error::NoChain)?;
    check_edge_cert_pins(&served)?;
    let listed: BTreeSet<NodeDigest> = draft
        .nodes
        .iter()
        .map(|node| draft_descriptor(chain, node).map(|d| d.digest()))
        .collect::<Result<_, _>>()?;
    let mut carried = BTreeSet::new();
    let mut nodes = Vec::with_capacity(served.len());
    for node in served {
        let digest = draft_descriptor(chain, &node)?.digest();
        if !listed.contains(&digest) {
            return Err(DirectoryV3Error::NodeNotInList);
        }
        carried.insert(digest);
        let extra = extras_of(chain, &node);
        nodes.push(NodeEntryV3 {
            extra_identity_keys: extra.map(|e| e.identity_keys.clone()).unwrap_or_default(),
            extra_seal_keys: extra.map(|e| e.seal_keys.clone()).unwrap_or_default(),
            node,
        });
    }
    let body = MultiHopDirectoryV3 {
        nodes,
        omitted_hex: listed.difference(&carried).map(hex::encode).collect(),
        operational_keys: chain.operational_keys.clone(),
        operational_cert: chain.operational_cert.clone(),
        node_list_signatures: chain.node_list_signatures.clone(),
        generation: draft.generation,
        signed_at,
        expires_at,
        client_floor: client_floor.filter(|floor| !floor.is_empty()).cloned(),
    };
    Ok(serde_json::to_string(&body).map_err(EnvelopeError::Body)?)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::Signer as _;
    use warrenguard_multihop::exit_descriptor_signing_payload_pq;
    use warrenguard_suite::signature::UncoveredReason;
    use warrenguard_suite::{Family, SigAlg};

    use super::*;
    use crate::test_support::{
        composite, hybrid_row, legacy, node, retiring_row, suite_key, trust, trust_in,
    };
    use crate::{sign_directory_draft, verify_multihop_directory_any};

    const NOW: u64 = 1_800_000_000;

    struct Fleet {
        root_legacy: ed25519_dalek::SigningKey,
        op_legacy: ed25519_dalek::SigningKey,
        server_legacy: ed25519_dalek::SigningKey,
        root: SigningKey,
        op: SigningKey,
        server: SigningKey,
        draft: MultiHopDirectoryDraft,
    }

    fn fleet_of(root: SigningKey, op: SigningKey, server: SigningKey) -> Fleet {
        let root_legacy = ed25519_dalek::SigningKey::from_bytes(&[0x01; 32]);
        let op_legacy = ed25519_dalek::SigningKey::from_bytes(&[0x02; 32]);
        let server_legacy = ed25519_dalek::SigningKey::from_bytes(&[0x03; 32]);
        let nodes = vec![
            node(&op_legacy, 10, "RO", 100),
            node(&op_legacy, 20, "NL", 200),
            node(&op_legacy, 30, "FI", 300),
        ];
        let chain = mint_chain_v3(
            &nodes,
            Vec::new(),
            &op_legacy.verifying_key(),
            &[(&root, [1; 32])],
            &[(&op, [2; 32])],
        )
        .unwrap();
        let cert =
            warrenguard_multihop::sign_operational_cert(&root_legacy, &op_legacy.verifying_key());
        let draft = MultiHopDirectoryDraft {
            nodes,
            operational_pubkey_hex: hex::encode(op_legacy.verifying_key().as_bytes()),
            operational_cert_hex: hex::encode(cert),
            generation: 9,
            chain_v3: Some(chain),
        };
        Fleet {
            root_legacy,
            op_legacy,
            server_legacy,
            root,
            op,
            server,
            draft,
        }
    }

    fn fleet() -> Fleet {
        fleet_of(
            composite("root", 1),
            composite("operational", 2),
            composite("server", 3),
        )
    }

    impl Fleet {
        fn trust(&self) -> DirectoryTrustV3 {
            DirectoryTrustV3 {
                server: trust(&[&self.server]),
                root: trust(&[&self.root]),
            }
        }

        fn served(&self) -> String {
            self.served_by(&[&self.server], self.draft.nodes.clone())
        }

        fn served_by(&self, server: &[&SigningKey], nodes: Vec<NodeEntry>) -> String {
            serde_json::to_string(
                &sign_directory_v3(&self.draft, nodes, server, NOW, NOW + 60).unwrap(),
            )
            .unwrap()
        }
    }

    /// Re-sign `raw`'s body after `edit` with `server`: what a server that
    /// holds its own keys and nothing else can serve.
    fn reserved(
        raw: &str,
        server: &SigningKey,
        edit: impl FnOnce(&mut MultiHopDirectoryV3),
    ) -> String {
        let envelope = SignedEnvelope::parse(raw).unwrap();
        let mut body: MultiHopDirectoryV3 = serde_json::from_str(&envelope.body).unwrap();
        edit(&mut body);
        serde_json::to_string(
            &sign_envelope(
                schema::MULTIHOP_DIRECTORY_V3,
                serde_json::to_string(&body).unwrap(),
                &[server],
            )
            .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn v2_and_v3_directories_describe_the_same_fleet() {
        let fleet = fleet();
        let v2 = serde_json::to_string(
            &sign_directory_draft(&fleet.draft, &fleet.server_legacy, NOW, NOW + 60).unwrap(),
        )
        .unwrap();
        let v2 = verify_multihop_directory_any(
            &v2,
            &[&hex::encode(fleet.server_legacy.verifying_key().as_bytes())],
            &[&hex::encode(fleet.root_legacy.verifying_key().as_bytes())],
        )
        .unwrap();
        let v3 = verify_multihop_directory_v3(&fleet.served(), &fleet.trust()).unwrap();
        assert_eq!(v3.directory.nodes, v2.nodes);
        assert_eq!(v3.directory.operational_pubkey, v2.operational_pubkey);
        assert_eq!(v3.directory.generation, v2.generation);
        assert_eq!(v3.directory.dropped, 0);
        assert_eq!(v3.descriptors.len(), 3);
        let exits_v2: Vec<_> = v2
            .exits()
            .into_iter()
            .map(|e| e.exit_mlkem768_pubkey)
            .collect();
        let exits_v3: Vec<_> = v3
            .directory
            .exits()
            .into_iter()
            .map(|e| e.exit_mlkem768_pubkey)
            .collect();
        assert_eq!(exits_v2, exits_v3);
    }

    #[test]
    fn a_cached_body_of_either_form_is_verified_by_its_own_chain() {
        let fleet = fleet();
        let servers = [hex::encode(fleet.server_legacy.verifying_key().as_bytes())];
        let roots = [hex::encode(fleet.root_legacy.verifying_key().as_bytes())];
        let servers: Vec<&str> = servers.iter().map(String::as_str).collect();
        let roots: Vec<&str> = roots.iter().map(String::as_str).collect();
        let v2 = serde_json::to_string(
            &sign_directory_draft(&fleet.draft, &fleet.server_legacy, NOW, NOW + 60).unwrap(),
        )
        .unwrap();
        let v3 = fleet.served();
        let trust = fleet.trust();

        for trust_v3 in [None, Some(&trust)] {
            let dir = verify_multihop_directory_body(&v2, &servers, &roots, trust_v3).unwrap();
            assert_eq!(dir.nodes.len(), 3);
        }
        let dir = verify_multihop_directory_body(&v3, &servers, &roots, Some(&trust)).unwrap();
        assert_eq!(dir.nodes.len(), 3);
        assert!(matches!(
            verify_multihop_directory_body(&v3, &servers, &roots, None),
            Err(DirectoryBodyError::NoV3Trust)
        ));
        // An envelope never falls through to the Ed25519 pins.
        let stranger = composite("server", 0x77);
        let forged = fleet.served_by(&[&stranger], fleet.draft.nodes.clone());
        assert!(matches!(
            verify_multihop_directory_body(&forged, &servers, &roots, Some(&trust)),
            Err(DirectoryBodyError::V3(_))
        ));
    }

    #[test]
    fn the_seal_suites_are_read_from_the_signed_node_list() {
        let fleet = fleet();
        let v3 = verify_multihop_directory_v3(&fleet.served(), &fleet.trust()).unwrap();
        let descriptor = v3.descriptor(&[10; 16]).unwrap();
        assert_eq!(
            descriptor.seal_offer(),
            vec![
                warrenguard_suite::KemSuite::XWing768,
                warrenguard_suite::KemSuite::Dhkem
            ]
        );
    }

    #[test]
    fn rejects_a_directory_whose_server_envelope_lacks_the_composite() {
        let fleet = fleet();
        let legacy_server = legacy(0x03);
        let raw = fleet.served_by(&[&legacy_server], fleet.draft.nodes.clone());
        let trust = DirectoryTrustV3 {
            server: trust(&[&fleet.server, &legacy_server]),
            root: trust(&[&fleet.root]),
        };
        assert!(matches!(
            verify_multihop_directory_v3(&raw, &trust),
            Err(DirectoryV3Error::Envelope(EnvelopeError::Refused(_)))
        ));
    }

    #[test]
    fn rejects_a_directory_signed_by_a_server_key_outside_the_anchor() {
        let fleet = fleet();
        let stranger = composite("server", 0x33);
        let raw = fleet.served_by(&[&stranger], fleet.draft.nodes.clone());
        assert!(matches!(
            verify_multihop_directory_v3(&raw, &fleet.trust()),
            Err(DirectoryV3Error::Envelope(EnvelopeError::Refused(_)))
        ));
    }

    #[test]
    fn rejects_a_directory_under_a_policy_that_retired_its_family() {
        let fleet = fleet();
        let trust = DirectoryTrustV3 {
            server: trust_in(&[&fleet.server], retiring_row(&[Family::P384])),
            root: trust(&[&fleet.root]),
        };
        let Err(DirectoryV3Error::Envelope(EnvelopeError::Refused(refusal))) =
            verify_multihop_directory_v3(&fleet.served(), &trust)
        else {
            panic!("a retired family must refuse the envelope");
        };
        assert!(matches!(refusal.reason, UncoveredReason::FamilyRetired(_)));
    }

    #[test]
    fn rejects_an_operational_certificate_by_a_root_outside_the_anchor() {
        let fleet = fleet();
        let trust = DirectoryTrustV3 {
            server: trust(&[&fleet.server]),
            root: trust(&[&composite("root", 0x44)]),
        };
        assert!(matches!(
            verify_multihop_directory_v3(&fleet.served(), &trust),
            Err(DirectoryV3Error::Chain(
                ChainV3Error::OperationalCertificate(_)
            ))
        ));
    }

    #[test]
    fn an_exit_kem_key_changed_under_a_valid_classical_signature_alone_is_refused() {
        // A party holding the Ed25519 operational key and the server keys
        // (the classical break the hybrid chain is there for) re-signs a
        // node's `/v2` exit descriptor over its own ML-KEM key.
        let fleet = fleet();
        let raw = reserved(&fleet.served(), &fleet.server, |body| {
            let exit = &mut body.nodes[0].node.exit;
            let forged = vec![0x77; warrenguard_multihop::MLKEM768_ENCAPS_KEY_LEN];
            exit.signature = fleet
                .op_legacy
                .sign(&exit_descriptor_signing_payload_pq(
                    exit.exit_id,
                    &exit.exit_x25519_multihop_pubkey,
                    exit.dns_disabled,
                    &forged,
                ))
                .to_bytes();
            exit.exit_mlkem768_pubkey = Some(forged);
        });
        assert!(matches!(
            verify_multihop_directory_v3(&raw, &fleet.trust()),
            Err(DirectoryV3Error::Chain(ChainV3Error::NodeList(_)))
        ));
    }

    #[test]
    fn a_node_left_out_by_the_server_is_named_and_the_rest_verifies() {
        let fleet = fleet();
        let mut served = fleet.draft.nodes.clone();
        served.remove(1);
        served.reverse();
        let raw = fleet.served_by(&[&fleet.server], served);
        let v3 = verify_multihop_directory_v3(&raw, &fleet.trust()).unwrap();
        assert_eq!(v3.directory.nodes.len(), 2);
        let body: MultiHopDirectoryV3 =
            serde_json::from_str(&SignedEnvelope::parse(&raw).unwrap().body).unwrap();
        assert_eq!(body.omitted_hex.len(), 1);
    }

    #[test]
    fn a_node_hidden_without_being_named_refuses_the_directory() {
        let fleet = fleet();
        let raw = reserved(&fleet.served(), &fleet.server, |body| {
            body.nodes.remove(0);
        });
        assert!(matches!(
            verify_multihop_directory_v3(&raw, &fleet.trust()),
            Err(DirectoryV3Error::Chain(ChainV3Error::NodeList(_)))
        ));
    }

    #[test]
    fn the_server_overlays_stay_outside_the_node_list() {
        let fleet = fleet();
        let mut served = crate::redact_exit_endpoints(&fleet.draft.nodes);
        served[0].weight = 7;
        served[0].city = "Elsewhere".to_owned();
        served[0].relay.tcp_fallback = true;
        served[0].edge_cert_sha256 = Some("ab".repeat(32));
        let raw = fleet.served_by(&[&fleet.server], served);
        let v3 = verify_multihop_directory_v3(&raw, &fleet.trust()).unwrap();
        assert_eq!(v3.directory.nodes[0].weight, 7);
        assert_eq!(v3.directory.dropped, 0);
    }

    #[test]
    fn a_node_whose_v2_signature_fails_is_dropped_and_counted() {
        let fleet = fleet();
        let mut nodes = fleet.draft.nodes.clone();
        nodes[2].attestation_hex = "00".repeat(64);
        let mut fleet = fleet;
        fleet.draft.nodes = nodes.clone();
        fleet.draft.chain_v3 = Some(
            mint_chain_v3(
                &nodes,
                Vec::new(),
                &fleet.op_legacy.verifying_key(),
                &[(&fleet.root, [1; 32])],
                &[(&fleet.op, [2; 32])],
            )
            .unwrap(),
        );
        let v3 = verify_multihop_directory_v3(&fleet.served(), &fleet.trust()).unwrap();
        assert_eq!(v3.directory.nodes.len(), 2);
        assert_eq!(v3.descriptors.len(), 2);
        assert_eq!(v3.directory.dropped, 1);
    }

    #[test]
    fn a_server_cannot_serve_a_node_outside_the_draft_chain() {
        let fleet = fleet();
        let mut served = fleet.draft.nodes.clone();
        served.push(node(&fleet.op_legacy, 40, "DE", 400));
        assert!(matches!(
            sign_directory_v3(&fleet.draft, served, &[&fleet.server], NOW, NOW + 60),
            Err(DirectoryV3Error::NodeNotInList)
        ));
    }

    #[test]
    fn a_draft_without_a_chain_is_not_served_on_v3() {
        let mut fleet = fleet();
        fleet.draft.chain_v3 = None;
        assert!(matches!(
            sign_directory_v3(
                &fleet.draft,
                fleet.draft.nodes.clone(),
                &[&fleet.server],
                NOW,
                NOW + 60
            ),
            Err(DirectoryV3Error::NoChain)
        ));
    }

    fn served_with_floor(fleet: &Fleet, floor: Option<&ClientFloorV3>) -> String {
        let body = directory_v3_body(
            &fleet.draft,
            fleet.draft.nodes.clone(),
            floor,
            NOW,
            NOW + 60,
        )
        .unwrap();
        serde_json::to_string(
            &sign_envelope(schema::MULTIHOP_DIRECTORY_V3, body, &[&fleet.server]).unwrap(),
        )
        .unwrap()
    }

    fn raised() -> ClientFloorV3 {
        ClientFloorV3 {
            min_seal_suite: Some(2),
            min_tls_kx: Some("hybrid".to_owned()),
        }
    }

    #[test]
    fn a_signed_client_floor_reaches_the_verified_directory_of_either_reader() {
        let fleet = fleet();
        let raw = served_with_floor(&fleet, Some(&raised()));
        let v3 = verify_multihop_directory_v3(&raw, &fleet.trust()).unwrap();
        assert_eq!(v3.directory.client_floor, Some(raised()));
        let cached = verify_multihop_directory_body(&raw, &[], &[], Some(&fleet.trust())).unwrap();
        assert_eq!(cached.client_floor, Some(raised()));
    }

    #[test]
    fn a_server_without_a_floor_serves_the_body_it_served_before_the_member() {
        let fleet = fleet();
        for floor in [None, Some(&ClientFloorV3::default())] {
            let raw = served_with_floor(&fleet, floor);
            // The signatures are hedged, so the bodies are compared.
            assert_eq!(
                SignedEnvelope::parse(&raw).unwrap().body,
                SignedEnvelope::parse(&fleet.served()).unwrap().body,
                "no member, the same body bytes"
            );
            assert!(!raw.contains("client_floor"));
            let v3 = verify_multihop_directory_v3(&raw, &fleet.trust()).unwrap();
            assert_eq!(v3.directory.client_floor, None);
        }
    }

    #[test]
    fn a_client_floor_changed_after_signing_refuses_the_directory() {
        let fleet = fleet();
        let raw = served_with_floor(&fleet, Some(&raised()));
        let lowered = raw.replace(
            r#"\"min_tls_kx\":\"hybrid\""#,
            r#"\"min_tls_kx\":\"classical\""#,
        );
        assert_ne!(lowered, raw, "the floor sits in the envelope body");
        assert!(matches!(
            verify_multihop_directory_v3(&lowered, &fleet.trust()),
            Err(DirectoryV3Error::Envelope(_))
        ));
    }

    #[test]
    fn a_member_naming_an_unknown_value_keeps_the_directory_usable() {
        // The contract carries the member; reading the value is the client's,
        // which refuses that member alone.
        let fleet = fleet();
        let unknown = ClientFloorV3 {
            min_seal_suite: Some(0x7777),
            min_tls_kx: Some("hybrid-1024".to_owned()),
        };
        let raw = served_with_floor(&fleet, Some(&unknown));
        let v3 = verify_multihop_directory_v3(&raw, &fleet.trust()).unwrap();
        assert_eq!(v3.directory.nodes.len(), 3);
        assert_eq!(v3.directory.client_floor, Some(unknown));
    }

    #[test]
    fn a_draft_with_a_chain_round_trips_losslessly() {
        let fleet = fleet();
        crate::ensure_lossless_roundtrip(&serde_json::to_vec(&fleet.draft).unwrap()).unwrap();
    }

    #[test]
    fn extra_seal_keys_are_covered_by_the_node_list() {
        let mut fleet = fleet();
        let extras = vec![NodeExtrasV3 {
            node_id_hex: hex::encode([10u8; 16]),
            identity_keys: Vec::new(),
            seal_keys: vec![JsonTypedKey {
                id: 0x7f01,
                public_key_hex: "11".repeat(40),
            }],
        }];
        fleet.draft.chain_v3 = Some(
            mint_chain_v3(
                &fleet.draft.nodes,
                extras,
                &fleet.op_legacy.verifying_key(),
                &[(&fleet.root, [1; 32])],
                &[(&fleet.op, [2; 32])],
            )
            .unwrap(),
        );
        let raw = fleet.served();
        let v3 = verify_multihop_directory_v3(&raw, &fleet.trust()).unwrap();
        // A suite this build does not know is covered and not offered.
        assert_eq!(v3.descriptor(&[10; 16]).unwrap().seal_keys.len(), 3);
        assert_eq!(v3.descriptor(&[10; 16]).unwrap().seal_offer().len(), 2);
        let tampered = reserved(&raw, &fleet.server, |body| {
            body.nodes[0].extra_seal_keys[0].public_key_hex = "22".repeat(40);
        });
        assert!(matches!(
            verify_multihop_directory_v3(&tampered, &fleet.trust()),
            Err(DirectoryV3Error::Chain(ChainV3Error::NodeList(_)))
        ));
    }

    #[test]
    fn the_agility_drill_suite_carries_the_whole_chain() {
        let drill = |class, seed| suite_key(class, SigAlg::AgilityDrill, seed);
        let fleet = fleet_of(
            drill("root", 1),
            drill("operational", 2),
            drill("server", 3),
        );
        let row = hybrid_row(&[SigAlg::AgilityDrill]);
        let trust = DirectoryTrustV3 {
            server: trust_in(&[&fleet.server], row.clone()),
            root: trust_in(&[&fleet.root], row),
        };
        let v3 = verify_multihop_directory_v3(&fleet.served(), &trust).unwrap();
        assert_eq!(v3.directory.nodes.len(), 3);
    }

    #[test]
    fn a_build_ships_v3_trust_where_its_anchors_hold_composite_keys() {
        assert!(matches!(
            DirectoryTrustV3::shipped(Environment::Prod),
            Err(DirectoryTrustError::Unprovisioned(_))
        ));
        for env in [Environment::Beta, Environment::Staging] {
            let trust =
                DirectoryTrustV3::shipped(env).unwrap_or_else(|e| panic!("{}: {e}", env.name()));
            for anchor in [&trust.server.anchor, &trust.root.anchor] {
                assert!(
                    anchor
                        .keys()
                        .iter()
                        .filter(|key| key.purpose == KeyPurpose::Objects)
                        .all(|key| key.key.alg() == SigAlg::ANCHOR),
                    "{}: every object key is composite",
                    env.name()
                );
            }
        }
    }
}
