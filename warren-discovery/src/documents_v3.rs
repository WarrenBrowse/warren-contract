//! The server-signed documents in their [`SignedEnvelope`] form: the relay
//! list, the notices, the announcements, the forum digest and the token
//! issuer directories. Each body is the document the frozen format signs,
//! without the key and signature fields the envelope now carries; each
//! verifier hands back the same verified type as the frozen one, so a
//! caller moves to a route whose signature is a set without changing what
//! it does with the result.
//!
//! These documents are served on routes of their own beside the frozen
//! ones, which stay byte for byte, and the API mints both.

use serde::{Deserialize, Serialize};
use warren_contract::dto::{Announcement, Notice};
use warrenguard_suite::signature::SigningKey;

use crate::envelope::{
    EnvelopeError, EnvelopeTrust, SignedEnvelope, schema, sign_document, verify_document,
};
use crate::json_io::JsonError;
use crate::signed::{JsonNode, json_node_to_warren};
use crate::{
    ISSUER_DIRECTORY_TTL_SECS, VerifiedAnnouncements, VerifiedForumDigest, VerifiedIssuerDirectory,
    VerifiedNotices, VerifiedRelayList, WarrenRelayList,
};

/// Route of the relay list in its envelope form.
pub const RELAY_LIST_PATH_V3: &str = "/v3/exits";
/// Route of the notices in their envelope form.
pub const NOTICES_PATH_V3: &str = "/v3/notices";
/// Route of the announcements in their envelope form.
pub const ANNOUNCEMENTS_PATH_V3: &str = "/v3/announcements";
/// Route of the forum digest in its envelope form.
pub const FORUM_DIGEST_PATH_V3: &str = "/v3/forum/digest";
/// Route of the session token issuer directory in its envelope form.
pub const SESSION_TOKEN_DIRECTORY_PATH_V3: &str = "/v3/tokens/keys";
/// Route of the browser proxy issuer directory in its envelope form.
pub const BROWSER_PROXY_DIRECTORY_PATH_V3: &str = "/v3/browser-proxy/keys";
/// Route of the port entitlement issuer directory in its envelope form.
pub const PORT_ENTITLEMENT_DIRECTORY_PATH_V3: &str = "/v3/port-entitlements/keys";

/// The relay list a [`schema::RELAY_LIST_V3`] envelope carries: the nodes of
/// the `/v2/exits` list (v11 vocabulary) and its freshness.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayListV3 {
    /// The nodes.
    pub nodes: Vec<JsonNode>,
    /// Monotonic content version (anti-rollback).
    pub generation: u64,
    /// Unix seconds the list was signed.
    pub signed_at: u64,
    /// Unix seconds after which the list is stale (anti-freeze).
    pub expires_at: u64,
    /// Node ids (as `nodes[].id`) of the exits the operator evicted. A
    /// client withdraws each one in every shape of the list
    /// ([`crate::ListJudge::with_evicted`]); absent when empty, so a list
    /// that evicts nobody keeps the body an older API signs, and a reader
    /// older than the field ignores it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evicted: Vec<String>,
    /// Hex of the seal rotation statements the exits signed with their node
    /// keys (warrenguard `seal_rotation`), one per exit that serves one. Each
    /// names its node, and a client verifies it against the identity key the
    /// signed multi-hop directory names for that node: this envelope only
    /// carries it. Absent when empty, as `evicted` is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seal_rotations: Vec<String>,
}

/// Why a relay list envelope is refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RelayListV3Error {
    /// The envelope is refused.
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// A node of the verified list is malformed.
    #[error(transparent)]
    Node(#[from] JsonError),
}

/// Sign a relay list with the server's current keys.
///
/// # Errors
///
/// As [`sign_document`].
pub fn sign_relay_list_v3(
    list: &RelayListV3,
    signers: &[&SigningKey],
) -> Result<SignedEnvelope, EnvelopeError> {
    sign_document(schema::RELAY_LIST_V3, list, signers)
}

/// Verify a relay list envelope under the server anchor.
///
/// `server_pubkey_hex` of the result names the signer by the key id of
/// the set's first entry: the list has no single key any more.
///
/// # Errors
///
/// [`RelayListV3Error::Envelope`] for a refused envelope,
/// [`RelayListV3Error::Node`] for a malformed node.
pub fn verify_relay_list_v3(
    raw: &str,
    trust: &EnvelopeTrust,
) -> Result<VerifiedRelayList, RelayListV3Error> {
    let envelope = SignedEnvelope::parse(raw)?;
    let body = envelope.verify(schema::RELAY_LIST_V3, trust)?;
    let list: RelayListV3 = serde_json::from_str(body).map_err(EnvelopeError::Body)?;
    let relays = list
        .nodes
        .into_iter()
        .map(json_node_to_warren)
        .collect::<Result<Vec<_>, _>>()?;
    let evicted = list
        .evicted
        .iter()
        .map(|id| crate::json_io::decode_endpoint_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    let seal_rotations = list
        .seal_rotations
        .iter()
        .filter_map(|statement| hex::decode(statement).ok())
        .collect();
    Ok(VerifiedRelayList {
        relays: WarrenRelayList::new(relays),
        evicted,
        seal_rotations,
        generation: list.generation,
        signed_at: list.signed_at,
        expires_at: list.expires_at,
        server_pubkey_hex: envelope
            .signatures
            .first()
            .map(|entry| entry.key_id_hex.clone())
            .unwrap_or_default(),
    })
}

/// The notices a [`schema::NOTICES_V3`] envelope carries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoticesV3 {
    /// Notices the operator has published and not deleted.
    pub notices: Vec<Notice>,
    /// Monotonic content version, moved by every publish and every delete.
    pub generation: u64,
    /// Unix seconds the envelope was signed.
    pub signed_at: u64,
    /// Unix seconds after which the envelope is stale.
    pub expires_at: u64,
}

/// Sign the notices with the server's current keys.
///
/// # Errors
///
/// As [`sign_document`].
pub fn sign_notices_v3(
    notices: &NoticesV3,
    signers: &[&SigningKey],
) -> Result<SignedEnvelope, EnvelopeError> {
    sign_document(schema::NOTICES_V3, notices, signers)
}

/// Verify a notices envelope under the server anchor.
///
/// # Errors
///
/// As [`verify_document`].
pub fn verify_notices_v3(
    raw: &str,
    trust: &EnvelopeTrust,
) -> Result<VerifiedNotices, EnvelopeError> {
    let body: NoticesV3 = verify_document(raw, schema::NOTICES_V3, trust)?;
    Ok(VerifiedNotices {
        notices: body.notices,
        generation: body.generation,
        signed_at: body.signed_at,
        expires_at: body.expires_at,
    })
}

/// The announcements an [`schema::ANNOUNCEMENTS_V3`] envelope carries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnnouncementsV3 {
    /// Announcements the operator has published and not deleted.
    pub announcements: Vec<Announcement>,
    /// Monotonic content version.
    pub generation: u64,
    /// Unix seconds the envelope was signed.
    pub signed_at: u64,
    /// Unix seconds after which the envelope is stale.
    pub expires_at: u64,
}

/// Sign the announcements with the server's current keys.
///
/// # Errors
///
/// As [`sign_document`].
pub fn sign_announcements_v3(
    announcements: &AnnouncementsV3,
    signers: &[&SigningKey],
) -> Result<SignedEnvelope, EnvelopeError> {
    sign_document(schema::ANNOUNCEMENTS_V3, announcements, signers)
}

/// Verify an announcements envelope under the server anchor.
///
/// # Errors
///
/// As [`verify_document`].
pub fn verify_announcements_v3(
    raw: &str,
    trust: &EnvelopeTrust,
) -> Result<VerifiedAnnouncements, EnvelopeError> {
    let body: AnnouncementsV3 = verify_document(raw, schema::ANNOUNCEMENTS_V3, trust)?;
    Ok(VerifiedAnnouncements {
        announcements: body.announcements,
        generation: body.generation,
        signed_at: body.signed_at,
        expires_at: body.expires_at,
    })
}

/// The forum digest a [`schema::FORUM_DIGEST_V3`] envelope carries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForumDigestV3 {
    /// One lowercase hex character per slot, as the frozen digest.
    pub counts_hex: String,
    /// Monotonic content version.
    pub generation: u64,
    /// Unix seconds the digest was signed.
    pub signed_at: u64,
    /// Unix seconds after which the digest is stale.
    pub expires_at: u64,
}

/// Why a forum digest envelope is refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ForumDigestV3Error {
    /// The envelope is refused.
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// The verified counts hold a character outside `[0-9a-f]`: a server
    /// bug, read after the signature so it is never taken for tampering.
    #[error("forum digest counts are malformed")]
    InvalidCounts,
}

/// Sign the forum digest with the server's current keys.
///
/// # Errors
///
/// As [`sign_document`].
pub fn sign_forum_digest_v3(
    digest: &ForumDigestV3,
    signers: &[&SigningKey],
) -> Result<SignedEnvelope, EnvelopeError> {
    sign_document(schema::FORUM_DIGEST_V3, digest, signers)
}

/// Verify a forum digest envelope under the server anchor.
///
/// # Errors
///
/// [`ForumDigestV3Error::Envelope`], [`ForumDigestV3Error::InvalidCounts`].
pub fn verify_forum_digest_v3(
    raw: &str,
    trust: &EnvelopeTrust,
) -> Result<VerifiedForumDigest, ForumDigestV3Error> {
    let body: ForumDigestV3 = verify_document(raw, schema::FORUM_DIGEST_V3, trust)?;
    VerifiedForumDigest::from_counts(
        body.counts_hex,
        body.generation,
        body.signed_at,
        body.expires_at,
    )
    .ok_or(ForumDigestV3Error::InvalidCounts)
}

/// The issuer directory an [`schema::ISSUER_DIRECTORY_V3`] envelope
/// carries: the plain route of its class, the directory text that route
/// serves, and its freshness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerDirectoryV3 {
    /// Plain route of the directory class (for example
    /// [`crate::SESSION_TOKEN_DIRECTORY_PATH`]).
    pub path: String,
    /// The directory body, the exact JSON text the plain route serves.
    pub directory: String,
    /// Unix seconds the envelope was signed.
    pub signed_at: u64,
    /// Unix seconds after which the envelope is stale.
    pub expires_at: u64,
}

/// Why an issuer directory envelope is refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IssuerDirectoryV3Error {
    /// The envelope is refused.
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// The envelope describes another directory class than the one asked
    /// for: a signed directory of one class replayed on another route.
    #[error("issuer directory names another route")]
    PathMismatch,
}

/// Sign the issuer directory of `path` with the server's current keys, for
/// [`ISSUER_DIRECTORY_TTL_SECS`] from `signed_at`.
///
/// # Errors
///
/// As [`sign_document`].
pub fn sign_issuer_directory_v3(
    path: &str,
    directory: String,
    signed_at: u64,
    signers: &[&SigningKey],
) -> Result<SignedEnvelope, EnvelopeError> {
    sign_document(
        schema::ISSUER_DIRECTORY_V3,
        &IssuerDirectoryV3 {
            path: path.to_owned(),
            directory,
            signed_at,
            expires_at: signed_at.saturating_add(ISSUER_DIRECTORY_TTL_SECS),
        },
        signers,
    )
}

/// Verify an issuer directory envelope of the class at `expected_path`
/// under the server anchor.
///
/// # Errors
///
/// [`IssuerDirectoryV3Error::Envelope`], [`IssuerDirectoryV3Error::PathMismatch`].
pub fn verify_issuer_directory_v3(
    raw: &str,
    expected_path: &str,
    trust: &EnvelopeTrust,
) -> Result<VerifiedIssuerDirectory, IssuerDirectoryV3Error> {
    let body: IssuerDirectoryV3 = verify_document(raw, schema::ISSUER_DIRECTORY_V3, trust)?;
    if body.path != expected_path {
        return Err(IssuerDirectoryV3Error::PathMismatch);
    }
    Ok(VerifiedIssuerDirectory {
        directory: body.directory,
        signed_at: body.signed_at,
        expires_at: body.expires_at,
    })
}

#[cfg(test)]
mod tests {
    use warrenguard_suite::signature::UncoveredReason;
    use warrenguard_suite::{Family, SigAlg};

    use super::*;
    use crate::SESSION_TOKEN_DIRECTORY_PATH;
    use crate::test_support::{
        composite, hybrid_row, legacy, retiring_row, suite_key, trust, trust_in,
    };

    const NOW: u64 = 1_800_000_000;

    /// A document kind: how it is signed and how its verifier answers,
    /// reduced to the envelope's verdict.
    struct Kind {
        name: &'static str,
        sign: fn(&[&SigningKey]) -> SignedEnvelope,
        verify: fn(&str, &EnvelopeTrust) -> Result<(), EnvelopeError>,
    }

    fn envelope_of<E>(
        result: Result<(), E>,
        into: fn(E) -> Option<EnvelopeError>,
    ) -> Result<(), EnvelopeError> {
        result.map_err(|e| into(e).expect("the refusal is the envelope's"))
    }

    fn kinds() -> [Kind; 5] {
        [
            Kind {
                name: "relay list",
                sign: |signers| {
                    sign_relay_list_v3(
                        &RelayListV3 {
                            nodes: Vec::new(),
                            generation: 3,
                            signed_at: NOW,
                            expires_at: NOW + 60,
                            evicted: Vec::new(),
                            seal_rotations: Vec::new(),
                        },
                        signers,
                    )
                    .unwrap()
                },
                verify: |raw, trust| {
                    envelope_of(verify_relay_list_v3(raw, trust).map(drop), |e| match e {
                        RelayListV3Error::Envelope(e) => Some(e),
                        RelayListV3Error::Node(_) => None,
                    })
                },
            },
            Kind {
                name: "notices",
                sign: |signers| {
                    sign_notices_v3(
                        &NoticesV3 {
                            notices: Vec::new(),
                            generation: 3,
                            signed_at: NOW,
                            expires_at: NOW + 60,
                        },
                        signers,
                    )
                    .unwrap()
                },
                verify: |raw, trust| verify_notices_v3(raw, trust).map(drop),
            },
            Kind {
                name: "announcements",
                sign: |signers| {
                    sign_announcements_v3(
                        &AnnouncementsV3 {
                            announcements: Vec::new(),
                            generation: 3,
                            signed_at: NOW,
                            expires_at: NOW + 60,
                        },
                        signers,
                    )
                    .unwrap()
                },
                verify: |raw, trust| verify_announcements_v3(raw, trust).map(drop),
            },
            Kind {
                name: "forum digest",
                sign: |signers| {
                    sign_forum_digest_v3(
                        &ForumDigestV3 {
                            counts_hex: "0f3".to_owned(),
                            generation: 3,
                            signed_at: NOW,
                            expires_at: NOW + 60,
                        },
                        signers,
                    )
                    .unwrap()
                },
                verify: |raw, trust| {
                    envelope_of(verify_forum_digest_v3(raw, trust).map(drop), |e| match e {
                        ForumDigestV3Error::Envelope(e) => Some(e),
                        ForumDigestV3Error::InvalidCounts => None,
                    })
                },
            },
            Kind {
                name: "issuer directory",
                sign: |signers| {
                    sign_issuer_directory_v3(
                        SESSION_TOKEN_DIRECTORY_PATH,
                        "{\"issuer_name\":\"warren\"}".to_owned(),
                        NOW,
                        signers,
                    )
                    .unwrap()
                },
                verify: |raw, trust| {
                    envelope_of(
                        verify_issuer_directory_v3(raw, SESSION_TOKEN_DIRECTORY_PATH, trust)
                            .map(drop),
                        |e| match e {
                            IssuerDirectoryV3Error::Envelope(e) => Some(e),
                            IssuerDirectoryV3Error::PathMismatch => None,
                        },
                    )
                },
            },
        ]
    }

    fn wire(envelope: &SignedEnvelope) -> String {
        serde_json::to_string(envelope).unwrap()
    }

    #[test]
    fn every_document_verifies_under_the_composite_anchor() {
        let server = composite("server", 1);
        for kind in kinds() {
            let raw = wire(&(kind.sign)(&[&server]));
            assert!(
                (kind.verify)(&raw, &trust(&[&server])).is_ok(),
                "{}",
                kind.name
            );
        }
    }

    #[test]
    fn rejects_every_document_missing_the_anchor_algorithm() {
        let server = composite("server", 1);
        let classical = legacy(1);
        for kind in kinds() {
            let raw = wire(&(kind.sign)(&[&classical]));
            let verdict = (kind.verify)(&raw, &trust(&[&server, &classical]));
            assert!(
                matches!(verdict, Err(EnvelopeError::Refused(_))),
                "{}",
                kind.name
            );
        }
    }

    #[test]
    fn rejects_every_document_signed_by_a_key_outside_the_anchor() {
        let server = composite("server", 1);
        let stranger = composite("server", 2);
        for kind in kinds() {
            let raw = wire(&(kind.sign)(&[&stranger]));
            let verdict = (kind.verify)(&raw, &trust(&[&server]));
            assert!(
                matches!(verdict, Err(EnvelopeError::Refused(_))),
                "{}",
                kind.name
            );
        }
    }

    #[test]
    fn rejects_every_document_under_a_policy_that_retired_its_family() {
        let server = composite("server", 1);
        for kind in kinds() {
            let raw = wire(&(kind.sign)(&[&server]));
            let verdict = (kind.verify)(
                &raw,
                &trust_in(&[&server], retiring_row(&[Family::ModuleLattices])),
            );
            let Err(EnvelopeError::Refused(refusal)) = verdict else {
                panic!("{}: a retired family must refuse", kind.name);
            };
            assert!(
                matches!(refusal.reason, UncoveredReason::FamilyRetired(_)),
                "{}",
                kind.name
            );
        }
    }

    #[test]
    fn rejects_every_document_with_an_entry_missing_its_algorithm() {
        let server = composite("server", 1);
        for kind in kinds() {
            let mut envelope = (kind.sign)(&[&server]);
            envelope.signatures[0].alg = None;
            let verdict = (kind.verify)(&wire(&envelope), &trust(&[&server]));
            assert!(
                matches!(verdict, Err(EnvelopeError::MalformedSignatures)),
                "{}",
                kind.name
            );
        }
    }

    #[test]
    fn a_document_of_one_schema_never_verifies_as_another() {
        let server = composite("server", 1);
        let kinds = kinds();
        for signed in &kinds {
            let raw = wire(&(signed.sign)(&[&server]));
            for read in kinds.iter().filter(|k| k.name != signed.name) {
                assert!(
                    matches!(
                        (read.verify)(&raw, &trust(&[&server])),
                        Err(EnvelopeError::SchemaMismatch)
                    ),
                    "{} read as {}",
                    signed.name,
                    read.name
                );
            }
        }
    }

    #[test]
    fn a_changed_body_breaks_every_document() {
        let server = composite("server", 1);
        for kind in kinds() {
            let mut envelope = (kind.sign)(&[&server]);
            envelope.body.push(' ');
            let verdict = (kind.verify)(&wire(&envelope), &trust(&[&server]));
            assert!(
                matches!(verdict, Err(EnvelopeError::Refused(_))),
                "{}",
                kind.name
            );
        }
    }

    #[test]
    fn an_unknown_body_field_does_not_break_the_signature() {
        let server = composite("server", 1);
        let envelope = SignedEnvelope::sign_hedged(
            schema::NOTICES_V3,
            "{\"notices\":[],\"generation\":1,\"signed_at\":1,\"expires_at\":2,\"later\":true}"
                .to_owned(),
            &[(&server, [0; 32])],
        )
        .unwrap();
        assert_eq!(
            verify_notices_v3(&wire(&envelope), &trust(&[&server]))
                .unwrap()
                .generation,
            1
        );
    }

    #[test]
    fn the_agility_drill_suite_signs_every_document() {
        let server = suite_key("server", SigAlg::AgilityDrill, 1);
        let row = hybrid_row(&[SigAlg::AgilityDrill]);
        for kind in kinds() {
            let raw = wire(&(kind.sign)(&[&server]));
            assert!(
                (kind.verify)(&raw, &trust_in(&[&server], row.clone())).is_ok(),
                "{}",
                kind.name
            );
        }
    }

    #[test]
    fn an_issuer_directory_replayed_on_another_route_is_refused() {
        let server = composite("server", 1);
        let raw = wire(
            &sign_issuer_directory_v3(
                SESSION_TOKEN_DIRECTORY_PATH,
                "{}".to_owned(),
                NOW,
                &[&server],
            )
            .unwrap(),
        );
        assert!(matches!(
            verify_issuer_directory_v3(
                &raw,
                crate::BROWSER_PROXY_DIRECTORY_PATH,
                &trust(&[&server])
            ),
            Err(IssuerDirectoryV3Error::PathMismatch)
        ));
    }

    fn relay_list_naming(evicted: Vec<String>) -> RelayListV3 {
        RelayListV3 {
            nodes: Vec::new(),
            generation: 3,
            signed_at: NOW,
            expires_at: NOW + 60,
            evicted,
            seal_rotations: Vec::new(),
        }
    }

    #[test]
    fn the_seal_rotation_statements_reach_the_verified_list_and_a_non_hex_one_is_dropped() {
        let server = composite("server", 1);
        let list = RelayListV3 {
            seal_rotations: vec!["0a0b".to_owned(), "not hex".to_owned(), "ff".to_owned()],
            ..relay_list_naming(Vec::new())
        };
        let raw = wire(&sign_relay_list_v3(&list, &[&server]).unwrap());

        let verified = verify_relay_list_v3(&raw, &trust(&[&server])).unwrap();

        assert_eq!(verified.seal_rotations, vec![vec![0x0a, 0x0b], vec![0xff]]);
    }

    #[test]
    fn a_list_without_seal_rotations_keeps_the_body_an_older_api_signs() {
        let body = serde_json::to_string(&relay_list_naming(Vec::new())).unwrap();

        assert!(!body.contains("seal_rotations"), "{body}");
    }

    #[test]
    fn the_evicted_exits_reach_the_verified_list() {
        let server = composite("server", 1);
        let id = warren_contract::ss58::encode(&[7; 32]);
        let raw = wire(&sign_relay_list_v3(&relay_list_naming(vec![id]), &[&server]).unwrap());

        let verified = verify_relay_list_v3(&raw, &trust(&[&server])).unwrap();

        assert_eq!(
            verified.evicted,
            vec![warrenguard_wire::WarrenPubkey::from_bytes([7; 32])]
        );
    }

    #[test]
    fn a_list_that_evicts_nobody_keeps_the_body_an_older_api_signs() {
        let body = serde_json::to_string(&relay_list_naming(Vec::new())).unwrap();

        assert!(!body.contains("evicted"), "{body}");
    }

    #[test]
    fn a_reader_older_than_the_eviction_field_still_reads_a_list_carrying_it() {
        #[derive(Deserialize)]
        struct Older {
            nodes: Vec<JsonNode>,
            generation: u64,
        }
        let id = warren_contract::ss58::encode(&[7; 32]);
        let body = serde_json::to_string(&relay_list_naming(vec![id])).unwrap();

        let older: Older = serde_json::from_str(&body).unwrap();

        assert!(older.nodes.is_empty());
        assert_eq!(older.generation, 3);
    }

    #[test]
    fn rejects_a_list_whose_evicted_id_is_malformed() {
        let server = composite("server", 1);
        let raw = wire(
            &sign_relay_list_v3(&relay_list_naming(vec!["not-a-key".to_owned()]), &[&server])
                .unwrap(),
        );

        let verdict = verify_relay_list_v3(&raw, &trust(&[&server]));

        assert!(matches!(
            verdict,
            Err(RelayListV3Error::Node(JsonError::InvalidEndpointId(_)))
        ));
    }
}
