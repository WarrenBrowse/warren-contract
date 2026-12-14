//! Warren discovery: client-side verification of the three signed formats
//! the fleet is built from - the server-signed relay list
//! ([`verify_signed_relay_list`]), the offline-admin-signed exit roster
//! ([`verify_roster`]), and the multi-hop directory
//! ([`verify_multihop_directory`]) - plus the weighted exit-selection
//! engine ([`WarrenRelaySelector`]) that picks among the resulting
//! [`WarrenRelay`]s, and the server / offline-admin signing entry points
//! that produce all three formats. Single implementation shared by the
//! client SDK and the backend.
//!
//! Selection (once a list is verified) is a functional equivalent of
//! `mullvad-relay-selector` on the Warren side, without the WireGuard
//! heritage (no obfuscation retry order, no Shadowsocks/UDP2TCP/QUIC-MASQUE/
//! LWO/DAITA): geo filter, IP availability, weighted selection by `weight`.
//!
//! The caller (typically `mullvad-daemon`) consumes a `WarrenRelay` to build
//! the Warren tunnel parameters on the `talpid-warren` side, then the tunnel
//! state machine calls the Warren backend when selected.

mod announcements;
mod candidacy;
mod documents_v3;
pub mod envelope;
mod forum_digest;
mod issuer_directory;
mod json_io;
mod multihop_directory;
mod multihop_directory_v3;
mod notices;
mod path_aware;
mod pick;
mod query;
mod relay;
mod roster;
mod rtt;
mod seal_rotation;
mod selector;
mod signed;
#[cfg(test)]
mod test_support;
mod version_range;

/// Directory-minting fixtures for other crates' tests (behind `test-helpers`).
#[cfg(feature = "test-helpers")]
pub use multihop_directory::test_helpers;

pub use announcements::{
    ANNOUNCEMENTS_VERSION, AnnouncementsError, SignedAnnouncements, VerifiedAnnouncements,
    sign_announcements, verify_signed_announcements, verify_signed_announcements_any,
};
pub use candidacy::{
    Candidacy, ListJudge, ListRead, ListVersion, NodeMarks, STALE_MARK_MAX_AGE_SECS,
};
pub use documents_v3::{
    ANNOUNCEMENTS_PATH_V3, AnnouncementsV3, BROWSER_PROXY_DIRECTORY_PATH_V3, FORUM_DIGEST_PATH_V3,
    ForumDigestV3, ForumDigestV3Error, IssuerDirectoryV3, IssuerDirectoryV3Error, NOTICES_PATH_V3,
    NoticesV3, PORT_ENTITLEMENT_DIRECTORY_PATH_V3, RELAY_LIST_PATH_V3, RelayListV3,
    RelayListV3Error, SESSION_TOKEN_DIRECTORY_PATH_V3, sign_announcements_v3, sign_forum_digest_v3,
    sign_issuer_directory_v3, sign_notices_v3, sign_relay_list_v3, verify_announcements_v3,
    verify_forum_digest_v3, verify_issuer_directory_v3, verify_notices_v3, verify_relay_list_v3,
};
pub use envelope::{
    EnvelopeError, EnvelopeTrust, SignedEnvelope, schema, sign_document, sign_envelope,
    verify_document,
};
pub use forum_digest::{
    FORUM_DIGEST_VERSION, ForumDigestError, SignedForumDigest, UNREAD_SATURATED,
    VerifiedForumDigest, pack_unread_counts, sign_forum_digest, verify_forum_digest,
    verify_forum_digest_any,
};
pub use issuer_directory::{
    BROWSER_PROXY_DIRECTORY_PATH, BROWSER_PROXY_DIRECTORY_SIGNED_PATH,
    ISSUER_DIRECTORY_MAX_CLOCK_AHEAD_SECS, ISSUER_DIRECTORY_TTL_SECS, ISSUER_DIRECTORY_VERSION,
    IssuerDirectoryError, PORT_ENTITLEMENT_DIRECTORY_PATH, PORT_ENTITLEMENT_DIRECTORY_SIGNED_PATH,
    SESSION_TOKEN_DIRECTORY_PATH, SESSION_TOKEN_DIRECTORY_SIGNED_PATH, SignedIssuerDirectory,
    VerifiedIssuerDirectory, sign_issuer_directory, verify_signed_issuer_directory,
};
pub use json_io::JsonError;
pub use multihop_directory::{
    CircuitPolicy, DirectoryError, MULTIHOP_DIRECTORY_PATH_V1, MULTIHOP_DIRECTORY_PATH_V2,
    MULTIHOP_DIRECTORY_VERSION, MultiHopDirectoryDraft, NodeEntry, SignedMultiHopDirectory,
    VerifiedEntry, VerifiedExit, VerifiedMultiHopDirectory, ensure_lossless_roundtrip,
    redact_exit_endpoints, sign_directory_draft, sign_multihop_directory, valid_circuits,
    verify_multihop_directory, verify_multihop_directory_any,
};
pub use multihop_directory_v3::{
    ClientFloorV3, DirectoryBodyError, DirectoryChainV3, DirectoryTrustError, DirectoryTrustV3,
    DirectoryV3Error, JsonTypedKey, MULTIHOP_DIRECTORY_PATH_V3, MULTIHOP_RELAY_DIRECTORY_PATH_V3,
    MultiHopDirectoryV3, NodeEntryV3, NodeExtrasV3, VerifiedMultiHopDirectoryV3, directory_v3_body,
    mint_chain_v3, sign_directory_v3, verify_multihop_directory_body, verify_multihop_directory_v3,
};
pub use notices::{
    NOTICES_VERSION, NoticesError, SignedNotices, VerifiedNotices, sign_notices,
    verify_signed_notices, verify_signed_notices_any,
};
pub use path_aware::{
    EntryPathQuality, LegQuality, PATH_QUALITY_DEGRADED_RTT_MS, PATH_QUALITY_VERSION,
    PathAwareParams, PathQualityAdvisory, entry_rtt_from, node_rtt_from, pick_circuit_by_weight,
    select_circuit_path_aware, select_entry_path_aware,
};
pub use pick::{
    Continent, EntryCandidate, ExitCandidate, continent_of_country, pick_entry, pick_exit,
    prefer_client_continent,
};
pub use query::{IpAvailability, LocationConstraint, WarrenRelayQuery};
pub use relay::{
    Addr, Egress, Endpoint, Exit, Family, GeoIp, Ingress, Listener, Location, WarrenRelay,
    WarrenRelayList,
};
pub use roster::{
    AuthorizeResult, ROSTER_VERSION, RosterEntry, RosterError, SignedRoster, VerifiedRoster,
    sign_roster, verify_roster, verify_roster_any,
};
pub use rtt::{DEFAULT_RTT_TTL_SECS, EndpointId, RttCache};
pub use seal_rotation::apply_seal_rotations;
pub use selector::{SelectorError, WarrenRelaySelector};
pub use signed::{
    JsonEgress, JsonEndpoint, JsonListener, JsonLocation, JsonNode, SIGNED_VERSION,
    SIGNED_VERSION_V2, SignedError, SignedRelayList, VerifiedRelayList, sign_relay_list,
    sign_relay_list_v2, unknown_signed_fields, unknown_signed_fields_for, verify_signed_relay_list,
    verify_signed_relay_list_any,
};
// The notice DTO itself lives in the contract crate (one definition for the
// backend and every SDK); re-exported because [`VerifiedNotices`] hands it
// out, so a consumer has to be able to name it without a second dependency.
pub use warren_contract::dto::{Announcement, AnnouncementCta, Notice, NoticeLevel};

/// Re-exports of the Warren types exposed by this crate's public API,
/// so callers (e.g. `mullvad-daemon`) can consume the selector without
/// adding `warren-protocol` as a direct dep.
pub mod warren_types {
    pub use ed25519_dalek::SigningKey;
    pub use warrenguard_wire::{ExitId, WarrenExitAddr, WarrenPubkey};
}

/// Re-exports of the signature-set and `/v3` chain types the envelope and
/// directory entry points take or return, so a signer or a verifier needs
/// no direct dependency on the engine crates.
pub mod suite_types {
    pub use warrenguard_multihop::directory_chain_v3::{
        ChainV3Error, NodeDescriptorV3, OperationalKeySet, TypedKey,
    };
    pub use warrenguard_suite::signature::{
        AnchorKey, HolderSeed, JsonSetEntry, KeyClass, KeyPurpose, PublicKey, SetRefusal,
        SignatureSet, SigningKey, TrustAnchor, UncoveredReason,
    };
    pub use warrenguard_suite::{KemSuite, PolicyRow, SigAlg, SigPolicy};
}
