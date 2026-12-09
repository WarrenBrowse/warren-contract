//! What a client needs to read the `/v3` signed documents, beside the HTTP
//! request it owns: when a `/v3` answer lets it fall back to the legacy
//! route ([`read_v3`]), and the anchor it verifies under once it has
//! followed that anchor's succession chain ([`FollowedAnchor`]).
//!
//! The Rust SDK, the exit and the app read the same documents, so both
//! rules live here once and each consumer adds only its HTTP glue. They sit
//! in the contract and not in the SDK because the exit, which reads its
//! revocation list through the same rule, never depends on the SDK.
//!
//! # The fallback rule
//!
//! A `/v3` route that answers `404` belongs to an API that does not serve
//! it (an API whose server anchor is not installed answers `404` on every
//! `/v3` route): the client reads the legacy `/v1` or `/v2` route instead.
//! Every other answer is final. Another status, a body that is not an
//! envelope, another schema, a signature set the anchor refuses: each is a
//! refusal, because falling back on it would hand whoever can spoil a `/v3`
//! answer a downgrade to the route the client is leaving.
//!
//! # Following the anchor
//!
//! A client starts from the anchor its build ships
//! ([`FollowedAnchor::shipped`]), replays the statements it persisted
//! ([`FollowedAnchor::restore`]), and verifies every `/v3` document under
//! [`FollowedAnchor::trust`]. At start, and whenever [`read_v3`] answers
//! [`V3Refusal::Document`], it fetches
//! [`ANCHOR_SUCCESSION_PATH_V3`](crate::product::ANCHOR_SUCCESSION_PATH_V3)
//! and hands the chain to [`FollowedAnchor::apply_chain`]. When the outcome
//! says [`Followed::advanced`], it persists [`FollowedAnchor::persisted`]
//! and verifies the refused document once more under the new trust; a
//! chain refused partway can still have advanced. A `404` on the succession
//! route means the anchor never rotated: the client keeps the anchor it
//! holds.
//!
//! Each statement the follower keeps was verified by the generation it
//! replaces, so the persisted form is public data: it holds no secret, and a
//! tampered copy only fails its replay.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;

use warrenguard_suite::signature::{
    SignedSuccession, SuccessionError, SuccessionStatement, TrustAnchor,
};
use warrenguard_suite::{PolicyRow, SigPolicy};

use crate::envelope::EnvelopeTrust;
use crate::product::{AnchorSuccessionChain, AnchorTable, AnchorTableError};

/// Whether a `/v3` route that answered `status` lets the client read the
/// legacy route instead: only a `404`, the answer of an API that does not
/// serve the route.
#[must_use]
pub const fn falls_back_to_legacy(status: u16) -> bool {
    status == 404
}

/// What a client does with the answer of a `/v3` document route.
#[derive(Debug)]
#[must_use]
pub enum V3Read<T, E> {
    /// A `200` whose document verified.
    Verified(T),
    /// A `404`: read the legacy route.
    FallBack,
    /// Anything else. The client keeps what it holds and never reads the
    /// legacy route on it.
    Refused(V3Refusal<E>),
}

/// Why a `/v3` answer is refused.
#[derive(Debug)]
#[non_exhaustive]
pub enum V3Refusal<E> {
    /// A status other than `200` and `404`.
    Status(u16),
    /// A `200` whose body the verifier refused: not an envelope, another
    /// schema, a signature set the anchor does not cover, a body that is not
    /// the document. The client follows the anchor's succession and, if it
    /// advanced, verifies once more.
    Document(E),
}

impl<E: fmt::Display> fmt::Display for V3Refusal<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(status) => write!(f, "/v3 route answered status {status}"),
            Self::Document(_) => f.write_str("/v3 document refused"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for V3Refusal<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Status(_) => None,
            Self::Document(refusal) => Some(refusal),
        }
    }
}

/// Classify the answer of a `/v3` document route: `verify` (one of the
/// `/v3` verifiers, under [`FollowedAnchor::trust`]) runs on the body of a
/// `200` only.
pub fn read_v3<T, E>(
    status: u16,
    body: &str,
    verify: impl FnOnce(&str) -> Result<T, E>,
) -> V3Read<T, E> {
    if falls_back_to_legacy(status) {
        return V3Read::FallBack;
    }
    if status != 200 {
        return V3Read::Refused(V3Refusal::Status(status));
    }
    match verify(body) {
        Ok(document) => V3Read::Verified(document),
        Err(refusal) => V3Read::Refused(V3Refusal::Document(refusal)),
    }
}

/// What [`FollowedAnchor::apply_chain`] or [`FollowedAnchor::restore`] did
/// with a chain. Both fields can be set: the generations verified before a
/// refused statement are kept.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct Followed {
    /// The anchor moved to a later generation: persist
    /// [`FollowedAnchor::persisted`], and verify the refused document once
    /// more under [`FollowedAnchor::trust`].
    pub advanced: bool,
    /// Why the chain, or its part past the generation reached, is refused.
    pub refusal: Option<FollowError>,
}

impl Followed {
    const fn refused(refusal: FollowError) -> Self {
        Self {
            advanced: false,
            refusal: Some(refusal),
        }
    }
}

/// Why a succession chain is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FollowError {
    /// The chain names another anchor. Nothing is applied.
    #[error("succession chain of another anchor")]
    SubjectMismatch,
    /// The chain no longer carries the statement of the generation held: a
    /// server that serves a shorter chain than one it served before. The
    /// succession route therefore serves the whole chain and never trims
    /// its oldest statements. Nothing is applied.
    #[error("succession chain rolled back below generation {held}")]
    Rollback {
        /// The generation the follower holds.
        held: u64,
    },
    /// The chain carries, for a generation already held, another statement
    /// than the one this client verified: two key sets for one generation.
    /// Nothing is applied.
    #[error("succession chain forked at generation {generation}")]
    Fork {
        /// The generation named twice.
        generation: u64,
    },
    /// A statement is refused, or is not a signed statement.
    #[error("succession refused")]
    Succession(#[source] SuccessionError),
}

/// One anchor as a client follows it: the anchor its build ships, the
/// newest generation it verified since, and the statements that took it
/// there. It never moves to a lower generation.
#[derive(Debug, Clone)]
pub struct FollowedAnchor {
    /// The subject as the succession route names it. Table subjects are
    /// ASCII; each statement's subject is checked against the anchor's raw
    /// bytes by the engine, never against this text.
    subject: String,
    shipped_generation: u64,
    anchor: TrustAnchor,
    succession_row: PolicyRow,
    object_row: PolicyRow,
    /// The statements of the generations `shipped_generation + 1` to the
    /// one held, in order, as received.
    statements: Vec<Vec<u8>>,
}

impl FollowedAnchor {
    /// The anchor a build ships for `table`, under its succession and
    /// document rows.
    ///
    /// # Errors
    ///
    /// [`AnchorTableError`] for a table that does not parse.
    pub fn shipped(table: &AnchorTable) -> Result<Self, AnchorTableError> {
        Ok(Self::new(
            table.trust_anchor()?,
            table.succession_row(),
            table.object_row(),
        ))
    }

    /// The anchor `shipped`, its statements verified under `succession_row`
    /// and its documents under `object_row`: a row narrowed at start by a
    /// runtime setting, or one retiring a family (plan rule R14).
    #[must_use]
    pub fn new(shipped: TrustAnchor, succession_row: PolicyRow, object_row: PolicyRow) -> Self {
        Self {
            subject: String::from_utf8_lossy(shipped.subject()).into_owned(),
            shipped_generation: shipped.generation(),
            anchor: shipped,
            succession_row,
            object_row,
            statements: Vec::new(),
        }
    }

    /// The generation held.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.anchor.generation()
    }

    /// The anchor held.
    #[must_use]
    pub const fn anchor(&self) -> &TrustAnchor {
        &self.anchor
    }

    /// What the `/v3` verifiers take for this anchor's documents: the
    /// anchor held and the document row.
    #[must_use]
    pub fn trust(&self) -> EnvelopeTrust {
        EnvelopeTrust {
            anchor: self.anchor.clone(),
            row: self.object_row.clone(),
        }
    }

    /// Follow `chain`, the body of the succession route: the statements
    /// the server publishes, oldest first. Statements at or below the
    /// generation held are the past of the chain and are skipped, so the
    /// whole published chain is read whatever the client holds.
    ///
    /// The refusal is [`FollowError::SubjectMismatch`] for the chain of
    /// another anchor, [`FollowError::Rollback`] or [`FollowError::Fork`]
    /// for a chain that contradicts the statements held (nothing applied),
    /// [`FollowError::Succession`] for the first statement refused (the
    /// generations verified before it are kept).
    pub fn apply_chain(&mut self, chain: &AnchorSuccessionChain) -> Followed {
        let statements = match self.statements_of(chain) {
            Ok(statements) => statements,
            Err(refusal) => return Followed::refused(refusal),
        };
        if let Err(refusal) = self.agrees_with_held(&statements) {
            return Followed::refused(refusal);
        }
        self.replay(&statements)
    }

    /// The past of `statements` must be the past this client verified: the
    /// engine skips a statement at or below the generation held without
    /// checking its signatures, so a chain is compared with the statements
    /// held, and with itself, before any is applied. Statements are compared
    /// by the statement they sign, so the same key set under other
    /// signatures agrees.
    fn agrees_with_held(&self, statements: &[Option<Vec<u8>>]) -> Result<(), FollowError> {
        let held = self.generation();
        let mut reaches_held = self.statements.is_empty();
        let mut named = BTreeMap::new();
        for (generation, body) in statements
            .iter()
            .flatten()
            .filter_map(|signed| self.statement_of(signed))
        {
            match named.entry(generation) {
                Entry::Vacant(slot) => {
                    slot.insert(body.clone());
                }
                Entry::Occupied(first) if *first.get() != body => {
                    return Err(FollowError::Fork { generation });
                }
                Entry::Occupied(_) => {}
            }
            if generation <= self.shipped_generation || generation > held {
                continue;
            }
            let kept = usize::try_from(generation - self.shipped_generation - 1)
                .ok()
                .and_then(|index| self.statements.get(index))
                .and_then(|kept| self.statement_of(kept));
            if kept.is_none_or(|(_, kept)| kept != body) {
                return Err(FollowError::Fork { generation });
            }
            reaches_held |= generation == held;
        }
        if reaches_held {
            Ok(())
        } else {
            Err(FollowError::Rollback { held })
        }
    }

    /// The form a client persists: the statements that took the anchor
    /// from its shipped generation to the one held. Public data only.
    #[must_use]
    pub fn persisted(&self) -> AnchorSuccessionChain {
        AnchorSuccessionChain {
            subject: self.subject.clone(),
            statements_hex: self.statements.iter().map(hex::encode).collect(),
        }
    }

    /// Replay a [`Self::persisted`] form, offline, at start. Statements at
    /// or below the generation held are skipped, so a build that ships a
    /// later generation than the persisted one keeps its own. The rollback
    /// and fork checks do not apply: the persisted form is this client's own
    /// record.
    ///
    /// The refusal is [`FollowError::SubjectMismatch`] for the state of
    /// another anchor, [`FollowError::Succession`] for the first statement
    /// refused (a damaged file: the generations verified before it are
    /// kept, and the next fetch of the chain brings the rest).
    pub fn restore(&mut self, persisted: &AnchorSuccessionChain) -> Followed {
        match self.statements_of(persisted) {
            Ok(statements) => self.replay(&statements),
            Err(refusal) => Followed::refused(refusal),
        }
    }

    /// The statements of `chain` in order, `None` for an entry that is not
    /// hex: it is refused at its place in the replay, after the statements
    /// before it.
    fn statements_of(
        &self,
        chain: &AnchorSuccessionChain,
    ) -> Result<Vec<Option<Vec<u8>>>, FollowError> {
        if chain.subject != self.subject {
            return Err(FollowError::SubjectMismatch);
        }
        Ok(chain
            .statements_hex
            .iter()
            .map(|statement| hex::decode(statement).ok())
            .collect())
    }

    /// The generation and the signed statement bytes of `signed`, unverified,
    /// when it decodes and names this anchor.
    fn statement_of(&self, signed: &[u8]) -> Option<(u64, Vec<u8>)> {
        let signed = SignedSuccession::decode(signed).ok()?;
        let statement = SuccessionStatement::decode(signed.statement_bytes()).ok()?;
        (statement.subject == self.anchor.subject())
            .then(|| (statement.generation, signed.statement_bytes().to_vec()))
    }

    /// Apply each statement in order under the succession row. The past of
    /// the chain is skipped, as [`AnchorTable::follow`] skips it; the first
    /// refusal stops the replay and, as in [`TrustAnchor::replay`], the
    /// generations reached before it are kept, each statement that moved
    /// the anchor kept for [`Self::persisted`]. The legacy row moves no
    /// anchor, an empty chain included, as [`TrustAnchor::replay`] holds.
    fn replay(&mut self, statements: &[Option<Vec<u8>>]) -> Followed {
        if self.succession_row.policy() == SigPolicy::Curve25519Legacy {
            return Followed::refused(FollowError::Succession(SuccessionError::LegacyPolicy));
        }
        let before = self.generation();
        let mut refusal = None;
        for signed in statements {
            let Some(signed) = signed else {
                refusal = Some(FollowError::Succession(SuccessionError::Malformed));
                break;
            };
            match self.anchor.apply(&self.succession_row, signed) {
                Ok(()) => self.statements.push(signed.clone()),
                Err(SuccessionError::StaleGeneration) => {}
                Err(refused) => {
                    refusal = Some(FollowError::Succession(refused));
                    break;
                }
            }
        }
        Followed {
            advanced: self.generation() > before,
            refusal,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::product::{Anchor, Environment};

    #[test]
    fn a_404_falls_back_to_the_legacy_route() {
        assert!(falls_back_to_legacy(404));
        let read: V3Read<(), ()> = read_v3(404, "", |_| panic!("a 404 has no document"));
        assert!(matches!(read, V3Read::FallBack));
    }

    #[test]
    fn any_other_status_is_a_refusal_and_never_a_fallback() {
        for status in [500, 503, 502, 403, 401, 400, 410, 301, 302, 304, 204, 201] {
            assert!(!falls_back_to_legacy(status), "{status}");
            let read: V3Read<(), ()> = read_v3(status, "{}", |_| panic!("only a 200 is verified"));
            assert!(
                matches!(read, V3Read::Refused(V3Refusal::Status(s)) if s == status),
                "{status}"
            );
        }
    }

    #[test]
    fn a_200_hands_its_body_to_the_verifier() {
        let read: V3Read<usize, ()> = read_v3(200, "body", |raw| Ok(raw.len()));
        assert!(matches!(read, V3Read::Verified(4)));
    }

    #[test]
    fn a_refusal_names_its_status_or_carries_the_document_error_as_its_source() {
        use std::error::Error as _;

        let status: V3Refusal<FollowError> = V3Refusal::Status(503);
        assert_eq!(status.to_string(), "/v3 route answered status 503");
        assert!(status.source().is_none());

        let document = V3Refusal::Document(FollowError::SubjectMismatch);
        assert_eq!(document.to_string(), "/v3 document refused");
        assert_eq!(
            document.source().map(ToString::to_string).as_deref(),
            Some("succession chain of another anchor")
        );

        // Each layer says its own part once, so an error chain printed
        // whole does not repeat the inner error.
        let succession = FollowError::Succession(SuccessionError::Malformed);
        assert_eq!(succession.to_string(), "succession refused");
        assert_eq!(
            succession.source().map(ToString::to_string).as_deref(),
            Some("malformed")
        );
    }

    #[test]
    fn the_shipped_follower_holds_the_table_anchor_under_its_rows() {
        let table = Environment::Beta
            .anchor_table(Anchor::ServerKey)
            .expect("beta ships a server anchor");
        let followed = FollowedAnchor::shipped(&table).expect("the table parses");
        assert_eq!(followed.generation(), table.generation());
        assert_eq!(
            followed.anchor(),
            &table.trust_anchor().expect("the table parses")
        );
        let trust = followed.trust();
        assert_eq!(trust.row, table.object_row());
        assert_eq!(
            followed.persisted(),
            AnchorSuccessionChain {
                subject: table.subject(),
                statements_hex: Vec::new(),
            }
        );
    }
}
