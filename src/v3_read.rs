//! What a client needs to read the `/v3` signed documents, beside the HTTP
//! request it owns: when a `/v3` answer lets it fall back to the legacy
//! route ([`read_v3_sticky`], with the routes it already verified in
//! [`V3Seen`]), and the anchor it verifies under once it has followed that
//! anchor's succession chain ([`FollowedAnchor`]).
//!
//! The Rust SDK, the exit and the app read the same documents, so these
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
//! # The fallback is sticky
//!
//! The `404` fallback holds only until the client has verified a document
//! from that route. From then on [`read_v3_sticky`] refuses a `404` there
//! ([`V3Refusal::Withdrawn`]), with the mark kept per route in [`V3Seen`]
//! and persisted where the client already persists state. The mark only
//! rises, as every security floor a client holds. The API never withdraws a
//! `/v3` route it has served, so a `404` after a verified document comes
//! from a party able to break the transport, the attacker the hybrid
//! signatures are there for. [`read_v3`] and [`falls_back_to_legacy`] are
//! the unmarked rule, kept for the callers that hold no [`V3Seen`] yet.
//!
//! # Following the anchor
//!
//! A client starts from the anchor its build ships
//! ([`FollowedAnchor::shipped`]), replays the statements it persisted
//! ([`FollowedAnchor::restore`]), and verifies every `/v3` document under
//! [`FollowedAnchor::trust`]. At start, and whenever [`read_v3_sticky`] (or
//! [`read_v3`]) answers [`V3Refusal::Document`], it fetches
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

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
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
///
/// This is the unmarked rule: it does not know whether the client verified
/// a document from the route before. A client that keeps a [`V3Seen`] reads
/// through [`read_v3_sticky`], which refuses that `404` on a marked route.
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
    /// A `404` on a route this client never verified a document from: read
    /// the legacy route.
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
    /// A `404` on a route this client has verified a `/v3` document from
    /// ([`read_v3_sticky`]). Only a party able to break the transport turns
    /// a served `/v3` route into a `404`, so the client keeps what it holds
    /// and reads no legacy route. The anchor is not in question: the client
    /// does not follow its succession on this refusal.
    Withdrawn,
}

impl<E: fmt::Display> fmt::Display for V3Refusal<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(status) => write!(f, "/v3 route answered status {status}"),
            Self::Document(_) => f.write_str("/v3 document refused"),
            Self::Withdrawn => f.write_str("/v3 route answered 404 after a verified document"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for V3Refusal<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Status(_) | Self::Withdrawn => None,
            Self::Document(refusal) => Some(refusal),
        }
    }
}

/// Classify the answer of a `/v3` document route: `verify` (one of the
/// `/v3` verifiers, under [`FollowedAnchor::trust`]) runs on the body of a
/// `200` only.
///
/// This is the unmarked rule, for a caller that keeps no [`V3Seen`] yet: a
/// `404` always falls back here. [`read_v3_sticky`] is the read every client
/// moves to.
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

/// The prefix of the anchor succession routes
/// ([`ANCHOR_SUCCESSION_PATH_V3`](crate::product::ANCHOR_SUCCESSION_PATH_V3)),
/// which serve no document.
const SUCCESSION_ROUTE_PREFIX: &str = "/v3/anchors/";

/// Whether `route` can carry a mark: a `/v3` route path, without query or
/// fragment, that is not a succession route.
fn is_document_route(route: &str) -> bool {
    route.starts_with("/v3/")
        && !route.starts_with(SUCCESSION_ROUTE_PREFIX)
        && !route.contains(['?', '#'])
}

/// The `/v3` document routes this client has verified a document from: one
/// mark per route, keyed by the route path the code names (for example
/// `/v3/exits` or `/v3/multihop/directory`), never one mark for every
/// route. A marked route answering `404` is refused by [`read_v3_sticky`].
///
/// The set only grows, like every security floor a client holds: a mark is
/// set by a document [`read_v3_sticky`] verified, or by [`Self::restore`]
/// from this client's own record, and nothing clears one. The succession
/// routes
/// ([`ANCHOR_SUCCESSION_PATH_V3`](crate::product::ANCHOR_SUCCESSION_PATH_V3))
/// serve no document and never get a mark: their `404` keeps meaning that
/// the anchor never rotated.
///
/// Marks are per API, not per host: the alternative hosts of the fallback
/// sequence front the same API and share one set. A client that can switch
/// between APIs (prod, beta, a development override) keeps one set per API,
/// or a mark of one would refuse a `404` of the other.
///
/// # Every route marked
///
/// A store whose marks cannot be read (damaged, of another shape, empty,
/// unreadable) heals to [`Self::all`]: every `/v3` document route counts as
/// marked, so a `404` on any of them is refused, and no succession route is
/// marked. Read as no mark, such a store would give back the legacy reads of
/// every route it had marked; read as every route marked, it loses none,
/// and a mark another process wrote is never dropped by the rewrite. The
/// client keeps reading: no client release reads `/v3` before its channel's
/// API serves it, so every route answers. A store that healed rewrites its
/// marks whole in this form and logs one warning, with no path and none of
/// the bytes it read. Nothing in the client clears it.
///
/// Its persisted form is the JSON object `{"all_routes_marked":true}`, with
/// no other key, in place of the JSON array of route paths
/// ([`Self::persisted_value`]). A reader takes exactly these two shapes and
/// reads any other as damage ([`Self::from_persisted_value`]). The form is
/// an object so that a reader that knows the route list alone fails to
/// parse it: read as one unknown route in a list, it would let every real
/// route fall back. What such a reader does next is its own: one that
/// refuses a marks store it cannot parse stays closed, one that reads it as
/// no mark falls back as it does on any damaged store, and overwrites the
/// form with its own list at its next mark.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V3Seen {
    routes: BTreeSet<String>,
    /// Every document route marked: [`Self::all`]. `routes` is then empty.
    all: bool,
}

/// The one key of the persisted form of [`V3Seen::all`], whose value is
/// `true`: `{"all_routes_marked":true}`.
pub const ALL_ROUTES_MARKED: &str = "all_routes_marked";

impl V3Seen {
    /// No route seen: the state of a client that persists none yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Every `/v3` document route marked, and no succession route: what a
    /// store whose marks cannot be read heals to.
    #[must_use]
    pub fn all() -> Self {
        Self {
            routes: BTreeSet::new(),
            all: true,
        }
    }

    /// Whether every document route is marked ([`Self::all`]).
    #[must_use]
    pub const fn is_all(&self) -> bool {
        self.all
    }

    /// Whether this client has verified a document from `route`, or holds
    /// every route marked and `route` is a document route.
    #[must_use]
    pub fn is_seen(&self, route: &str) -> bool {
        if self.all {
            return is_document_route(route);
        }
        self.routes.contains(route)
    }

    /// The marked route paths, sorted: the persisted form of a set of
    /// routes. [`Self::all`] has no route list, and persisted as an empty
    /// one it would read back as no mark: a client persists
    /// [`Self::persisted_value`], the form of both.
    ///
    /// # Panics
    ///
    /// In a debug build, on [`Self::all`].
    #[must_use]
    pub fn persisted(&self) -> Vec<String> {
        debug_assert!(
            !self.all,
            "every route marked has no route list: persist persisted_value"
        );
        self.routes.iter().cloned().collect()
    }

    /// The form a client persists, where it already persists state (app
    /// settings, the SDK's store, the exit's state directory): the JSON
    /// array of the marked route paths, sorted, or
    /// `{"all_routes_marked":true}` for [`Self::all`]. Public, no secret. A
    /// client that cannot write it keeps the set in memory for the process.
    #[must_use]
    pub fn persisted_value(&self) -> serde_json::Value {
        if self.all {
            let mut all = serde_json::Map::new();
            all.insert(ALL_ROUTES_MARKED.to_owned(), serde_json::Value::Bool(true));
            return serde_json::Value::Object(all);
        }
        serde_json::Value::from(self.routes.iter().cloned().collect::<Vec<_>>())
    }

    /// [`Self::persisted_value`] as the bytes of its JSON.
    #[must_use]
    pub fn persisted_json(&self) -> Vec<u8> {
        self.persisted_value().to_string().into_bytes()
    }

    /// Reads a [`Self::persisted_value`] form: a JSON array of strings (an
    /// entry no read could have marked is left out, as [`Self::restore`]
    /// does), or exactly `{"all_routes_marked":true}`. `None` for any other
    /// shape: damage, which the store heals to [`Self::all`].
    #[must_use]
    pub fn from_persisted_value(value: &serde_json::Value) -> Option<Self> {
        match value {
            serde_json::Value::Array(entries) => {
                let routes = entries
                    .iter()
                    .map(serde_json::Value::as_str)
                    .collect::<Option<Vec<_>>>()?;
                let mut seen = Self::new();
                seen.restore(&routes);
                Some(seen)
            }
            serde_json::Value::Object(fields)
                if fields.len() == 1
                    && fields.get(ALL_ROUTES_MARKED) == Some(&serde_json::Value::Bool(true)) =>
            {
                Some(Self::all())
            }
            _ => None,
        }
    }

    /// [`Self::from_persisted_value`] from the bytes of a file: `None` too
    /// when they are not JSON, or empty.
    #[must_use]
    pub fn from_persisted_json(bytes: &[u8]) -> Option<Self> {
        Self::from_persisted_value(&serde_json::from_slice(bytes).ok()?)
    }

    /// Add the marks of a [`Self::persisted`] form, at start. Marks already
    /// held stay, so a restore only adds. A `/v3` route this build does not
    /// read is kept, so a downgraded build hands the marks of a later one
    /// back when it is upgraded again; an entry no read could have marked (a
    /// succession route, a URL, a query) is left out. On [`Self::all`] a
    /// restore changes nothing.
    pub fn restore<S: AsRef<str>>(&mut self, persisted: &[S]) {
        if self.all {
            return;
        }
        self.routes.extend(
            persisted
                .iter()
                .map(AsRef::as_ref)
                .filter(|route| is_document_route(route))
                .map(str::to_owned),
        );
    }

    /// Adds the marks of `other`, dropping none: [`Self::all`] on either
    /// side gives [`Self::all`]. `true` when `self` changed.
    pub fn join(&mut self, other: &Self) -> bool {
        if self.all {
            return false;
        }
        if other.all {
            *self = Self::all();
            return true;
        }
        let before = self.routes.len();
        self.routes.extend(other.routes.iter().cloned());
        self.routes.len() != before
    }

    /// Mark `route`, answering whether the mark is new.
    fn mark(&mut self, route: &str) -> bool {
        if self.all || self.routes.contains(route) {
            return false;
        }
        self.routes.insert(route.to_owned())
    }
}

/// What [`read_v3_sticky`] returns.
#[derive(Debug)]
#[must_use]
#[non_exhaustive]
pub struct StickyRead<T, E> {
    /// What the client does with the answer, as [`read_v3`] says it, except
    /// that a `404` on a marked route is [`V3Refusal::Withdrawn`].
    pub read: V3Read<T, E>,
    /// This read set the mark of its route: the client persists
    /// [`V3Seen::persisted_value`]. False when the route was already marked,
    /// or every route is ([`V3Seen::all`]), so a client writes its store
    /// only when the set changed.
    pub marked: bool,
}

/// Read the answer of the `/v3` document route `route` under the sticky
/// rule: once this client has verified a document from `route`, a later
/// `404` there is [`V3Refusal::Withdrawn`], never a fallback to the legacy
/// route. Before that first verified document, and on any other route, the
/// rule is [`read_v3`]'s.
///
/// The reason: the API never withdraws a `/v3` route it has served (its
/// server anchor stays installed), so the one party that can turn a `/v3`
/// answer this client verified into a `404` is one that can break the
/// transport, which is exactly the attacker the hybrid signatures exist
/// for; a fallback would hand it the legacy route those signatures do not
/// cover. A client therefore keeps what it holds on that refusal, as on any
/// other, and reads no legacy route. The price is on the server: an API
/// that loses its anchor, or is rolled back below `/v3`, leaves every
/// marked client on what it holds for every marked route until `/v3` is
/// served again.
///
/// `route` is the route path as the code names it, without host or query,
/// so one route keeps one mark: the `*_PATH_V3` constants of
/// `warren-discovery-core` (`RELAY_LIST_PATH_V3`, `NOTICES_PATH_V3`,
/// `MULTIHOP_DIRECTORY_PATH_V3`, ...) and the revocation list's
/// `CRL_PATH_V3`. A succession route gets no mark and reads as [`read_v3`]
/// does. `verify` is the document's `/v3` verifier followed by the client's
/// acceptance policy (freshness, floors): the route is marked only on a
/// document both accepted, so a document the policy refuses must be an
/// `Err` and sets no mark. A fallback or a refused read never marks.
///
/// [`read_v3`] and [`falls_back_to_legacy`] remain the unmarked rule, for
/// callers that keep no mark yet.
pub fn read_v3_sticky<T, E>(
    seen: &mut V3Seen,
    route: &str,
    status: u16,
    body: &str,
    verify: impl FnOnce(&str) -> Result<T, E>,
) -> StickyRead<T, E> {
    debug_assert!(
        route.starts_with("/v3/") && !route.contains(['?', '#']),
        "read_v3_sticky takes a /v3 route path, without host, query or fragment"
    );
    if !is_document_route(route) {
        return StickyRead {
            read: read_v3(status, body, verify),
            marked: false,
        };
    }
    if falls_back_to_legacy(status) && seen.is_seen(route) {
        return StickyRead {
            read: V3Read::Refused(V3Refusal::Withdrawn),
            marked: false,
        };
    }
    let read = read_v3(status, body, verify);
    let marked = matches!(read, V3Read::Verified(_)) && seen.mark(route);
    StickyRead { read, marked }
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

    const EXITS: &str = "/v3/exits";
    const NOTICES: &str = "/v3/notices";

    /// A sticky read of `route` whose verifier accepts any body.
    fn sticky_ok(seen: &mut V3Seen, route: &str, status: u16) -> StickyRead<usize, ()> {
        read_v3_sticky(seen, route, status, "body", |raw| Ok(raw.len()))
    }

    /// A sticky read of `route` whose verifier refuses any body.
    fn sticky_refused(seen: &mut V3Seen, route: &str, status: u16) -> StickyRead<usize, ()> {
        read_v3_sticky(seen, route, status, "forged", |_| Err(()))
    }

    #[test]
    fn a_404_after_a_verified_document_on_its_route_is_refused_and_never_a_fallback() {
        let mut seen = V3Seen::new();
        let first = sticky_ok(&mut seen, EXITS, 200);
        assert!(matches!(first.read, V3Read::Verified(4)));
        assert!(first.marked, "the first verified document marks its route");

        let later: StickyRead<usize, ()> = read_v3_sticky(&mut seen, EXITS, 404, "", |_| {
            panic!("a 404 has no document")
        });
        assert!(
            matches!(later.read, V3Read::Refused(V3Refusal::Withdrawn)),
            "{:?}",
            later.read
        );
        assert!(!later.marked);
        assert!(seen.is_seen(EXITS), "a refusal clears no mark");
    }

    #[test]
    fn a_404_before_any_verified_document_still_falls_back() {
        let mut seen = V3Seen::new();
        let read: StickyRead<(), ()> = read_v3_sticky(&mut seen, EXITS, 404, "", |_| {
            panic!("a 404 has no document")
        });
        assert!(matches!(read.read, V3Read::FallBack), "{:?}", read.read);
        assert!(!read.marked);
        assert!(seen.persisted().is_empty());
    }

    #[test]
    fn a_marked_route_reads_every_other_answer_as_the_unmarked_rule_does() {
        let mut seen = V3Seen::new();
        assert!(sticky_ok(&mut seen, EXITS, 200).marked);

        let again = sticky_ok(&mut seen, EXITS, 200);
        assert!(matches!(again.read, V3Read::Verified(4)));
        assert!(!again.marked, "a mark already set is no change to persist");

        let status = sticky_ok(&mut seen, EXITS, 503);
        assert!(matches!(
            status.read,
            V3Read::Refused(V3Refusal::Status(503))
        ));
        let forged = sticky_refused(&mut seen, EXITS, 200);
        assert!(matches!(
            forged.read,
            V3Read::Refused(V3Refusal::Document(()))
        ));
        assert!(!status.marked && !forged.marked);
    }

    #[test]
    fn a_refused_or_fallback_read_sets_no_mark() {
        let mut seen = V3Seen::new();
        for read in [
            sticky_refused(&mut seen, EXITS, 200),
            sticky_ok(&mut seen, EXITS, 500),
            sticky_ok(&mut seen, EXITS, 403),
            sticky_ok(&mut seen, EXITS, 404),
        ] {
            assert!(!read.marked, "{:?}", read.read);
        }
        assert!(!seen.is_seen(EXITS));
        assert!(seen.persisted().is_empty());
        let after = sticky_ok(&mut seen, EXITS, 404);
        assert!(matches!(after.read, V3Read::FallBack), "{:?}", after.read);
    }

    #[test]
    fn the_mark_of_one_route_does_not_affect_another() {
        let mut seen = V3Seen::new();
        assert!(sticky_ok(&mut seen, EXITS, 200).marked);
        let other = sticky_ok(&mut seen, NOTICES, 404);
        assert!(matches!(other.read, V3Read::FallBack), "{:?}", other.read);
        assert!(!seen.is_seen(NOTICES));
        assert_eq!(seen.persisted(), vec![EXITS.to_owned()]);
    }

    #[test]
    fn the_mark_survives_a_restart_through_its_persisted_form() {
        let mut seen = V3Seen::new();
        assert!(sticky_ok(&mut seen, NOTICES, 200).marked);
        assert!(sticky_ok(&mut seen, EXITS, 200).marked);
        let persisted = seen.persisted();
        assert_eq!(persisted, vec![EXITS.to_owned(), NOTICES.to_owned()]);

        let mut restarted = V3Seen::new();
        restarted.restore(&persisted);
        for route in [EXITS, NOTICES] {
            let read = sticky_ok(&mut restarted, route, 404);
            assert!(
                matches!(read.read, V3Read::Refused(V3Refusal::Withdrawn)),
                "{route}: {:?}",
                read.read
            );
        }
        assert_eq!(restarted, seen);
    }

    #[test]
    fn the_persisted_form_is_sorted_and_keeps_routes_this_build_does_not_know() {
        let mut seen = V3Seen::new();
        seen.restore(&[
            "/v3/a-route-of-a-later-build".to_owned(),
            NOTICES.to_owned(),
            EXITS.to_owned(),
            NOTICES.to_owned(),
        ]);
        assert_eq!(
            seen.persisted(),
            vec![
                "/v3/a-route-of-a-later-build".to_owned(),
                EXITS.to_owned(),
                NOTICES.to_owned(),
            ]
        );
    }

    #[test]
    fn a_restore_only_adds_marks() {
        let mut seen = V3Seen::new();
        assert!(sticky_ok(&mut seen, EXITS, 200).marked);
        seen.restore::<&str>(&[]);
        seen.restore(&[NOTICES.to_owned()]);
        assert_eq!(seen.persisted(), vec![EXITS.to_owned(), NOTICES.to_owned()]);
        let restored_route = sticky_ok(&mut seen, NOTICES, 200);
        assert!(
            !restored_route.marked,
            "a restored mark is no change to persist"
        );
    }

    /// The one persisted form of every route marked.
    fn all_routes_marked() -> serde_json::Value {
        serde_json::json!({ "all_routes_marked": true })
    }

    #[test]
    fn every_route_marked_refuses_a_404_on_every_document_route_and_marks_no_succession_route() {
        let succession = crate::product::ANCHOR_SUCCESSION_PATH_V3.replace("{anchor}", "server");
        let mut seen = V3Seen::all();
        assert!(seen.is_all());

        for route in [EXITS, NOTICES, "/v3/a-route-of-a-later-build"] {
            assert!(seen.is_seen(route), "{route}");
            let read = sticky_ok(&mut seen, route, 404);
            assert!(
                matches!(read.read, V3Read::Refused(V3Refusal::Withdrawn)),
                "{route}: {:?}",
                read.read
            );
        }
        assert!(!seen.is_seen(&succession));
        assert!(!seen.is_seen("/v3/exits?since=1"));
        assert!(!seen.is_seen("/v1/exits"));
        let never_rotated = sticky_ok(&mut seen, &succession, 404);
        assert!(
            matches!(never_rotated.read, V3Read::FallBack),
            "{:?}",
            never_rotated.read
        );
    }

    #[test]
    fn a_verified_read_on_every_route_marked_sets_no_mark_to_persist() {
        let mut seen = V3Seen::all();
        let read = sticky_ok(&mut seen, EXITS, 200);
        assert!(matches!(read.read, V3Read::Verified(4)));
        assert!(!read.marked, "nothing changes on disk");
        seen.restore(&[NOTICES]);
        assert_eq!(seen, V3Seen::all());
        assert_eq!(seen.persisted_value(), all_routes_marked());
    }

    #[test]
    fn every_route_marked_round_trips_through_its_one_persisted_form() {
        let all = V3Seen::all();
        assert_eq!(all.persisted_value(), all_routes_marked());
        assert_eq!(all.persisted_json(), b"{\"all_routes_marked\":true}");
        assert_eq!(
            V3Seen::from_persisted_value(&all_routes_marked()),
            Some(all.clone())
        );
        assert_eq!(
            V3Seen::from_persisted_json(&all.persisted_json()),
            Some(all)
        );

        let mut routes = V3Seen::new();
        routes.restore(&[NOTICES, EXITS]);
        assert_eq!(
            routes.persisted_value(),
            serde_json::json!([EXITS, NOTICES]),
            "a set of routes keeps the form of the earlier builds"
        );
        assert_eq!(
            V3Seen::from_persisted_json(&routes.persisted_json()),
            Some(routes)
        );
    }

    #[test]
    fn every_route_marked_is_refused_by_a_reader_of_the_route_lists_alone() {
        // The marks readers before this form read a list of routes, alone or
        // per environment: each fails to parse the object, rather than
        // reading one unknown route and falling back on the rest.
        let all = V3Seen::all().persisted_value();
        assert!(serde_json::from_value::<Vec<String>>(all.clone()).is_err());
        let per_environment = serde_json::json!({ "warren/beta/server": all.clone() });
        assert!(
            serde_json::from_value::<std::collections::BTreeMap<String, Vec<String>>>(
                per_environment
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<std::collections::BTreeMap<String, Vec<String>>>(all).is_err()
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "every route marked has no route list")]
    fn the_route_list_of_every_route_marked_is_never_persisted() {
        // Persisted as an empty list, every route marked would read back as
        // no mark.
        let _ = V3Seen::all().persisted();
    }

    #[test]
    fn a_persisted_form_of_any_other_shape_is_damage() {
        for damaged in [
            "",
            "not json",
            "null",
            "true",
            "3",
            "\"/v3/exits\"",
            "{}",
            "{\"all_routes_marked\":false}",
            "{\"all_routes_marked\":\"true\"}",
            "{\"all_routes_marked\":1}",
            "{\"all_routes_marked\":true,\"routes\":[]}",
            "{\"all_routes\":true}",
            "[\"/v3/exits\",3]",
            "[null]",
            "[[\"/v3/exits\"]]",
        ] {
            assert_eq!(
                V3Seen::from_persisted_json(damaged.as_bytes()),
                None,
                "{damaged}"
            );
        }
        let read =
            V3Seen::from_persisted_json(b"[\"/v3/exits\",\"/v3/anchors/server/succession\"]");
        let mut exits = V3Seen::new();
        exits.restore(&[EXITS]);
        assert_eq!(
            read,
            Some(exits),
            "a list of strings parses, without what no read could mark"
        );
    }

    #[test]
    fn a_join_drops_no_mark_and_every_route_marked_takes_the_rest_in() {
        let mut exits = V3Seen::new();
        exits.restore(&[EXITS]);
        let mut notices = V3Seen::new();
        notices.restore(&[NOTICES]);

        let mut both = exits.clone();
        assert!(both.join(&notices));
        assert_eq!(both.persisted(), vec![EXITS.to_owned(), NOTICES.to_owned()]);
        assert!(!both.join(&exits), "nothing new");

        let mut healed = exits.clone();
        assert!(healed.join(&V3Seen::all()));
        assert_eq!(healed, V3Seen::all());
        let mut all = V3Seen::all();
        assert!(!all.join(&both), "every route marked takes no route in");
        assert_eq!(all, V3Seen::all());
    }

    #[test]
    fn a_withdrawn_refusal_says_so_and_has_no_source() {
        use std::error::Error as _;

        let withdrawn: V3Refusal<FollowError> = V3Refusal::Withdrawn;
        assert_eq!(
            withdrawn.to_string(),
            "/v3 route answered 404 after a verified document"
        );
        assert!(withdrawn.source().is_none());
    }

    #[test]
    fn a_succession_route_never_gets_a_mark_and_its_404_keeps_meaning_never_rotated() {
        let succession = crate::product::ANCHOR_SUCCESSION_PATH_V3.replace("{anchor}", "server");
        assert!(succession.starts_with(SUCCESSION_ROUTE_PREFIX));

        let mut seen = V3Seen::new();
        let read = sticky_ok(&mut seen, &succession, 200);
        assert!(matches!(read.read, V3Read::Verified(4)));
        assert!(!read.marked);
        assert!(seen.persisted().is_empty());

        seen.restore(&[succession.as_str()]);
        assert!(seen.persisted().is_empty());
        let after = sticky_ok(&mut seen, &succession, 404);
        assert!(matches!(after.read, V3Read::FallBack), "{:?}", after.read);
    }

    #[test]
    fn a_restore_leaves_out_what_no_read_could_have_marked() {
        let mut seen = V3Seen::new();
        seen.restore(&[
            "/v3/anchors/server/succession",
            "https://api.example/v3/exits",
            "/v3/exits?since=1",
            "/v3/exits#top",
            "/v1/notices",
            "",
            EXITS,
        ]);
        assert_eq!(seen.persisted(), vec![EXITS.to_owned()]);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "takes a /v3 route path")]
    fn a_url_in_place_of_a_route_path_is_a_caller_bug() {
        let _ = sticky_ok(&mut V3Seen::new(), "https://api.example/v3/exits", 200);
    }
}
