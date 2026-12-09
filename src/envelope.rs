//! The one envelope of every server-signed document, [`SignedEnvelope`].
//!
//! `{ "schema": "<document>/v<n>", "body": "<JSON text>", "signatures":
//! [{"alg", "key_id_hex", "sig_hex"}] }`. The body travels as a string and
//! is verified as the bytes received, then parsed: no verifier rebuilds a
//! canonical form, so a field a reader's build does not know can never break
//! the signature, the failure the frozen formats had
//! (`incidents/2026-09-21-a-new-directory-field-*`).
//!
//! Every entry of the signature set signs
//! `"warren/envelope/v1" || u16 BE length of the schema || schema || body`
//! under the set's own domain (plan rule R3), so a body signed for one
//! document type never verifies as another. What a valid envelope needs is
//! the verifier's policy row and anchor ([`EnvelopeTrust`], built from the
//! anchor table of [`crate::product`]), never a field of the envelope: a
//! later algorithm reaches every document as one more entry and one change
//! to that table.
//!
//! The type lives in this crate because a DTO carries one (the route KEM
//! key of [`crate::dto::RouteAdmissionInfo`]); signing with fresh hedging
//! bytes and the per-document bodies live in `warren-discovery-core`.
//! The layout is frozen by `vectors/signed_envelope_v1.json`.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use warrenguard_suite::PolicyRow;
use warrenguard_suite::signature::{
    Hedge, JsonSetEntry, KeyError, SetRefusal, SignatureSet, SigningKey, TrustAnchor,
};

use crate::product::{AnchorTable, AnchorTableError};

/// The schema of each document that travels in a [`SignedEnvelope`]. A
/// schema names a body format; a change of body format is a new schema.
pub mod schema {
    /// The relay list (`GET /v3/exits`).
    pub const RELAY_LIST_V3: &str = "warren/relay-list/v3";
    /// The multi-hop directory (`GET /v3/multihop/directory`).
    pub const MULTIHOP_DIRECTORY_V3: &str = "warren/multihop-directory/v3";
    /// The subscriber revocation list an exit obeys.
    pub const CRL_V3: &str = "warren/crl/v3";
    /// The operator notices.
    pub const NOTICES_V3: &str = "warren/notices/v3";
    /// The launch announcements.
    pub const ANNOUNCEMENTS_V3: &str = "warren/announcements/v3";
    /// The forum activity digest.
    pub const FORUM_DIGEST_V3: &str = "warren/forum-digest/v3";
    /// The API's route admission KEM key.
    pub const ROUTE_KEM_KEY_V2: &str = "warren/route-kem-key/v2";
    /// A token issuer directory.
    pub const ISSUER_DIRECTORY_V3: &str = "warren/issuer-directory/v3";

    /// Every schema, so a test can walk each document through the drill.
    pub const ALL: [&str; 8] = [
        RELAY_LIST_V3,
        MULTIHOP_DIRECTORY_V3,
        CRL_V3,
        NOTICES_V3,
        ANNOUNCEMENTS_V3,
        FORUM_DIGEST_V3,
        ROUTE_KEM_KEY_V2,
        ISSUER_DIRECTORY_V3,
    ];
}

/// The domain of the bytes an envelope's signature set covers.
pub const ENVELOPE_DOMAIN: &[u8] = b"warren/envelope/v1";

/// Caps how much untrusted JSON [`SignedEnvelope::parse`] reads before any
/// signature check runs: bounds the allocation an unauthenticated payload
/// can force, sized far above the largest plausible fleet document.
pub const MAX_ENVELOPE_LEN: usize = 4 * 1024 * 1024;

/// A server-signed document: its schema, its body as text, and the
/// signature set over both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnvelope {
    /// The document type and format, one of [`schema`].
    pub schema: String,
    /// The document, JSON text verified as received.
    pub body: String,
    /// The signature set, each entry over [`envelope_message`].
    pub signatures: Vec<JsonSetEntry>,
}

/// What a verifier trusts for one kind of document: the anchor of its
/// signer and the policy row the documents are held to.
#[derive(Debug, Clone)]
pub struct EnvelopeTrust {
    /// The signer's anchor at the generation the verifier holds.
    pub anchor: TrustAnchor,
    /// The policy row.
    pub row: PolicyRow,
}

impl EnvelopeTrust {
    /// The trust a build ships for `table`: its current keys at the shipped
    /// generation and its document row. A client that followed the
    /// anchor's succession builds one from the anchor it reached instead.
    ///
    /// # Errors
    ///
    /// [`AnchorTableError`] for a table that does not parse.
    pub fn shipped(table: &AnchorTable) -> Result<Self, AnchorTableError> {
        Ok(Self {
            anchor: table.trust_anchor()?,
            row: table.object_row(),
        })
    }
}

/// Why an envelope is refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EnvelopeError {
    /// The input exceeds the pre-authentication size gate.
    #[error("input exceeds the maximum allowed size")]
    InputTooLarge,
    /// Not an envelope.
    #[error("invalid signed envelope: {0}")]
    Json(#[source] serde_json::Error),
    /// Another document type or format than the one asked for.
    #[error("unexpected envelope schema")]
    SchemaMismatch,
    /// An entry of the signature set is malformed: no suite, an empty one,
    /// a key id or a signature that is not hex.
    #[error("malformed signature set")]
    MalformedSignatures,
    /// The signatures leave the policy uncovered: a required family with
    /// no signature (a missing algorithm, or a key outside the anchor), a
    /// suite the row stopped accepting or a retired family (a stale
    /// policy), or a signature that does not verify.
    #[error("envelope refused: {0}")]
    Refused(#[source] SetRefusal),
    /// The verified body is not the document its schema names.
    #[error("invalid envelope body: {0}")]
    Body(#[source] serde_json::Error),
    /// The signing backend refused.
    #[error("signing failed: {0}")]
    Signing(#[source] KeyError),
}

/// The bytes the signature set of an envelope covers for `schema` and
/// `body`, before the set's own domain.
#[must_use]
pub fn envelope_message(schema: &str, body: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENVELOPE_DOMAIN.len() + 2 + schema.len() + body.len());
    out.extend_from_slice(ENVELOPE_DOMAIN);
    // A schema is a short constant of this module; a longer one is cut to
    // the u16 range and then fails to match on the verifier side.
    let len = u16::try_from(schema.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(schema.as_bytes());
    out.extend_from_slice(body.as_bytes());
    out
}

impl SignedEnvelope {
    /// Sign `body` as a document of `schema`, each signer with the hedging
    /// bytes given beside it (fresh random bytes in service, fixed ones for
    /// a vector).
    ///
    /// # Errors
    ///
    /// [`EnvelopeError::Signing`] if a backend refuses.
    pub fn sign_hedged(
        schema: &str,
        body: String,
        signers: &[(&SigningKey, Hedge)],
    ) -> Result<Self, EnvelopeError> {
        let message = envelope_message(schema, &body);
        let mut set = SignatureSet::default();
        for (key, rnd) in signers {
            set.sign(key, &message, rnd)
                .map_err(EnvelopeError::Signing)?;
        }
        Ok(Self {
            schema: schema.to_owned(),
            body,
            signatures: set.to_json_entries(),
        })
    }

    /// Parse an envelope, behind the pre-authentication size gate.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError::InputTooLarge`], [`EnvelopeError::Json`].
    pub fn parse(raw: &str) -> Result<Self, EnvelopeError> {
        if raw.len() > MAX_ENVELOPE_LEN {
            return Err(EnvelopeError::InputTooLarge);
        }
        serde_json::from_str(raw).map_err(EnvelopeError::Json)
    }

    /// The body, once the envelope is shown to be a document of `schema`
    /// whose signatures meet `trust`.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError::SchemaMismatch`], [`EnvelopeError::MalformedSignatures`],
    /// [`EnvelopeError::Refused`].
    pub fn verify(&self, schema: &str, trust: &EnvelopeTrust) -> Result<&str, EnvelopeError> {
        if self.schema != schema {
            return Err(EnvelopeError::SchemaMismatch);
        }
        let set = SignatureSet::from_json_entries(&self.signatures)
            .map_err(|_| EnvelopeError::MalformedSignatures)?;
        trust
            .anchor
            .verify_object(
                &trust.row,
                &envelope_message(&self.schema, &self.body),
                &set,
            )
            .map_err(EnvelopeError::Refused)?;
        Ok(&self.body)
    }

    /// [`Self::verify`], then parse the body as `T`.
    ///
    /// # Errors
    ///
    /// As [`Self::verify`], and [`EnvelopeError::Body`] for a verified body
    /// that is not the document.
    pub fn open<T: DeserializeOwned>(
        &self,
        schema: &str,
        trust: &EnvelopeTrust,
    ) -> Result<T, EnvelopeError> {
        serde_json::from_str(self.verify(schema, trust)?).map_err(EnvelopeError::Body)
    }
}

/// Verify `raw` as an envelope of `schema` under `trust`, then parse its
/// body.
///
/// # Errors
///
/// As [`SignedEnvelope::parse`] and [`SignedEnvelope::open`].
pub fn verify_document<T: DeserializeOwned>(
    raw: &str,
    schema: &str,
    trust: &EnvelopeTrust,
) -> Result<T, EnvelopeError> {
    SignedEnvelope::parse(raw)?.open(schema, trust)
}
