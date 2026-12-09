//! Signing a [`SignedEnvelope`] with fresh hedging bytes, and the shared
//! plumbing of the frozen Ed25519 formats it replaces.
//!
//! The envelope itself (its layout, its schemas, its verifier) is
//! `warren_contract::envelope`, re-exported here, because a DTO of the
//! contract crate carries one.
//!
//! # The frozen formats
//!
//! Hex-decode of pubkeys/signatures, the pinned-set membership check and
//! its redacted mismatch strings, and the pre-authentication input-size
//! gate, kept `pub(crate)` so each frozen format keeps its own public error
//! type while the decode/pin logic lives in exactly one place.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Serialize;
pub use warren_contract::envelope::{
    ENVELOPE_DOMAIN, EnvelopeError, EnvelopeTrust, MAX_ENVELOPE_LEN, SignedEnvelope,
    envelope_message, schema, verify_document,
};
use warrenguard_suite::signature::{Hedge, SigningKey};

/// Sign `body` as a document of `schema`, each signer with fresh hedging
/// bytes.
///
/// # Errors
///
/// [`EnvelopeError::Signing`] if a backend refuses.
pub fn sign_envelope(
    schema: &str,
    body: String,
    signers: &[&SigningKey],
) -> Result<SignedEnvelope, EnvelopeError> {
    let hedged: Vec<(&SigningKey, Hedge)> =
        signers.iter().map(|key| (*key, rand::random())).collect();
    SignedEnvelope::sign_hedged(schema, body, &hedged)
}

/// Sign `document` as a body of `schema`.
///
/// # Errors
///
/// [`EnvelopeError::Body`] if the document does not serialize,
/// [`EnvelopeError::Signing`] if a backend refuses.
pub fn sign_document<T: Serialize>(
    schema: &str,
    document: &T,
    signers: &[&SigningKey],
) -> Result<SignedEnvelope, EnvelopeError> {
    let body = serde_json::to_string(document).map_err(EnvelopeError::Body)?;
    sign_envelope(schema, body, signers)
}

/// Caps how much untrusted JSON a verify_* entry point parses before any
/// signature check runs. Bounds the pre-auth allocation an unauthenticated
/// payload can force; sized far above the largest plausible fleet document.
pub(crate) const MAX_VERIFY_INPUT_LEN: usize = MAX_ENVELOPE_LEN;

/// Decode failure common to every hex-encoded pubkey/signature field. Each
/// format maps this into its own public error type.
#[derive(Debug)]
pub(crate) enum DecodeError {
    InvalidHex,
    PubkeyNotOnCurve,
}

pub(crate) fn decode_verifying_key(hex_str: &str) -> Result<VerifyingKey, DecodeError> {
    let bytes: [u8; 32] = hex::decode(hex_str)
        .map_err(|_| DecodeError::InvalidHex)?
        .try_into()
        .map_err(|_| DecodeError::InvalidHex)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| DecodeError::PubkeyNotOnCurve)
}

pub(crate) fn decode_signature(hex_str: &str) -> Result<Signature, DecodeError> {
    let bytes: [u8; 64] = hex::decode(hex_str)
        .map_err(|_| DecodeError::InvalidHex)?
        .try_into()
        .map_err(|_| DecodeError::InvalidHex)?;
    Ok(Signature::from_bytes(&bytes))
}

/// `true` if `pubkey_hex` case-insensitively matches at least one entry of
/// `pinned` (empty `pinned` = TOFU, always allowed).
pub(crate) fn pin_allows(pinned: &[&str], pubkey_hex: &str) -> bool {
    pinned.is_empty() || pinned.iter().any(|p| p.eq_ignore_ascii_case(pubkey_hex))
}

/// Redacted `(got, expected)` pair for a pin-mismatch error, joining the
/// pinned set with commas. Was verbatim-duplicated across the three formats.
pub(crate) fn redact_pin_mismatch(pinned: &[&str], got_hex: &str) -> (String, String) {
    let got = warren_contract::redact(got_hex);
    let expected = pinned
        .iter()
        .map(|p| warren_contract::redact(p))
        .collect::<Vec<_>>()
        .join(",");
    (got, expected)
}
