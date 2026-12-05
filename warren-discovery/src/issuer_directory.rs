//! Server-signed **issuer directories**: the public keys an exit verifies
//! session tokens, browser-proxy credentials and port entitlements against.
//!
//! **Threat addressed**: an exit admits a connection on a token whose issuer
//! key it read from `GET /v1/tokens/keys` (and its two siblings). Over WebPKI
//! TLS alone, anything that can present a publicly trusted certificate for
//! the API name to an exit (a mis-issued certificate, a hijacked domain
//! validation) can hand it a directory holding its own key and use the exit
//! as free egress for tokens it mints itself. Every exit already pins
//! warren-api's online server key for the relay directory, so the same key
//! signs these directories and the exit refuses one it cannot verify.
//!
//! **Shape**: the envelope carries the plain directory body as a JSON
//! **string**, byte for byte what the unsigned route serves, and the signature
//! covers that string. A field the verifier's build does not know therefore
//! stays in the signed bytes instead of being dropped by a parse and
//! re-serialization (the failure that disabled a relay role on the live fleet
//! when the multi-hop directory gained a field). The `path` of the directory
//! class is signed too, so a valid directory of one class cannot be replayed
//! as another's.
//!
//! **Freshness**: the API signs at request time with a short `expires_at`, so
//! a captured envelope cannot hold an exit on an old key set for longer than
//! that. The check is the caller's ([`VerifiedIssuerDirectory::is_fresh_at`]),
//! keeping this crate clock-free.

use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};

use crate::envelope;

/// Current issuer directory envelope version. Bumping = incompatible rotation.
pub const ISSUER_DIRECTORY_VERSION: u32 = 1;

/// Plain route of the session-token issuer directory.
pub const SESSION_TOKEN_DIRECTORY_PATH: &str = "/v1/tokens/keys";
/// Plain route of the browser-proxy issuer directory.
pub const BROWSER_PROXY_DIRECTORY_PATH: &str = "/v1/browser-proxy/keys";
/// Plain route of the port-entitlement issuer directory.
pub const PORT_ENTITLEMENT_DIRECTORY_PATH: &str = "/v1/port-entitlements/keys";

/// Signed route of the session-token issuer directory.
pub const SESSION_TOKEN_DIRECTORY_SIGNED_PATH: &str = "/v1/tokens/keys/signed";
/// Signed route of the browser-proxy issuer directory.
pub const BROWSER_PROXY_DIRECTORY_SIGNED_PATH: &str = "/v1/browser-proxy/keys/signed";
/// Signed route of the port-entitlement issuer directory.
pub const PORT_ENTITLEMENT_DIRECTORY_SIGNED_PATH: &str = "/v1/port-entitlements/keys/signed";

/// How long a signed directory stays acceptable after signing. The API signs
/// at request time, so this only bounds the replay of a captured envelope.
pub const ISSUER_DIRECTORY_TTL_SECS: u64 = 900;

/// How far in the verifier's future `signed_at` may lie before the envelope
/// is refused: the clock skew an exit tolerates.
pub const ISSUER_DIRECTORY_MAX_CLOCK_AHEAD_SECS: u64 = 300;

/// Server-signed issuer directory envelope (full wire form).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct SignedIssuerDirectory {
    /// Must equal [`ISSUER_DIRECTORY_VERSION`].
    pub version: u32,
    /// Plain route of the directory class this body answers (for example
    /// [`SESSION_TOKEN_DIRECTORY_PATH`]).
    pub path: String,
    /// The directory body, the exact JSON text the plain route serves.
    pub directory: String,
    /// Unix epoch seconds the envelope was signed.
    pub signed_at: u64,
    /// Unix epoch seconds after which the envelope is stale.
    pub expires_at: u64,
    /// 64-char hex of the **server** verifying key.
    pub server_pubkey_hex: String,
    /// 128-char hex Ed25519 signature over the canonical bytes.
    pub signature_hex: String,
}

/// Canonical signing preimage. Field order is frozen; any mutation = v2.
#[derive(Debug, Serialize)]
struct UnsignedIssuerDirectory<'a> {
    version: u32,
    path: &'a str,
    directory: &'a str,
    signed_at: u64,
    expires_at: u64,
    server_pubkey_hex: &'a str,
}

/// Errors specific to the issuer directory envelope.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IssuerDirectoryError {
    /// Invalid JSON or unexpected structure (an unsigned directory body
    /// lands here).
    #[error("invalid signed issuer directory: {0}")]
    Json(#[from] serde_json::Error),
    /// `version != ISSUER_DIRECTORY_VERSION`.
    #[error(
        "unsupported issuer directory version: {got} (expected {})",
        ISSUER_DIRECTORY_VERSION
    )]
    UnsupportedVersion {
        /// Version actually received in the JSON.
        got: u32,
    },
    /// The envelope answers another directory class than the one asked for.
    #[error("issuer directory signed for another path")]
    PathMismatch,
    /// The declared server pubkey does not match the verifier's pin.
    #[error("server pubkey mismatch: got {got}, expected {expected}")]
    ServerPubkeyMismatch {
        /// Redacted prefix of the pubkey hex announced in the JSON.
        got: String,
        /// Redacted prefix of the pinned pubkey hex.
        expected: String,
    },
    /// Invalid hex for `server_pubkey_hex` or `signature_hex`.
    #[error("invalid hex encoding")]
    InvalidHex,
    /// Received pubkey is not a valid Ed25519 point.
    #[error("server pubkey is not a valid Ed25519 point")]
    PubkeyNotOnCurve,
    /// Signature does not verify against `(server_pubkey, canonical_bytes)`.
    #[error("signature verification failed")]
    BadSignature,
    /// The input exceeds the crate's pre-authentication size gate.
    #[error("input exceeds the maximum allowed size")]
    InputTooLarge,
}

impl From<envelope::DecodeError> for IssuerDirectoryError {
    fn from(e: envelope::DecodeError) -> Self {
        match e {
            envelope::DecodeError::InvalidHex => Self::InvalidHex,
            envelope::DecodeError::PubkeyNotOnCurve => Self::PubkeyNotOnCurve,
        }
    }
}

/// A verified envelope: the directory text plus the freshness metadata the
/// caller enforces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIssuerDirectory {
    /// The directory body, the JSON text the server signed.
    pub directory: String,
    /// Unix epoch seconds signed.
    pub signed_at: u64,
    /// Unix epoch seconds after which stale.
    pub expires_at: u64,
}

impl VerifiedIssuerDirectory {
    /// True when `now_unix_secs` is before the signed expiry and the
    /// signing time is not further ahead than
    /// [`ISSUER_DIRECTORY_MAX_CLOCK_AHEAD_SECS`].
    #[must_use]
    pub fn is_fresh_at(&self, now_unix_secs: u64) -> bool {
        now_unix_secs < self.expires_at
            && self.signed_at <= now_unix_secs.saturating_add(ISSUER_DIRECTORY_MAX_CLOCK_AHEAD_SECS)
    }
}

/// Signs `directory` (the exact JSON text of the plain route `path`) with
/// warren-api's **online server key**, valid for
/// [`ISSUER_DIRECTORY_TTL_SECS`] from `signed_at`.
///
/// # Panics
/// Panics only if `serde_json::to_vec(&UnsignedIssuerDirectory)` fails,
/// which is infallible for this string and integer schema.
#[must_use]
pub fn sign_issuer_directory(
    path: &str,
    directory: String,
    server_key: &SigningKey,
    signed_at: u64,
) -> SignedIssuerDirectory {
    let server_pubkey_hex = hex::encode(server_key.verifying_key().as_bytes());
    let expires_at = signed_at.saturating_add(ISSUER_DIRECTORY_TTL_SECS);
    let unsigned = UnsignedIssuerDirectory {
        version: ISSUER_DIRECTORY_VERSION,
        path,
        directory: &directory,
        signed_at,
        expires_at,
        server_pubkey_hex: &server_pubkey_hex,
    };
    let canonical = serde_json::to_vec(&unsigned)
        .expect("UnsignedIssuerDirectory JSON serialization is infallible");
    let signature = server_key.sign(&canonical);
    SignedIssuerDirectory {
        version: ISSUER_DIRECTORY_VERSION,
        path: path.to_owned(),
        directory,
        signed_at,
        expires_at,
        server_pubkey_hex,
        signature_hex: hex::encode(signature.to_bytes()),
    }
}

/// Verifies an envelope for the directory class `expected_path` against the
/// pinned **server** pubkeys (any of them; an empty slice is TOFU).
///
/// # Errors
/// - [`IssuerDirectoryError::InputTooLarge`]: `s` exceeds the
///   pre-authentication size gate.
/// - [`IssuerDirectoryError::Json`]: invalid JSON, or a body that is not an
///   envelope (an unsigned directory).
/// - [`IssuerDirectoryError::UnsupportedVersion`]: unknown version.
/// - [`IssuerDirectoryError::PathMismatch`]: signed for another class.
/// - [`IssuerDirectoryError::ServerPubkeyMismatch`]: server pubkey not pinned.
/// - [`IssuerDirectoryError::InvalidHex`] /
///   [`IssuerDirectoryError::PubkeyNotOnCurve`] /
///   [`IssuerDirectoryError::BadSignature`]: malformed or invalid signature.
pub fn verify_signed_issuer_directory(
    s: &str,
    expected_path: &str,
    expected_server_pubkeys: &[&str],
) -> Result<VerifiedIssuerDirectory, IssuerDirectoryError> {
    if s.len() > envelope::MAX_VERIFY_INPUT_LEN {
        return Err(IssuerDirectoryError::InputTooLarge);
    }
    let signed: SignedIssuerDirectory = serde_json::from_str(s)?;
    if signed.version != ISSUER_DIRECTORY_VERSION {
        return Err(IssuerDirectoryError::UnsupportedVersion {
            got: signed.version,
        });
    }
    if signed.path != expected_path {
        return Err(IssuerDirectoryError::PathMismatch);
    }
    if !envelope::pin_allows(expected_server_pubkeys, &signed.server_pubkey_hex) {
        let (got, expected) =
            envelope::redact_pin_mismatch(expected_server_pubkeys, &signed.server_pubkey_hex);
        return Err(IssuerDirectoryError::ServerPubkeyMismatch { got, expected });
    }
    let server_pubkey = envelope::decode_verifying_key(&signed.server_pubkey_hex)?;
    let signature = envelope::decode_signature(&signed.signature_hex)?;
    let unsigned = UnsignedIssuerDirectory {
        version: signed.version,
        path: &signed.path,
        directory: &signed.directory,
        signed_at: signed.signed_at,
        expires_at: signed.expires_at,
        server_pubkey_hex: &signed.server_pubkey_hex,
    };
    let canonical = serde_json::to_vec(&unsigned)?;
    // verify_strict: defense in depth, rejects small-order/non-canonical
    // signatures the basic verification equation would still accept.
    server_pubkey
        .verify_strict(&canonical, &signature)
        .map_err(|_| IssuerDirectoryError::BadSignature)?;
    Ok(VerifiedIssuerDirectory {
        directory: signed.directory,
        signed_at: signed.signed_at,
        expires_at: signed.expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_key() -> SigningKey {
        SigningKey::from_bytes(&[0x11; 32])
    }

    fn pin() -> String {
        hex::encode(server_key().verifying_key().as_bytes())
    }

    const BODY: &str = r#"{"issuer_name":"warren","keys":[]}"#;

    fn signed_json(path: &str) -> String {
        let signed = sign_issuer_directory(path, BODY.to_owned(), &server_key(), 1_700_000_000);
        serde_json::to_string(&signed).expect("serialize")
    }

    #[test]
    fn a_freshly_signed_directory_verifies_and_hands_back_its_exact_body() {
        let verified = verify_signed_issuer_directory(
            &signed_json(SESSION_TOKEN_DIRECTORY_PATH),
            SESSION_TOKEN_DIRECTORY_PATH,
            &[&pin()],
        )
        .expect("must verify");
        assert_eq!(verified.directory, BODY, "the signed text is the body");
        assert_eq!(
            verified.expires_at,
            1_700_000_000 + ISSUER_DIRECTORY_TTL_SECS
        );
    }

    #[test]
    fn a_tampered_directory_is_refused() {
        let mut signed = sign_issuer_directory(
            SESSION_TOKEN_DIRECTORY_PATH,
            BODY.to_owned(),
            &server_key(),
            1_700_000_000,
        );
        signed.directory = r#"{"issuer_name":"warren","keys":[{"epoch":1}]}"#.to_owned();
        let json = serde_json::to_string(&signed).expect("serialize");
        let err = verify_signed_issuer_directory(&json, SESSION_TOKEN_DIRECTORY_PATH, &[&pin()])
            .expect_err("a key slipped into the body must not verify");
        assert!(matches!(err, IssuerDirectoryError::BadSignature), "{err}");
    }

    #[test]
    fn a_directory_of_another_class_is_refused() {
        let err = verify_signed_issuer_directory(
            &signed_json(BROWSER_PROXY_DIRECTORY_PATH),
            SESSION_TOKEN_DIRECTORY_PATH,
            &[&pin()],
        )
        .expect_err("a browser-proxy directory must not admit session tokens");
        assert!(matches!(err, IssuerDirectoryError::PathMismatch), "{err}");
    }

    #[test]
    fn a_directory_signed_by_an_unpinned_key_is_refused() {
        let other = SigningKey::from_bytes(&[0x22; 32]);
        let signed = sign_issuer_directory(
            SESSION_TOKEN_DIRECTORY_PATH,
            BODY.to_owned(),
            &other,
            1_700_000_000,
        );
        let json = serde_json::to_string(&signed).expect("serialize");
        let err = verify_signed_issuer_directory(&json, SESSION_TOKEN_DIRECTORY_PATH, &[&pin()])
            .expect_err("only the pinned server key signs directories");
        assert!(
            matches!(err, IssuerDirectoryError::ServerPubkeyMismatch { .. }),
            "{err}"
        );
    }

    #[test]
    fn an_unsigned_directory_body_is_refused() {
        let err = verify_signed_issuer_directory(BODY, SESSION_TOKEN_DIRECTORY_PATH, &[&pin()])
            .expect_err("the plain body is not an envelope");
        assert!(matches!(err, IssuerDirectoryError::Json(_)), "{err}");
    }

    #[test]
    fn an_oversized_input_is_refused_before_parsing() {
        let big = " ".repeat(envelope::MAX_VERIFY_INPUT_LEN + 1);
        let err = verify_signed_issuer_directory(&big, SESSION_TOKEN_DIRECTORY_PATH, &[])
            .expect_err("size gate");
        assert!(matches!(err, IssuerDirectoryError::InputTooLarge), "{err}");
    }

    #[test]
    fn an_unknown_version_is_refused() {
        let mut signed = sign_issuer_directory(
            SESSION_TOKEN_DIRECTORY_PATH,
            BODY.to_owned(),
            &server_key(),
            1_700_000_000,
        );
        signed.version = 2;
        let json = serde_json::to_string(&signed).expect("serialize");
        let err = verify_signed_issuer_directory(&json, SESSION_TOKEN_DIRECTORY_PATH, &[&pin()])
            .expect_err("unknown version");
        assert!(
            matches!(err, IssuerDirectoryError::UnsupportedVersion { got: 2 }),
            "{err}"
        );
    }

    #[test]
    fn freshness_bounds_expiry_and_clock_skew() {
        let v = VerifiedIssuerDirectory {
            directory: String::new(),
            signed_at: 1_000,
            expires_at: 1_000 + ISSUER_DIRECTORY_TTL_SECS,
        };
        assert!(v.is_fresh_at(1_000));
        assert!(
            !v.is_fresh_at(1_000 + ISSUER_DIRECTORY_TTL_SECS),
            "expired at expires_at"
        );
        assert!(
            v.is_fresh_at(1_000 - ISSUER_DIRECTORY_MAX_CLOCK_AHEAD_SECS),
            "a verifier a few minutes behind still accepts"
        );
        assert!(
            !v.is_fresh_at(1_000 - ISSUER_DIRECTORY_MAX_CLOCK_AHEAD_SECS - 1),
            "a signature from further in the future is refused"
        );
    }
}
