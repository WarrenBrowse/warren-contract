//! Signed exit-release manifest: the update authority for the exit fleet.
//!
//! An exit only swaps its binary for a manifest that (a) verifies against
//! the OFFLINE admin roster key pinned on the node, (b) carries a
//! `generation` strictly above the last one the node applied
//! (anti-rollback), and (c) has not passed `expires_at` (anti-freeze /
//! anti-replay). warren-api merely stores and relays the manifest: a
//! compromised backend cannot mint one.
//!
//! Signature preimage: the canonical `serde_json` encoding of the
//! manifest fields WITHOUT `signature_hex`, in declaration order. Same
//! recipe as the signed relay list; any field reorder/rename/retype is a
//! wire break and requires bumping [`RELEASE_MANIFEST_VERSION`], never
//! mutating the v1 shape (golden vector pins it).
//!
//! The manifest `/2` ([`SignedReleaseManifestV2`]) carries a signature set
//! (plan rule R3) by the keys of a [`ReleaseAnchor`] in place of the single
//! Ed25519 signature. A reader dispatches on `version` alone and never reads
//! a `/2` as a `/1`; [`ReleaseAcceptance`] says whether the frozen `/1` form
//! is still accepted beside it. The wclaude update manifest `/2` is signed
//! the same way, its set detached ([`verify_wclaude_manifest`]). The golden
//! vector `vectors/release_manifest_v2.json` pins both.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use warrenguard_suite::signature::{
    AnchorKey, Hedge, HolderSeed, JsonSetEntry, KeyClass, KeyError, KeyPurpose, PublicKey,
    SetRefusal, SignatureSet, SigningKey as SetSigningKey, Verification, evaluate,
};
use warrenguard_suite::{PolicyRow, SigAlg, SigPolicy};

use crate::redact;

/// Current manifest format version.
pub const RELEASE_MANIFEST_VERSION: u32 = 1;

/// Maximum accepted `json` input length for [`verify_release_manifest`].
/// The parse runs before any signature check, so this caps what an
/// unauthenticated payload can make the verifier allocate; a real
/// manifest is well under 1 KiB.
pub const MAX_MANIFEST_JSON_LEN: usize = 64 * 1024;

/// Signed release manifest (full wire form, embedded verbatim in the
/// exit heartbeat response and stored by warren-api).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReleaseManifest {
    /// Must equal [`RELEASE_MANIFEST_VERSION`].
    pub version: u32,
    /// Target build identifier, strict-matched against
    /// `warren-exit --version` after the swap (e.g. `v0.7.0-3-gabc1234`).
    pub release_version: String,
    /// Rollout channel (`stable`, `canary`, ...). Informational for the
    /// node; cohort routing is server-side state.
    pub channel: String,
    /// Lowercase hex SHA-256 of the musl binary this manifest authorizes.
    pub binary_sha256_hex: String,
    /// Exact byte size of the binary (second cheap integrity gate).
    pub binary_size: u64,
    /// Monotonic authority version. A node MUST reject a manifest whose
    /// `generation` is not strictly above the last one it applied
    /// (TUF rollback defense). Operator rollbacks re-sign the previous
    /// release under a NEW generation.
    pub generation: u64,
    /// Unix epoch seconds at which the manifest was signed.
    pub signed_at: u64,
    /// Unix epoch seconds after which the manifest MUST NOT be trusted.
    pub expires_at: u64,
    /// 64-char hex of the signing `VerifyingKey`; must match the pin on
    /// the node (`WARREN_ADMIN_ROSTER_PUBKEY`).
    pub signer_pubkey_hex: String,
    /// 128-char hex Ed25519 signature over the canonical preimage.
    pub signature_hex: String,
}

/// Signature preimage. **Critical field order**: must match
/// [`SignedReleaseManifest`] minus `signature_hex` so the canonical
/// bytes are exactly the signed JSON prefix. Any mutation = format
/// version rotation.
#[derive(Serialize)]
struct UnsignedReleaseManifest<'a> {
    version: u32,
    release_version: &'a str,
    channel: &'a str,
    binary_sha256_hex: &'a str,
    binary_size: u64,
    generation: u64,
    signed_at: u64,
    expires_at: u64,
    signer_pubkey_hex: &'a str,
}

/// Single home of the preimage bytes: both [`sign_release_manifest`] and
/// [`verify_release_manifest`] derive them from the same struct, so the
/// two sides cannot diverge on what is signed.
///
/// # Panics
///
/// Panics if `serde_json::to_vec` fails, which is infallible for this
/// owned-scalar schema.
fn canonical_preimage(m: &SignedReleaseManifest) -> Vec<u8> {
    let unsigned = UnsignedReleaseManifest {
        version: m.version,
        release_version: &m.release_version,
        channel: &m.channel,
        binary_sha256_hex: &m.binary_sha256_hex,
        binary_size: m.binary_size,
        generation: m.generation,
        signed_at: m.signed_at,
        expires_at: m.expires_at,
        signer_pubkey_hex: &m.signer_pubkey_hex,
    };
    serde_json::to_vec(&unsigned).expect("UnsignedReleaseManifest JSON serialization is infallible")
}

/// Result of a successful [`verify_release_manifest`]. The crate stays
/// pure (no clock): expiry and generation floors are enforced by the
/// caller with [`VerifiedRelease::is_expired`] and its persisted
/// high-water mark.
#[derive(Debug, Clone)]
pub struct VerifiedRelease {
    /// Target build identifier.
    pub release_version: String,
    /// Rollout channel.
    pub channel: String,
    /// Hex SHA-256 the staged binary must match.
    pub binary_sha256_hex: String,
    /// Exact binary size in bytes.
    pub binary_size: u64,
    /// Monotonic authority version (anti-rollback high-water mark).
    pub generation: u64,
    /// Unix epoch seconds the manifest was signed.
    pub signed_at: u64,
    /// Unix epoch seconds after which the manifest is stale.
    pub expires_at: u64,
}

impl VerifiedRelease {
    /// True if `now_unix_secs` is at or past the signed expiry.
    #[must_use]
    pub fn is_expired(&self, now_unix_secs: u64) -> bool {
        now_unix_secs >= self.expires_at
    }
}

/// Errors of the detached Ed25519 canonical-preimage recipe.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DetachedSignatureError {
    /// Invalid hex for the pubkey or the signature.
    #[error("invalid hex encoding")]
    InvalidHex,
    /// Signer pubkey is not a valid Ed25519 point.
    #[error("signer pubkey is not a valid Ed25519 point")]
    PubkeyNotOnCurve,
    /// Signature does not verify against the preimage.
    #[error("signature verification failed")]
    BadSignature,
}

/// Signs a canonical preimage, returning `(signer_pubkey_hex,
/// signature_hex)` in the shared wire encoding (lowercase hex, 64/128
/// chars). THE detached-signature recipe every signed Warren artifact
/// uses (release manifest here, node-agent bundle index, ...): one home so
/// consumers cannot drift on hex, curve or strictness handling.
#[must_use]
pub fn sign_canonical_preimage(preimage: &[u8], signer_key: &SigningKey) -> (String, String) {
    let signature = signer_key.sign(preimage);
    (
        hex::encode(signer_key.verifying_key().as_bytes()),
        hex::encode(signature.to_bytes()),
    )
}

/// Verifies a detached Ed25519 signature over a canonical preimage
/// (`verify_strict`, rejecting malleable/small-order forms). Counterpart
/// of [`sign_canonical_preimage`]; pin equality against the expected
/// signer stays with the caller (pin semantics are per-artifact).
///
/// # Errors
///
/// See [`DetachedSignatureError`]; every variant is a hard reject.
pub fn verify_canonical_preimage(
    preimage: &[u8],
    signer_pubkey_hex: &str,
    signature_hex: &str,
) -> Result<(), DetachedSignatureError> {
    let pubkey_bytes: [u8; 32] = hex::decode(signer_pubkey_hex)
        .map_err(|_| DetachedSignatureError::InvalidHex)?
        .try_into()
        .map_err(|_| DetachedSignatureError::InvalidHex)?;
    let pubkey = VerifyingKey::from_bytes(&pubkey_bytes)
        .map_err(|_| DetachedSignatureError::PubkeyNotOnCurve)?;
    let sig_bytes: [u8; 64] = hex::decode(signature_hex)
        .map_err(|_| DetachedSignatureError::InvalidHex)?
        .try_into()
        .map_err(|_| DetachedSignatureError::InvalidHex)?;
    let signature = Signature::from_bytes(&sig_bytes);
    pubkey
        .verify_strict(preimage, &signature)
        .map_err(|_| DetachedSignatureError::BadSignature)
}

/// Errors of the signed release manifest format.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReleaseError {
    /// Invalid JSON or unexpected structure.
    #[error("invalid signed release manifest: {0}")]
    Json(#[from] serde_json::Error),
    /// `version != RELEASE_MANIFEST_VERSION`.
    #[error(
        "unsupported release manifest version: {got} (expected {})",
        RELEASE_MANIFEST_VERSION
    )]
    UnsupportedVersion {
        /// Version actually received.
        got: u32,
    },
    /// The declared signer pubkey does not match the pinned one.
    /// Both values are redacted (no-log discipline).
    #[error("release signer pubkey mismatch: got {got}, expected {expected}")]
    SignerPubkeyMismatch {
        /// Redacted prefix of the pubkey announced in the manifest.
        got: String,
        /// Redacted prefix of the pinned pubkey.
        expected: String,
    },
    /// Invalid hex for `signer_pubkey_hex` or `signature_hex`.
    #[error("invalid hex encoding")]
    InvalidHex,
    /// Signer pubkey is not a valid Ed25519 point.
    #[error("release signer pubkey is not a valid Ed25519 point")]
    PubkeyNotOnCurve,
    /// Signature does not verify against the canonical preimage.
    #[error("release manifest signature verification failed")]
    BadSignature,
    /// Input longer than [`MAX_MANIFEST_JSON_LEN`], rejected before
    /// parsing (pre-authentication allocation cap).
    #[error("signed release manifest input too large: {got} bytes")]
    InputTooLarge {
        /// Length actually received.
        got: usize,
    },
    /// A `/1` manifest where [`ReleaseAcceptance::SignatureSetRequired`]
    /// holds.
    #[error("the release manifest /1 form is no longer accepted: a signature set is required")]
    LegacyFormRefused,
    /// A `/1` manifest and an anchor that pins no legacy signer.
    #[error("the release manifest /1 form has no pinned signer to verify against")]
    NoLegacyPin,
    /// A signature set entry without a suite, or with a key id or signature
    /// that is not hex.
    #[error("malformed release manifest signature set")]
    MalformedSignatures,
    /// The signature set leaves a clause of the release policy uncovered.
    #[error("release manifest signature set refused: {0}")]
    Uncovered(SetRefusal),
}

/// Version of the manifest whose authority is a signature set.
pub const RELEASE_MANIFEST_V2_VERSION: u32 = 2;

/// The domain the body of a `/2` exit release manifest opens with.
const EXIT_RELEASE_DOMAIN: &[u8] = b"warren/exit-release-manifest/v2\n";

/// The domain the body of a wclaude update manifest `/2` opens with.
const WCLAUDE_MANIFEST_DOMAIN: &[u8] = b"warren/wclaude-update-manifest/v2\n";

/// Signed release manifest `/2`: the `/1` fields without the Ed25519 signer,
/// and a signature set over the domain-separated canonical preimage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReleaseManifestV2 {
    /// Must equal [`RELEASE_MANIFEST_V2_VERSION`].
    pub version: u32,
    /// Target build identifier, as in `/1`.
    pub release_version: String,
    /// Environment the release is for, as in `/1`.
    pub channel: String,
    /// Lowercase hex SHA-256 of the binary.
    pub binary_sha256_hex: String,
    /// Exact byte size of the binary.
    pub binary_size: u64,
    /// Monotonic authority version (anti-rollback).
    pub generation: u64,
    /// Unix epoch seconds at which the manifest was signed.
    pub signed_at: u64,
    /// Unix epoch seconds after which the manifest MUST NOT be trusted.
    pub expires_at: u64,
    /// The signature set, every entry over the same body.
    pub signatures: Vec<JsonSetEntry>,
}

/// The preimage of `/2`: [`SignedReleaseManifestV2`] minus `signatures`, in
/// declaration order. Any mutation is a `/3`.
#[derive(Serialize)]
struct UnsignedReleaseManifestV2<'a> {
    version: u32,
    release_version: &'a str,
    channel: &'a str,
    binary_sha256_hex: &'a str,
    binary_size: u64,
    generation: u64,
    signed_at: u64,
    expires_at: u64,
}

/// What a release manifest authorizes, as a signer states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseTerms {
    /// Exact `--version` string of the binary.
    pub release_version: String,
    /// Environment the release is for.
    pub channel: String,
    /// Lowercase hex SHA-256 of the binary.
    pub binary_sha256_hex: String,
    /// Byte size of the binary.
    pub binary_size: u64,
    /// Catalogue generation.
    pub generation: u64,
    /// Unix epoch seconds of signing.
    pub signed_at: u64,
    /// Unix epoch seconds of expiry.
    pub expires_at: u64,
}

fn v2_body(m: &SignedReleaseManifestV2) -> Vec<u8> {
    let unsigned = UnsignedReleaseManifestV2 {
        version: m.version,
        release_version: &m.release_version,
        channel: &m.channel,
        binary_sha256_hex: &m.binary_sha256_hex,
        binary_size: m.binary_size,
        generation: m.generation,
        signed_at: m.signed_at,
        expires_at: m.expires_at,
    };
    let mut body = EXIT_RELEASE_DOMAIN.to_vec();
    // Infallible for this owned-scalar schema: an empty preimage would only
    // ever fail to verify.
    body.extend(serde_json::to_vec(&unsigned).unwrap_or_default());
    body
}

/// A release manifest of either form, read by its `version` alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseManifest {
    /// The frozen `/1` form, one Ed25519 signature.
    V1(SignedReleaseManifest),
    /// The `/2` form, a signature set.
    V2(SignedReleaseManifestV2),
}

#[derive(Deserialize)]
struct VersionProbe {
    version: u32,
}

impl From<SignedReleaseManifest> for ReleaseManifest {
    fn from(manifest: SignedReleaseManifest) -> Self {
        Self::V1(manifest)
    }
}

impl From<SignedReleaseManifestV2> for ReleaseManifest {
    fn from(manifest: SignedReleaseManifestV2) -> Self {
        Self::V2(manifest)
    }
}

impl ReleaseManifest {
    /// Parses a manifest of either form.
    ///
    /// # Errors
    ///
    /// [`ReleaseError::InputTooLarge`] above [`MAX_MANIFEST_JSON_LEN`],
    /// [`ReleaseError::Json`] for JSON that is not the form its `version`
    /// names, [`ReleaseError::UnsupportedVersion`] for another version.
    pub fn from_json(json: &str) -> Result<Self, ReleaseError> {
        if json.len() > MAX_MANIFEST_JSON_LEN {
            return Err(ReleaseError::InputTooLarge { got: json.len() });
        }
        match serde_json::from_str::<VersionProbe>(json)?.version {
            RELEASE_MANIFEST_VERSION => Ok(Self::V1(serde_json::from_str(json)?)),
            RELEASE_MANIFEST_V2_VERSION => Ok(Self::V2(serde_json::from_str(json)?)),
            got => Err(ReleaseError::UnsupportedVersion { got }),
        }
    }

    /// The generation the manifest claims, before any verification: the
    /// floor a node reads from the record of the release it runs.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        match self {
            Self::V1(m) => m.generation,
            Self::V2(m) => m.generation,
        }
    }

    /// The release the manifest claims, before any verification: a label
    /// for a status line, never an authorization.
    #[must_use]
    pub fn release_version(&self) -> &str {
        match self {
            Self::V1(m) => &m.release_version,
            Self::V2(m) => &m.release_version,
        }
    }
}

impl Serialize for ReleaseManifest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::V1(m) => m.serialize(serializer),
            Self::V2(m) => m.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for ReleaseManifest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        let version = value
            .get("version")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| serde::de::Error::missing_field("version"))?;
        let parsed = if version == u64::from(RELEASE_MANIFEST_VERSION) {
            serde_json::from_value(value).map(Self::V1)
        } else if version == u64::from(RELEASE_MANIFEST_V2_VERSION) {
            serde_json::from_value(value).map(Self::V2)
        } else {
            return Err(serde::de::Error::custom(
                "unsupported release manifest version",
            ));
        };
        parsed.map_err(serde::de::Error::custom)
    }
}

/// Which forms a release verifier accepts. The switch between them is a
/// release of the verifier, never a field of the manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseAcceptance {
    /// The frozen `/1` form by the legacy pin, or a `/2` whose set meets
    /// [`release_policy_row`]: the image that ships before the signer moves
    /// to `/2`.
    EitherForm,
    /// The `/2` form alone: the image that ships once every node accepts it.
    SignatureSetRequired,
}

/// The keys a release verifier holds: the legacy Ed25519 signer of the `/1`
/// form, and the anchor keys a `/2` set is verified against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAnchor {
    legacy_pin_hex: Option<String>,
    keys: Vec<AnchorKey>,
}

impl ReleaseAnchor {
    /// An anchor from its legacy pin (64 hex) and its keys.
    #[must_use]
    pub const fn new(legacy_pin_hex: Option<String>, keys: Vec<AnchorKey>) -> Self {
        Self {
            legacy_pin_hex,
            keys,
        }
    }

    /// An anchor from its legacy pin and the content of an anchor file
    /// ([`parse_anchor_file`]); every key of the file signs objects.
    ///
    /// # Errors
    ///
    /// As [`parse_anchor_file`].
    pub fn from_anchor_file(
        legacy_pin_hex: Option<String>,
        anchor_file: &str,
    ) -> Result<Self, AnchorFileError> {
        let keys = parse_anchor_file(anchor_file)?
            .into_iter()
            .map(|key| AnchorKey {
                key,
                purpose: KeyPurpose::Objects,
            })
            .collect();
        Ok(Self::new(legacy_pin_hex, keys))
    }

    /// The legacy pin, if any.
    #[must_use]
    pub fn legacy_pin_hex(&self) -> Option<&str> {
        self.legacy_pin_hex.as_deref()
    }

    /// The anchor keys.
    #[must_use]
    pub fn keys(&self) -> &[AnchorKey] {
        &self.keys
    }
}

/// The policy row every release document is verified under: the hybrid
/// policy, the anchor suite offered and accepted.
///
/// # Panics
///
/// Never: the row offers exactly what it accepts and its policy is not the
/// legacy one, the two conditions [`PolicyRow::new`] checks.
#[must_use]
pub fn release_policy_row() -> PolicyRow {
    PolicyRow::new(
        SigPolicy::Hybrid,
        vec![SigAlg::ANCHOR],
        vec![SigAlg::ANCHOR],
        Vec::new(),
    )
    .expect("a hybrid row offering what it accepts")
}

fn verify_set(
    keys: &[AnchorKey],
    body: &[u8],
    entries: &[JsonSetEntry],
) -> Result<(), SetCheckError> {
    let set = SignatureSet::from_json_entries(entries).map_err(|_| SetCheckError::Malformed)?;
    evaluate(
        keys,
        &release_policy_row(),
        body,
        &set,
        Verification::Object,
    )
    .map_err(SetCheckError::Uncovered)
}

enum SetCheckError {
    Malformed,
    Uncovered(SetRefusal),
}

impl From<SetCheckError> for ReleaseError {
    fn from(e: SetCheckError) -> Self {
        match e {
            SetCheckError::Malformed => Self::MalformedSignatures,
            SetCheckError::Uncovered(refusal) => Self::Uncovered(refusal),
        }
    }
}

/// Verifies a release manifest of either form against `anchor`, under
/// `acceptance`. A `/1` is checked as [`verify_release_manifest`] does,
/// against the anchor's legacy pin; a `/2` by its signature set.
///
/// # Errors
///
/// As [`verify_release_manifest`] for a `/1`, and
/// [`ReleaseError::LegacyFormRefused`], [`ReleaseError::NoLegacyPin`],
/// [`ReleaseError::MalformedSignatures`], [`ReleaseError::Uncovered`].
pub fn verify_release_manifest_under(
    json: &str,
    anchor: &ReleaseAnchor,
    acceptance: ReleaseAcceptance,
) -> Result<VerifiedRelease, ReleaseError> {
    match ReleaseManifest::from_json(json)? {
        ReleaseManifest::V1(_) => match acceptance {
            ReleaseAcceptance::SignatureSetRequired => Err(ReleaseError::LegacyFormRefused),
            ReleaseAcceptance::EitherForm => {
                let pin = anchor.legacy_pin_hex().ok_or(ReleaseError::NoLegacyPin)?;
                verify_release_manifest(json, pin)
            }
        },
        ReleaseManifest::V2(m) => {
            verify_set(anchor.keys(), &v2_body(&m), &m.signatures)?;
            Ok(VerifiedRelease {
                release_version: m.release_version,
                channel: m.channel,
                binary_sha256_hex: m.binary_sha256_hex,
                binary_size: m.binary_size,
                generation: m.generation,
                signed_at: m.signed_at,
                expires_at: m.expires_at,
            })
        }
    }
}

/// Why a release signer cannot sign.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SignerError {
    /// The key cannot be derived, or did not sign.
    #[error("release signer key: {0}")]
    Key(#[from] KeyError),
}

/// The signing key of a release document holder of `class` (plan rule R7:
/// one seed per key holder, the anchor suite derived under its label).
///
/// # Errors
///
/// [`SignerError::Key`] for a class label outside `[a-z0-9_]`.
pub fn release_signing_key(
    seed: &HolderSeed,
    class: &'static str,
) -> Result<SetSigningKey, SignerError> {
    Ok(SetSigningKey::derive(
        seed,
        KeyClass::new(class)?,
        SigAlg::ANCHOR,
        KeyPurpose::Objects,
    )?)
}

fn sign_entries(
    body: &[u8],
    signers: &[(&SetSigningKey, Hedge)],
) -> Result<Vec<JsonSetEntry>, SignerError> {
    let mut set = SignatureSet::default();
    for (key, rnd) in signers {
        set.sign(key, body, rnd)?;
    }
    Ok(set.to_json_entries())
}

/// Signs a release manifest `/2` for `terms`, one entry per signer, each
/// hedged with its own fresh [`Hedge`].
///
/// # Errors
///
/// [`SignerError::Key`] if a signer produced no signature.
pub fn sign_release_manifest_v2(
    terms: &ReleaseTerms,
    signers: &[(&SetSigningKey, Hedge)],
) -> Result<SignedReleaseManifestV2, SignerError> {
    let mut manifest = SignedReleaseManifestV2 {
        version: RELEASE_MANIFEST_V2_VERSION,
        release_version: terms.release_version.clone(),
        channel: terms.channel.clone(),
        binary_sha256_hex: terms.binary_sha256_hex.clone(),
        binary_size: terms.binary_size,
        generation: terms.generation,
        signed_at: terms.signed_at,
        expires_at: terms.expires_at,
        signatures: Vec::new(),
    };
    manifest.signatures = sign_entries(&v2_body(&manifest), signers)?;
    Ok(manifest)
}

/// Why a wclaude update manifest `/2` is refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WclaudeManifestError {
    /// The detached set is not a JSON array of entries.
    #[error("invalid wclaude manifest signature set: {0}")]
    Json(#[from] serde_json::Error),
    /// A set entry without a suite, or with a key id or signature that is
    /// not hex.
    #[error("malformed wclaude manifest signature set")]
    MalformedSignatures,
    /// The set leaves a clause of the release policy uncovered.
    #[error("wclaude manifest signature set refused: {0}")]
    Uncovered(SetRefusal),
}

fn wclaude_body(manifest: &[u8]) -> Vec<u8> {
    let mut body = WCLAUDE_MANIFEST_DOMAIN.to_vec();
    body.extend_from_slice(manifest);
    body
}

/// Verifies the detached signature set of a wclaude update manifest `/2`
/// over the manifest bytes as served. The manifest's own fields are the
/// launcher's to read once this holds.
///
/// # Errors
///
/// See [`WclaudeManifestError`]; every variant refuses the manifest.
pub fn verify_wclaude_manifest(
    manifest: &[u8],
    sigset_json: &str,
    keys: &[AnchorKey],
) -> Result<(), WclaudeManifestError> {
    let entries: Vec<JsonSetEntry> = serde_json::from_str(sigset_json)?;
    verify_set(keys, &wclaude_body(manifest), &entries).map_err(|e| match e {
        SetCheckError::Malformed => WclaudeManifestError::MalformedSignatures,
        SetCheckError::Uncovered(refusal) => WclaudeManifestError::Uncovered(refusal),
    })
}

/// Signs a wclaude update manifest `/2` and returns its detached set as the
/// JSON array the channel serves beside it.
///
/// # Errors
///
/// [`SignerError::Key`] if a signer produced no signature.
pub fn sign_wclaude_manifest(
    manifest: &[u8],
    signers: &[(&SetSigningKey, Hedge)],
) -> Result<String, SignerError> {
    let entries = sign_entries(&wclaude_body(manifest), signers)?;
    // Infallible: a list of string triples always serializes.
    Ok(serde_json::to_string(&entries).unwrap_or_default())
}

/// Why an anchor file is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AnchorFileError {
    /// A line is not `<suite text id> <public key hex>`.
    #[error("anchor file line {0} is not `<suite> <public key hex>`")]
    Line(usize),
    /// A key of a registered suite its decoder refuses.
    #[error("anchor file line {0} holds a key its suite refuses")]
    Key(usize),
}

/// Reads an anchor file: one key per line, `<suite text id> <public key
/// hex>`, with `#` comments and blank lines. A suite this build does not
/// know is skipped (it can verify nothing with it); an empty suite field
/// never names one.
///
/// # Errors
///
/// [`AnchorFileError::Line`] for a line of another shape or a key that is
/// not hex, [`AnchorFileError::Key`] for a key its suite's decoder refuses.
pub fn parse_anchor_file(text: &str) -> Result<Vec<PublicKey>, AnchorFileError> {
    let mut keys = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let number = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(suite), Some(key_hex), None) = (fields.next(), fields.next(), fields.next())
        else {
            return Err(AnchorFileError::Line(number));
        };
        let bytes = hex::decode(key_hex).map_err(|_| AnchorFileError::Line(number))?;
        let Ok(alg) = SigAlg::from_text_id(suite) else {
            continue;
        };
        keys.push(PublicKey::decode(alg, &bytes).map_err(|_| AnchorFileError::Key(number))?);
    }
    Ok(keys)
}

/// Signs a release manifest. Offline signer side only (`wapi
/// admin-sign-release`); the key never lives on warren-api.
///
/// # Panics
///
/// Panics if `serde_json::to_vec(&UnsignedReleaseManifest)` fails,
/// which is infallible for this owned-scalar schema.
#[must_use]
#[allow(clippy::too_many_arguments)] // mirrors sign_relay_list; a builder would obscure the frozen field order
pub fn sign_release_manifest(
    release_version: &str,
    channel: &str,
    binary_sha256_hex: &str,
    binary_size: u64,
    generation: u64,
    signed_at: u64,
    expires_at: u64,
    signer_key: &SigningKey,
) -> SignedReleaseManifest {
    let signer_pubkey_hex = hex::encode(signer_key.verifying_key().as_bytes());
    let mut manifest = SignedReleaseManifest {
        version: RELEASE_MANIFEST_VERSION,
        release_version: release_version.to_owned(),
        channel: channel.to_owned(),
        binary_sha256_hex: binary_sha256_hex.to_owned(),
        binary_size,
        generation,
        signed_at,
        expires_at,
        signer_pubkey_hex,
        signature_hex: String::new(),
    };
    let (_, signature_hex) = sign_canonical_preimage(&canonical_preimage(&manifest), signer_key);
    manifest.signature_hex = signature_hex;
    manifest
}

/// Verifies a signed release manifest against the pinned signer pubkey.
///
/// The pin is mandatory: every consumer of a manifest (warren-api,
/// warren-exit, warren-updater) knows exactly which key is allowed to
/// authorize releases; there is no TOFU mode for binaries.
///
/// # Errors
///
/// - [`ReleaseError::Json`]: invalid JSON.
/// - [`ReleaseError::UnsupportedVersion`]: format version mismatch.
/// - [`ReleaseError::SignerPubkeyMismatch`]: signer != pinned key.
/// - [`ReleaseError::InvalidHex`] / [`ReleaseError::PubkeyNotOnCurve`]:
///   malformed key/signature material.
/// - [`ReleaseError::BadSignature`]: signature does not verify.
/// - [`ReleaseError::InputTooLarge`]: input over [`MAX_MANIFEST_JSON_LEN`].
pub fn verify_release_manifest(
    json: &str,
    pinned_signer_pubkey_hex: &str,
) -> Result<VerifiedRelease, ReleaseError> {
    if json.len() > MAX_MANIFEST_JSON_LEN {
        return Err(ReleaseError::InputTooLarge { got: json.len() });
    }
    let signed: SignedReleaseManifest = serde_json::from_str(json)?;
    if signed.version != RELEASE_MANIFEST_VERSION {
        return Err(ReleaseError::UnsupportedVersion {
            got: signed.version,
        });
    }
    if !signed
        .signer_pubkey_hex
        .eq_ignore_ascii_case(pinned_signer_pubkey_hex)
    {
        return Err(ReleaseError::SignerPubkeyMismatch {
            got: redact(&signed.signer_pubkey_hex),
            expected: redact(pinned_signer_pubkey_hex),
        });
    }

    verify_canonical_preimage(
        &canonical_preimage(&signed),
        &signed.signer_pubkey_hex,
        &signed.signature_hex,
    )
    .map_err(|e| match e {
        DetachedSignatureError::InvalidHex => ReleaseError::InvalidHex,
        DetachedSignatureError::PubkeyNotOnCurve => ReleaseError::PubkeyNotOnCurve,
        DetachedSignatureError::BadSignature => ReleaseError::BadSignature,
    })?;

    Ok(VerifiedRelease {
        release_version: signed.release_version,
        channel: signed.channel,
        binary_sha256_hex: signed.binary_sha256_hex,
        binary_size: signed.binary_size,
        generation: signed.generation,
        signed_at: signed.signed_at,
        expires_at: signed.expires_at,
    })
}
