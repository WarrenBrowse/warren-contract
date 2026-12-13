//! Warren product / deployment anchors: the endpoints, the pinned keys, and the
//! single environment-variable name that overrides each one.
//!
//! Each of these is re-declared today across the app, iOS, the SDK family, the
//! TypeScript stack, the browser extension and the backend, and overridden by
//! several competing env-var names (`WARREN_API_URL` vs `WARREN_API_BASE`; four
//! different names for the server pin). A key rotation is therefore a
//! multi-repo edit where any missed copy fails closed. Declaring each anchor and
//! its ONE canonical override name here lets every consumer converge on a single
//! source of truth. The values are the production-proven ones the app already
//! ships; a generic deployer overrides them through the env names below.
//!
//! [`Environment`] is the per-environment table: each deployment's API host
//! and the set of keys a build for it pins. An environment with no key
//! answers [`UnprovisionedAnchor`] and fails closed.
//!
//! [`Environment::anchor_table`] is the typed form of the same anchors (plan
//! rule R5): each key with its suite, its purpose and its status, read from
//! one file per anchor under `src/anchors/<environment>/`, and the policy
//! rows a verifier applies. The `*_pubkeys_hex` lists are the legacy rows of
//! that table, kept for the frozen routes and held equal to it by test.

use warrenguard_suite::signature::{
    AnchorKey, KeyId, KeyPurpose, PublicKey, SuccessionError, TrustAnchor,
};
use warrenguard_suite::{PolicyRow, SigAlg, SigPolicy};

/// Production Warren HTTP API base URL (the `/v1` control plane).
pub const API_URL: &str = "https://api.warrenbrowse.com";

/// The one environment variable that overrides [`API_URL`]. The Dart/TS/
/// extension stacks historically read `WARREN_API_BASE`; this is the canonical
/// name they converge on.
pub const API_URL_ENV: &str = "WARREN_API_URL";

/// Ed25519 public key (64-char lowercase hex) that signs the `SignedRelayList`
/// served at `GET {API_URL}/v1/exits`. Clients pin it when verifying the
/// fetched or baked relay list, rejecting a list signed by any other key, so a
/// compromised or impersonating API cannot substitute the exit set.
///
/// This is the beta stack's key. Every client built before the per-environment
/// table pins it whatever its channel, so it stays here unchanged; new code
/// resolves the set for its own environment through
/// [`Environment::server_pubkeys_hex`].
pub const SERVER_PUBKEY_HEX: &str =
    "4c2c9253c426ae4db4cc88703f9ac802a020420c7fea6479c87af530ada72c3e";

/// The one environment variable that overrides [`SERVER_PUBKEY_HEX`]. Supersedes
/// the historical `WARREN_API_SERVER_PUBKEY` / `WARREN_SERVER_PIN` /
/// `WARREN_SERVER_PUBKEY_PIN` spellings.
pub const SERVER_PUBKEY_HEX_ENV: &str = "WARREN_SERVER_PUBKEY_HEX";

/// Ed25519 public key (64-char lowercase hex) of the multi-hop directory
/// **root** trust anchor: the offline key at the head of the directory PKI
/// chain (root, operational, per-node). Clients pin it so a directory that does
/// not chain to the Warren root is rejected.
///
/// The beta and staging root; new code resolves the set for its own
/// environment through [`Environment::multihop_root_pubkeys_hex`].
pub const MULTIHOP_ROOT_PUBKEY_HEX: &str =
    "33cd9279ad06d1ee884235e763b876fa70598094944bdcfb82375bd9aaa67b08";

/// The one environment variable that overrides [`MULTIHOP_ROOT_PUBKEY_HEX`]
/// (bench / key rotation). Supersedes the `WARREN_MULTIHOP_ROOT_PIN` spelling.
pub const MULTIHOP_ROOT_PUBKEY_ENV: &str = "WARREN_MULTIHOP_ROOT_PUBKEY";

/// Checkout / subscription-purchase site (warren-checkout). One home so a
/// client never sends the user to a stale `warrenbrowse.com/pricing` variant.
pub const CHECKOUT_URL: &str = "https://checkout.warrenbrowse.com/";

/// The product `User-Agent` every Warren client sends on API calls. One shared
/// versionless token (the production app's proven value) so the API cannot
/// distinguish client kinds or builds from the UA: uniformity IS the
/// fingerprint-minimization. SDK HTTP paths that cannot set a UA (browser
/// `fetch` drops it) simply keep the platform default.
pub const USER_AGENT: &str = "warren-app";

/// A Warren deployment. Each one is a separate stack with its own API host and
/// its own server signing key, so a client resolves every trust anchor from
/// the environment it was built for and never from another one's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Environment {
    /// The production stack.
    Prod,
    /// The public beta stack.
    Beta,
    /// The internal staging stack (payments bench and joint test bed). It
    /// ships no artifact, but a staging build pins its anchors like any other.
    Staging,
}

/// A trust anchor a client pins per environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Anchor {
    /// The warren-api server signing key: it signs `GET /v1/exits`, the
    /// multi-hop directory envelope and the CRL every exit obeys.
    ServerKey,
    /// The offline root of the multi-hop directory PKI chain.
    MultihopRoot,
}

impl Anchor {
    /// Every anchor of the table, in a fixed order.
    pub const ALL: [Anchor; 2] = [Anchor::ServerKey, Anchor::MultihopRoot];

    const fn label(self) -> &'static str {
        match self {
            Anchor::ServerKey => "server signing key",
            Anchor::MultihopRoot => "multi-hop root key",
        }
    }

    /// Stable lowercase name, the last component of the anchor's subject
    /// and of its seed and key file names.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Anchor::ServerKey => "server",
            Anchor::MultihopRoot => "multihop_root",
        }
    }

    /// The key class its keys are derived under (plan rule R7), the first
    /// component of their derivation labels.
    #[must_use]
    pub const fn key_class(self) -> &'static str {
        match self {
            Anchor::ServerKey => "server",
            Anchor::MultihopRoot => "root",
        }
    }
}

/// Whether a key of an anchor signs the documents of today's routes or only
/// those of the frozen ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyStatus {
    /// Signs the documents of the routes whose signature is a set (plan
    /// rule R3), and its anchor's succession statements.
    Current,
    /// The Ed25519 key of the frozen routes (relay list `/v1` and `/v2`,
    /// directory `/v1` and `/v2`, and every document of the same
    /// generation). A set never counts it: the policy of a frozen route
    /// lives in that route's own verifier.
    Legacy,
}

impl KeyStatus {
    fn from_text(text: &str) -> Option<Self> {
        match text {
            "current" => Some(Self::Current),
            "legacy" => Some(Self::Legacy),
            _ => None,
        }
    }
}

/// One key of an anchor, as the table compiles it: suite, purpose, status
/// and the public key in hex. A file of the table says the suite of each
/// key by its text id (plan rule R12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorKeyEntry {
    /// The signature suite.
    pub alg: SigAlg,
    /// What the key signs for its holder.
    pub purpose: KeyPurpose,
    /// Which routes the key serves.
    pub status: KeyStatus,
    /// The encoded public key, lowercase hex.
    pub public_key_hex: &'static str,
}

impl AnchorKeyEntry {
    /// The key id of plan rule R3.
    ///
    /// # Errors
    ///
    /// [`AnchorTableError`] when the key is not hex or its decoder refuses
    /// it.
    pub fn key_id(&self) -> Result<KeyId, AnchorTableError> {
        Ok(self.public_key()?.key_id())
    }

    /// The key as a row of its table file,
    /// `<status> <purpose> <suite text id> <public key hex>`: the layout
    /// other-language copies of the table are compared in.
    #[must_use]
    pub fn row(&self) -> String {
        let status = match self.status {
            KeyStatus::Current => "current",
            KeyStatus::Legacy => "legacy",
        };
        format!(
            "{status} {} {} {}",
            self.purpose.text_id(),
            self.alg.text_id(),
            self.public_key_hex
        )
    }

    fn public_key(&self) -> Result<PublicKey, AnchorTableError> {
        let bytes = hex::decode(self.public_key_hex).map_err(|_| AnchorTableError)?;
        PublicKey::decode(self.alg, &bytes).map_err(|_| AnchorTableError)
    }
}

/// A row of the anchor table does not parse: it cannot happen for a table
/// its tests read, and is refused rather than read as an empty anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the compiled anchor table holds a malformed row")]
pub struct AnchorTableError;

/// Why a client could not follow an anchor's succession chain.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AnchorFollowError {
    /// The compiled table does not parse.
    #[error(transparent)]
    Table(AnchorTableError),
    /// A statement of the chain is refused.
    #[error("succession refused: {0}")]
    Succession(SuccessionError),
}

/// Path of the succession chain of one anchor, `{anchor}` its
/// [`Anchor::name`]. Public, and needs no signature of its own: each
/// statement is signed by the generation it replaces.
pub const ANCHOR_SUCCESSION_PATH_V3: &str = "/v3/anchors/{anchor}/succession";

/// The body served at [`ANCHOR_SUCCESSION_PATH_V3`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AnchorSuccessionChain {
    /// The anchor's subject, `warren/<environment>/<anchor>`.
    pub subject: String,
    /// The signed statements, oldest first, each in hex.
    pub statements_hex: Vec<String>,
}

/// One anchor of one environment (plan rule R5): its subject, the
/// generation the build ships, its typed key set and the policies its
/// verifiers apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorTable {
    environment: Environment,
    anchor: Anchor,
    generation: u64,
    keys: &'static str,
}

impl AnchorTable {
    /// The environment.
    #[must_use]
    pub const fn environment(&self) -> Environment {
        self.environment
    }

    /// The anchor.
    #[must_use]
    pub const fn anchor(&self) -> Anchor {
        self.anchor
    }

    /// The subject its succession statements name:
    /// `warren/<environment>/<anchor>`.
    #[must_use]
    pub fn subject(&self) -> String {
        format!("warren/{}/{}", self.environment.name(), self.anchor.name())
    }

    /// The generation of the key set this build ships.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// The policies a verifier of this anchor applies: documents under
    /// [`SigPolicy::Hybrid`], succession statements under
    /// [`SigPolicy::HybridWithHashAnchor`] (the frozen routes' policy is
    /// their own verifier's).
    #[must_use]
    pub const fn accepted_policies(&self) -> [SigPolicy; 2] {
        [SigPolicy::Hybrid, SigPolicy::HybridWithHashAnchor]
    }

    /// Every key of the anchor, the legacy ones included.
    ///
    /// # Errors
    ///
    /// [`AnchorTableError`] for a row that does not parse.
    pub fn keys(&self) -> Result<Vec<AnchorKeyEntry>, AnchorTableError> {
        self.keys
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                let mut fields = line.split_ascii_whitespace();
                let mut next = || fields.next().ok_or(AnchorTableError);
                let status = KeyStatus::from_text(next()?).ok_or(AnchorTableError)?;
                let purpose = match next()? {
                    "objects" => KeyPurpose::Objects,
                    "succession_only" => KeyPurpose::SuccessionOnly,
                    _ => return Err(AnchorTableError),
                };
                let alg = SigAlg::from_text_id(next()?).map_err(|_| AnchorTableError)?;
                let public_key_hex = next()?;
                if fields.next().is_some() {
                    return Err(AnchorTableError);
                }
                Ok(AnchorKeyEntry {
                    alg,
                    purpose,
                    status,
                    public_key_hex,
                })
            })
            .collect()
    }

    /// The Ed25519 keys of the frozen routes, lowercase hex.
    ///
    /// # Errors
    ///
    /// [`AnchorTableError`] for a row that does not parse.
    pub fn legacy_keys_hex(&self) -> Result<Vec<&'static str>, AnchorTableError> {
        Ok(self
            .keys()?
            .into_iter()
            .filter(|key| key.status == KeyStatus::Legacy)
            .map(|key| key.public_key_hex)
            .collect())
    }

    /// The anchor a verifier of the routes whose signature is a set holds:
    /// the current keys at the shipped generation. A client that has
    /// replayed succession statements holds a later one
    /// ([`TrustAnchor::replay`] with [`Self::succession_row`]).
    ///
    /// # Errors
    ///
    /// [`AnchorTableError`] for a row that does not parse.
    pub fn trust_anchor(&self) -> Result<TrustAnchor, AnchorTableError> {
        let keys = self
            .keys()?
            .into_iter()
            .filter(|key| key.status == KeyStatus::Current)
            .map(|key| {
                Ok(AnchorKey {
                    key: key.public_key()?,
                    purpose: key.purpose,
                })
            })
            .collect::<Result<Vec<_>, AnchorTableError>>()?;
        Ok(TrustAnchor::new(
            self.subject().into_bytes(),
            self.generation,
            keys,
        ))
    }

    /// The anchor a client reaches by replaying `chain` (the signed
    /// statements its server publishes, oldest first) from the shipped
    /// generation, under [`Self::succession_row`]. Statements at or below
    /// the shipped generation are skipped, so a client reads the whole
    /// published chain whatever generation it shipped with.
    ///
    /// # Errors
    ///
    /// [`AnchorFollowError::Table`] for a row that does not parse,
    /// [`AnchorFollowError::Succession`] for the first statement refused: the
    /// client then keeps verifying with the anchor it already holds.
    pub fn follow<'a>(
        &self,
        chain: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<TrustAnchor, AnchorFollowError> {
        self.follow_under(&self.succession_row(), chain)
    }

    /// [`Self::follow`] under `row`: the compiled succession row narrowed at
    /// start by a runtime setting, or a row retiring a family (plan rule
    /// R14).
    ///
    /// # Errors
    ///
    /// As [`Self::follow`].
    pub fn follow_under<'a>(
        &self,
        row: &PolicyRow,
        chain: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<TrustAnchor, AnchorFollowError> {
        let mut anchor = self.trust_anchor().map_err(AnchorFollowError::Table)?;
        for signed in chain {
            match anchor.apply(row, signed) {
                Ok(()) | Err(SuccessionError::StaleGeneration) => {}
                Err(refusal) => return Err(AnchorFollowError::Succession(refusal)),
            }
        }
        Ok(anchor)
    }

    /// The policy row a document of this anchor is verified under: one
    /// signature of the anchor suite covering a post-quantum and a classical
    /// family (policy `0x0002`).
    ///
    /// # Panics
    ///
    /// Never: the row offers what it accepts and is not the legacy policy,
    /// the two refusals of [`PolicyRow::new`].
    #[must_use]
    pub fn object_row(&self) -> PolicyRow {
        PolicyRow::new(
            SigPolicy::Hybrid,
            vec![SigAlg::ANCHOR],
            vec![SigAlg::ANCHOR],
            Vec::new(),
        )
        .expect("a hybrid row offering what it accepts")
    }

    /// The policy row a succession statement of this anchor is verified
    /// under: policy `0x0003`, the anchor suite and the hash-based key
    /// together, so a stolen or broken composite key cannot name its own
    /// successor.
    ///
    /// # Panics
    ///
    /// Never, as [`Self::object_row`].
    #[must_use]
    pub fn succession_row(&self) -> PolicyRow {
        PolicyRow::new(
            SigPolicy::HybridWithHashAnchor,
            vec![SigAlg::ANCHOR],
            vec![SigAlg::ANCHOR, SigAlg::OPERATOR_HASH_ANCHOR],
            Vec::new(),
        )
        .expect("a hybrid row offering what it accepts")
    }
}

const PROD_SERVER_KEYS: &str = include_str!("anchors/prod/server.keys");
const PROD_MULTIHOP_ROOT_KEYS: &str = include_str!("anchors/prod/multihop_root.keys");
const BETA_SERVER_KEYS: &str = include_str!("anchors/beta/server.keys");
const BETA_MULTIHOP_ROOT_KEYS: &str = include_str!("anchors/beta/multihop_root.keys");
const STAGING_SERVER_KEYS: &str = include_str!("anchors/staging/server.keys");
const STAGING_MULTIHOP_ROOT_KEYS: &str = include_str!("anchors/staging/multihop_root.keys");

/// The anchor exists in no released form for this environment yet. A caller
/// treats it as "trust nothing": it refuses every list, directory or CRL it
/// would have verified, and never substitutes another environment's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the {} {} is not provisioned", .environment.name(), .anchor.label())]
pub struct UnprovisionedAnchor {
    /// The environment whose anchor is missing.
    pub environment: Environment,
    /// Which anchor is missing.
    pub anchor: Anchor,
}

/// Server signing keys pinned by a production build.
const PROD_SERVER_PUBKEYS_HEX: &[&str] =
    &["f8712a9b80a663ba2a1f2fe37520346930745e4c4bcb69151d577f652e3cfc78"];

/// Server signing keys pinned by a beta build.
const BETA_SERVER_PUBKEYS_HEX: &[&str] = &[SERVER_PUBKEY_HEX];

/// Server signing keys pinned by a staging build. Staging's own key, so the
/// staging host holds no key any other environment trusts.
const STAGING_SERVER_PUBKEYS_HEX: &[&str] =
    &["c3faea010eb8f24476238314b3f2c6f1b4951bb9fafb117b59ab1f9e6598accb"];

/// Multi-hop root keys. Production has a root of its own; staging's directory
/// is still minted with beta's offline operational and root keys.
const PROD_MULTIHOP_ROOT_PUBKEYS_HEX: &[&str] =
    &["b615ca773fef303678955afb2f92ea3aacbc0a6181a04a2eccea1c1759e7d0d1"];
const BETA_MULTIHOP_ROOT_PUBKEYS_HEX: &[&str] = &[MULTIHOP_ROOT_PUBKEY_HEX];
const STAGING_MULTIHOP_ROOT_PUBKEYS_HEX: &[&str] = &[MULTIHOP_ROOT_PUBKEY_HEX];

impl Environment {
    /// Every environment, in a fixed order.
    pub const ALL: [Environment; 3] = [Environment::Prod, Environment::Beta, Environment::Staging];

    /// Stable lowercase name, the spelling of `WARREN_PRODUCT_ENV` and of an
    /// exit manifest's `ENV`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Environment::Prod => "prod",
            Environment::Beta => "beta",
            Environment::Staging => "staging",
        }
    }

    /// The environment spelled exactly `name` (lowercase, untrimmed), or
    /// `None`: an unrecognized selector must never fall back to a guess.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|env| env.name() == name)
    }

    /// Base URL of the environment's warren-api (the `/v1` control plane).
    #[must_use]
    pub const fn api_url(self) -> &'static str {
        match self {
            Environment::Prod => API_URL,
            Environment::Beta => "https://api.beta.warrenbrowse.com",
            Environment::Staging => "https://api.staging.warrenbrowse.com",
        }
    }

    /// The server signing keys (64-char lowercase hex) a build for this
    /// environment accepts. A signature by ANY key of the set verifies, which
    /// is how a rotation runs: the next key joins the set in a client release,
    /// the stack switches once that release is out, and the old key leaves in
    /// a later release.
    ///
    /// # Errors
    ///
    /// [`UnprovisionedAnchor`] for an environment that has no key yet.
    pub const fn server_pubkeys_hex(self) -> Result<&'static [&'static str], UnprovisionedAnchor> {
        match self {
            Environment::Prod => Ok(PROD_SERVER_PUBKEYS_HEX),
            Environment::Beta => Ok(BETA_SERVER_PUBKEYS_HEX),
            Environment::Staging => Ok(STAGING_SERVER_PUBKEYS_HEX),
        }
    }

    /// The typed table of `anchor` for this environment (plan rule R5): the
    /// legacy Ed25519 keys of the frozen routes, the composite keys that sign
    /// every route whose signature is a set, and the hash-based key that
    /// co-signs the anchor's succession statements.
    ///
    /// # Errors
    ///
    /// [`UnprovisionedAnchor`] for an environment that has no key yet.
    pub const fn anchor_table(self, anchor: Anchor) -> Result<AnchorTable, UnprovisionedAnchor> {
        let keys = match (self, anchor) {
            (Environment::Prod, Anchor::ServerKey) => PROD_SERVER_KEYS,
            (Environment::Prod, Anchor::MultihopRoot) => PROD_MULTIHOP_ROOT_KEYS,
            (Environment::Beta, Anchor::ServerKey) => BETA_SERVER_KEYS,
            (Environment::Beta, Anchor::MultihopRoot) => BETA_MULTIHOP_ROOT_KEYS,
            (Environment::Staging, Anchor::ServerKey) => STAGING_SERVER_KEYS,
            (Environment::Staging, Anchor::MultihopRoot) => STAGING_MULTIHOP_ROOT_KEYS,
        };
        Ok(AnchorTable {
            environment: self,
            anchor,
            generation: 1,
            keys,
        })
    }

    /// The multi-hop directory root keys (64-char lowercase hex) a build for
    /// this environment accepts. Same set semantics as
    /// [`Environment::server_pubkeys_hex`].
    ///
    /// # Errors
    ///
    /// [`UnprovisionedAnchor`] for an environment that has no root yet.
    pub const fn multihop_root_pubkeys_hex(
        self,
    ) -> Result<&'static [&'static str], UnprovisionedAnchor> {
        match self {
            Environment::Prod => Ok(PROD_MULTIHOP_ROOT_PUBKEYS_HEX),
            Environment::Beta => Ok(BETA_MULTIHOP_ROOT_PUBKEYS_HEX),
            Environment::Staging => Ok(STAGING_MULTIHOP_ROOT_PUBKEYS_HEX),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_ed25519_pin(hex_str: &str) -> bool {
        hex_str.len() == 64
            && hex_str
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            && hex::decode(hex_str).map(|b| b.len()) == Ok(32)
    }

    #[test]
    fn pins_are_valid_ed25519_public_keys() {
        assert!(
            is_ed25519_pin(SERVER_PUBKEY_HEX),
            "server pin must be 32-byte lowercase hex (a rotation typo must not slip through)"
        );
        assert!(
            is_ed25519_pin(MULTIHOP_ROOT_PUBKEY_HEX),
            "multihop root pin must be 32-byte lowercase hex"
        );
    }

    #[test]
    fn every_environment_round_trips_through_its_name() {
        for env in Environment::ALL {
            assert_eq!(Environment::from_name(env.name()), Some(env));
        }
        assert_eq!(Environment::Prod.name(), "prod");
        assert_eq!(Environment::Beta.name(), "beta");
        assert_eq!(Environment::Staging.name(), "staging");
    }

    #[test]
    fn an_unknown_environment_name_resolves_to_none() {
        for raw in ["", "Prod", "BETA", "production", "bench", " beta"] {
            assert_eq!(
                Environment::from_name(raw),
                None,
                "{raw:?} must not select an environment: a guessed channel picks the wrong keys"
            );
        }
    }

    #[test]
    fn each_environment_names_its_own_api_host() {
        assert_eq!(Environment::Prod.api_url(), API_URL);
        assert_eq!(
            Environment::Beta.api_url(),
            "https://api.beta.warrenbrowse.com"
        );
        assert_eq!(
            Environment::Staging.api_url(),
            "https://api.staging.warrenbrowse.com"
        );
    }

    #[test]
    fn production_pins_its_own_keys_and_no_other_environments() {
        assert_eq!(
            Environment::Prod.server_pubkeys_hex(),
            Ok(&["f8712a9b80a663ba2a1f2fe37520346930745e4c4bcb69151d577f652e3cfc78"][..]),
            "a prod build pins the production server key generated on 2026-12-13"
        );
        assert_eq!(
            Environment::Prod.multihop_root_pubkeys_hex(),
            Ok(&["b615ca773fef303678955afb2f92ea3aacbc0a6181a04a2eccea1c1759e7d0d1"][..])
        );
        for other in [Environment::Beta, Environment::Staging] {
            assert_ne!(
                Environment::Prod.server_pubkeys_hex(),
                other.server_pubkeys_hex(),
                "production must never trust a key another environment's host holds"
            );
            assert_ne!(
                Environment::Prod.multihop_root_pubkeys_hex(),
                other.multihop_root_pubkeys_hex()
            );
        }
    }

    #[test]
    fn each_legacy_pin_is_the_legacy_row_of_its_anchor_table() {
        for env in Environment::ALL {
            for (anchor, pins) in [
                (Anchor::ServerKey, env.server_pubkeys_hex()),
                (Anchor::MultihopRoot, env.multihop_root_pubkeys_hex()),
            ] {
                let pins = pins.expect("provisioned");
                let legacy: Vec<&str> = env
                    .anchor_table(anchor)
                    .expect("provisioned")
                    .keys()
                    .expect("parses")
                    .iter()
                    .filter(|k| k.alg == SigAlg::Ed25519Legacy)
                    .map(|k| k.public_key_hex)
                    .collect();
                assert_eq!(
                    legacy, pins,
                    "{env:?} {anchor:?}: the frozen routes and the typed table pin one key"
                );
            }
        }
    }

    #[test]
    fn beta_keeps_the_key_every_shipped_client_pins() {
        assert_eq!(
            Environment::Beta.server_pubkeys_hex(),
            Ok(&[SERVER_PUBKEY_HEX][..]),
            "every installed beta client pins SERVER_PUBKEY_HEX: moving beta off it \
             is a dual-pin rotation, never a table edit"
        );
        assert_eq!(
            Environment::Beta.multihop_root_pubkeys_hex(),
            Ok(&[MULTIHOP_ROOT_PUBKEY_HEX][..])
        );
    }

    #[test]
    fn staging_signs_with_a_key_of_its_own() {
        assert_eq!(
            Environment::Staging.server_pubkeys_hex(),
            Ok(&["c3faea010eb8f24476238314b3f2c6f1b4951bb9fafb117b59ab1f9e6598accb"][..])
        );
    }

    #[test]
    fn no_server_key_is_trusted_by_two_environments() {
        let mut seen: Vec<(&str, Environment)> = Vec::new();
        for env in Environment::ALL {
            let Ok(keys) = env.server_pubkeys_hex() else {
                continue;
            };
            assert!(
                !keys.is_empty(),
                "{env:?}: a provisioned pin set is never empty"
            );
            for key in keys {
                assert!(
                    is_ed25519_pin(key),
                    "{env:?}: every pinned server key is 32-byte lowercase hex"
                );
                if let Some((_, other)) = seen.iter().find(|(k, _)| k == key) {
                    panic!(
                        "{env:?} and {other:?} share a server key: a request or list \
                         signed for one would verify on the other"
                    );
                }
                seen.push((key, env));
            }
        }
    }

    #[test]
    fn every_pinned_root_key_is_well_formed() {
        for env in Environment::ALL {
            if let Ok(keys) = env.multihop_root_pubkeys_hex() {
                assert!(
                    !keys.is_empty(),
                    "{env:?}: a provisioned root set is never empty"
                );
                assert!(keys.iter().all(|k| is_ed25519_pin(k)), "{env:?}");
            }
        }
    }

    #[test]
    fn an_unprovisioned_anchor_names_the_environment_and_the_anchor() {
        let err = UnprovisionedAnchor {
            environment: Environment::Prod,
            anchor: Anchor::ServerKey,
        };
        assert_eq!(
            err.to_string(),
            "the prod server signing key is not provisioned"
        );
    }

    #[test]
    fn every_provisioned_anchor_has_its_typed_keys_and_keeps_its_legacy_pins() {
        for env in Environment::ALL {
            for anchor in Anchor::ALL {
                let table = env.anchor_table(anchor).expect("provisioned");
                let keys = table.keys().expect("the table parses");
                let current = |alg: SigAlg, purpose: KeyPurpose| {
                    keys.iter()
                        .filter(|k| {
                            k.status == KeyStatus::Current && k.alg == alg && k.purpose == purpose
                        })
                        .count()
                };
                assert_eq!(
                    current(SigAlg::ANCHOR, KeyPurpose::Objects),
                    1,
                    "{env:?} {anchor:?}: one composite key signs the documents"
                );
                assert_eq!(
                    current(SigAlg::OPERATOR_HASH_ANCHOR, KeyPurpose::SuccessionOnly),
                    1,
                    "{env:?} {anchor:?}: one hash-based key co-signs its successions"
                );
                for key in &keys {
                    key.key_id().expect("every key decodes under its suite");
                    assert!(
                        key.status == KeyStatus::Current || key.alg == SigAlg::Ed25519Legacy,
                        "only the Ed25519 keys of the frozen routes are legacy"
                    );
                }
                let pinned = match anchor {
                    Anchor::ServerKey => env.server_pubkeys_hex(),
                    Anchor::MultihopRoot => env.multihop_root_pubkeys_hex(),
                }
                .expect("provisioned");
                assert_eq!(
                    table.legacy_keys_hex().expect("parses"),
                    pinned,
                    "{env:?} {anchor:?}: the legacy rows are the pins every shipped client holds"
                );
                assert_eq!(
                    table.subject(),
                    format!("warren/{}/{}", env.name(), anchor.name())
                );
                assert_eq!(
                    table.trust_anchor().expect("decodes").keys().len(),
                    2,
                    "the set verifier holds the current keys and no legacy one"
                );
            }
        }
    }

    #[test]
    fn no_current_key_is_held_by_two_anchors_or_two_environments() {
        let mut seen: Vec<KeyId> = Vec::new();
        for env in Environment::ALL {
            for anchor in Anchor::ALL {
                let table = env.anchor_table(anchor).expect("provisioned");
                for key in table.keys().expect("parses") {
                    if key.status != KeyStatus::Current {
                        continue;
                    }
                    let id = key.key_id().expect("decodes");
                    assert!(
                        !seen.contains(&id),
                        "{env:?} {anchor:?}: a key of one anchor signs for no other (rule R16)"
                    );
                    seen.push(id);
                }
            }
        }
    }

    #[test]
    fn every_key_prints_back_as_the_row_of_its_file() {
        for env in Environment::ALL {
            for anchor in Anchor::ALL {
                let table = env.anchor_table(anchor).expect("provisioned");
                let file: Vec<&str> = table
                    .keys
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty() && !line.starts_with('#'))
                    .collect();
                let printed: Vec<String> = table
                    .keys()
                    .expect("parses")
                    .iter()
                    .map(AnchorKeyEntry::row)
                    .collect();
                assert_eq!(printed, file, "{env:?} {anchor:?}");
            }
        }
    }

    #[test]
    fn a_malformed_row_is_refused_and_never_read_as_an_empty_anchor() {
        for keys in [
            "current objects",
            "current nobody mldsa87_ecdsa_p384_sha512 00",
            "sometimes objects mldsa87_ecdsa_p384_sha512 00",
            "current objects not_a_suite 00",
            "current objects mldsa87_ecdsa_p384_sha512 00 trailing",
        ] {
            let table = AnchorTable {
                environment: Environment::Beta,
                anchor: Anchor::ServerKey,
                generation: 1,
                keys,
            };
            assert_eq!(table.keys(), Err(AnchorTableError), "{keys:?}");
        }
        let undecodable = AnchorTable {
            environment: Environment::Beta,
            anchor: Anchor::ServerKey,
            generation: 1,
            keys: "current objects mldsa87_ecdsa_p384_sha512 00",
        };
        assert_eq!(undecodable.trust_anchor().err(), Some(AnchorTableError));
    }

    mod succession {
        use warrenguard_suite::signature::{
            HolderSeed, KeyClass, SetRefusal, SignatureSet, SignedSuccession, SigningKey,
            SuccessionStatement, UncoveredReason,
        };
        use warrenguard_suite::{Family, Requirement};

        use super::super::*;

        struct Holder {
            composite: SigningKey,
            hash: SigningKey,
        }

        fn holder(label: u8) -> Holder {
            let class = KeyClass::new("root").expect("a class");
            Holder {
                composite: SigningKey::derive(
                    &HolderSeed::from_bytes([label; 32]),
                    class,
                    SigAlg::ANCHOR,
                    KeyPurpose::Objects,
                )
                .expect("a key"),
                hash: SigningKey::derive(
                    &HolderSeed::from_bytes([label ^ 0x80; 32]),
                    class,
                    SigAlg::OPERATOR_HASH_ANCHOR,
                    KeyPurpose::SuccessionOnly,
                )
                .expect("a key"),
            }
        }

        fn line(key: &SigningKey) -> String {
            let purpose = match key.purpose() {
                KeyPurpose::Objects => "objects",
                _ => "succession_only",
            };
            format!(
                "current {purpose} {} {}\n",
                key.alg().text_id(),
                hex::encode(key.public_key().as_bytes())
            )
        }

        /// A table shipping `holder` at generation 1, as a client build does.
        fn shipped(holder: &Holder) -> AnchorTable {
            let keys = format!("{}{}", line(&holder.composite), line(&holder.hash));
            AnchorTable {
                environment: Environment::Staging,
                anchor: Anchor::MultihopRoot,
                generation: 1,
                keys: Box::leak(keys.into_boxed_str()),
            }
        }

        fn statement(
            table: &AnchorTable,
            generation: u64,
            next: &[&SigningKey],
            signers: &[&SigningKey],
        ) -> Vec<u8> {
            let keys = next
                .iter()
                .map(|key| AnchorKey {
                    key: key.public_key().clone(),
                    purpose: key.purpose(),
                })
                .collect();
            let signers: Vec<(&SigningKey, [u8; 32])> =
                signers.iter().map(|key| (*key, [9; 32])).collect();
            SignedSuccession::sign(
                &SuccessionStatement {
                    subject: table.subject().into_bytes(),
                    generation,
                    keys,
                },
                &signers,
            )
            .expect("signed")
            .encode()
        }

        fn refusal(result: Result<TrustAnchor, AnchorFollowError>) -> SetRefusal {
            match result {
                Err(AnchorFollowError::Succession(SuccessionError::Uncovered(refusal))) => refusal,
                other => panic!("expected an uncovered requirement, got {other:?}"),
            }
        }

        #[test]
        fn a_client_two_generations_behind_replays_both_statements() {
            let (first, second, third) = (holder(1), holder(2), holder(3));
            let table = shipped(&first);
            let chain = [
                statement(
                    &table,
                    2,
                    &[&second.composite, &second.hash],
                    &[&first.composite, &first.hash],
                ),
                statement(
                    &table,
                    3,
                    &[&third.composite, &third.hash],
                    &[&second.composite, &second.hash],
                ),
            ];
            let anchor = table
                .follow(chain.iter().map(Vec::as_slice))
                .expect("both statements replay");
            assert_eq!(anchor.generation(), 3);

            let mut set = SignatureSet::default();
            set.sign(&third.composite, b"a document", &[1; 32])
                .expect("signed");
            anchor
                .verify_object(&table.object_row(), b"a document", &set)
                .expect("the generation-3 key signs for the anchor");
            let mut stale = SignatureSet::default();
            stale
                .sign(&first.composite, b"a document", &[1; 32])
                .expect("signed");
            assert!(
                anchor
                    .verify_object(&table.object_row(), b"a document", &stale)
                    .is_err(),
                "once replayed, the shipped generation signs nothing"
            );
            assert_eq!(
                table
                    .follow(chain.iter().map(Vec::as_slice))
                    .expect("replays")
                    .generation(),
                anchor.generation(),
                "the published chain is read whole by every client"
            );
        }

        #[test]
        fn a_statement_signed_by_a_retired_family_alone_is_refused() {
            // A policy row retiring P-384 (one data change, rule R14): the
            // composite then counts for its lattice half alone, and a
            // statement it signs with the hash-based key no longer covers a
            // classical family.
            let (first, second) = (holder(1), holder(2));
            let table = shipped(&first);
            let chain = [statement(
                &table,
                2,
                &[&second.composite, &second.hash],
                &[&first.composite, &first.hash],
            )];
            let retiring = PolicyRow::new(
                SigPolicy::HybridWithHashAnchor,
                vec![SigAlg::ANCHOR],
                vec![SigAlg::ANCHOR, SigAlg::OPERATOR_HASH_ANCHOR],
                vec![Family::P384],
            )
            .expect("a row");
            let refused = refusal(table.follow_under(&retiring, chain.iter().map(Vec::as_slice)));
            assert_eq!(refused.reason, UncoveredReason::FamilyRetired(Family::P384));
        }

        #[test]
        fn a_statement_signed_by_the_current_key_set_without_the_hash_based_anchor_is_refused() {
            let (first, second) = (holder(1), holder(2));
            let table = shipped(&first);
            let chain = [statement(
                &table,
                2,
                &[&second.composite, &second.hash],
                &[&first.composite],
            )];
            let refused = refusal(table.follow(chain.iter().map(Vec::as_slice)));
            assert_eq!(
                refused.requirement,
                Requirement::Family(Family::HashFunctions)
            );
            assert_eq!(refused.reason, UncoveredReason::NoSignature);
        }

        #[test]
        fn a_statement_under_the_legacy_policy_is_refused() {
            let (first, second) = (holder(1), holder(2));
            let table = shipped(&first);
            let chain = [statement(
                &table,
                2,
                &[&second.composite, &second.hash],
                &[&first.composite, &first.hash],
            )];
            assert_eq!(
                table.follow_under(
                    &PolicyRow::frozen_legacy(vec![SigAlg::Ed25519Legacy]),
                    chain.iter().map(Vec::as_slice)
                ),
                Err(AnchorFollowError::Succession(SuccessionError::LegacyPolicy))
            );
        }

        #[test]
        fn the_agility_drill_suite_rotates_an_anchor_through_the_table() {
            let first = holder(1);
            let drill = SigningKey::derive(
                &HolderSeed::from_bytes([7; 32]),
                KeyClass::new("root").expect("a class"),
                SigAlg::AgilityDrill,
                KeyPurpose::Objects,
            )
            .expect("a key");
            let table = shipped(&first);
            let chain = [statement(
                &table,
                2,
                &[&drill, &first.hash],
                &[&first.composite, &first.hash],
            )];
            let row = PolicyRow::new(
                SigPolicy::HybridWithHashAnchor,
                vec![SigAlg::ANCHOR, SigAlg::AgilityDrill],
                vec![
                    SigAlg::ANCHOR,
                    SigAlg::AgilityDrill,
                    SigAlg::OPERATOR_HASH_ANCHOR,
                ],
                Vec::new(),
            )
            .expect("a row");
            let anchor = table
                .follow_under(&row, chain.iter().map(Vec::as_slice))
                .expect("the drill suite enters the anchor through the statement");
            let mut set = SignatureSet::default();
            set.sign(&drill, b"document", &[2; 32]).expect("signed");
            let objects = PolicyRow::new(
                SigPolicy::Hybrid,
                vec![SigAlg::AgilityDrill],
                vec![SigAlg::AgilityDrill],
                Vec::new(),
            )
            .expect("a row");
            anchor
                .verify_object(&objects, b"document", &set)
                .expect("the drill key signs for the anchor");
        }
    }

    #[test]
    fn urls_are_https() {
        for url in [API_URL, CHECKOUT_URL] {
            assert!(url.starts_with("https://"), "{url} must be https");
        }
    }

    #[test]
    fn user_agent_is_the_versionless_product_token() {
        assert_eq!(USER_AGENT, "warren-app");
        assert!(
            !USER_AGENT.chars().any(|c| c.is_ascii_digit() || c == '/'),
            "the product UA must stay versionless: a version component would let \
             the API fingerprint client builds"
        );
    }

    #[test]
    fn override_env_names_are_the_single_canonical_spelling() {
        // Pins the one-name-per-anchor contract: a regression to a competing
        // spelling (e.g. WARREN_API_BASE) breaks this test on purpose.
        assert_eq!(API_URL_ENV, "WARREN_API_URL");
        assert_eq!(SERVER_PUBKEY_HEX_ENV, "WARREN_SERVER_PUBKEY_HEX");
        assert_eq!(MULTIHOP_ROOT_PUBKEY_ENV, "WARREN_MULTIHOP_ROOT_PUBKEY");
    }
}
