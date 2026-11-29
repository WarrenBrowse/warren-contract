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
//! and the set of keys a build for it pins. The production keys are not
//! provisioned yet, and the table says so by failing closed.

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
    const fn label(self) -> &'static str {
        match self {
            Anchor::ServerKey => "server signing key",
            Anchor::MultihopRoot => "multi-hop root key",
        }
    }
}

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

/// Server signing keys pinned by a beta build.
const BETA_SERVER_PUBKEYS_HEX: &[&str] = &[SERVER_PUBKEY_HEX];

/// Server signing keys pinned by a staging build. Staging's own key, so the
/// staging host holds no key any other environment trusts.
const STAGING_SERVER_PUBKEYS_HEX: &[&str] =
    &["c3faea010eb8f24476238314b3f2c6f1b4951bb9fafb117b59ab1f9e6598accb"];

/// Multi-hop root keys. Staging's directory is still minted with beta's
/// offline operational and root keys.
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
            // PRODUCTION KEY NOT PROVISIONED. Where it is generated and where
            // its offline half lives is the operator's decision. Until its
            // public half is written here and shipped in a client release, a
            // prod build trusts no server key at all, and no production stack
            // may sign.
            Environment::Prod => Err(UnprovisionedAnchor {
                environment: self,
                anchor: Anchor::ServerKey,
            }),
            Environment::Beta => Ok(BETA_SERVER_PUBKEYS_HEX),
            Environment::Staging => Ok(STAGING_SERVER_PUBKEYS_HEX),
        }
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
            // PRODUCTION ROOT NOT PROVISIONED, for the same reason as the
            // production server key.
            Environment::Prod => Err(UnprovisionedAnchor {
                environment: self,
                anchor: Anchor::MultihopRoot,
            }),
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
    fn the_production_server_key_fails_closed_until_it_is_provisioned() {
        assert_eq!(
            Environment::Prod.server_pubkeys_hex(),
            Err(UnprovisionedAnchor {
                environment: Environment::Prod,
                anchor: Anchor::ServerKey,
            }),
            "no production key exists yet: a prod build must refuse every signed list \
             rather than fall back to another environment's key"
        );
        assert_eq!(
            Environment::Prod.multihop_root_pubkeys_hex(),
            Err(UnprovisionedAnchor {
                environment: Environment::Prod,
                anchor: Anchor::MultihopRoot,
            })
        );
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
        let err = Environment::Prod.server_pubkeys_hex().unwrap_err();
        assert_eq!(
            err.to_string(),
            "the prod server signing key is not provisioned"
        );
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
