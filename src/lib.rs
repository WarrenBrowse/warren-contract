//! Warren client<->server contract: the single source of truth the client SDK
//! and the backend both depend on, so the wire contract cannot drift.
//!
//! - [`ss58`]: wallet-identity address codec (Warren prefix `13295`, `wb…`).
//! - [`auth`]: the `X-Warren-*` request-signing rule (header names,
//!   canonical message, client-side signer).
//! - [`account_keys`]: the key sets of accounts, nodes and administrators,
//!   their registration, succession and the account move.
//! - [`auth_v2`]: authentication `/v2`, one composite-signed login and a
//!   session bound to a device and an audience.
//! - [`dto`]: the HTTP `/v1` API request/response types.
//! - [`release`]: the offline-signed exit-release manifest (fleet update
//!   authority).
//! - [`product`]: product/deployment anchors (API URL, pinned keys) and the one
//!   env-var name that overrides each.
//! - [`crate::env`]: shared environment-value parsing (lenient boolean knobs).
//! - [`phase`]: the connection-phase reduction that decides the "protected"
//!   green state, shared by the app and the browser extension.
//! - [`killswitch`]: the kill-switch fail-state matrix (what the block must do
//!   when its controller goes away), shared by every client.
//! - [`fallback`]: the canonical anti-censorship HTTP fallback attempt
//!   sequence.
//! - [`pf_attribution`]: the port-forward attribution tag and the
//!   entitlement envelope carried in the NAT-PMP credential trailer.
//! - [`route_kem`]: the API's signature over the route KEM key it serves in
//!   the session token directory.
//! - [`v3_read`]: what a client needs to read the `/v3` signed documents,
//!   the `404`-only fallback rule, sticky once a route served a verified
//!   document, and the anchor it follows through its succession chain.
//!
//! The `warren-discovery` workspace member (crate `warren-discovery-core`)
//! carries the signed relay list / roster / multi-hop directory formats and
//! the relay selector.

pub mod account_keys;
pub mod auth;
pub mod auth_v2;
pub mod device_revocation;
pub mod dto;
pub mod env;
pub mod envelope;
pub mod fallback;
pub mod killswitch;
pub mod pf_attribution;
pub mod phase;
pub mod product;
pub mod release;
pub mod route_kem;
pub mod route_kem_v2;
pub mod ss58;
pub mod v3_read;

/// Redacts an untrusted input for error display: at most the first 8
/// chars, then an ellipsis. No-log discipline: a value that failed
/// validation can be identity material (pubkey, address) or a mispasted
/// secret, so an error message must never echo it in full.
#[must_use]
pub fn redact(s: &str) -> String {
    const KEEP: usize = 8;
    if s.chars().count() <= KEEP {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(KEEP).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn redact_keeps_short_values_intact() {
        assert_eq!(redact("wb"), "wb");
        assert_eq!(redact("12345678"), "12345678");
    }

    #[test]
    fn redact_truncates_long_values_to_a_prefix() {
        assert_eq!(redact("123456789"), "12345678…");
        let key = "a".repeat(64);
        assert_eq!(redact(&key), format!("{}…", "a".repeat(8)));
    }
}
