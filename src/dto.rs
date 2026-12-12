//! Shared wire-format DTOs for `warren-api` (HTTP server) and
//! `warren-api-client` (HTTP client). Pulled out of the two crates to
//! eliminate the drift surface: every wire DTO is defined exactly once
//! here, so a missed field can no longer break compatibility silently
//! between the two sides.
//!
//! This crate intentionally keeps a minimal dependency footprint
//! (`serde` only): both the server (which would otherwise force an
//! `axum` + SQL transitive on every client) and the client (which would
//! otherwise pay the cost of compiling the server) can depend on it
//! cheaply.
//!
//! # House rule: encoding an absent optional field
//!
//! New optional fields use `#[serde(default, skip_serializing_if =
//! "Option::is_none")]` (absent on the wire when `None`). A minority of
//! older fields serialize `null` or use empty-string-as-absent; those
//! encodings are frozen wire behavior for their DTOs, do not copy them
//! into new fields.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
pub use warrenguard_wire::ExitId;

use crate::pf_attribution::AttributionTag;
use crate::release::ReleaseManifest;

// ---------------------------------------------------------------------------
// Validation newtypes. Owning the shape rules here lets every DTO that
// embeds these fields get serde-level validation for free: a malformed
// `pubkey_hex` is rejected before the handler runs.
// ---------------------------------------------------------------------------

const PUBKEY_HEX_LEN: usize = 64;
const TOKEN_ID_HEX_LEN: usize = 12;
const COUNTRY_CODE_LEN: usize = 2;

fn default_true() -> bool {
    true
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

// The validating `TryFrom<&str>` stays hand-written per newtype (it is
// the type's whole contract); everything downstream of it is identical
// plumbing, generated here so the four newtypes cannot drift apart.
macro_rules! validated_string_impls {
    ($ty:ident) => {
        impl $ty {
            /// Borrowed view of the raw validated string.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $ty {
            type Error = ValidationError;
            fn try_from(s: String) -> Result<Self, Self::Error> {
                Self::try_from(s.as_str())
            }
        }

        impl FromStr for $ty {
            type Err = ValidationError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::try_from(s)
            }
        }

        impl From<$ty> for String {
            fn from(v: $ty) -> Self {
                v.0
            }
        }

        impl AsRef<str> for $ty {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl std::ops::Deref for $ty {
            type Target = str;
            fn deref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

/// Errors raised by the validation newtypes when they receive a
/// malformed string. The payload carries only a redacted prefix of the
/// input (see [`crate::redact`]): a rejected value can be identity
/// material or a mispasted secret, so it is never echoed in full
/// (no-log discipline).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ValidationError {
    /// Pubkey string is not 64 lowercase hex chars.
    #[error("invalid pubkey hex: {0}")]
    InvalidPubkey(String),
    /// Pubkey string is not a valid Warren SS58 address (`wb…`): bad
    /// base58, wrong network prefix, or checksum mismatch.
    #[error("invalid Warren SS58 pubkey: {0}")]
    InvalidPubkeySs58(String),
    /// Token id is not 12 lowercase hex chars.
    #[error("invalid token id: {0}")]
    InvalidTokenId(String),
    /// Country code is not 2 ASCII letters.
    #[error("invalid country code: {0}")]
    InvalidCountryCode(String),
    /// Payment-method string is not one of the known wire tokens.
    #[error("unknown payment method: {0}")]
    InvalidPaymentMethod(String),
    /// Currency string is not one of the known wire tokens.
    #[error("unknown currency: {0}")]
    InvalidCurrency(String),
    /// A CRL revocation reason contains a line break, which would make
    /// the signed canonical message ambiguous (see
    /// [`crl_canonical_message`]).
    #[error("CRL reason contains a line break: {0}")]
    InvalidCrlReason(String),
    /// An announcement call-to-action URL is not a plain `https` link
    /// (wrong scheme, userinfo, non-ASCII, whitespace, or over the cap).
    #[error("invalid announcement CTA url: {0}")]
    InvalidCtaUrl(String),
    /// A sealed-to-API blob is not a `v1` or `v2` sealed blob in base64url
    /// without padding ([`sealed_to_api_version`]). Carries nothing of the
    /// input: a blob is an anchor handle, and doc 107 keeps it out of every
    /// log.
    #[error("invalid sealed blob: expected a v1 or v2 sealed blob as base64url without padding")]
    InvalidSealedToApi,
    /// A device id is not exactly [`DEVICE_ID_LEN`] bytes of base64url
    /// without padding.
    #[error("invalid device id: expected {DEVICE_ID_LEN} bytes as base64url without padding")]
    InvalidDeviceId,
}

/// Currency of the received payment. Used by the pricing policy to map
/// `amount_units -> duration_secs`. Wire form is uppercase ASCII
/// (`"EUR"`, `"SAT"`, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
#[allow(clippy::upper_case_acronyms)]
pub enum Currency {
    /// Euro (ISO 4217), smallest unit: cent.
    EUR,
    /// US dollar (ISO 4217), smallest unit: cent.
    USD,
    /// Bitcoin, denominated in whole BTC.
    BTC,
    /// Monero, denominated in whole XMR.
    XMR,
    /// Bitcoin satoshi (the on-wire unit for Lightning amounts).
    SAT,
    /// Romanian leu (ISO 4217), smallest unit: ban.
    RON,
    /// Canadian dollar (ISO 4217), smallest unit: cent.
    CAD,
    /// Pound sterling (ISO 4217), smallest unit: penny.
    GBP,
    /// Swiss franc (ISO 4217), smallest unit: rappen.
    CHF,
    /// Polkadot, denominated in whole DOT. Smallest unit is the planck
    /// (10 decimals: `1 DOT = 10^10 planck`).
    DOT,
    /// Solana, denominated in whole SOL. Smallest unit is the lamport
    /// (9 decimals: `1 SOL = 10^9 lamport`).
    SOL,
    /// Zcash, denominated in whole ZEC. Smallest unit is the zatoshi
    /// (8 decimals: `1 ZEC = 10^8 zatoshi`).
    ZEC,
    /// USD Coin (6 decimals on every supported chain).
    USDC,
    /// Tether USD (6 decimals on every supported chain).
    USDT,
    /// Global Dollar (6 decimals on Solana SPL).
    USDG,
    /// Sky Dollar (6 decimals on Solana SPL).
    USDS,
    /// Euro Coin (6 decimals on Solana SPL).
    EURC,
    /// Ether, denominated in whole ETH. Smallest unit is the token's own
    /// base unit on the chain that carried the payment.
    ETH,
    /// BNB, denominated in whole BNB.
    BNB,
    /// XRP, denominated in whole XRP.
    XRP,
}

impl Currency {
    /// Parse an uppercase wire token into the matching variant.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::InvalidCurrency`] carrying only a redacted
    /// prefix of the input: the value is untrusted and could be a mispasted
    /// secret (no-log discipline).
    pub fn from_wire(s: &str) -> Result<Self, ValidationError> {
        match s {
            "EUR" => Ok(Self::EUR),
            "USD" => Ok(Self::USD),
            "BTC" => Ok(Self::BTC),
            "XMR" => Ok(Self::XMR),
            "SAT" => Ok(Self::SAT),
            "RON" => Ok(Self::RON),
            "CAD" => Ok(Self::CAD),
            "GBP" => Ok(Self::GBP),
            "CHF" => Ok(Self::CHF),
            "DOT" => Ok(Self::DOT),
            "SOL" => Ok(Self::SOL),
            "ZEC" => Ok(Self::ZEC),
            "USDC" => Ok(Self::USDC),
            "USDT" => Ok(Self::USDT),
            "USDG" => Ok(Self::USDG),
            "USDS" => Ok(Self::USDS),
            "EURC" => Ok(Self::EURC),
            "ETH" => Ok(Self::ETH),
            "BNB" => Ok(Self::BNB),
            "XRP" => Ok(Self::XRP),
            other => Err(ValidationError::InvalidCurrency(crate::redact(other))),
        }
    }

    /// Uppercase ASCII wire token (`"EUR"`, `"SAT"`, ...).
    #[must_use]
    pub fn as_wire(&self) -> &'static str {
        match self {
            Self::EUR => "EUR",
            Self::USD => "USD",
            Self::BTC => "BTC",
            Self::XMR => "XMR",
            Self::SAT => "SAT",
            Self::RON => "RON",
            Self::CAD => "CAD",
            Self::GBP => "GBP",
            Self::CHF => "CHF",
            Self::DOT => "DOT",
            Self::SOL => "SOL",
            Self::ZEC => "ZEC",
            Self::USDC => "USDC",
            Self::USDT => "USDT",
            Self::USDG => "USDG",
            Self::USDS => "USDS",
            Self::EURC => "EURC",
            Self::ETH => "ETH",
            Self::BNB => "BNB",
            Self::XRP => "XRP",
        }
    }
}

impl fmt::Display for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_wire())
    }
}

/// Public lookup id of an enrollment token. 12 lowercase hex chars
/// (= 48 bits of entropy). Safe to log; never carries secret material.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TokenId(String);

impl TokenId {
    /// Build directly from already-trusted bytes. Used by the
    /// enrollment crate which produces the bytes itself.
    ///
    /// # Panics
    ///
    /// Panics if `hex` is not 12 lowercase hex chars: the caller
    /// promised trusted input, so a malformed value is a broken
    /// invariant, not a recoverable error.
    #[doc(hidden)]
    #[must_use]
    pub fn from_hex_validated(hex: String) -> Self {
        assert!(
            is_lower_hex(&hex, TOKEN_ID_HEX_LEN),
            "TokenId::from_hex_validated requires 12 lowercase hex chars"
        );
        Self(hex)
    }
}

impl TryFrom<&str> for TokenId {
    type Error = ValidationError;
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        if !is_lower_hex(s, TOKEN_ID_HEX_LEN) {
            return Err(ValidationError::InvalidTokenId(crate::redact(s)));
        }
        Ok(Self(s.to_owned()))
    }
}

validated_string_impls!(TokenId);

/// Ed25519 public key, hex-encoded. 64 lowercase hex chars. The
/// canonical Warren identity surface for users, exits, and admins.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PubkeyHex(String);

impl TryFrom<&str> for PubkeyHex {
    type Error = ValidationError;
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        if !is_lower_hex(s, PUBKEY_HEX_LEN) {
            return Err(ValidationError::InvalidPubkey(crate::redact(s)));
        }
        Ok(Self(s.to_owned()))
    }
}

validated_string_impls!(PubkeyHex);

impl AsRef<[u8]> for PubkeyHex {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// Warren wallet/account identity public key, SS58-encoded (`wb…`). This
/// is the canonical string surface for the **identity** pubkey that signs
/// requests via the `X-Warren-PubKey` header - the wallet user, and any
/// exit/admin that authenticates through the shared verifier. The same 32
/// raw Ed25519 bytes back it; only the text encoding is SS58 (network
/// prefix `13295`, Blake2b checksum).
///
/// Construction validates the full address (base58 + prefix + checksum)
/// via the canonical [`crate::ss58`] codec, so a malformed
/// pubkey is rejected at `serde_json::from_str` time rather than at apply
/// time on a store-lookup path. Category-C infrastructure pubkeys (exit
/// descriptor keys, relay keys, HPKE keys) stay hex - see [`PubkeyHex`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PubkeySs58(String);

impl PubkeySs58 {
    /// Decode the address back to the 32 raw Ed25519 bytes at the crypto
    /// boundary. Infallible because the value was validated on
    /// construction; a failure here would mean the invariant was broken.
    ///
    /// # Panics
    ///
    /// Panics if the stored address is not a valid Warren SS58 address,
    /// which cannot happen for a value built through the validating
    /// constructors.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        crate::ss58::decode(&self.0)
            .expect("PubkeySs58 holds a validated SS58 address by construction")
    }
}

impl TryFrom<&str> for PubkeySs58 {
    type Error = ValidationError;
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        if crate::ss58::is_valid(s) {
            Ok(Self(s.to_owned()))
        } else {
            Err(ValidationError::InvalidPubkeySs58(crate::redact(s)))
        }
    }
}

validated_string_impls!(PubkeySs58);

/// A Warren account address in either form, `wb…` or `wq…`
/// ([`crate::ss58::AccountAddress`]), for a member that names an account
/// rather than a key, such as an admin listing. Never a member an exit
/// reads: an exit admits by Ed25519 key, and an exit built before `wq…`
/// addresses refuses a payload that carries one where it reads a
/// [`PubkeySs58`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AccountSs58(String);

impl TryFrom<&str> for AccountSs58 {
    type Error = ValidationError;
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        if crate::ss58::AccountAddress::decode(s).is_ok() {
            Ok(Self(s.to_owned()))
        } else {
            Err(ValidationError::InvalidPubkeySs58(crate::redact(s)))
        }
    }
}

validated_string_impls!(AccountSs58);

/// A key-set account address (`wq…`): the hash of an account's first key
/// set, with no Ed25519 key behind it. The subscriber feeds carry these
/// accounts in members of their own, typed with this so a `wb…` key never
/// lands there and a `wq…` address never lands in a [`PubkeySs58`] member.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct KeySetAddressSs58(String);

impl TryFrom<&str> for KeySetAddressSs58 {
    type Error = ValidationError;
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        if matches!(
            crate::ss58::AccountAddress::decode(s),
            Ok(crate::ss58::AccountAddress::KeySet(_))
        ) {
            Ok(Self(s.to_owned()))
        } else {
            Err(ValidationError::InvalidPubkeySs58(crate::redact(s)))
        }
    }
}

validated_string_impls!(KeySetAddressSs58);

/// ISO 3166-1 alpha-2 country code (2 ASCII letters, uppercased on
/// construction so the lookup is canonical).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CountryCode(String);

impl TryFrom<&str> for CountryCode {
    type Error = ValidationError;
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        if s.len() != COUNTRY_CODE_LEN || !s.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(ValidationError::InvalidCountryCode(crate::redact(s)));
        }
        Ok(Self(s.to_ascii_uppercase()))
    }
}

validated_string_impls!(CountryCode);

// ---------------------------------------------------------------------------
// Payment method.
// ---------------------------------------------------------------------------

/// Payment method tag echoed by the admin voucher endpoints.
/// `#[serde(rename_all = "lowercase")]` is part of the wire contract -
/// any case change is a breaking compat regression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PaymentMethod {
    /// Bitcoin Lightning Network.
    Lightning,
    /// Monero.
    Monero,
    /// Bank card (Stripe).
    Card,
    /// Physical cash.
    Cash,
    /// On-chain Bitcoin.
    Bitcoin,
    /// Manual admin creation (tests, staging, free comps).
    Manual,
    /// Apple App Store (StoreKit 2).
    #[serde(rename = "appstore")]
    AppStore,
    /// Google Play Store (Play Billing).
    #[serde(rename = "googleplay")]
    GooglePlay,
    /// PayPal (processed through Stripe).
    Paypal,
    /// Polkadot (DOT), self-hosted watcher against a third-party RPC
    /// (doc 91 SS3.3/SS3.5: never a self-hosted node, no privacy gain).
    Polkadot,
    /// Solana (SOL) via Solana Pay, self-hosted watcher against a
    /// third-party RPC (doc 91 SS3.4/SS3.5: same reasoning as Polkadot).
    /// Also covers SPL-token payments on the same rail: the method names
    /// the rail, [`Currency`] names the settled asset.
    Solana,
    /// Zcash (ZEC), shielded receiving through diversified addresses,
    /// watched over a third-party wallet/indexer RPC (doc 91 SS3.7).
    Zcash,
}

impl PaymentMethod {
    /// Parse a lowercase wire string into the matching variant.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::InvalidPaymentMethod`] carrying only a
    /// redacted prefix of the input: the value is untrusted and could be
    /// a mispasted secret (no-log discipline).
    pub fn from_wire(s: &str) -> Result<Self, ValidationError> {
        match s {
            "lightning" => Ok(Self::Lightning),
            "monero" => Ok(Self::Monero),
            "card" => Ok(Self::Card),
            "cash" => Ok(Self::Cash),
            "bitcoin" => Ok(Self::Bitcoin),
            "manual" => Ok(Self::Manual),
            "appstore" => Ok(Self::AppStore),
            "googleplay" => Ok(Self::GooglePlay),
            "paypal" => Ok(Self::Paypal),
            "polkadot" => Ok(Self::Polkadot),
            "solana" => Ok(Self::Solana),
            "zcash" => Ok(Self::Zcash),
            other => Err(ValidationError::InvalidPaymentMethod(crate::redact(other))),
        }
    }

    /// Lowercase wire form (`"lightning"`, ...).
    #[must_use]
    pub fn as_wire(&self) -> &'static str {
        match self {
            Self::Lightning => "lightning",
            Self::Monero => "monero",
            Self::Card => "card",
            Self::Cash => "cash",
            Self::Bitcoin => "bitcoin",
            Self::Manual => "manual",
            Self::AppStore => "appstore",
            Self::GooglePlay => "googleplay",
            Self::Paypal => "paypal",
            Self::Polkadot => "polkadot",
            Self::Solana => "solana",
            Self::Zcash => "zcash",
        }
    }
}

impl std::fmt::Display for PaymentMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_wire())
    }
}

// ---------------------------------------------------------------------------
// Mobile payments (Apple StoreKit 2 + Google Play Billing).
// ---------------------------------------------------------------------------

/// `POST /v1/payments/apple/init` response. The client passes this
/// token to StoreKit as the `appAccountToken` UUID when initiating the
/// in-app purchase. Apple includes it verbatim in the signed JWS
/// transaction so the backend can map the receipt back to the Warren
/// pubkey without Apple ever seeing the pubkey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitApplePaymentResponse {
    /// UUID v4 string (lowercase, hyphenated) to pass to StoreKit.
    pub app_account_token: String,
}

/// `POST /v1/payments/apple/check` request body. The client extracts
/// the JWS representation from the verified StoreKit transaction and
/// sends it here for server-side validation + subscription credit.
#[derive(Clone, Serialize, Deserialize)]
pub struct CheckApplePaymentRequest {
    /// JWS string from `Transaction.jwsRepresentation` (StoreKit 2).
    pub jws_transaction: String,
}

impl fmt::Debug for CheckApplePaymentRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckApplePaymentRequest")
            .field("jws_transaction", &"<redacted>")
            .finish()
    }
}

/// `POST /v1/payments/google/init` response. The client passes this
/// id to the Play Billing Library as the `obfuscatedAccountId` so the
/// backend can map the purchase token back to the Warren pubkey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitGooglePaymentResponse {
    /// Opaque identifier for the Play Billing flow.
    pub obfuscated_account_id: String,
}

/// `POST /v1/payments/google/acknowledge` request body.
#[derive(Clone, Serialize, Deserialize)]
pub struct AcknowledgeGooglePaymentRequest {
    /// Opaque token from `Purchase.getPurchaseToken()`.
    pub purchase_token: String,
}

impl fmt::Debug for AcknowledgeGooglePaymentRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcknowledgeGooglePaymentRequest")
            .field("purchase_token", &"<redacted>")
            .finish()
    }
}

/// Shared response for both Apple and Google payment check/acknowledge
/// endpoints. Same shape as the register response but kept distinct
/// for forward-compatibility (mobile may carry extra fields later).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobilePaymentResponse {
    /// Unix epoch seconds at which the subscription now expires.
    pub expires_at: u64,
}

// ---------------------------------------------------------------------------
// IP check endpoint.
// ---------------------------------------------------------------------------

/// `GET /v1/check` response. Tells the client whether its public IP
/// belongs to a Warren exit (i.e. the VPN tunnel is active and
/// traffic exits through the Warren network).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResponse {
    /// Client's public IP as seen by the server.
    pub ip: String,
    /// `true` when `ip` matches a currently registered Warren exit.
    pub is_exit: bool,
    /// Country of the matching exit (ISO 3166-1 alpha-2), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_country: Option<CountryCode>,
    /// City of the matching exit, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_city: Option<String>,
}

// ---------------------------------------------------------------------------
// Network environment endpoint.
// ---------------------------------------------------------------------------

/// `GET /v1/network` response. Public, unauthenticated descriptor of the
/// environment this API serves, so the app and the website can label the
/// deployment (beta vs production) and adapt what they expose without a
/// client rebuild. Minimal by design; extend with optional fields only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInfoResponse {
    /// Environment name, e.g. `"beta"` or `"production"`.
    pub environment: String,
    /// `true` when the service is deliberately degraded (e.g. the
    /// bandwidth-capped free beta). Clients surface the label; the
    /// enforcement lives on the exits.
    pub degraded: bool,
    /// Default per-subscriber bandwidth cap in bits per second. Absent =
    /// no cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_rate_bps: Option<u64>,
    /// `false` when this environment must not expose payment flows to
    /// users (free beta). Payments stay configured server-side either
    /// way.
    pub payments_enabled: bool,
}

/// `GET /v1/network/stats` response. Public, unauthenticated, unsigned
/// transparency snapshot of the network this API serves: how many people
/// use it, how many are connected, and how busy each exit is.
///
/// # Privacy shape
///
/// Every figure is computed over one closed, aligned window of
/// `window_secs` ending at `generated_at`, and the snapshot only changes
/// when the next window closes. A sliding window would let a client that
/// polls continuously recover each heartbeat by differencing two
/// consecutive snapshots; tumbling windows leave nothing finer to recover.
///
/// An exit's live figures (throughput, load, CPU, user count, history) are
/// published only while at least `exit_live_threshold` people use it, over
/// the window and over the last closed 15-minute bucket. On a quieter exit
/// one person's download dominates the curve, and an observer of that
/// person's own link could match the two and learn which exit a multi-hop
/// circuit ends at. Such an exit shows its load band over the last clock
/// hour and nothing else ([`ExitLiveStats::live`] is `false`). Per-exit user
/// counts are floored to a multiple of `exit_users_rounding`. While any exit
/// is live, the quiet ones enter the fleet totals by their last clock hour,
/// and the fleet's history, bytes carried and peaks are clock-hour aligned,
/// so subtracting the published live exits from the fleet gives back
/// nothing finer than an hour.
///
/// Only node-level aggregates appear here, never anything per client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkStatsResponse {
    /// Schema version of this document, `1` today. Additive fields do not
    /// bump it; a rename or a retype does.
    pub version: u32,
    /// Environment name, as in [`NetworkInfoResponse::environment`].
    pub environment: String,
    /// Unix seconds at which the window this snapshot describes closed.
    pub generated_at: u64,
    /// Length of the aggregation window in seconds. Also the useful poll
    /// period: polling faster returns the same snapshot.
    pub window_secs: u32,
    /// Granularity of [`ExitLiveStats::connected`]: per-exit counts are
    /// floored to a multiple of this value.
    pub exit_users_rounding: u32,
    /// Fewest people an exit must carry for its live figures to be
    /// published (see the privacy shape above).
    pub exit_live_threshold: u32,
    /// Fleet-wide user totals.
    pub users: NetworkUserStats,
    /// Fleet-wide traffic and capacity.
    pub fleet: FleetLiveStats,
    /// One entry per exit known to the network, offline ones included so
    /// an outage is visible rather than silent.
    pub exits: Vec<ExitLiveStats>,
    /// Fleet-wide history over the 24 clock hours ending on the last one,
    /// one point per hour, oldest first.
    pub history: Vec<FleetHistoryPoint>,
}

/// Fleet-wide user totals of a [`NetworkStatsResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkUserStats {
    /// Wallets registered on this network, whether their time has run out
    /// or not. A deleted account is no longer counted. Refreshed once per
    /// 15-minute bucket, so it does not time each registration.
    pub accounts_total: u64,
    /// Wallets with time left, refreshed with `accounts_total`.
    pub subscribers_active: u64,
    /// People connected to an exit during the window (mean over the
    /// window, summed over the fleet). Exact while no exit is `live`; while
    /// one is, the quiet exits count by their last clock hour and the total
    /// is floored to a multiple of
    /// [`NetworkStatsResponse::exit_users_rounding`], so subtracting the
    /// quiet part cannot give back a live exit's exact count.
    pub connected: u32,
}

/// Fleet-wide traffic and capacity of a [`NetworkStatsResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetLiveStats {
    /// Exits that sent a heartbeat recently and are not drained.
    pub exits_online: u32,
    /// Exits listed in [`NetworkStatsResponse::exits`].
    pub exits_total: u32,
    /// Traffic delivered to users over the window, bits per second.
    pub download_bps: u64,
    /// Traffic sent by users over the window, bits per second.
    pub upload_bps: u64,
    /// Sum of the link capacity of the online exits, bits per second.
    pub capacity_bps: u64,
    /// Capacity-weighted mean of the online exits' load, `0..=100`.
    pub load_percent: u8,
    /// The band `load_percent` falls in, on the same scale as an exit's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_level: Option<LoadLevel>,
    /// Bytes carried for users over the 24 clock hours ending on the last
    /// one, both directions.
    pub transferred_24h_bytes: u64,
    /// Highest hourly mean of `connected` over those 24 hours, or the
    /// current window when it is higher.
    pub peak_connected_24h: u32,
    /// Highest hourly mean throughput (both directions) over those 24 hours,
    /// or the current window when it is higher, bits per second.
    pub peak_throughput_24h_bps: u64,
}

/// One exit in a [`NetworkStatsResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitLiveStats {
    /// The exit's stable identifier, the same one the signed relay list
    /// carries, so a client can join the two.
    pub exit_id: ExitId,
    /// Composed fleet name (`fr-par-h1b`), when the node has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// ISO 3166-1 alpha-2 country code.
    pub country: String,
    /// City name.
    pub city: String,
    /// `true` when the exit heartbeats and is not drained.
    pub online: bool,
    /// `true` when the exit carried at least
    /// [`NetworkStatsResponse::exit_live_threshold`] people during the
    /// window and during the last closed 15-minute bucket, so its live
    /// figures are published. `false` leaves only `load_level`, over the
    /// last clock hour; every other live figure is zero, absent or empty.
    pub live: bool,
    /// People connected during the window, floored to a multiple of
    /// [`NetworkStatsResponse::exit_users_rounding`]. `0` when not `live`.
    pub connected: u32,
    /// Traffic this exit delivered to users over the window, bits/s.
    pub download_bps: u64,
    /// Traffic users sent through this exit over the window, bits/s.
    pub upload_bps: u64,
    /// Link capacity of the node, bits/s, when it is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity_bps: Option<u64>,
    /// How close the node is to saturation, `0..=100`. `None` when the
    /// exit reported nothing to derive it from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_percent: Option<u8>,
    /// The band `load_percent` falls in, decided server-side so every
    /// client colours the same exit the same way. For an exit that is not
    /// `live`, its band over the last clock hour.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_level: Option<LoadLevel>,
    /// The resource that set `load_percent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_driver: Option<LoadDriver>,
    /// Mean whole-box CPU use over the window, `0..=100`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<u8>,
    /// Seconds since the exit process started. Withheld by the reference
    /// server: even floored to days, the drop to 0 dates a restart, and the
    /// reconnect burst it causes is visible on every affected user's link.
    /// Clients must render its absence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_secs: Option<u64>,
    /// This exit's recent windows, oldest first. Only windows in which the
    /// exit was `live` appear.
    pub history: Vec<ExitHistoryPoint>,
}

/// One closed window of an exit's history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitHistoryPoint {
    /// Unix seconds at which the window closed.
    pub t: u64,
    /// Same rounding as [`ExitLiveStats::connected`].
    pub connected: u32,
    /// Both directions, bits per second.
    pub throughput_bps: u64,
    /// Load of the window, when it could be derived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_percent: Option<u8>,
}

/// One clock hour of the fleet's 24-hour history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetHistoryPoint {
    /// Unix seconds at which the hour closed.
    pub t: u64,
    /// Mean people connected over the hour, fleet-wide.
    pub connected: u32,
    /// Mean throughput over the hour, both directions, bits per second.
    pub throughput_bps: u64,
}

/// Load band of an exit. The thresholds are server policy; clients only
/// map a band to a colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadLevel {
    /// Plenty of room.
    Low,
    /// Busy, still comfortable.
    Moderate,
    /// Close to its limit: expect lower speeds at peak.
    High,
    /// At its limit.
    Saturated,
    /// A band this client does not know yet.
    #[serde(other)]
    Unknown,
}

/// The resource that sets an exit's load.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadDriver {
    /// Link throughput against the link capacity.
    Bandwidth,
    /// Processor time.
    Cpu,
    /// A driver this client does not know yet.
    #[serde(other)]
    Unknown,
}

// ---------------------------------------------------------------------------
// Subscription endpoints.
// ---------------------------------------------------------------------------

/// `POST /v1/register` request body.
///
/// Binds an Ed25519 pubkey to a voucher, creating or extending a
/// subscription. No auth required - the `voucher_secret` is the proof
/// of purchase.
///
/// # Wire contract
///
/// - `pubkey_ss58`: Warren SS58 address (`wb…`) of the Ed25519 public
///   key to bind.
/// - `voucher_secret`: Crockford-32 voucher in dashed display form
///   `XXXX-XXXX-XXXX-XXXX` (19 chars) or raw 16-char form - the
///   server normalizes both. 80 bits of entropy. Optional: when absent,
///   the server redeems its configured auto-voucher (beta onboarding);
///   with no auto-voucher configured the request fails as unknown.
/// - `referral_code`: optional `wref-<16hex>` code; when valid the
///   referrer receives a bonus extension on their own subscription.
///
/// # Errors returned by the server
///
/// | Status | Meaning |
/// |--------|---------|
/// | 400 | Voucher unknown or malformed, or absent with no auto-voucher configured. |
/// | 409 | Voucher already redeemed, or pubkey already registered. |
/// | 410 | Voucher was cancelled by an admin. |
/// | 429 | Rate limit exceeded on this endpoint. |
#[derive(Clone, Serialize, Deserialize)]
pub struct RegisterAccountRequest {
    /// Ed25519 public key to bind, as a Warren SS58 address (`wb…`).
    pub pubkey_ss58: PubkeySs58,
    /// Plain-text voucher secret. Accepts both the dashed display
    /// form `XXXX-XXXX-XXXX-XXXX` and the raw 16-char form; the
    /// server normalizes via `warren_api::normalize_voucher_secret`
    /// before hashing. Crockford-32 alphabet, 80 bits of entropy.
    /// `None` (omitted on the wire) asks the server to redeem its
    /// configured auto-voucher for this pubkey; idempotent for a wallet
    /// that already holds an active auto-voucher subscription.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voucher_secret: Option<String>,
    /// Optional referral code (`wref-<16hex>`). Omitted from the wire
    /// when `None` to keep the serialized form compact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referral_code: Option<String>,
}

impl fmt::Debug for RegisterAccountRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterAccountRequest")
            .field("pubkey_ss58", &self.pubkey_ss58)
            .field(
                "voucher_secret",
                // Presence is safe to log; the secret is withheld.
                &self.voucher_secret.as_deref().map(|_| "<redacted>"),
            )
            .field(
                "referral_code",
                // Presence is safe to log; the value is withheld.
                &self.referral_code.as_deref().map(|_| "<present>"),
            )
            .finish()
    }
}

/// `POST /v1/register` response (HTTP 201 Created).
///
/// Carries the subscription expiry so the client can display it
/// without making a separate `GET /v1/subscription` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterAccountResponse {
    /// Unix epoch seconds at which the new subscription expires.
    pub expires_at: u64,
    /// Seconds THIS redemption added to the account (the voucher's own
    /// granted duration), independent of any pre-existing balance. The
    /// client shows it as "X was added"; deriving it from
    /// `expires_at - now` would instead report the account's TOTAL
    /// remaining time and mislead a user who still had time left.
    /// `#[serde(default)]` keeps wire-compat with servers that pre-date
    /// the field (an older server yields 0, so the client falls back to
    /// showing no added-duration line rather than a wrong number).
    #[serde(default)]
    pub added_secs: u64,
}

/// `GET /v1/subscription` response.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SubscriptionResponse {
    /// Unix epoch seconds at which the subscription expires.
    pub expires_at: u64,
}

/// `GET /v1/subscribers/active` response. Returned to exits polling for
/// the current allowlist of authorized client pubkeys. Bumping
/// `generation` is the canonical signal that the list has changed
/// (a bandwidth-rate change bumps it too, so pollers re-fetch).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveSubscribersResponse {
    /// Monotonic counter from the subscription store. Strictly
    /// increases on every mutation; stable across pure reads.
    pub generation: u64,
    /// Unix epoch seconds at handling time on the server.
    pub now_unix_secs: u64,
    /// Subscriber SS58 addresses with `expires_at > now_unix_secs`,
    /// sorted ascending. Typed as `PubkeySs58` so a malformed pubkey is
    /// rejected at `serde_json::from_str` time, not at apply time on the
    /// exit's allowlist path.
    pub active_pubkeys: Vec<PubkeySs58>,
    /// Default per-subscriber bandwidth cap in bits per second for this
    /// environment (degraded beta). Absent = no cap. Exits apply it to
    /// every subscriber without an entry in `rate_overrides`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_rate_bps: Option<u64>,
    /// Per-wallet cap overrides (team exemptions, throttles). Absent =
    /// none. May reference pubkeys outside `active_pubkeys`; exits
    /// ignore those entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_overrides: Option<Vec<SubscriberRateOverride>>,
    /// Subscribers whose address is a key set (`wq…`), with `expires_at >
    /// now_unix_secs`, sorted ascending; absent when empty. A member of
    /// their own, so an exit built before key-set addresses, which reads
    /// [`Self::active_pubkeys`] as `wb…` keys and ignores the members it
    /// does not know, keeps reading the feed. Such an account has no
    /// Ed25519 key to admit: its sessions come in on anonymous tokens, and
    /// an exit admits no key for these entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_keyset_accounts: Vec<KeySetAddressSs58>,
}

/// One per-wallet bandwidth override in
/// [`ActiveSubscribersResponse::rate_overrides`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscriberRateOverride {
    /// Subscriber SS58 address (`wb…`).
    pub pubkey_ss58: PubkeySs58,
    /// Cap in bits per second. `0` = unlimited (exempt from the
    /// default cap).
    pub rate_bps: u64,
}

/// `GET /v1/subscribers/active?since_generation=N` response when the
/// store can serve the requested incremental range. The exit applies
/// `added` (insert / overwrite) then `removed` (revoke) to its local
/// allowlist in event order, then jumps its known generation to
/// `to_generation`.
///
/// When the store cannot serve the requested range (log truncated,
/// `since_generation > current`), the server falls back to the full
/// [`ActiveSubscribersResponse`] payload and flags it with the response
/// header `X-Warren-Snapshot-Fallback: true`; the client must apply
/// it as a full replacement rather than as a delta.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscribersDeltaResponse {
    /// `since_generation` the consumer sent. Echoed for sanity-check.
    pub from_generation: u64,
    /// Current store generation. The consumer jumps to this value on
    /// successful apply.
    pub to_generation: u64,
    /// Unix epoch seconds at handling time on the server.
    pub now_unix_secs: u64,
    /// New subscriptions, in order of generation.
    pub added: Vec<SubscriberDeltaAdd>,
    /// Retired subscriber SS58 addresses, in order of generation. Typed
    /// as `PubkeySs58` so a malformed pubkey is rejected at
    /// `serde_json::from_str` time, not at apply time.
    pub removed: Vec<PubkeySs58>,
    /// Default per-subscriber bandwidth cap in bits per second, current
    /// at serve time. Carried on every delta poll (stateless), so an
    /// exit converges on a default-rate change within one poll even
    /// when `added`/`removed` are empty. Absent = no cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_rate_bps: Option<u64>,
    /// New subscriptions of key-set accounts (`wq…`), in their own member
    /// for the reason given on
    /// [`ActiveSubscribersResponse::active_keyset_accounts`]; absent when
    /// empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_keyset_accounts: Vec<KeySetAccountAdd>,
    /// Retired key-set accounts (`wq…`); absent when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_keyset_accounts: Vec<KeySetAddressSs58>,
}

/// One added entry in [`SubscribersDeltaResponse::added_keyset_accounts`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeySetAccountAdd {
    /// The account's address (`wq…`).
    pub address: KeySetAddressSs58,
    /// Unix epoch seconds at which the subscription expires.
    pub expires_at: u64,
}

/// One added entry in [`SubscribersDeltaResponse::added`]. We carry
/// `expires_at` so the local allowlist can honour TTL even when the
/// backend is unreachable (fail-open contract).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscriberDeltaAdd {
    /// Subscriber SS58 address (`wb…`).
    pub pubkey_ss58: PubkeySs58,
    /// Unix epoch seconds at which the subscription expires.
    pub expires_at: u64,
    /// Per-wallet bandwidth cap override in bits per second. `0` =
    /// unlimited (exempt). Absent = the environment default applies
    /// (also how a cleared override propagates: the entry is re-sent
    /// without the field).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_bps: Option<u64>,
}

/// Signed Certificate Revocation List. Polled separately
/// from `/v1/subscribers/active` so urgent revocations propagate even
/// when the main allowlist sync is degraded (fail-open
/// path). The CRL is the authoritative source for explicit blocks
/// (compromised pubkey, abuse, chargeback); it MUST be honoured by
/// the exit before the allowlist check.
///
/// Authenticity: the response is signed by the admin Ed25519 key so
/// the exit can validate it offline. The `signature` covers
/// canonical(version, generated_at_unix_secs, revocations) per
/// [`crl_canonical_message`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrlResponse {
    /// Monotonic counter bumped on every revocation insert. Consumers
    /// use it to deduplicate polls.
    pub version: u64,
    /// Server-side unix-secs at signing time.
    pub generated_at_unix_secs: u64,
    /// Revocations in insertion order.
    pub revocations: Vec<CrlEntry>,
    /// Admin pubkey that signed the payload, as a Warren SS58 address
    /// (`wb…`). The consumer matches it against its locally-configured
    /// admin pubkey before trusting the signature.
    pub admin_pubkey_ss58: String,
    /// Ed25519 signature over [`crl_canonical_message`] of this
    /// response. 128 hex chars (64 raw bytes).
    pub signature_hex: String,
}

/// One revocation entry inside a [`CrlResponse`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrlEntry {
    /// Revoked subscriber SS58 address (`wb…`): typed as `PubkeySs58`
    /// so a malformed pubkey in the
    /// signed CRL payload is rejected at deserialization time before
    /// the exit applies it to its allowlist.
    pub pubkey_ss58: PubkeySs58,
    /// Unix-secs of the admin revocation action.
    pub revoked_at_unix_secs: u64,
    /// Short tag describing why the revocation was issued (e.g.
    /// `"chargeback"`, `"abuse"`, `"compromised"`). Free-form except
    /// line breaks, which are rejected at deserialization because they
    /// would make [`crl_canonical_message`] ambiguous.
    #[serde(deserialize_with = "deserialize_single_line_reason")]
    pub reason: String,
}

/// Reject line breaks in a CRL `reason` at the serde boundary: the
/// canonical message delimits entries with `\n`, so a reason embedding
/// one would let two different revocation lists collide on the same
/// signed preimage.
fn deserialize_single_line_reason<'de, D>(d: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = String::deserialize(d)?;
    if s.contains(['\n', '\r']) {
        return Err(serde::de::Error::custom(ValidationError::InvalidCrlReason(
            crate::redact(&s),
        )));
    }
    Ok(s)
}

/// Build the canonical byte string the admin signs to authenticate a
/// [`CrlResponse`]. The format is `"v1\n" + version + "\n" +
/// generated_at + "\n" + entry_lines`, where each entry contributes
/// `<pubkey>:<revoked_at>:<reason>\n`. Entries are sorted by pubkey
/// for determinism so the signer and the verifier see byte-identical
/// inputs.
///
/// The leading `"v1\n"` is a version tag. Bumping the canonical
/// format requires a new tag (`"v2\n"`) and a coordinated rollout;
/// never mutate v1.
///
/// Injectivity relies on `reason` being line-break-free, which the
/// serde boundary enforces (see [`CrlEntry::reason`] and
/// [`AdminCrlRevokeRequest::reason`]); `:` inside a reason is harmless
/// because the two fixed-shape fields before it disambiguate the line.
#[must_use]
pub fn crl_canonical_message(
    version: u64,
    generated_at_unix_secs: u64,
    revocations: &[CrlEntry],
) -> Vec<u8> {
    debug_assert!(
        revocations.iter().all(|e| !e.reason.contains(['\n', '\r'])),
        "CRL reason with a line break breaks preimage injectivity"
    );
    let mut sorted: Vec<&CrlEntry> = revocations.iter().collect();
    sorted.sort_by(|a, b| a.pubkey_ss58.cmp(&b.pubkey_ss58));
    let mut out = String::with_capacity(64 + revocations.len() * 100);
    out.push_str("v1\n");
    out.push_str(&version.to_string());
    out.push('\n');
    out.push_str(&generated_at_unix_secs.to_string());
    out.push('\n');
    for e in sorted {
        out.push_str(e.pubkey_ss58.as_str());
        out.push(':');
        out.push_str(&e.revoked_at_unix_secs.to_string());
        out.push(':');
        out.push_str(&e.reason);
        out.push('\n');
    }
    out.into_bytes()
}

/// `POST /v1/admin/subscribers/crl/revoke` body. Admin pins a
/// pubkey on the CRL with a free-form reason. The server bumps the
/// CRL `version`, appends the entry, and re-signs the payload with
/// the admin signing key bound at startup.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminCrlRevokeRequest {
    /// Subscriber to revoke, as a Warren SS58 address (`wb…`).
    pub pubkey_ss58: PubkeySs58,
    /// Short tag (e.g. `"abuse"`, `"chargeback"`). Line breaks are
    /// rejected at deserialization (see [`CrlEntry::reason`]).
    #[serde(deserialize_with = "deserialize_single_line_reason")]
    pub reason: String,
}

// ---------------------------------------------------------------------------
// Exit registration + enrollment.
// ---------------------------------------------------------------------------

/// A dial listener on an endpoint: `port` + wire `transport` + `alpn`
/// (the connection-type / obfuscation token the app surfaces).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterListener {
    /// Listening port.
    pub port: u16,
    /// Wire transport (`quic`, future `masque`, ...).
    pub transport: String,
    /// ALPN token offered in the handshake (`h3`).
    pub alpn: String,
}

/// One address the exit declares (v6 node model). `geoip` is NOT sent by
/// the exit; the API derives it from `addr`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterEndpoint {
    /// IP literal (no port; ports live in `listeners`).
    pub addr: String,
    /// `"ipv4"` / `"ipv6"`; must match `addr`. Intentionally a `String`,
    /// not an enum: it is redundant with `addr` (belt-and-suspenders so a
    /// mislabel cannot dodge a family filter) and lives in the Ed25519
    /// signing preimage downstream, so converting the type would churn the
    /// signed wire format for no behavioural gain. Validated against `addr`
    /// at the parse boundary.
    pub family: String,
    /// `true` if clients dial this address. Defaults `true` (the common
    /// single-IP node).
    #[serde(default = "default_true")]
    pub ingress: bool,
    /// `true` if the node egresses internet traffic from this source IP
    /// (probed). Defaults `true`.
    #[serde(default = "default_true")]
    pub egress: bool,
    /// Dial listeners; empty for egress-only endpoints.
    #[serde(default)]
    pub listeners: Vec<RegisterListener>,
}

/// `POST /v1/exits/register` body (consumed by warren-exit).
#[derive(Clone, Serialize, Deserialize)]
pub struct RegisterExitRequest {
    /// Addresses the exit uses (1..N). Family is explicit, egress is
    /// per-endpoint, and ports/transports live in each endpoint's
    /// `listeners`.
    pub endpoints: Vec<RegisterEndpoint>,
    /// ISO 3166-1 alpha-2 country code.
    pub country: CountryCode,
    /// City name.
    pub city: String,
    /// Selector weight (relative weight applied at relay selection
    /// time; 0 = drain).
    pub weight: u64,
    /// `false` to drain the exit for ops without removing it from the
    /// list. `#[serde(default)]` defaulting to `true` keeps wire-compat
    /// with older clients that pre-date the drain flag.
    #[serde(default = "default_true")]
    pub active: bool,
    /// 16-byte stable identifier the exit operator persists across
    /// pubkey rotations. It is the anchor for TOFU
    /// pubkey pinning. The server treats it as authoritative when the
    /// exit supplies one; when absent (legacy exit binary), the server
    /// looks up the value previously stored at enroll-time or
    /// generates a fresh one and binds it to the exit's pubkey for
    /// future heartbeats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_id: Option<ExitId>,
    /// 64-char hex of the exit's X25519 HPKE multi-hop recipient pubkey
    /// (`exit_x25519_multihop_pubkey`). Published so warren-api can mint
    /// signed multi-hop exit descriptors for the dynamic directory
    /// without an out-of-band step. Bound to the exit's authenticated
    /// Ed25519 identity by the signed request. Absent for legacy exits
    /// (the node then appears single-hop only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_x25519_multihop_pubkey_hex: Option<String>,
    /// 2368-char hex of the exit's ML-KEM-768 encapsulation key (1184
    /// bytes), the post-quantum half of the X-Wing hybrid seal. Derived
    /// from the same Ed25519 identity as the X25519 multihop key, so the
    /// two rotate together. Published so the offline signer can mint
    /// PQ-bound exit descriptors (signed under the PQ PKI context) and
    /// PQ-capable clients can negotiate the `/v2` datapath. Absent from
    /// an exit built without the `pq-hpke` feature (classical-only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_mlkem768_pubkey_hex: Option<String>,
    /// Build identifier of the running exit binary (e.g.
    /// `v0.3.7` or `v0.3.7-2-gabc1234`), surfaced in the admin panel
    /// so the operator can verify fleet deployment state at a glance.
    /// Optional for wire-compat: legacy exit binaries omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Live count of client device-sessions this exit is currently
    /// serving (one per `(pubkey, device)`; ADR 36 §6 operator visibility:
    /// lets the admin watch a drained exit empty out before
    /// decommissioning). `None` from a legacy exit, or a serve path whose
    /// live count is not yet wired (multi-hop), so the field is omitted
    /// rather than reported as a misleading `0`. Live data: the latest
    /// heartbeat wins (never preserved across an omitting heartbeat).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_sessions: Option<u32>,
    /// v6 X.509 cover-domain SNI (wg-0005): the hostname on the exit's real
    /// certificate. When set, warren-api publishes it in the signed roster so
    /// clients dial it and validate the chain via WebPKI instead of pinning the
    /// exit RPK. `None` (legacy / RPK exits) is omitted from the wire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cover_domain: Option<String>,
    /// Where the node stands in the fleet-update sequence (doc 54): the
    /// rollout controller advances the per-node state machine on this
    /// report. `None` from an exit that pre-dates the update agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_status: Option<ExitUpdateStatus>,
    /// Per-node telemetry aggregates carried by the heartbeat (doc 52).
    /// `None` from a legacy exit. Counters are cumulative since process
    /// start: the server derives rates by delta and treats a decreasing
    /// counter as a process restart. Node-level aggregates only, never
    /// per-client data (doc 52 invariant I2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<ExitTelemetry>,
    /// First-boot hardware qualification verdict (doc 57). Reported once the
    /// node's self-bench has run (a few seconds after boot); `None` before then
    /// and from an exit binary that pre-dates the self-bench. Sticky server-side
    /// (a heartbeat that omits it must not blank a stored verdict).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwqual: Option<ExitHwQual>,
    /// 64-char hex SHA-256 of the node's ephemeral P-256 EdgeConnect cert, when
    /// the node serves the browser WebTransport edge (on the well-known
    /// `warrenguard_config::WARREN_EDGE_PORT`). warren-api overlays it into the
    /// signed multi-hop directory so browsers can pin the self-signed cert with
    /// no manual SHA publication. Live data: the cert rotates on restart, so the
    /// latest heartbeat wins (never preserved across an omitting heartbeat).
    /// `None` from an exit with no edge or a legacy binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_cert_sha256_hex: Option<String>,
    /// Whether this exit runs a NAT-PMP (RFC 6886) port-forwarding gateway
    /// (`--enable-natpmp`, doc 79). Warren is mono-IP, so this announces a
    /// per-exit capability toggle ("port forwarding enabled here"), not a
    /// second IP: some exits disable NAT-PMP, and the client must only
    /// offer/prefer port forwarding where it is actually active. Sticky
    /// server-side like `hwqual` (a heartbeat that omits it must not blank a
    /// stored value). `None` from an exit binary that pre-dates the flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_forward: Option<bool>,
    /// Whether this exit terminates the TLS-over-TCP fallback carrier on
    /// `:443/tcp` (`--tcp-fallback`, the anti-censorship datapath for a client
    /// whose outbound UDP/QUIC is blocked). Warren is mono-IP, so this announces
    /// a per-exit capability toggle ("a UDP-timeout against this node is worth a
    /// TCP retry"), not a second IP: some exits do not run the carrier, and the
    /// client must only arm the TCP fallback where it is actually served. Sticky
    /// server-side like `port_forward` (a heartbeat that omits it must not blank a
    /// stored value). `None` from an exit binary that pre-dates the flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_fallback: Option<bool>,
    /// Whether this exit admits route sessions by anchor and forwards anchor
    /// registrations (`WARREN_ROUTE_ADMISSION`, warren-core doc 107). The API
    /// lists the exits reporting `true` in
    /// [`RouteAdmissionInfo::exit_ids_hex`]. Kept server-side across a
    /// heartbeat that omits it from the same build, cleared by one that omits
    /// it from another build (a node rolled back to a binary that predates
    /// the flag). `None` from an exit binary that pre-dates the flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_admission: Option<bool>,

    // ---- Fleet identity components (doc: fleet naming scheme). All optional
    // and sticky server-side like `hwqual` / `port_forward`: a heartbeat from a
    // binary that predates them must never blank a stored value.
    //
    // The API composes the node's NAME from these
    // (`<cc>-<city3>-<env><virt><role><provider><n>`) and serves only the
    // composed result on `/v2/exits`. The components stay server-side: they are
    // operator-assigned codes with no meaning to a client.
    /// Provider letter of the naming scheme (`h` hetzner, `d` fdcservers,
    /// `m` m247, `f` flokinet, `o` ovh). NOT derivable from `provider`:
    /// FDCservers is `d` because `f` is already FlokiNet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_code: Option<String>,
    /// Hosting provider in plaintext, for display (`Hetzner`, `FDCservers`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Virtualization letter (`v` virtual, `c` container, `d` dedicated,
    /// `r` raspberry). Auto-detected from DMI on the node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virt_code: Option<String>,
    /// Virtualization in plaintext, for display (`KVM`, `Bare metal`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virt: Option<String>,
    /// Three-letter city code (`par`, `fsn`, `ams`). NOT derivable from the
    /// city: `fsn` is a datacenter code, not a truncation of "Falkenstein".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city_code: Option<String>,
    /// Per-location index of this node, one digit in the name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_index: Option<u32>,
    /// Identifier of the exit PROCESS, drawn once at its start and constant
    /// for its life ([`exit_instance_id`]: the unix second it started in the
    /// high 32 bits, random bits below, so two processes of one exit are
    /// ordered by their start): the same value as
    /// [`ExitPortForwardSyncRequest::instance_id`] and as the `instance_id`
    /// of every [`SessionOpenRequest`] and [`PortEntitlementSpendRequest`]
    /// the process sends. An API that knows it (it answers
    /// [`RegisterExitResponse::releases_earlier_instances`]) releases, when
    /// it first sees an instance of an exit that started later than the
    /// current one, every token-serial, port-entitlement and route lease
    /// that exit's earlier instances still hold: a process that starts holds
    /// no session. 0 (an exit that predates the field, which omits it)
    /// releases nothing.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub instance_id: u64,
}

impl fmt::Debug for RegisterExitRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterExitRequest")
            .field("endpoints", &self.endpoints)
            .field("country", &self.country)
            .field("city", &self.city)
            .field("weight", &self.weight)
            .field("active", &self.active)
            .field("exit_id", &self.exit_id)
            .field(
                "exit_x25519_multihop_pubkey_hex",
                &self.exit_x25519_multihop_pubkey_hex,
            )
            .field("exit_mlkem768_pubkey_hex", &self.exit_mlkem768_pubkey_hex)
            .field("version", &self.version)
            .field("active_sessions", &self.active_sessions)
            .field("cover_domain", &self.cover_domain)
            .field("update_status", &self.update_status)
            .field("telemetry", &self.telemetry)
            .field("hwqual", &self.hwqual)
            .field("edge_cert_sha256_hex", &self.edge_cert_sha256_hex)
            .field("port_forward", &self.port_forward)
            .field("tcp_fallback", &self.tcp_fallback)
            .field("route_admission", &self.route_admission)
            .field("provider_code", &self.provider_code)
            .field("provider", &self.provider)
            .field("virt_code", &self.virt_code)
            .field("virt", &self.virt)
            .field("city_code", &self.city_code)
            .field("node_index", &self.node_index)
            // The id carries the second the process started: only whether
            // one is set.
            .field("has_instance_id", &(self.instance_id != 0))
            .finish()
    }
}

/// Telemetry block of the exit heartbeat (doc 52 §4). Datapath and QUIC
/// counters are always present (zero-valued when idle); system gauges are
/// optional because /proc sampling can be unavailable or disabled.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ExitTelemetry {
    /// Datapath bytes to clients, summed over the node.
    pub bytes_tx_total: u64,
    /// Datapath bytes from clients, summed over the node.
    pub bytes_rx_total: u64,
    /// Datapath datagrams to clients, summed over the node.
    pub datagrams_tx_total: u64,
    /// Datapath datagrams from clients, summed over the node.
    pub datagrams_rx_total: u64,
    /// Live datapath connections. Distinct from `active_sessions`
    /// (device-sessions) reported at the request level.
    pub clients_connected: u32,
    /// QUIC handshakes accepted since process start.
    pub handshakes_total: u64,
    /// QUIC handshakes that failed since process start.
    pub handshake_failures_total: u64,
    /// RTT percentiles over the live QUIC connections at sample time,
    /// aggregated node-wide (never per client).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_p50_ms: Option<u32>,
    /// 95th percentile RTT (same aggregation as `rtt_p50_ms`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_p95_ms: Option<u32>,
    /// Packets QUIC declared lost, summed over live connections.
    pub quic_lost_packets_total: u64,
    /// Congestion events, summed over live connections.
    pub quic_congestion_events_total: u64,
    /// Whole-box CPU utilisation percentage over the last sample tick.
    ///
    /// This counts STOLEN time as busy, because it is derived from the idle
    /// fraction of `/proc/stat`. Read it beside `steal_percent`: a node whose
    /// hypervisor is preempting it reports a high `cpu_percent` and looks like
    /// it is working hard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f32>,
    /// Percentage of the last sample tick the hypervisor spent running someone
    /// else while this guest had work to do (`steal` in `/proc/stat`).
    ///
    /// Zero on bare metal and on an uncontended host; a sustained non-zero
    /// reading means the node is being starved by its provider rather than by
    /// its own load, which is invisible in every other counter here. Added
    /// after 2026-08-29, where the API host was frozen in multi-second bursts
    /// (steal to 25.6 %) and no Warren metric anywhere could express it.
    ///
    /// `None` from an exit binary that predates this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steal_percent: Option<f32>,
    /// Whether the exit's own DNS resolver, the one its clients are handed
    /// inside the tunnel, answered the exit's last self-probe with an address.
    ///
    /// A resolver can fail while every other counter here looks healthy: on
    /// 2026-10-11 the root DNS zone started signing with a key the exits did
    /// not trust, and every resolver of the fleet answered SERVFAIL to any
    /// name not already cached, for two days, with no signal anywhere.
    ///
    /// `None` from an exit binary that does not probe its resolver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_resolver_ok: Option<bool>,
    /// Whether the exit can delete kernel flows as itself, at its last try.
    /// Without it no released tunnel address is cleaned before another
    /// session gets it, and the previous holder's flows can reach the next.
    ///
    /// `None` from an exit binary that predates the field, or that runs no
    /// flow worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conntrack_available: Option<bool>,
    /// Whether the exit's kernel-flow deletion worker runs.
    ///
    /// `None` from an exit binary that predates the field, or that runs no
    /// flow worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_worker_alive: Option<bool>,
    /// Kernel-flow deletions the exit abandoned since process start, after
    /// their failed attempts or their wait.
    ///
    /// `None` from an exit binary that predates the field, or that runs no
    /// flow worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_ends_abandoned_total: Option<u64>,
    /// Released tunnel addresses the exit handed to a new session since
    /// process start before their previous holder's flows were ended. A count
    /// for the node, never an address.
    ///
    /// `None` from an exit binary that predates the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_address_young_draws_total: Option<u64>,
    /// Seconds since the exit last applied a revocation list, by its own
    /// clock. An exit that cannot apply the list (a wrong pin, a clock out of
    /// the window, a fetch failing while the heartbeat succeeds) keeps the
    /// last one and says so only here.
    ///
    /// `None` from an exit binary that predates the field, or that holds no
    /// list yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl_age_secs: Option<u64>,
    /// Seconds since the exit last reached the API for its subscriber
    /// allowlist, by its own clock.
    ///
    /// `None` from an exit binary that predates the field, or that has not
    /// fetched the allowlist yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowlist_age_secs: Option<u64>,
    /// Whether the exit's end-to-end IPv6 egress check holds: `false` once
    /// several consecutive checks failed, `true` again at the first success.
    /// A route lookup at start cannot see an IPv6 path lost later, and an exit
    /// that keeps granting in-tunnel IPv6 without it blackholes every client
    /// IPv6 packet.
    ///
    /// `None` from an exit binary that does not run the check, or that serves
    /// no IPv6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_egress_ok: Option<bool>,
    /// Port-forward snapshot pushes that failed in a row since the last one
    /// that landed. While it grows, admin and abuse revocations of forwarded
    /// ports stop reaching the exit.
    ///
    /// `None` from an exit binary that predates the field, or that runs no
    /// port forwarding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_forward_sync_failures: Option<u32>,
    /// Resident set size of the exit process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_rss_bytes: Option<u64>,
    /// 1-minute load average, scaled by 1000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load1_milli: Option<u32>,
    /// Public-NIC counters (whole interface, not just the tunnel).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nic_tx_bytes_total: Option<u64>,
    /// Public-NIC receive counter (whole interface).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nic_rx_bytes_total: Option<u64>,
    /// Public-NIC capacity in Mbit/s when the node knows it; otherwise the
    /// fleet spec supplies it server-side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nic_speed_mbps: Option<u32>,
    /// Seconds since the exit process started.
    pub uptime_secs: u64,
    /// Clients still connected while this exit drains (ADR 36 §6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_clients_remaining: Option<u32>,
    /// QUIC path stats of this node's live relay->exit forwarding legs,
    /// labeled by destination exit. Only a dual-role node with pooled legs
    /// reports them; `None` (off the wire) otherwise, so a legless
    /// heartbeat stays byte-identical to the pre-legs format. Feeds the
    /// unsigned `GET /v1/multihop/path-quality` advisory; infrastructure
    /// legs only, no client identifiers (doc 52 invariant I2 style).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_legs: Option<Vec<RelayLegTelemetry>>,
    /// Setups this node served or refused, by admission kind, since process
    /// start. `None` (off the wire) from an exit binary that predates them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admissions: Option<ExitAdmissionTelemetry>,
    /// Epoch lease refresh events this node saw since process start.
    /// `None` (off the wire) from an exit binary that predates them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_refresh: Option<ExitLeaseRefreshTelemetry>,
}

/// Epoch lease refresh events an exit saw since process start (warren-core
/// doc 107 section 5.5): a session admitted on a token moves its lease onto a
/// token of each new epoch, and the exit may end one that does not. Node
/// totals only, never a label naming a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ExitLeaseRefreshTelemetry {
    /// Sessions whose client announced that it refreshes its lease.
    pub announced_total: u64,
    /// Leases moved onto a token of the current epoch.
    pub refreshed_total: u64,
    /// Refresh tokens the exit refused.
    pub refused_total: u64,
    /// Leases found of a past epoch on a session whose client had announced
    /// that it refreshes, once per stale lease.
    pub stale_capable_total: u64,
    /// The same on a session whose client had not: an older client, or one
    /// withholding the announcement. Its share of the stale leases is the
    /// adoption signal the enforcement switch waits on.
    pub stale_incapable_total: u64,
    /// Sessions the exit ended because their lease was not refreshed in time.
    pub expired_total: u64,
}

/// Setups an exit served or refused since process start, by the admission
/// the client asked for: wallet-signed (the exit learns the account) or an
/// anonymous session token. One per setup, so a bonded client counts each of
/// its connections. Node totals only, never a label naming a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ExitAdmissionTelemetry {
    /// Wallet-signed setups served.
    pub wallet_admitted_total: u64,
    /// Wallet-signed setups refused by the authorization gate (no active
    /// subscription, no valid proof of possession, banned).
    pub wallet_refused_total: u64,
    /// Wallet-signed setups refused because the account already held its
    /// maximum of simultaneous sessions.
    pub wallet_device_limit_total: u64,
    /// Wallet-signed setups refused because the server no longer admits
    /// wallet-signed sessions for the account.
    pub wallet_retired_total: u64,
    /// Token setups served.
    pub token_admitted_total: u64,
    /// Token setups refused (no valid token, or its serial held elsewhere).
    pub token_refused_total: u64,
}

/// One relay->exit forwarding leg of a dual-role node, as sampled from the
/// pooled QUIC connection's path stats at heartbeat time. Counters are
/// per-connection lifetime and reset when the pool re-dials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayLegTelemetry {
    /// 32-char lowercase hex of the destination exit's id.
    pub exit_id: String,
    /// Smoothed path round-trip time, milliseconds.
    pub rtt_ms: u32,
    /// Current congestion window, bytes.
    pub cwnd_bytes: u64,
    /// Packets deemed lost on this connection so far.
    pub lost_packets: u64,
    /// Congestion (loss/ECN) events on this connection so far.
    pub congestion_events: u64,
}

/// Go/no-go verdict of the exit's first-boot hardware qualification (doc 57).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitHwQualVerdict {
    /// The hardware is fit for a production exit slot.
    Go,
    /// The hardware is NOT fit (see `ExitHwQual::reasons`).
    NoGo,
}

/// First-boot hardware qualification of an exit node (doc 57). The node
/// self-benches its OWN hardware once and reports the verdict so the control
/// plane and the admin panel can decide whether the server is fit for a
/// production exit slot. Contains only hardware characteristics: no user data,
/// no traffic, no secrets (no-log safe, doc 52 invariant I2 style). Reported on
/// the heartbeat; `None` from an exit that pre-dates the self-bench.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExitHwQual {
    /// Go/no-go for a production exit slot.
    pub verdict: ExitHwQualVerdict,
    /// Informational capacity class: `entry` / `standard` / `high` / `unfit`.
    pub capacity_class: String,
    /// Conservative estimated clean single-tunnel throughput (Gbit/s). A
    /// labelled heuristic, not a guarantee.
    pub est_clean_tunnel_gbps: f32,
    /// Semicolon-joined NO_GO reasons; empty on GO.
    #[serde(default)]
    pub reasons: String,
    /// CPU model string, e.g. `AMD EPYC 4484PX 12-Core Processor`.
    pub cpu_model: String,
    /// Logical core count.
    pub cpu_cores: u32,
    /// Whether the CPU exposes AES-NI (hardware AES). Absent = crypto wall.
    pub aes_ni: bool,
    /// AES-256-GCM single-thread throughput at 16 KiB blocks (Gbit/s).
    pub aes256gcm_gbps_per_core: f32,
    /// Public NIC interface name.
    pub nic_iface: String,
    /// NIC link speed (Mbit/s); 0 when unknown.
    pub nic_speed_mbps: u32,
    /// Single-core UDP loopback packet rate: the datapath predictor.
    pub udp_loopback_pps: u32,
    /// Single-core UDP loopback throughput (Gbit/s).
    pub udp_loopback_gbps: f32,
    /// Unix epoch seconds when the bench ran.
    pub measured_at: u64,
}

impl ExitHwQual {
    /// Minimum single-core UDP-loopback packet rate for a prod exit: below this
    /// the datapath predicts under ~1.3 Gbit/s clean single-tunnel (doc 57 §3).
    pub const MIN_UDP_PPS: u32 = 120_000;
    /// Minimum NIC link speed for a prod exit (Mbit/s).
    pub const MIN_NIC_MBPS: u32 = 1000;
    /// Minimum logical cores.
    pub const MIN_CORES: u32 = 2;

    /// Pure go/no-go evaluation from the raw hardware metrics (doc 57 §3). Sets
    /// `verdict`, `reasons`, `capacity_class` and `est_clean_tunnel_gbps`; the
    /// caller fills the measured fields first. Kept pure and total for testing.
    #[must_use]
    pub fn evaluate(mut self) -> Self {
        let mut reasons: Vec<&str> = Vec::new();
        if !self.aes_ni {
            reasons.push("no AES-NI (userspace QUIC crypto would bottleneck)");
        }
        if self.nic_speed_mbps < Self::MIN_NIC_MBPS {
            reasons.push("NIC below 1 Gbit/s (need >=1G for a prod exit)");
        }
        if self.cpu_cores < Self::MIN_CORES {
            reasons.push("fewer than 2 cores");
        }
        if self.udp_loopback_pps < Self::MIN_UDP_PPS {
            reasons.push("UDP loopback below 120k pps (datapath too slow)");
        }
        self.verdict = if reasons.is_empty() {
            ExitHwQualVerdict::Go
        } else {
            ExitHwQualVerdict::NoGo
        };
        self.reasons = reasons.join("; ");
        self.capacity_class = match self.verdict {
            ExitHwQualVerdict::NoGo => "unfit",
            ExitHwQualVerdict::Go
                if self.nic_speed_mbps >= 10_000 && self.udp_loopback_pps >= 250_000 =>
            {
                "high"
            }
            ExitHwQualVerdict::Go if self.nic_speed_mbps >= 2500 => "standard",
            ExitHwQualVerdict::Go => "entry",
        }
        .to_string();
        // Estimated clean single-tunnel = min(NIC, single-core datapath x the
        // measured multi-queue uplift ~2x), 0 on NO_GO.
        self.est_clean_tunnel_gbps = if self.verdict == ExitHwQualVerdict::NoGo {
            0.0
        } else {
            let nic = self.nic_speed_mbps as f32 / 1000.0;
            (self.udp_loopback_gbps * 2.0).min(nic)
        };
        self
    }

    /// Human-readable one-liner for logs and the admin panel. Hardware only, so
    /// it is safe to log (no-log discipline).
    #[must_use]
    pub fn summary(&self) -> String {
        let verdict = match self.verdict {
            ExitHwQualVerdict::Go => "GO",
            ExitHwQualVerdict::NoGo => "NO_GO",
        };
        let reasons = if self.reasons.is_empty() {
            String::new()
        } else {
            format!(" [{}]", self.reasons)
        };
        format!(
            "{verdict}: {}-class, {}c {}, NIC {}Mb/s, AES-NI {} ({:.1}Gb/s/core), UDP-loop {}pps/{:.2}Gb/s, est ~{:.1}Gb/s clean single-tunnel{reasons}",
            self.capacity_class,
            self.cpu_cores,
            self.cpu_model,
            self.nic_speed_mbps,
            if self.aes_ni { "yes" } else { "no" },
            self.aes256gcm_gbps_per_core,
            self.udp_loopback_pps,
            self.udp_loopback_gbps,
            self.est_clean_tunnel_gbps,
        )
    }
}

/// `POST /v1/exits/register` response body (ADR 36). The heartbeat is the
/// piggyback channel that tells the exit whether it has been drained for
/// maintenance: when `drain` is `Some`, the exit signals its connected
/// clients to migrate (in-band `ExitDraining`) and hard-closes the
/// stragglers at the deadline. Absent (`None`) on a normal heartbeat.
///
/// Forward compatible: `drain` is `#[serde(default)]`, so adding more
/// directive fields later, or a present body that omits `drain`,
/// deserializes cleanly to `drain = None`. (Client and API are always
/// redeployed together per the pre-production doctrine, so the legacy
/// 204-empty-body case never coexists with this 200-JSON one: an empty
/// body would NOT parse as a default struct, by design we never hit it.)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegisterExitResponse {
    /// Present iff the operator has drained this exit. Carries the
    /// deadline + opaque reason the exit relays to clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain: Option<DrainDirective>,
    /// Present iff the rollout controller wants this node on another
    /// release (doc 54). The signed manifest is embedded verbatim: the
    /// node re-verifies it against its pinned offline signer key, so
    /// the transport (and warren-api itself) adds no update authority.
    /// A `/1` manifest serializes exactly as before; a `/2` one reaches a
    /// node only once the whole fleet runs a release that reads it, which
    /// the signer's switch to `/2` waits for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<ReleaseManifest>,
    /// The API asks every exit to end a session admitted on a token whose
    /// lease stays of a past epoch past the exit's grace window, whether or
    /// not its client announced that it refreshes (warren-core doc 107
    /// section 5.5, `WARREN_EPOCH_LEASE_ENFORCE`). While `false`, exits end
    /// only the sessions of clients that announced it. Omitted when `false`,
    /// so the response of an API with the switch off is unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub epoch_lease_enforce: bool,
    /// The API releases, at the first request of a
    /// [`RegisterExitRequest::instance_id`] of this exit that started later
    /// than the registering one, the token-serial, port-entitlement and
    /// route leases of the registering process, retires it, and refuses
    /// its later opens, renewals and spends (`instance_retired`). Said only
    /// to the exit's current process; a process the API serves behind,
    /// ahead or throttled, or already retired, reads `false` (warren-core
    /// doc 107 section 23.17). An exit that reads `true` on its latest
    /// answer may stop without handing those leases back first: its
    /// successor's first request frees them. Wallet leases are never
    /// released this way. Omitted when `false`, so an API without the
    /// release answers as before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub releases_earlier_instances: bool,
}

/// Where an exit's update agent stands, reported on each heartbeat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitUpdateStatus {
    /// Current agent state.
    pub state: ExitUpdateState,
    /// Release the agent is working toward (or last applied), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    /// Redacted failure summary when `state` is `failed` (never carries
    /// identity material or secrets; no-log discipline).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Update-agent states (doc 54 §4). Wire values are lowercase
/// snake_case; new states may be appended, so consumers must treat the
/// enum as open-ended: an unrecognized wire token deserializes to
/// [`ExitUpdateState::Unknown`] instead of failing the whole heartbeat
/// (a newer exit must never break an older server's parse).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ExitUpdateState {
    /// No update in flight; running == last authorized release.
    Idle,
    /// Manifest accepted; downloading / hashing the binary.
    Staging,
    /// Binary staged and verified; waiting for the privileged swapper.
    Staged,
    /// The privileged updater is installing + restarting the service.
    Swapping,
    /// Running binary matches the manifest's release.
    Applied,
    /// The update could not be applied (see `error`).
    Failed,
    /// Applied in RAM but the A/B slot persist is pending (e.g. GRUB
    /// nodes where the automated slot bake is not yet safe).
    PersistPending,
    /// Catch-all for a state minted by a newer peer. Receive-side only:
    /// nothing ever serializes it deliberately.
    #[serde(other)]
    Unknown,
}

/// Maintenance-drain directive handed to an exit on its heartbeat
/// (ADR 36). Mirrors `WarrenControlMessage::ExitDraining`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainDirective {
    /// Absolute Unix epoch seconds after which the exit hard-closes
    /// still-connected clients.
    pub deadline_unix_secs: u64,
    /// Opaque reason (`0` = maintenance).
    pub reason_code: u8,
}

/// `POST /v1/exits/enroll` request body (consumed by warren-exit).
#[derive(Clone, Serialize, Deserialize)]
pub struct EnrollExitRequest {
    /// Single-use enrollment token (`wkey-exit-<id>-<secret>`).
    pub token: String,
}

impl fmt::Debug for EnrollExitRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollExitRequest")
            // Redacted: the single-use secret must never appear in logs.
            .field("token", &"<redacted>")
            .finish()
    }
}

/// `POST /v1/exits/enroll` response body. The scope is authoritative;
/// the exit must advertise this on subsequent register heartbeats.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollExitResponse {
    /// Public id of the consumed token (audit reference).
    pub token_id: TokenId,
    /// Scope inherited from the token at creation time.
    pub scope_country: CountryCode,
    /// Scope inherited from the token.
    pub scope_city: String,
    /// Scope inherited from the token.
    pub scope_weight: u64,
}

// ---------------------------------------------------------------------------
// Admin: subscriptions.
// ---------------------------------------------------------------------------

/// Admin row of one subscription.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminSubscriptionRow {
    /// Subscriber account address, `wb…` or `wq…`.
    pub pubkey_ss58: AccountSs58,
    /// Unix epoch seconds of expiry.
    pub expires_at: u64,
    /// Server-derived activity flag (`expires_at > now`).
    pub is_active: bool,
}

/// Response for `GET /v1/admin/subscriptions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminSubscriptionsResponse {
    /// All known subscriptions.
    pub subscriptions: Vec<AdminSubscriptionRow>,
    /// Total count.
    pub total: u64,
}

// ---------------------------------------------------------------------------
// Admin: exits.
// ---------------------------------------------------------------------------

/// Admin view of an exit's API-resolved geoip for one endpoint address.
/// This is the egress IP's real-world geolocation (what geo-restricted
/// services see), kept internal and **never** published on the public
/// `/v1/exits` list - only surfaced to the admin panel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminExitGeoIp {
    /// ISO 3166-1 alpha-2 country code (as resolved by the GeoIP DB).
    pub country: String,
    /// City name (as resolved).
    pub city: String,
    /// Autonomous System number, when resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    /// DB edition + date the resolution came from (e.g.
    /// `GeoLite2-City-2026-06`).
    pub source: String,
}

/// Admin view of one dial listener on an exit endpoint. Field-identical
/// to [`RegisterListener`] today but kept distinct so the admin view
/// can grow fields the exit-facing type never carries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminExitListener {
    /// Listening port.
    pub port: u16,
    /// Wire transport (`quic`, ...).
    pub transport: String,
    /// ALPN token offered in the handshake (`h3`).
    pub alpn: String,
}

/// Admin view of one exit endpoint, with the full per-endpoint metadata
/// the public list intentionally drops (direction flags, listeners,
/// resolved geoip).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminExitEndpoint {
    /// IP literal (no port; ports live in `listeners`).
    pub addr: String,
    /// `"ipv4"` / `"ipv6"`.
    pub family: String,
    /// `true` if clients dial this address.
    pub ingress: bool,
    /// `true` if the exit egresses internet traffic from this source IP.
    pub egress: bool,
    /// Dial listeners (empty for an egress-only endpoint).
    pub listeners: Vec<AdminExitListener>,
    /// API-resolved geoip of `addr`, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip: Option<AdminExitGeoIp>,
}

/// Admin row of one exit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminExitRow {
    /// Exit signing identity, as a Warren SS58 address (`wb…`). This is
    /// the exit's auth/registry identity (the `X-Warren-PubKey` value it
    /// signs heartbeats with), not its TLS descriptor key.
    pub pubkey_ss58: PubkeySs58,
    /// Stable operator-assigned identifier (16-byte hex). Persists
    /// across legitimate pubkey rotations so the admin panel can
    /// track an exit's lifecycle independently of its current
    /// signing key.
    pub exit_id: ExitId,
    /// Public addresses where the exit accepts traffic, flattened to
    /// `addr:port` dial sockets (kept for the existing panel column and
    /// back-compat). The full per-endpoint detail is in `endpoints`.
    pub ip_addrs: Vec<String>,
    /// Structural roles derived from the endpoints (`entry` / `relay` /
    /// `exit`). The public list drops this; the admin panel shows it.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Full per-endpoint detail (direction flags, listeners, resolved
    /// geoip) - the admin superset the public `/v1/exits` list omits.
    #[serde(default)]
    pub endpoints: Vec<AdminExitEndpoint>,
    /// ISO 3166-1 alpha-2 country code.
    pub country: CountryCode,
    /// City name.
    pub city: String,
    /// Selector weight.
    pub weight: u64,
    /// Active flag (false = drained).
    pub active: bool,
    /// Unix epoch of last heartbeat.
    pub last_seen: u64,
    /// Server-derived staleness.
    pub seconds_since_last_seen: u64,
    /// 64-char hex of the exit's X25519 HPKE multi-hop recipient pubkey,
    /// if the exit published one on heartbeat. Consumed by the offline
    /// `wapi admin-publish-multihop-directory` tool to mint signed
    /// multi-hop exit descriptors. `None` for exits that published no
    /// multi-hop key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_x25519_multihop_pubkey_hex: Option<String>,
    /// 2368-char hex of the exit's ML-KEM-768 encapsulation key (X-Wing
    /// post-quantum half), if the exit published one on heartbeat.
    /// Consumed by the offline `wapi admin-publish-multihop-directory`
    /// tool to mint PQ-bound exit descriptors. `None` for classical-only
    /// exits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_mlkem768_pubkey_hex: Option<String>,
    /// Build identifier the exit advertised on its last heartbeat
    /// (e.g. `v0.3.7-2-gabc1234`). `None` for legacy exit binaries
    /// that pre-date version reporting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Live client-session count the exit last reported (ADR 36 §6):
    /// the operator watches this drop to 0 on a drained exit before
    /// cutting it. `None` if the exit does not report it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_sessions: Option<u32>,
    /// X.509 cover domain the exit registered (ADR-0004), if any. Consumed by
    /// the offline `wapi admin-publish-multihop-directory` tool to stamp the
    /// `cover_domain` onto both the relay and exit descriptors so multi-hop
    /// clients dial the node in X.509 mode. `None` for RPK exits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cover_domain: Option<String>,
    /// First-boot hardware qualification verdict the exit last reported
    /// (doc 57), surfaced on the admin exit-detail page. `None` if the node has
    /// not reported one (legacy binary, or the self-bench has not run yet).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwqual: Option<ExitHwQual>,
    /// Fleet identity components the node reported, plus the name the API
    /// composes from them. Surfaced here because the admin panel is where an
    /// operator verifies the data really landed in the database: the public
    /// list serves only the composed `name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Provider letter of the naming scheme (`h`, `d`, `m`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_code: Option<String>,
    /// Hosting provider in plaintext (`Hetzner`, `FDCservers`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Virtualization letter (`v`, `c`, `d`, `r`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virt_code: Option<String>,
    /// Virtualization in plaintext (`KVM`, `Bare metal`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virt: Option<String>,
    /// Three-letter city code (`par`, `fsn`, `ams`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city_code: Option<String>,
    /// Per-location index of this node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_index: Option<u32>,
}

/// Admin row of one uploaded exit release (doc 54).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminReleaseRow {
    /// Target build identifier.
    pub version: String,
    /// Rollout channel.
    pub channel: String,
    /// Hex SHA-256 of the authorized binary.
    pub binary_sha256_hex: String,
    /// Exact binary size in bytes.
    pub binary_size: u64,
    /// Monotonic manifest generation.
    pub generation: u64,
    /// Unix epoch seconds after which the manifest is stale.
    pub expires_at: u64,
    /// Unix epoch seconds the release was uploaded.
    pub created_at: u64,
    /// True once the binary bytes were uploaded and hash-verified.
    pub binary_uploaded: bool,
}

/// Response for `GET /v1/admin/releases`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminReleasesResponse {
    /// Catalog, newest generation first.
    pub releases: Vec<AdminReleaseRow>,
}

/// Request for `POST /v1/admin/releases`: the offline-signed manifest,
/// embedded verbatim. The server re-verifies it against its pinned
/// release-signer keys before cataloguing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminCreateReleaseRequest {
    /// Signed manifest of either form.
    pub manifest: ReleaseManifest,
}

/// Request for `POST /v1/admin/rollouts`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminCreateRolloutRequest {
    /// Target release version (must be catalogued with its binary).
    pub version: String,
    /// Canary node override. `None` lets the server pick the
    /// least-loaded active exit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_pubkey_ss58: Option<PubkeySs58>,
}

/// One node row inside an admin rollout view.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminRolloutNodeRow {
    /// Node pubkey (SS58).
    pub pubkey_ss58: PubkeySs58,
    /// True for the canary node.
    pub is_canary: bool,
    /// State-machine token (`waiting`, `pending`, `draining`,
    /// `swapping`, `verifying`, `done`, `failed`, `rolled_back`).
    /// Deliberately a `String`, not an enum: the vocabulary is owned by
    /// the server-side controller and only displayed by the admin
    /// panel, so a new state must not break an older panel's parse.
    pub state: String,
    /// Version the node ran before the rollout (rollback target).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<String>,
    /// Redacted failure summary when `state` is `failed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Unix epoch seconds of the last transition.
    pub updated_at: u64,
}

/// Admin view of one rollout.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminRolloutResponse {
    /// Store-assigned identifier.
    pub id: i64,
    /// Target release version.
    pub version: String,
    /// Whole-rollout status token (`active`, `completed`,
    /// `rolled_back`, `aborted`). A `String` for the same reason as
    /// [`AdminRolloutNodeRow::state`]: server-owned, display-only
    /// vocabulary.
    pub status: String,
    /// Unix epoch seconds the rollout was created.
    pub created_at: u64,
    /// Per-node rows, canary first.
    pub nodes: Vec<AdminRolloutNodeRow>,
}

/// One audit line for `GET /v1/admin/rollouts/audit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminRolloutAuditRow {
    /// Unix epoch seconds of the action.
    pub at: u64,
    /// Who acted: a redacted admin pubkey prefix, `controller` (the
    /// background rollout controller), or `node` (a node self-reporting
    /// an update failure).
    pub actor: String,
    /// Action token.
    pub action: String,
    /// Free-form JSON detail, re-serialized as a string.
    pub detail_json: String,
}

/// Response for `GET /v1/admin/rollouts/audit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminRolloutAuditResponse {
    /// Most recent lines, newest first.
    pub rows: Vec<AdminRolloutAuditRow>,
}

/// Response for `GET /v1/admin/exits`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminExitsResponse {
    /// Every registered exit, including drained / stale.
    pub exits: Vec<AdminExitRow>,
    /// Total count.
    pub total: u64,
}

/// Response for `GET /v1/admin/version` (served by both `warren-api`
/// and `warren-admin`). Lets an operator verify which commit is
/// *actually* running in production. Gated behind the admin
/// signed-request envelope so the exact build is never disclosed to
/// anonymous probes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminVersionResponse {
    /// Which binary answered: `"warren-api"` or `"warren-admin"`.
    pub service: String,
    /// Release identifier tracking the git tags (e.g. `v0.3.1` or
    /// `v0.3.0-7-g4d607b92`). The authoritative "which release is
    /// deployed" string - unlike `version`, it follows the release tags.
    ///
    /// `#[serde(default)]`: this field was added after the first
    /// deployment of the version endpoint, so a newer client must still
    /// decode an OLDER server's response (which omits it). An empty
    /// `release` therefore means "deployed build predates this field".
    #[serde(default)]
    pub release: String,
    /// Crate semver from `Cargo.toml` (e.g. `0.3.0`). Internal crate
    /// version; may lag the release line - prefer `release`.
    pub version: String,
    /// Full 40-char git commit SHA, or `"unknown"` if the build had no
    /// SHA injected (no `.git` and no `WARREN_GIT_SHA` build arg).
    pub git_sha: String,
    /// First 12 chars of the commit SHA, or `"unknown"`.
    pub git_short: String,
    /// UTC RFC3339 build timestamp, or `"unknown"`.
    pub build_time: String,
    /// Server clock (Unix seconds) at response time. Proves the answer
    /// is fresh (the process is alive now), not a cached artifact.
    pub now_unix_secs: u64,
}

// ---------------------------------------------------------------------------
// Admin: vouchers.
// ---------------------------------------------------------------------------

/// Admin row of one voucher (hash only - never the secret).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminVoucherRow {
    /// SHA-256 of the secret, hex-encoded.
    pub secret_hash_hex: String,
    /// Subscription duration this voucher grants.
    pub duration_secs: u64,
    /// Payment channel.
    pub payment_method: PaymentMethod,
    /// Unix epoch of issuance.
    pub created_at: u64,
    /// Some(unix) once redeemed.
    pub redeemed_at: Option<u64>,
    /// Whether someone has claimed it.
    pub is_redeemed: bool,
    /// Redeeming account address (`wb…` or `wq…`) if redeemed.
    pub redeemed_by_pubkey_ss58: Option<AccountSs58>,
    /// `Some(unix)` once the admin cancelled the voucher; future
    /// `/v1/register` attempts with the matching secret return 410.
    /// `#[serde(default)]` keeps wire-compat with older servers that
    /// pre-date the cancel feature.
    #[serde(default)]
    pub cancelled_at: Option<u64>,
    /// How many distinct accounts may redeem this voucher, each at most
    /// once. `Some(1)` = classic single-use; `None` = unlimited
    /// campaign. Defaults to `Some(1)` when the server pre-dates
    /// campaign vouchers (everything it mints is single-use).
    #[serde(default = "default_single_use")]
    pub max_redemptions: Option<u64>,
    /// `Some(unix)` deadline after which the voucher is no longer
    /// redeemable. Campaign vouchers always carry one.
    #[serde(default)]
    pub valid_until: Option<u64>,
    /// Distinct accounts that consumed this voucher through the
    /// multi-redemption gate (always 0 for single-use vouchers, whose
    /// consumption is `redeemed_at`/`is_redeemed`).
    #[serde(default)]
    pub redemptions_count: u64,
}

/// Serde default for [`AdminVoucherRow::max_redemptions`]: a server
/// that omits the field pre-dates campaigns and only mints single-use.
fn default_single_use() -> Option<u64> {
    Some(1)
}

/// Response for `GET /v1/admin/vouchers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminVouchersResponse {
    /// Every voucher record (hash-only).
    pub vouchers: Vec<AdminVoucherRow>,
    /// Total count.
    pub total: u64,
}

// ---------------------------------------------------------------------------
// Admin: paginated Billing views (subscribers + credits + detail).
// ---------------------------------------------------------------------------

/// One page of subscribers for `GET /v1/admin/subscribers`.
///
/// Unlike [`AdminSubscriptionsResponse`] (which ships the whole table),
/// this is the scale-hardened view: the server filters, orders and
/// slices so the payload stays bounded at thousands of subscribers.
/// Rows are ordered `expires_at DESC, pubkey_ss58 ASC`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminSubscribersPageResponse {
    /// This page's subscriber rows.
    pub subscribers: Vec<AdminSubscriptionRow>,
    /// Total rows matching the filter across every page (page-count UI).
    pub total: u64,
    /// Zero-based offset this page started at (echoed back).
    pub offset: u64,
    /// Page size requested (echoed back).
    pub limit: u32,
}

/// One page of credits (vouchers) for `GET /v1/admin/credits`.
///
/// Rows are ordered `created_at DESC`. The default status filter is
/// "open" (un-redeemed, un-cancelled) - the actionable credits; redeemed
/// vouchers surface under their subscriber's detail instead.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminCreditsPageResponse {
    /// This page's voucher rows (hash-only).
    pub credits: Vec<AdminVoucherRow>,
    /// Total rows matching the filter across every page.
    pub total: u64,
    /// Zero-based offset this page started at (echoed back).
    pub offset: u64,
    /// Page size requested (echoed back).
    pub limit: u32,
}

/// One day of a campaign voucher's consumption.
///
/// The redemption gate stores a domain-separated hash of the account
/// and a day-truncated timestamp, so a day bucket is the finest grain
/// that exists server-side. This DTO carries the bucket and nothing
/// else: there is no account handle to carry, by construction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminVoucherRedemptionDay {
    /// Calendar day, `YYYY-MM-DD` (UTC).
    pub day: String,
    /// Distinct accounts that consumed the voucher that day.
    pub count: u64,
}

/// Response for `GET /v1/admin/vouchers/{secret_hash_hex}/redemptions`:
/// the per-day consumption of one campaign voucher, oldest day first.
///
/// Aggregate counts only. The gate rows behind them are purged once the
/// campaign deadline passes (retention R8), so a reader that needs the
/// history past that date must have kept its own copy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminVoucherRedemptionsResponse {
    /// Day buckets, ascending. Days with no redemption are absent
    /// rather than zero-filled.
    pub days: Vec<AdminVoucherRedemptionDay>,
    /// Accounts summed across every bucket.
    pub total: u64,
}

/// Response for `GET /v1/admin/subscribers/{pubkey_ss58}`: the
/// server-side join behind the subscriber detail page, the subscription
/// itself and every credit that funded it.
///
/// It carries no forwarded port: nothing links a port to an account
/// outside the moment an abuse report is acted on. An older API that
/// still sends a `port_forwards` panel parses, the field is ignored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminSubscriberDetailResponse {
    /// The subscription (expiry + active flag).
    pub subscription: AdminSubscriptionRow,
    /// Vouchers redeemed by this subscriber, most recently redeemed
    /// first. Empty when the subscription was created by other means
    /// (e.g. a direct register without a voucher).
    pub funding_vouchers: Vec<AdminVoucherRow>,
}

/// Request body for `POST /v1/admin/vouchers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminCreateVoucherRequest {
    /// Subscription duration the voucher will grant.
    pub duration_secs: u64,
    /// Payment channel.
    pub payment_method: PaymentMethod,
    /// Account quota: absent = 1 (single-use), N >= 1 otherwise.
    /// Mutually exclusive with `unlimited_redemptions`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_redemptions: Option<u64>,
    /// `true` = no account quota (the mandatory deadline is the
    /// limiter). Mutually exclusive with `max_redemptions`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unlimited_redemptions: bool,
    /// Redemption deadline (unix seconds). MANDATORY whenever the
    /// quota is not 1; the server refuses a deadline-less campaign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until_unix_secs: Option<u64>,
}

/// Response from `POST /v1/admin/vouchers`. The secret is shown
/// **once** - never re-derivable from the hash.
#[derive(Clone, Serialize, Deserialize)]
pub struct AdminCreateVoucherResponse {
    /// Plain-text Crockford-32 voucher in dashed display form
    /// `XXXX-XXXX-XXXX-XXXX` (19 chars). Shown to the human **once**.
    pub voucher_secret: String,
    /// SHA-256 hex of the secret (audit identifier).
    pub secret_hash_hex: String,
    /// Echo of the granted duration.
    pub duration_secs: u64,
    /// Echo of the account quota (`None` = unlimited). Defaults to
    /// single-use when the server pre-dates campaign vouchers.
    #[serde(default = "default_single_use")]
    pub max_redemptions: Option<u64>,
    /// Echo of the redemption deadline, when one was set.
    #[serde(default)]
    pub valid_until_unix_secs: Option<u64>,
}

impl fmt::Debug for AdminCreateVoucherResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminCreateVoucherResponse")
            // Redacted: the show-once secret must never appear in logs.
            .field("voucher_secret", &"<redacted>")
            .field("secret_hash_hex", &self.secret_hash_hex)
            .field("duration_secs", &self.duration_secs)
            .field("max_redemptions", &self.max_redemptions)
            .field("valid_until_unix_secs", &self.valid_until_unix_secs)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Admin: port-forward allocations.
// ---------------------------------------------------------------------------

/// Admin row of one port-forward allocation.
///
/// Carries no account: an exit never resolves a forwarded port to one
/// (nftables DNAT keys on the tunnel inner IPv4 alone), so the only
/// port-to-account link is the attribution tag an abuse revocation
/// returns (warren-core doc 105). A legacy row still carrying a
/// `client_pubkey_ss58` parses, the field ignored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPortForwardRow {
    /// Hosting exit signing identity, as a Warren SS58 address (`wb…`).
    pub exit_pubkey_ss58: PubkeySs58,
    /// Allocated port.
    pub port: u16,
    /// Transport the port was allocated for. Without it, an allocation
    /// held on both TCP and UDP renders as two identical rows and reads
    /// as a duplicate. `#[serde(default)]` keeps wire-compat with
    /// servers that pre-date the field.
    #[serde(default)]
    pub proto: Option<PortForwardProto>,
    /// Unix epoch of expiry.
    pub expires_at: u64,
    /// Unix epoch at which the hosting exit assembled the snapshot
    /// this row was carried in. Drives the admin "last sync N
    /// seconds ago" badge. Optional for wire-compat with pre-mirror
    /// servers; pre-mirror builds emit `None` and the UI then hides
    /// the freshness column.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_last_sync_unix_secs: Option<u64>,
}

/// Response for `GET /v1/admin/port-forward/allocations`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPortForwardsResponse {
    /// All active allocations.
    pub allocations: Vec<AdminPortForwardRow>,
    /// Total count.
    pub total: u64,
}

/// Admin row of one exit's NAT-PMP allocator counters. The
/// human-readable companion to the Prometheus exporter: it carries the
/// same per-exit `ExitPortForwardMetrics` block so the admin panel can
/// render a port-pressure view (how often clients hit a port conflict
/// when a followed port cannot be kept on a new exit).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPortForwardMetricsRow {
    /// Hosting exit signing identity, as a Warren SS58 address (`wb…`).
    pub exit_pubkey_ss58: PubkeySs58,
    /// Latest allocator counters this exit reported.
    pub metrics: ExitPortForwardMetrics,
}

/// Response for `GET /v1/admin/port-forward/metrics.json` - the JSON
/// companion of the Prometheus `metrics` endpoint, structured so the
/// admin panel can render the per-exit port-pressure counters. Exits
/// that never pushed a metrics block are absent (no phantom zeros).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPortForwardMetricsResponse {
    /// Per-exit allocator counters.
    pub metrics: Vec<AdminPortForwardMetricsRow>,
    /// Total count.
    pub total: u64,
}

// ---------------------------------------------------------------------------
// Exit -> API port-forward sync push.
//
// The NAT-PMP server on the exit owns the source of truth for active
// mappings (RAM, no-log). The API only mirrors the snapshot so that the
// admin panel can display it and so `release_all_for_client` (account
// delete) can trigger a revocation broadcast. This DTO carries one full
// snapshot per push; the API replaces its mirror atomically on receipt.
// ---------------------------------------------------------------------------

/// Transport protocol carried in an Exit -> API allocation row.
///
/// Mirrors `warrenguard_natpmp_server::Proto`. Kept here to avoid pulling
/// the server crate into clients that only consume the wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PortForwardProto {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// One active NAT-PMP allocation as observed by the exit. Carries no
/// account (see [`AdminPortForwardRow`]); a push from an exit that still
/// sends `client_pubkey_ss58` parses, the field ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitPortForwardAllocation {
    /// Internal tunnel IP of the owning client (10.66.x.y).
    pub internal_ip: std::net::Ipv4Addr,
    /// Allocated external port (49152-65535).
    pub external_port: u16,
    /// Client-bound port the DNAT redirects to.
    pub internal_port: u16,
    /// Transport protocol.
    pub proto: PortForwardProto,
    /// Mapping expiration as unix epoch seconds (wall clock, NOT
    /// `Instant`). The exit converts its internal `Instant` to wall
    /// clock at capture time so the API can decide staleness without
    /// trusting the exit's monotonic clock.
    pub expires_at_unix_secs: u64,
}

/// Monotonic event counters from the exit's NAT-PMP allocator,
/// pushed to the API alongside each sync snapshot so the admin
/// `/metrics` endpoint can expose them in Prometheus text format.
/// Counters only ever increment; the API stores the latest value
/// per exit and renders the union across exits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitPortForwardMetrics {
    /// Successful allocations since the exit booted.
    #[serde(default)]
    pub allocations_total: u64,
    /// Successful releases (organic or eviction-triggered).
    #[serde(default)]
    pub releases_total: u64,
    /// Forced releases triggered by an allowlist eviction or an
    /// admin revoke. Subset of `releases_total`.
    #[serde(default)]
    pub evictions_total: u64,
    /// Allocate attempts refused because of the per-client quota.
    #[serde(default)]
    pub quota_exceeded_total: u64,
    /// Allocate attempts refused because of the per-source rate
    /// limit.
    #[serde(default)]
    pub rate_limited_total: u64,
    /// Allocate attempts refused because the port pool is full.
    #[serde(default)]
    pub exhausted_total: u64,
    /// Allocate attempts that named an explicit external port the exit
    /// could not grant, because another client holds it or it is still
    /// in its post-release cooldown. This is the refusal a user reads as
    /// "port in use", and the only one that leaves no other trace: it
    /// touches neither the allocation table nor the backend rules.
    #[serde(default)]
    pub suggested_in_use_total: u64,
}

/// Body of `POST /v1/exits/port-forward/sync`. The exit signs the
/// request like any other Ed25519 endpoint (X-Warren-PubKey carries the
/// exit identity); the API uses the signing pubkey to scope the mirror
/// to that exit.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitPortForwardSyncRequest {
    /// Random nonce identifying the exit *process instance*. Drawn
    /// once at process start and constant for the lifetime of that
    /// process. It lets the API distinguish "a newer push from the
    /// same running exit" (compare `generation`) from "the exit
    /// restarted" (the `instance_id` changed, so `generation` reset
    /// to 0 and must NOT be compared against the previous instance's
    /// counter). Without it, a restart freezes the admin mirror until
    /// the fresh per-process counter out-grows the pre-restart one
    /// (days). `#[serde(default)]` keeps the wire format
    /// backward-compatible with pre-instance-id exits, which then
    /// fall back to the legacy generation-only behaviour.
    #[serde(default)]
    pub instance_id: u64,
    /// Monotonic counter incremented on every push by the exit,
    /// *within a single process instance* (resets to 0 on restart -
    /// see `instance_id`). The API drops `generation <= last_seen`
    /// for the same `instance_id` to ignore out-of-order retries.
    pub generation: u64,
    /// Wall-clock time at which the exit assembled the snapshot.
    /// Used by the admin UI to display "last sync N seconds ago".
    pub captured_at_unix_secs: u64,
    /// Every active mapping at capture time. An empty vec is a valid
    /// snapshot meaning "no port forwards on this exit right now".
    pub allocations: Vec<ExitPortForwardAllocation>,
    /// Optional allocator counters snapshot. Optional so the wire
    /// format stays backward-compatible with pre-D3 exits that
    /// never emit it (the admin `/metrics` view then folds in zeros
    /// for that exit until it upgrades).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<ExitPortForwardMetrics>,
    /// Outcomes of the abuse revocations received since the previous
    /// push. Absent when there is nothing to acknowledge, so an idle
    /// exit pushes the bytes it always pushed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub abuse_acks: Vec<PortForwardAbuseAck>,
}

impl fmt::Debug for ExitPortForwardSyncRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExitPortForwardSyncRequest")
            // The id carries the second the process started (it is the
            // registration's `instance_id`): only whether one is set.
            .field("has_instance_id", &(self.instance_id != 0))
            .field("generation", &self.generation)
            .field("captured_at_unix_secs", &self.captured_at_unix_secs)
            .field("allocations", &self.allocations)
            .field("metrics", &self.metrics)
            .field("abuse_acks", &self.abuse_acks)
            .finish()
    }
}

/// Response body of `POST /v1/exits/port-forward/sync`. Carries the
/// list of ports the admin requested to revoke since the previous
/// push so the exit can call `Allocator::take_active_for_port` +
/// the cleanup worker for each entry. Empty vec is the steady state
/// (no admin action). A pre-revoke server (or one wired against an
/// older API) sends an empty list, which the new exit handles as a
/// no-op.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExitPortForwardSyncResponse {
    /// External ports the exit must release on receipt. The
    /// allocator entry, the nftables map element, and the mirror
    /// row all get torn down. Idempotent: the API only enqueues a
    /// port once per admin request, and a duplicate take on the
    /// exit side returns `None`.
    #[serde(default)]
    pub pending_revoke_ports: Vec<u16>,
    /// Ports reported for abuse. Unlike an admin revoke, each one arms a
    /// 48 h quarantine the tenant reclaim path cannot bypass, and is
    /// acknowledged in [`ExitPortForwardSyncRequest::abuse_acks`] at the
    /// next push. Absent from a server with nothing queued.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_abuse_revokes: Vec<PortForwardAbuseRevoke>,
}

/// One abuse revocation queued for an exit (warren-core doc 105 section 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardAbuseRevoke {
    /// Opaque abuse case identifier, echoed in the acknowledgement.
    pub case_id: String,
    /// External port to revoke, on both transports.
    pub port: u16,
}

/// What the exit found when it applied a [`PortForwardAbuseRevoke`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AbuseRevokeOutcome {
    /// A mapping held the port and was removed.
    Revoked,
    /// Nothing held the port. The case closes with no strike.
    NotAllocated,
    /// An outcome this build does not know, from a newer exit. Read as
    /// actioned and unattributed, so it never costs the rest of the push.
    #[serde(other)]
    Unknown,
}

/// The exit's acknowledgement of one abuse revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardAbuseAck {
    /// The case this acknowledges.
    pub case_id: String,
    /// What the exit found.
    pub outcome: AbuseRevokeOutcome,
    /// When the revoked tenant first obtained the port, Unix seconds
    /// (renewals keep it). Later than the incident time the complaint
    /// names means the port changed hands since: the case closes as
    /// `holder_changed` with no strike. Absent on
    /// [`AbuseRevokeOutcome::NotAllocated`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_since_unix_secs: Option<u64>,
    /// The attribution tag the revoked mapping was bought with. The only
    /// path on which a tag ever leaves an exit. Absent on
    /// [`AbuseRevokeOutcome::NotAllocated`], and on a mapping granted
    /// without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<AttributionTag>,
}

// ---------------------------------------------------------------------------
// Admin: pending vouchers.
// ---------------------------------------------------------------------------

/// Admin row of one in-flight pending voucher (metadata only - the
/// secret never leaves the server through this endpoint).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPendingVoucherRow {
    /// PSP-side opaque identifier.
    pub pending_id: String,
    /// Unix epoch of expiry.
    pub expires_at: u64,
    /// Payment provider that minted the voucher (`"stripe"`, `"btcpay"`,
    /// `"monero"`, `"solana"`, `"polkadot"`). `None` for rows recorded
    /// before this metadata existed.
    #[serde(default)]
    pub provider: Option<String>,
    /// Currency token of the settling payment (`"EUR"`, `"SAT"`, `"XMR"`,
    /// ...). `None` for pre-metadata rows.
    #[serde(default)]
    pub currency: Option<String>,
    /// Amount paid, in the smallest unit of `currency`. `None` for
    /// pre-metadata rows.
    #[serde(default)]
    pub amount_units: Option<u64>,
}

/// Response for `GET /v1/admin/pending-vouchers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPendingVouchersResponse {
    /// Every in-flight pending voucher.
    pub pending: Vec<AdminPendingVoucherRow>,
    /// Total count.
    pub total: u64,
}

// ---------------------------------------------------------------------------
// Admin: wpid support lookup.
// ---------------------------------------------------------------------------

/// Body for `POST /v1/admin/payments/wpid-lookup`.
///
/// A POST body rather than a query/path parameter: the wpid is a pull
/// credential (whoever holds it can pull the unredeemed voucher within its
/// TTL), and request bodies never land in proxy access logs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminWpidLookupBody {
    /// The payment correlation id the customer received at checkout.
    pub wpid: String,
}

/// One invoice binding opened under the looked-up wpid.
///
/// Deliberately excludes the payment address / subaddress / reference: the
/// support answer needs statuses and money math, never a key that would let
/// an operator watch the customer's payment on-chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminWpidInvoiceBindingRow {
    /// Which rail opened the invoice: `"btcpay"`, `"monero"`, `"solana"`,
    /// `"polkadot"`.
    pub rail: String,
    /// Unix expiry of the correlation binding, when the store tracks one.
    pub expires_at_unix: Option<u64>,
    /// Exact native amount quoted at invoice creation (piconero, lamport,
    /// planck). `None` for rails priced at settlement (BTCPay).
    pub locked_amount_native: Option<u64>,
    /// Subscription duration locked at invoice creation, in seconds.
    pub granted_duration_secs: Option<u64>,
}

/// Response for `POST /v1/admin/payments/wpid-lookup`: the support-facing
/// lifecycle of one payment, aggregated across the correlation stores.
/// Never carries the voucher secret nor any payment address.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminWpidLookupResponse {
    /// Invoice bindings still live for this wpid (empty once expired or
    /// for a wpid that never opened an invoice).
    pub bindings: Vec<AdminWpidInvoiceBindingRow>,
    /// A payment settled and minted a voucher for this wpid.
    pub settled: bool,
    /// The voucher secret is still queued for pull (paid, not yet
    /// retrieved by the customer, TTL not elapsed).
    pub voucher_pull_pending: bool,
    /// When `settled`: whether the minted voucher was already redeemed.
    /// `None` when unknown (not settled, or the voucher row is gone).
    pub voucher_redeemed: Option<bool>,
}

// ---------------------------------------------------------------------------
// Admin: payment node health.
// ---------------------------------------------------------------------------

/// Health of one payment dependency, as probed by warren-api.
///
/// `node` and `status` are lowercase snake-case tokens rather than enums so
/// warren-api can add a watched dependency without a lockstep contract bump;
/// consumers map unknown tokens to their own "unknown" rendering.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPaymentNodeHealthRow {
    /// Which dependency: `"btcpay"`, `"monerod"`, `"monero_wallet_rpc"`,
    /// `"polkadot_rpc"`, `"solana_rpc"`.
    pub node: String,
    /// Verdict: `"healthy"`, `"degraded"`, `"down"` or `"unknown"`.
    pub status: String,
    /// One-line human summary. Carries no secret and no customer
    /// identifier; probe target URLs are never echoed here (they can embed
    /// RPC provider API keys).
    pub detail: String,
    /// Unix seconds of the probe when the node answered, `None` when it
    /// was unreachable or never probed.
    pub checked_at_unix: Option<u64>,
}

/// Response for `GET /v1/admin/payment-nodes/health`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPaymentNodesHealthResponse {
    /// One row per watched payment dependency.
    pub nodes: Vec<AdminPaymentNodeHealthRow>,
}

// ---------------------------------------------------------------------------
// Admin: pricing.
// ---------------------------------------------------------------------------

/// Admin row of one pricing tier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPricingTier {
    /// Persistent row id assigned by PostgreSQL.
    pub id: i64,
    /// Currency token (`"EUR"`, `"SAT"`, ...).
    pub currency: Currency,
    /// Lower bound (smallest unit of the currency).
    pub min_amount_units: u64,
    /// Subscription duration granted at this tier.
    pub duration_secs: u64,
    /// `false` once the admin soft-deleted the tier.
    pub enabled: bool,
}

/// Response for `GET /v1/admin/pricing`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPricingResponse {
    /// Every tier, enabled + soft-deleted, in (currency, min_amount_units) order.
    pub tiers: Vec<AdminPricingTier>,
    /// Total count, matches the other admin list envelopes.
    #[serde(default)]
    pub total: u64,
}

/// Request body for `POST /v1/admin/pricing/tiers` and
/// `PUT /v1/admin/pricing/tiers/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPricingTierBody {
    /// Currency token, case-insensitive on the server side.
    pub currency: String,
    /// Inclusive lower bound in the currency's smallest unit.
    pub min_amount_units: u64,
    /// Granted duration in seconds.
    pub duration_secs: u64,
}

/// Response body of `POST /v1/admin/pricing/tiers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPricingTierCreatedResponse {
    /// Row id assigned by PostgreSQL on success.
    pub id: i64,
}

/// Request body for `PUT /v1/admin/pricing/ladder`: atomically replace
/// the whole tier ladder of one currency with a linear month ladder
/// (tier k grants k months for `k * price_per_month_units`). The
/// webhook only sees the paid amount, so one tier per purchasable
/// month count is required; this body is the 2-number form of it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPricingLadderBody {
    /// Currency token, case-insensitive on the server side.
    pub currency: String,
    /// Price of one month, in the currency's smallest unit.
    pub price_per_month_units: u64,
    /// Ladder depth: tiers are generated for 1..=max_months.
    pub max_months: u32,
}

/// Response body of `PUT /v1/admin/pricing/ladder`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPricingLadderResponse {
    /// Number of enabled tiers after the replace (== max_months).
    pub tiers: u32,
}

// ---------------------------------------------------------------------------
// Admin: network settings (environment label + bandwidth policy).
// ---------------------------------------------------------------------------

/// Response for `GET /v1/admin/network`: the environment identity
/// (config-fixed) plus the runtime-mutable bandwidth policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminNetworkResponse {
    /// Environment name served on `GET /v1/network`.
    pub environment: String,
    /// Degraded-service flag served on `GET /v1/network`.
    pub degraded: bool,
    /// Payments-exposure flag served on `GET /v1/network`.
    pub payments_enabled: bool,
    /// Current default per-subscriber cap in bits per second. Absent =
    /// no cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_rate_bps: Option<u64>,
    /// Redacted identifier of the configured auto-voucher, e.g.
    /// `"sha256:1a2b3c4d"` (truncated hash of the normalized secret).
    /// Never the secret itself. Absent = no auto-voucher configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_voucher_fingerprint: Option<String>,
    /// Every per-wallet override on file, for the admin panel listing.
    #[serde(default)]
    pub rate_overrides: Vec<AdminRateOverrideRow>,
}

/// One per-wallet override row in [`AdminNetworkResponse::rate_overrides`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminRateOverrideRow {
    /// Subscriber SS58 address (`wb…`).
    pub pubkey_ss58: PubkeySs58,
    /// Cap in bits per second; `0` = unlimited (exempt).
    pub rate_bps: u64,
}

/// Request body for `PUT /v1/admin/network`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminNetworkUpdateRequest {
    /// New default per-subscriber cap in bits per second. `null` (or
    /// absent) removes the cap. `0` is rejected with 400: the unlimited
    /// marker is reserved for per-wallet overrides, use `null` here.
    #[serde(default)]
    pub default_rate_bps: Option<u64>,
}

/// Body of `PUT` and response of `GET`
/// `/v1/admin/subscribers/{pubkey_ss58}/rate-limit`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminRateLimit {
    /// Cap in bits per second; `0` = unlimited (exempt from the default
    /// cap); `null` = use the default policy (a PUT with `null` clears
    /// the override).
    #[serde(default)]
    pub rate_bps: Option<u64>,
}

// ---------------------------------------------------------------------------
// Admin: enrollment tokens.
// ---------------------------------------------------------------------------

/// `POST /v1/admin/enrollment-tokens` request body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminCreateEnrollmentTokenBody {
    /// ISO 3166-1 alpha-2 country baked into the token.
    pub scope_country: CountryCode,
    /// City label baked into the token.
    pub scope_city: String,
    /// Selector weight baked into the token.
    pub scope_weight: u64,
    /// TTL in seconds. Clamped server-side to `[60, 7d]`.
    pub ttl_seconds: i64,
    /// Optional free-form note (audit). 256 chars max.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// `POST /v1/admin/enrollment-tokens` response body. The clear token
/// is returned **once** here and never again.
#[derive(Clone, Serialize, Deserialize)]
pub struct AdminCreateEnrollmentTokenResponse {
    /// Clear token string `wkey-exit-<id>-<secret>`. Display once.
    pub token: String,
    /// Public id of the token (12 hex chars). Safe to log.
    pub id: TokenId,
    /// Unix seconds at expiry.
    pub expires_at: i64,
    /// Scope echo (mirror of the request, for sanity check).
    pub scope_country: CountryCode,
    /// Scope echo.
    pub scope_city: String,
    /// Scope echo.
    pub scope_weight: u64,
}

impl fmt::Debug for AdminCreateEnrollmentTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminCreateEnrollmentTokenResponse")
            // Redacted: the show-once clear token must never appear in
            // logs; `id` is the log-safe reference.
            .field("token", &"<redacted>")
            .field("id", &self.id)
            .field("expires_at", &self.expires_at)
            .field("scope_country", &self.scope_country)
            .field("scope_city", &self.scope_city)
            .field("scope_weight", &self.scope_weight)
            .finish()
    }
}

/// One row of the admin enrollment-token listing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminEnrollmentTokenRow {
    /// Public id of the token (12 hex chars).
    pub id: TokenId,
    /// Unix seconds at creation.
    pub created_at: i64,
    /// Unix seconds at expiry.
    pub expires_at: i64,
    /// `Some(t)` once consumed.
    pub redeemed_at: Option<i64>,
    /// SS58 address of the exit that consumed this token (its auth
    /// identity at enroll time).
    pub redeemed_by: Option<PubkeySs58>,
    /// `Some(t)` once admin-revoked.
    pub revoked_at: Option<i64>,
    /// Scope.
    pub scope_country: CountryCode,
    /// Scope.
    pub scope_city: String,
    /// Scope.
    pub scope_weight: u64,
    /// SS58 address of the admin who minted the token.
    pub created_by: PubkeySs58,
    /// Optional free-form note.
    pub note: Option<String>,
}

/// Envelope for the admin enrollment-token listing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminEnrollmentTokensResponse {
    /// Every token row, freshest-first.
    pub tokens: Vec<AdminEnrollmentTokenRow>,
    /// Total count.
    pub total: u64,
}

// ---------------------------------------------------------------------------
// Referral system.
// ---------------------------------------------------------------------------

/// `GET /v1/referral` response. Returns the user's own referral code
/// and stats. The code is created lazily on first call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferralStatusResponse {
    /// The user's shareable referral code (`wref-<16hex>`).
    pub code: String,
    /// Number of referees who used this code.
    pub referral_count: u64,
    /// Total bonus seconds earned from referrals.
    pub earned_bonus_secs: u64,
}

/// Admin row of one referral code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminReferralRow {
    /// Referrer account address (`wb…` or `wq…`).
    pub owner_pubkey_ss58: AccountSs58,
    /// Code string (`wref-<16hex>`).
    pub code: String,
    /// Unix seconds at creation.
    pub created_at: u64,
    /// Number of times consumed.
    pub times_used: u64,
    /// Total bonus seconds granted to this referrer.
    pub total_bonus_secs: u64,
}

/// Response for `GET /v1/admin/referrals`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminReferralsResponse {
    /// All referral codes.
    pub referrals: Vec<AdminReferralRow>,
    /// Total count.
    pub total: u64,
}

// ---------------------------------------------------------------------------
// Admin: payment ledger.
// ---------------------------------------------------------------------------

/// One row of the accounting ledger for `GET /v1/admin/ledger`.
///
/// By design there are NO identity fields here: no pubkey, no external
/// transaction id, no PSP customer reference. Day-truncation is applied
/// at write time (pattern R2/R6) so the timestamp cannot be used for
/// cross-table timing correlation. This matches the invariants of
/// `warren_api::payment_ledger::LedgerEntry` on the server side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminLedgerRow {
    /// Payment provider (e.g. `"stripe"`, `"btcpay"`, `"monero"`).
    pub provider: String,
    /// Amount in the smallest unit of `currency` (cents for EUR/USD,
    /// satoshi for SAT, ...).
    pub amount_minor: i64,
    /// Currency as an uppercase ISO 4217 token (`"EUR"`, `"SAT"`, ...).
    pub currency: String,
    /// Unix timestamp of the record, truncated to midnight UTC.
    pub created_at: u64,
}

/// One per-(provider, currency) aggregate over the ledger entries matching
/// the request's filter, computed before any `limit` truncation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminLedgerTotalRow {
    /// Payment provider (e.g. `"stripe"`, `"btcpay"`, `"monero"`).
    pub provider: String,
    /// Currency as an uppercase ISO 4217 token (`"EUR"`, `"SAT"`, ...).
    pub currency: String,
    /// Number of matching entries.
    pub count: u64,
    /// Sum of `amount_minor` over the matching entries.
    pub sum_minor: i64,
}

/// Response for `GET /v1/admin/ledger`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminLedgerResponse {
    /// Ledger entries in insertion order, after server-side filtering.
    pub entries: Vec<AdminLedgerRow>,
    /// Count of entries matching the filter (before any `limit`).
    pub total: u64,
    /// Per-(provider, currency) aggregates over the filtered set. Empty
    /// when emitted by a warren-api predating this field.
    #[serde(default)]
    pub totals: Vec<AdminLedgerTotalRow>,
}

// ---------------------------------------------------------------------------
// Admin: fiscal invoice register.
// ---------------------------------------------------------------------------

/// One fiscal register row for `GET /v1/admin/billing/invoices`.
///
/// Unlike every other admin surface, `customer_block` travels IN FULL
/// here: a named invoice is an accounting document the buyer explicitly
/// requested, and the operator's export needs it. Everything else is
/// money math plus the opaque `txn_ref`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminFiscalInvoiceRow {
    /// Yearly series, e.g. `"WB-2026"`.
    pub series: String,
    /// Gap-free number inside `series`.
    pub number: i64,
    /// `"invoice"` or `"credit_note"`.
    pub doc_type: String,
    /// Origin series, credit notes only.
    pub origin_series: Option<String>,
    /// Origin number, credit notes only.
    pub origin_number: Option<i64>,
    /// Issue date as midnight UTC Unix seconds (DATE precision).
    pub issued_on: u64,
    /// Service designation.
    pub designation: String,
    /// Uppercase ISO currency.
    pub currency: String,
    /// GROSS amount in minor units.
    pub amount_minor: i64,
    /// Taxing country (alpha-2, or `"ZZ"`).
    pub vat_country: String,
    /// Applied rate, basis points.
    pub vat_rate_bps: u32,
    /// VAT share of `amount_minor`.
    pub vat_amount_minor: i64,
    /// Applied regime (`"oss"`, `"franchise"`, `"b2b_reverse_charge"`, ...).
    pub regime: String,
    /// Opaque transaction reference (PSP ref or wpid).
    pub txn_ref: String,
    /// `true` when the row carries a customer block (named invoice).
    pub named: bool,
    /// Full buyer block of a named invoice (admin accounting surface
    /// only), `None` on anonymous documents.
    pub customer_block: Option<String>,
    /// Location-evidence audit label (country codes only).
    pub evidence: Option<String>,
}

/// Response for `GET /v1/admin/billing/invoices`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminFiscalInvoicesResponse {
    /// Register rows in emission order, after filtering (a `limit`
    /// keeps the most recent).
    pub invoices: Vec<AdminFiscalInvoiceRow>,
    /// Count of rows matching the filter (before any `limit`).
    pub total: u64,
}

/// One per-(country, rate) aggregate line of the quarterly OSS register
/// (`GET /v1/admin/billing/oss-register`). Credit notes enter all sums
/// NEGATIVE, so the line is directly the return's net position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminOssRegisterLine {
    /// Consumption country (alpha-2).
    pub country: String,
    /// Number of invoices in the aggregate.
    pub invoice_count: u64,
    /// Number of credit notes in the aggregate.
    pub credit_note_count: u64,
    /// Signed gross sum in minor units (credit notes negative).
    pub gross_minor: i64,
    /// Rate of this line, basis points (one line per country AND rate,
    /// so a mid-quarter rate change yields two lines, as the OSS return
    /// requires).
    pub vat_rate_bps: u32,
    /// Signed taxable base (gross minus VAT) in minor units.
    pub taxable_base_minor: i64,
    /// Signed VAT sum in minor units.
    pub vat_minor: i64,
}

/// One document behind an OSS/UK aggregate line (audit detail).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminOssRegisterDetailRow {
    /// Yearly series.
    pub series: String,
    /// Number inside `series`.
    pub number: i64,
    /// `"invoice"` or `"credit_note"`.
    pub doc_type: String,
    /// Consumption country.
    pub country: String,
    /// Issue date as midnight UTC Unix seconds.
    pub issued_on: u64,
    /// Signed gross amount, minor units (credit notes negative).
    pub gross_minor: i64,
    /// Signed VAT amount, minor units.
    pub vat_minor: i64,
    /// Location-evidence audit label.
    pub evidence: Option<String>,
}

/// Response for `GET /v1/admin/billing/oss-register?quarter=YYYY-Qn`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminOssRegisterResponse {
    /// Echo of the requested quarter (`"2026-Q3"`).
    pub quarter: String,
    /// OSS (`regime = "oss"`) aggregate lines, country then rate order.
    pub oss: Vec<AdminOssRegisterLine>,
    /// Documents behind `oss`, emission order.
    pub oss_detail: Vec<AdminOssRegisterDetailRow>,
    /// UK (`regime = "uk"`) aggregate lines (separate return).
    pub uk: Vec<AdminOssRegisterLine>,
    /// Documents behind `uk`, emission order.
    pub uk_detail: Vec<AdminOssRegisterDetailRow>,
}

/// One e-Factura outbox row for `GET /v1/admin/billing/efactura`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminEfacturaRow {
    /// Referenced document series.
    pub invoice_series: String,
    /// Referenced document number.
    pub invoice_number: i64,
    /// Legal submission deadline as midnight UTC Unix seconds.
    pub due_by: u64,
    /// `"pending"` or `"sent"`.
    pub status: String,
    /// Failed submission attempts so far.
    pub attempts: u32,
    /// Scrubbed reason of the last failure.
    pub last_error: Option<String>,
    /// Provider reference of a sent document.
    pub provider_ref: Option<String>,
    /// Enqueue time, Unix seconds.
    pub created_at: u64,
    /// Submission time of a sent document, Unix seconds.
    pub sent_at: Option<u64>,
    /// `true` when the row is pending past its `due_by` day.
    pub overdue: bool,
}

/// Response for `GET /v1/admin/billing/efactura`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminEfacturaResponse {
    /// Outbox rows, oldest first.
    pub rows: Vec<AdminEfacturaRow>,
    /// Count of pending rows.
    pub pending: u64,
    /// Count of pending rows past their deadline.
    pub overdue: u64,
    /// Count of sent rows.
    pub sent: u64,
}

// ---------------------------------------------------------------------------
// Admin: Stripe card refund (POST /v1/admin/subscribers/{pubkey}/stripe-refund).
// ---------------------------------------------------------------------------

/// Response for `POST /v1/admin/subscribers/{pubkey_ss58}/stripe-refund`.
///
/// Returned on HTTP 200 when the Stripe refund API accepted the charge.
/// `refunded` is always `true` on a 200 response. `subscription_expired`
/// is `true` when the Warren subscription was also expired (it may be
/// `false` if the subscriber had no active subscription at the time of
/// the call, which is still a valid outcome since the card refund itself
/// succeeded).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminStripeRefundResponse {
    /// The Stripe refund id (e.g. `re_3Ox...`).
    pub stripe_refund_id: String,
    /// Always `true` on a 200 response.
    pub refunded: bool,
    /// `true` when the Warren subscription was expired as part of this
    /// call; `false` when no subscription row was found (refund still
    /// succeeded on Stripe's side).
    pub subscription_expired: bool,
}

// ---------------------------------------------------------------------------
// Admin: Google Play refund (POST /v1/admin/subscribers/{pubkey}/google-refund).
// ---------------------------------------------------------------------------

/// Response for `POST /v1/admin/subscribers/{pubkey_ss58}/google-refund`.
///
/// Returned on HTTP 200 when the Google Play Developer API accepted the
/// `orders.refund` call (with `revoke=true`). `refunded` is always `true`
/// on a 200 response. `subscription_expired` is `true` when the Warren
/// subscription was also expired; it may be `false` if the subscriber had
/// no active subscription at the time of the call (the Google refund
/// itself still succeeded).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminGoogleRefundResponse {
    /// Always `true` on a 200 response.
    pub refunded: bool,
    /// `true` when the Warren subscription was expired as part of this
    /// call; `false` when no subscription row was found.
    pub subscription_expired: bool,
}

// ---------------------------------------------------------------------------
// EU CRD art. 11a withdrawal queue (POST /v1/withdrawal + admin processing).
// ---------------------------------------------------------------------------

/// Request body for `POST /v1/withdrawal` (no-auth, website-facing).
///
/// The consumer exercises their 14-day right of withdrawal from the
/// website checkout. The only value carried is the Stripe payment
/// reference of their purchase (`pi_…` payment intent or `ch_…` charge):
/// no name, no email, no reason. Identity stays with Stripe; the operator
/// resolves the reference there to issue the refund.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WithdrawalRequestBody {
    /// Stripe payment reference of the purchase to withdraw from.
    pub payment_ref: String,
}

/// 200 response for `POST /v1/withdrawal`, `POST /v1/checkout/refund/by-wpid`
/// and `POST /v1/account/refund/by-wpid`.
///
/// `reference` is a random acknowledgement id the consumer keeps as proof
/// of their declaration (durable-medium acknowledgement, art. 11/13 CRD).
/// The optional fields complete that proof when the server can resolve them;
/// a server that predates them omits them and a client must tolerate that.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WithdrawalAck {
    /// Random reference id for the recorded declaration.
    pub reference: String,
    /// When the declaration was recorded, RFC 3339 in UTC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitted_at: Option<String>,
    /// What will be refunded, in minor units of `currency`: the price, less
    /// the share of service already supplied when the buyer asked for the
    /// service to start at once (terms §11.1). `None` when the server cannot
    /// resolve the price at declaration time; the refund is then settled by
    /// the operator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refund_amount_minor: Option<i64>,
    /// ISO 4217 code of `refund_amount_minor`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
}

/// Request body for the wallet-signed `POST /v1/account/refund/by-wpid`.
///
/// The withdrawal declaration of a crypto purchase whose voucher the app
/// pulled and redeemed itself: the signature of the redeeming wallet is the
/// proof of purchase, so no voucher code travels. Answered with a
/// [`WithdrawalAck`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedCryptoRefundRequest {
    /// The purchase's wpid (32 hex chars).
    pub wpid: String,
    /// Address the operator sends the crypto refund to, supplied by the
    /// buyer (Warren never derives one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refund_address: Option<String>,
}

/// One row of the admin withdrawal queue.
///
/// Holds only the payment reference and processing fields: no identity.
/// The operator cross-references `payment_ref` in the Stripe dashboard to
/// see the customer and issue the refund.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdminWithdrawalRow {
    /// Random reference id (also the Stripe refund idempotency key).
    pub id: String,
    /// Stripe payment reference the refund is issued against.
    pub payment_ref: String,
    /// Processing status: `"pending"`, `"refunded"`, or `"rejected"`.
    pub status: String,
    /// Unix timestamp the request was declared, midnight-truncated.
    pub created_at: u64,
    /// Unix timestamp the request was processed, midnight-truncated;
    /// `None` while pending.
    pub processed_at: Option<u64>,
    /// Crypto rail of the payment (`"bitcoin"`, `"lightning"`, `"monero"`,
    /// `"polkadot"`, `"solana"`) for a self-service crypto refund request
    /// declared by wpid (doc 91 section 6.4), when the wpid resolved to a
    /// settled payment. `None` for the Stripe rail and omitted on its wire,
    /// so card rows keep the historical shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rail: Option<String>,
    /// Client-supplied crypto address the operator sends the refund to
    /// (doc 91 section 6.4: the refund goes to an address the consumer
    /// provides, never one Warren derives). Voluntarily-provided payment
    /// data, same category as `payment_ref`; carries no identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refund_address: Option<String>,
    /// The sale's gross EUR amount (fiscal invoice `amount_minor`, minor
    /// units), resolved server-side from `txn_ref = payment_ref`, so the
    /// admin refund modal can state the amount to send without a second
    /// lookup. `None` when no fiscal invoice was found for the reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eur_amount_minor: Option<i64>,
    /// Best-effort native crypto amount actually paid, pre-formatted with
    /// its unit (e.g. `"0.00214500 BTC"`), resolved from the rail's
    /// settlement record. `None` when that record already aged out (the
    /// correlation stores carry a TTL of about 25h) or the lookup failed;
    /// the admin UI then falls back to the EUR amount and a note to check
    /// the original payment on the rail's explorer or wallet history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_amount_display: Option<String>,
    /// The configured treasury address/account for this rail, when cheaply
    /// resolvable server-side (the Solana treasury address, the Polkadot
    /// master SS58). `None` for rails whose treasury lives in an external
    /// wallet (BTCPay store, MoneroPay merchant wallet): the admin UI falls
    /// back to a static per-rail label in that case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treasury_hint: Option<String>,
}

/// Response for `GET /v1/admin/withdrawals`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminWithdrawalsResponse {
    /// This page's withdrawal requests, newest declaration first.
    pub requests: Vec<AdminWithdrawalRow>,
    /// Total requests matching the filter across every page (not just
    /// this page's `requests.len()`), for the page-count UI.
    pub total: u64,
    /// Zero-based offset this page started at, echoed back. Additive:
    /// a server that pre-dates pagination omits it, so it defaults to 0
    /// (a single unpaged page) for a client parsing an older response.
    #[serde(default)]
    pub offset: u64,
    /// Page size that produced this response, echoed back. Same
    /// additive-compat rule as `offset`.
    #[serde(default)]
    pub limit: u32,
}

/// Optional request body for `POST /v1/admin/withdrawals/{id}/refund`.
///
/// An empty (or absent) body keeps the historical behavior: the server
/// enforces the 14-day withdrawal window (plus a 2-day grace for the
/// day-truncated declaration date) against the payment's Stripe creation
/// time and 422s with [`AdminWithdrawalOutOfWindow`] when exceeded.
/// `override:true` is the operator's explicit decision to refund anyway;
/// warren-admin records it under a distinct audit action.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdminWithdrawalRefundBody {
    /// `true` to refund even when the request was filed outside the
    /// 14-day withdrawal window. Defaults to `false` (window enforced).
    #[serde(rename = "override", default)]
    pub override_window: bool,
    /// Operator's explicit confirmation, ticked in the admin modal's
    /// checkbox, that the crypto refund was ALREADY sent manually to the
    /// payout address. Mandatory (`true`) for a crypto (wpid) row, whose
    /// refund path only records the outcome and cuts access; ignored on
    /// the Stripe rail, which moves the money itself. Defaults to `false`
    /// so an absent or legacy body never silently satisfies the guard.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sent_confirmed: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// `skip_serializing_if` for an exit process instance id: 0 is the absent
/// value an exit that predates the field reads as.
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Random bits below the start second in an exit process instance id
/// ([`exit_instance_id`]): two processes started in the same second are
/// still two instances.
pub const EXIT_INSTANCE_RANDOM_BITS: u32 = 32;

/// The instance id of an exit process that started at unix second
/// `started_at`, with `random` drawn once at its start: the start in the
/// high 32 bits (saturating, so a clock past 2106 reads as the last second
/// the field holds), the random bits below. A later start always gives a
/// larger id, which is how warren-api orders two processes of one exit
/// (warren-core doc 107 section 23.17). The caller redraws `random` when
/// the result is 0, the value of an exit that predates the field.
#[must_use]
pub fn exit_instance_id(started_at: u64, random: u32) -> u64 {
    let start = u64::from(u32::try_from(started_at).unwrap_or(u32::MAX));
    (start << EXIT_INSTANCE_RANDOM_BITS) | u64::from(random)
}

/// The unix second the exit process `id` started at ([`exit_instance_id`]).
#[must_use]
pub fn exit_instance_started_at(id: u64) -> u64 {
    id >> EXIT_INSTANCE_RANDOM_BITS
}

/// 422 body for `POST /v1/admin/withdrawals/{id}/refund` when the request
/// was filed outside the 14-day withdrawal window (plus grace) and no
/// override was supplied. Machine-read by warren-admin to offer the
/// clearly-labeled "Refund anyway" secondary action.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminWithdrawalOutOfWindow {
    /// Always `"out_of_window"`. Discriminates this 422 from a Stripe
    /// refund rejection (which carries a different `error` string).
    pub error: String,
    /// Days elapsed between the payment's Stripe creation time and the
    /// withdrawal declaration (rounded up).
    pub payment_age_days: u64,
}

/// Response for the admin process endpoints
/// (`POST /v1/admin/withdrawals/{id}/refund` and `.../reject`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminWithdrawalProcessResponse {
    /// The request reference id that was processed.
    pub id: String,
    /// New status after processing (`"refunded"` or `"rejected"`).
    pub status: String,
    /// The Stripe refund id when a refund was issued; `None` for a reject.
    pub stripe_refund_id: Option<String>,
    /// `true` when the refund also terminated the linked Warren access
    /// (unredeemed voucher cancelled, or the redeeming subscriber's
    /// subscription expired). `false` when the payment reference could not
    /// be resolved to a voucher (past retention or unknown): the money
    /// movement still succeeded, only the best-effort access termination
    /// did not apply. Defaults to `false` for responses from older servers.
    #[serde(default)]
    pub access_revoked: bool,
    /// `true` when the refund proceeded without the payment-age check
    /// because the Stripe age lookup failed (fail-open: the legal duty is
    /// refunding in time). The operator should verify the window manually
    /// in the Stripe dashboard. Defaults to `false` for older servers.
    #[serde(default)]
    pub age_unverified: bool,
}

// ---------------------------------------------------------------------------
// Multi-exit failover incidents (POST /v1/incidents/exit-down +
// GET /v1/admin/exits/health).
// ---------------------------------------------------------------------------

/// Allowed `reason_code` values on the failover-incident wire. Kept
/// as a discriminated enum (vs a free-form string) so an attacker
/// cannot smuggle arbitrary telemetry strings through the public
/// endpoint. The server discards the value once the request is
/// validated; only the count survives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IncidentReason {
    /// QUIC handshake never completed (DNS / TCP / TLS error pre-auth).
    Timeout,
    /// QUIC connection established but the post-handshake exchange
    /// (HPKE setup or Warren `Setup` frame) failed.
    HandshakeFail,
    /// Server rejected the client identity. Typically a stale
    /// enrollment token or a revoked client cert.
    AuthFail,
}

/// `POST /v1/incidents/exit-down` body. Wire DTO shared by
/// `warren-api` (server-side handler), `warren-api-client` (daemon
/// caller), and any future telemetry consumer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentExitDownRequest {
    /// Hex-encoded Ed25519 public key of the exit that the client
    /// could not reach. Typed as
    /// `PubkeyHex` so the 64-hex-chars constraint is enforced at
    /// `serde_json::from_str` time and a malformed report cannot
    /// reach the incident store.
    pub exit_pubkey_hex: PubkeyHex,
    /// Why the report fired. Validated on the wire via
    /// [`IncidentReason`]; unknown variants cause a 422 server-side.
    pub reason_code: IncidentReason,
    /// Client-supplied Unix seconds at which the failed handshake
    /// happened. The server replaces it with its own clock when
    /// recording so the 24 h aging window is not steerable by a
    /// malicious client. Accepted on the wire for forward
    /// compatibility with future telemetry consumers.
    pub ts_unix: u64,
}

/// `POST /v1/incidents/pubkey-mismatch` body. Pin-mismatch
/// telemetry: a client whose `WarrenPinnedExitPubkeys` table flagged
/// a pubkey rotation under a known `exit_id` reports the divergence
/// so the operator can correlate substitution attempts through the
/// access log. Privacy: the endpoint stores nothing in a DB and the
/// signer identity is intentionally NOT recorded (no-log doctrine).
/// Operators reading the log only get the operator-side metadata
/// (`exit_id_hex`, the two pubkey hexes, location forensics) - all of
/// which is already public via the signed relay list.
///
/// Fields are deliberately plain `String`s (not the validating
/// newtypes): this is fire-and-forget forensic telemetry, and a report
/// whose observed value is malformed (e.g. garbage served by a MITM)
/// is exactly the report worth receiving. The server must sanitize
/// before logging.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentPubkeyMismatchRequest {
    /// 32-char hex stable exit identifier whose pin entry was flagged.
    pub exit_id_hex: String,
    /// Pubkey hex the client had pinned for this `exit_id` (= the
    /// previously trusted value the operator rotated away from, or
    /// an attacker substituted from).
    pub old_pubkey_hex: String,
    /// Pubkey hex the client observed on the failed connect (= what
    /// the relay list now serves under the same `exit_id`).
    pub new_pubkey_hex: String,
    /// Forensic snapshot at pin time (ISO 3166 alpha-2, lowercase).
    /// Optional via empty string so a client without location info can
    /// still report.
    #[serde(default)]
    pub country_code: String,
    /// Forensic snapshot at pin time (free-form city label). Optional.
    #[serde(default)]
    pub city: String,
    /// Client-supplied unix seconds at which the mismatch was observed.
    /// The server replaces it with its own clock when logging.
    pub ts_unix: u64,
}

/// Aggregate row returned by `GET /v1/admin/exits/health`. The wire
/// schema is intentionally narrow: it carries only the three fields
/// listed below, no signer identity, no IP, no session id (no-log
/// doctrine).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitHealthRow {
    /// Exit pubkey reported by clients.
    pub exit_pubkey_hex: PubkeyHex,
    /// Number of incidents in the past 24 h.
    pub count_24h: u32,
    /// Unix seconds of the most recent report.
    pub last_seen_unix: u64,
}

/// Severity level for a [`Notice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoticeLevel {
    /// Informational (e.g. "new region available").
    Info,
    /// Warning (e.g. "subscription expires in 3 days").
    Warning,
    /// Error-level (e.g. "your app version is unsupported").
    Error,
}

/// A broadcast notice pushed to clients via `GET /v1/notices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    /// Unique notice identifier (hex, server-assigned).
    pub id: String,
    /// Human-readable message.
    pub message: String,
    /// Severity level.
    pub level: NoticeLevel,
    /// Minimum client version this notice applies to (semver, inclusive).
    /// `None` = all versions.
    pub min_client_version: Option<String>,
    /// Maximum client version this notice applies to (semver, inclusive).
    /// `None` = all versions.
    pub max_client_version: Option<String>,
    /// Unix timestamp after which the notice is no longer shown.
    /// `None` = permanent until admin deletes.
    pub expires_at: Option<u64>,
}

/// Longest notice message the API accepts. A broadcast banner has one
/// line of room in the app; anything longer is truncated on screen, so it
/// is refused at publication instead of shipped unreadable.
pub const MAX_NOTICE_MESSAGE_LEN: usize = 500;

/// Longest announcement headline the API accepts. The card gives it one
/// line at the top of the connect screen, so a longer one is refused at
/// publication instead of shipped truncated.
pub const MAX_ANNOUNCEMENT_HEADLINE_LEN: usize = 120;

/// Longest announcement body the API accepts. The card scrolls, so this
/// is a bound on the signed document rather than a layout limit.
pub const MAX_ANNOUNCEMENT_BODY_LEN: usize = 2_000;

/// Longest call-to-action label the API accepts. It is a button caption.
pub const MAX_ANNOUNCEMENT_CTA_LABEL_LEN: usize = 40;

/// Longest call-to-action URL the API accepts.
pub const MAX_ANNOUNCEMENT_CTA_URL_LEN: usize = 512;

/// Optional call to action rendered as a button under an announcement.
///
/// Both fields are plain wire strings so that a client that verified the
/// envelope rebuilds the canonical preimage byte for byte. The URL is not
/// a validating newtype on purpose: a rejected value must never stop the
/// whole signed document from parsing, because that would take the
/// operator's broadcast channel offline for every client at once. It is
/// checked at publication and again by
/// [`Announcement::displayable_cta`] before it becomes clickable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnouncementCta {
    /// Button caption, plain text rendered verbatim.
    pub label: String,
    /// Destination opened in the system browser, `https` only.
    pub url: String,
}

/// A broadcast announcement pushed to clients via `GET /v1/announcements`.
///
/// Separate from [`Notice`] on purpose: notices verify by re-serializing
/// the client's own struct, so a field a deployed client does not know
/// makes every notice fail signature verification and the client shows
/// nothing at all. An announcement therefore rides its own envelope and
/// its own version, and the notices wire stays untouched.
///
/// The optionals here serialize as explicit `null` rather than following
/// this module's `skip_serializing_if` house rule, which applies to
/// ordinary request and response bodies. This struct is embedded in a
/// canonical **signing preimage**, so every implementation in every
/// language has to reproduce its bytes exactly; a key that disappears
/// when its value is absent is one more rule each of them can get wrong,
/// and getting it wrong is a signature failure that shows the user
/// nothing. `Notice` encodes its optionals the same way, so the two
/// broadcast documents also stay readable side by side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Announcement {
    /// Unique announcement identifier (hex, server-assigned). Clients
    /// persist a dismissal against it, so it is stable for the life of
    /// the announcement.
    pub id: String,
    /// One-line title, plain text rendered verbatim.
    pub headline: String,
    /// Body text, plain text rendered verbatim, no markup.
    pub body: String,
    /// Severity level. Reuses the notice levels: `NoticeLevel` is a
    /// closed lowercase enum, and a token a deployed client cannot parse
    /// would break the whole envelope on it.
    pub level: NoticeLevel,
    /// Optional call to action.
    pub cta: Option<AnnouncementCta>,
    /// Campaign whose voucher this announcement offers, and the id the
    /// client passes to `GET /v1/campaign/{id}/voucher`. `None` = the
    /// announcement carries no offer.
    ///
    /// One field rather than an id beside a boolean: the pair could
    /// express "there is a voucher, with no id to ask for it", which
    /// signs and verifies like any other announcement and leaves the
    /// client with a voucher block it can never fill. Here the offer IS
    /// the id, so that state cannot be written, sent or parsed.
    ///
    /// A plain wire string, like the CTA URL: what a campaign id is
    /// allowed to look like is a publication-time rule, and a client that
    /// refused an unexpected one would drop the whole signed document.
    pub voucher_campaign_id: Option<String>,
    /// Minimum client version this announcement applies to (inclusive).
    /// `None` = all versions.
    pub min_client_version: Option<String>,
    /// Maximum client version this announcement applies to (inclusive).
    /// `None` = all versions.
    pub max_client_version: Option<String>,
    /// Unix timestamp after which the announcement is no longer shown.
    /// `None` = until the operator deletes it.
    pub expires_at: Option<u64>,
}

impl Announcement {
    /// The call to action a client may turn into a clickable control:
    /// `None` when the announcement carries none, and `None` when the
    /// URL does not pass [`validate_cta_url`].
    ///
    /// Withholding only the button, never the announcement, is the
    /// deliberate split: the text is the operator's message and still
    /// reaches the user, while an unsafe link never becomes clickable.
    #[must_use]
    pub fn displayable_cta(&self) -> Option<&AnnouncementCta> {
        self.cta
            .as_ref()
            .filter(|cta| validate_cta_url(&cta.url).is_ok())
    }

    /// Whether the client should make the second, wallet-signed call to
    /// `GET /v1/campaign/{id}/voucher` and render a voucher block.
    #[must_use]
    pub fn offers_voucher(&self) -> bool {
        self.voucher_campaign_id.is_some()
    }
}

/// Checks that a call-to-action URL is safe to render as a clickable
/// control on every user's home screen.
///
/// The rules are deliberately narrow, because the reader judges a link by
/// what the button says and not by where it goes: exactly the lowercase
/// `https://` scheme (a scheme in another case, or another scheme
/// entirely, is refused rather than normalised), a non-empty authority
/// with no `@` in it (userinfo hides the real host), ASCII only (no
/// homograph host), no whitespace or control character anywhere (a
/// newline smuggled into an href), and at most
/// [`MAX_ANNOUNCEMENT_CTA_URL_LEN`] bytes.
///
/// # Errors
/// [`ValidationError::InvalidCtaUrl`] with a redacted prefix of the input
/// when any of those rules is broken.
pub fn validate_cta_url(url: &str) -> Result<(), ValidationError> {
    let reject = || Err(ValidationError::InvalidCtaUrl(crate::redact(url)));

    if url.len() > MAX_ANNOUNCEMENT_CTA_URL_LEN {
        return reject();
    }
    if url.bytes().any(|b| !b.is_ascii() || b <= b' ' || b == 0x7f) {
        return reject();
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return reject();
    };
    // The authority ends at the first path/query/fragment delimiter. A
    // backslash is not a delimiter here on purpose: browsers read it as
    // one, so leaving it inside the authority is what makes
    // `https://good.example\@evil.example/` fail the `@` check.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return reject();
    }
    Ok(())
}

/// The voucher campaign an announcement carries, as submitted to
/// `POST /v1/admin/announcements`.
///
/// The campaign id and the pool travel inside one optional object so a
/// pool with no campaign to look it up under, and a campaign with no
/// pool, are both unrepresentable, exactly as [`Announcement`] makes the
/// offer be the campaign id.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAnnouncementCampaign {
    /// Campaign id clients pass to `GET /v1/campaign/{id}/voucher`.
    pub campaign_id: String,
    /// Voucher codes minted by ANOTHER Warren deployment (production)
    /// and supplied by the operator, one per cohort member with a strict
    /// margin. Each entry is a bearer token worth a month of service, so
    /// it belongs in this request body and in the one response that
    /// hands a code to the account that owns it, nowhere else.
    pub pool: Vec<String>,
}

impl std::fmt::Debug for AdminAnnouncementCampaign {
    /// Renders the campaign and the pool size, never a code: an error
    /// path that formats the request would otherwise write a whole pool
    /// of production bearer tokens to a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminAnnouncementCampaign")
            .field("campaign_id", &self.campaign_id)
            .field("pool_size", &self.pool.len())
            .finish()
    }
}

/// Admin request body for `POST /v1/admin/announcements`.
///
/// The announcement id and the `voucher_campaign_id` the clients see are
/// both server-assigned: an announcement offers a voucher if and only if
/// a campaign was published with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPublishAnnouncementRequest {
    /// One-line title, plain text rendered verbatim, at most
    /// [`MAX_ANNOUNCEMENT_HEADLINE_LEN`] characters.
    pub headline: String,
    /// Body text, plain text rendered verbatim, at most
    /// [`MAX_ANNOUNCEMENT_BODY_LEN`] characters.
    pub body: String,
    /// Severity level, shared with the notices.
    pub level: NoticeLevel,
    /// Optional call to action. The URL is checked against
    /// [`validate_cta_url`] at publication, so an unsafe link is refused
    /// to the operator rather than withheld from every reader.
    pub cta: Option<AnnouncementCta>,
    /// Voucher campaign, when the announcement carries an offer.
    pub campaign: Option<AdminAnnouncementCampaign>,
    /// Minimum client version this announcement applies to.
    pub min_client_version: Option<String>,
    /// Maximum client version this announcement applies to.
    pub max_client_version: Option<String>,
    /// Unix timestamp after which clients stop showing it. Doubles as
    /// the campaign deadline, which is why a voucher-bearing
    /// announcement is refused without one.
    pub expires_at: Option<u64>,
}

/// Response body of an accepted `POST /v1/admin/announcements`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPublishAnnouncementResponse {
    /// The stored announcement, with its server-assigned id.
    pub announcement: Announcement,
    /// Accounts that were granted a code. `0` without a campaign.
    pub cohort_size: u64,
    /// Codes the pool held, strictly greater than `cohort_size`. `0`
    /// without a campaign.
    pub pool_size: u64,
}

/// Why `POST /v1/admin/announcements` refused a publication.
///
/// A structural refusal rather than a fault: nothing was written, and
/// the operator can act on every variant. Internally tagged so the panel
/// switches on `reason` instead of matching a sentence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
#[non_exhaustive]
pub enum AnnouncementRefusal {
    /// The pool is not strictly larger than the cohort, so at least one
    /// account would be left without a code. Only counts are reported:
    /// they are the operator's whole diagnostic and carry no identity.
    PoolTooSmall {
        /// Codes the operator supplied.
        pool: u64,
        /// Accounts known at that instant.
        cohort: u64,
    },
    /// A code appears twice, in the submitted pool or across campaigns.
    DuplicateCode,
    /// A code is not a canonical Warren voucher code.
    MalformedCode,
    /// A voucher-bearing announcement carries no expiry, so the
    /// retention sweep could never purge its pool or its grants.
    CampaignNeedsDeadline,
    /// The campaign already has a published announcement and pool.
    CampaignExists,
}

/// Body served with a refused `POST /v1/admin/announcements`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAnnouncementRefusalResponse {
    /// The machine-readable outcome the panel renders.
    #[serde(flatten)]
    pub refusal: AnnouncementRefusal,
    /// Human-readable sentence, counts only, for a `curl` operator and
    /// for a panel that has no rendering for a variant yet.
    pub error: String,
}

/// One row of `GET /v1/admin/announcements`: the public fields plus the
/// publication time. Expired rows are included so the operator sees what
/// a client stopped showing and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAnnouncement {
    /// Server-assigned identifier, as accepted by
    /// `DELETE /v1/admin/announcements/{id}`.
    pub id: String,
    /// One-line title.
    pub headline: String,
    /// Body text.
    pub body: String,
    /// Severity level.
    pub level: NoticeLevel,
    /// Optional call to action.
    pub cta: Option<AnnouncementCta>,
    /// Campaign whose voucher this announcement offers, if any. Its
    /// presence IS the offer, exactly as on the client wire.
    pub voucher_campaign_id: Option<String>,
    /// Minimum client version this announcement applies to.
    pub min_client_version: Option<String>,
    /// Maximum client version this announcement applies to.
    pub max_client_version: Option<String>,
    /// Unix timestamp after which clients stop showing it.
    pub expires_at: Option<u64>,
    /// Unix timestamp the announcement was published.
    pub created_at: u64,
}

/// Response for `GET /v1/admin/announcements`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAnnouncementsResponse {
    /// Every stored announcement, newest first.
    pub announcements: Vec<AdminAnnouncement>,
    /// Monotonic content version clients gate on.
    pub generation: u64,
}

/// Response for `GET /v1/admin/campaigns/{campaign_id}/counters`.
///
/// Counts only. A code never leaves the store through this path, so the
/// operator screen cannot become a place where a bearer token is read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignCountersResponse {
    /// Codes the operator supplied.
    pub pool_size: u64,
    /// Codes handed to a cohort member.
    pub assigned: u64,
    /// Accounts in the cohort snapshot. Equal to `assigned` by
    /// construction, so a divergence is a bug worth seeing.
    pub cohort_size: u64,
}

/// Response for the wallet-signed `GET /v1/campaign/{campaign_id}/voucher`.
///
/// The code is in the canonical dash-less form: presentation (the
/// `XXXX-XXXX-XXXX-XXXX` grouping) belongs to the client that renders it,
/// and every redeeming backend normalises before it looks a code up.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignVoucherResponse {
    /// The code granted to the authenticated account, and to no other.
    pub code: String,
}

impl std::fmt::Debug for CampaignVoucherResponse {
    /// Renders no part of the code: a redacted prefix would still be a
    /// meaningful head start against an 80-bit secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CampaignVoucherResponse(redacted)")
    }
}

/// Admin request body for `POST /v1/admin/notices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminCreateNoticeRequest {
    /// Human-readable message.
    pub message: String,
    /// Severity level.
    pub level: NoticeLevel,
    /// Optional semver range filters.
    pub min_client_version: Option<String>,
    /// Optional semver range filters.
    pub max_client_version: Option<String>,
    /// Optional expiry unix timestamp.
    pub expires_at: Option<u64>,
}

/// One row of `GET /v1/admin/notices`: a stored notice plus the fields the
/// public envelope has no reason to carry. Expired rows are included so
/// the operator sees what a client stopped showing and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminNotice {
    /// Server-assigned identifier, as accepted by
    /// `DELETE /v1/admin/notices/{id}`.
    pub id: String,
    /// Human-readable message.
    pub message: String,
    /// Severity level.
    pub level: NoticeLevel,
    /// Minimum client version this notice applies to.
    pub min_client_version: Option<String>,
    /// Maximum client version this notice applies to.
    pub max_client_version: Option<String>,
    /// Unix timestamp after which clients stop showing it.
    pub expires_at: Option<u64>,
    /// Unix timestamp the notice was published.
    pub created_at: u64,
}

/// Response for `GET /v1/admin/notices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminNoticesResponse {
    /// Every stored notice, newest first, expired ones included.
    pub notices: Vec<AdminNotice>,
    /// Current monotonic generation, as served in the signed envelope.
    /// Lets the operator confirm a publish or a delete actually moved the
    /// version clients gate on.
    pub generation: u64,
}

// ---------------------------------------------------------------------------
// Global device-session cap (v2). The EXIT (authenticated to warren-api
// with its OWN identity) calls these endpoints on behalf of a connecting
// client. The capped account is the CLIENT wallet pubkey carried in the
// body, NOT the exit's auth identity.
// ---------------------------------------------------------------------------

/// Expected length of a `device_id_hex` field: 16 bytes encoded as 32
/// lowercase hex chars.
const DEVICE_ID_HEX_LEN: usize = 32;

/// `true` if `s` is exactly 32 lowercase hex chars (= a 16-byte device
/// id). Shared by the handler boundary check so both sides agree on the
/// shape. Kept as a free function (rather than a newtype) because the
/// field stays a plain `String` on the wire and is validated at the
/// handler boundary with a 400 on failure.
#[must_use]
pub fn is_valid_device_id_hex(s: &str) -> bool {
    is_lower_hex(s, DEVICE_ID_HEX_LEN)
}

/// Expected length of a `serial_hex` field: a 32-byte token serial
/// (SHA-256 of the token input, doc 64) as 64 lowercase hex chars.
const TOKEN_SERIAL_HEX_LEN: usize = 64;

/// `true` if `s` is exactly 64 lowercase hex chars (= a 32-byte token
/// serial). Shared by the handler boundary check, same posture as
/// [`is_valid_device_id_hex`].
#[must_use]
pub fn is_valid_token_serial_hex(s: &str) -> bool {
    is_lower_hex(s, TOKEN_SERIAL_HEX_LEN)
}

/// `POST /v1/session/open` request body (sent by an exit on behalf of a
/// connecting client).
///
/// Two accepted shapes (doc 64 phase 1 dual-shape migration):
/// - **legacy (wallet)**: `pubkey_ss58` + `device_id_hex` present,
///   `token_b64` absent. The ledger caps distinct devices per account.
/// - **v2 (anonymous token)**: `token_b64` present, the wallet fields
///   absent. The API verifies the Privacy Pass token offline and leases
///   its serial; the exit never names the subscriber.
///
/// A body carrying both shapes (or neither) is refused with 400.
#[derive(Clone, Serialize, Deserialize)]
pub struct SessionOpenRequest {
    /// CLIENT wallet SS58 pubkey - the account whose device count is
    /// capped. NOT the exit's auth identity. Legacy shape only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey_ss58: Option<PubkeySs58>,
    /// Self-asserted device id: 16 bytes as 32 lowercase hex chars.
    /// Validated at the handler boundary (400 on malformed). Legacy
    /// shape only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id_hex: Option<String>,
    /// Label of the exit serving this device, as the exit sees itself (on
    /// the multihop path, the hex of its Ed25519 key). NOT the 16-byte
    /// [`ExitId`] used by [`RegisterExitRequest`].
    ///
    /// A current server ignores it and takes the lease slot label from the
    /// caller's authenticated key (warren-core doc 107 section 8.6), so an
    /// exit cannot claim another exit's slot. Exits keep sending it because
    /// a server that predates that change requires it; an absent value
    /// reads as empty.
    #[serde(default)]
    pub exit_id: String,
    /// Optional cap override the exit may pass from its CLI. When
    /// absent, the server uses `warren_config::MAX_DEVICES_PER_ACCOUNT`.
    /// Legacy shape only (the v2 cap is enforced at token issuance).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_devices: Option<u32>,
    /// Anonymous session token (full Privacy Pass token bytes, base64url
    /// no pad, doc 64). Presence selects the v2 shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_b64: Option<String>,
    /// The serving exit process, [`RegisterExitRequest::instance_id`]. v2
    /// shape: the lease is recorded under it, so a release of the exit's
    /// earlier instances never touches it. 0 (omitted) from an exit that
    /// predates the field, and on the legacy shape.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub instance_id: u64,
}

impl fmt::Debug for SessionOpenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionOpenRequest")
            .field("pubkey_ss58", &self.pubkey_ss58)
            .field("device_id_hex", &self.device_id_hex)
            .field("exit_id", &self.exit_id)
            .field("max_devices", &self.max_devices)
            .field(
                "token_b64",
                // Redacted: a spendable bearer token must never appear in
                // logs. Presence is safe (it selects the v2 shape).
                &self.token_b64.as_deref().map(|_| "<redacted>"),
            )
            .field("has_instance_id", &(self.instance_id != 0))
            .finish()
    }
}

/// Why a `session/open` was refused (`admitted == false`). Extends the
/// legacy implicit "device limit reached" with the v2 token outcomes so
/// the exit can react (e.g. present the next epoch's token on
/// `WrongEpoch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionRejectReason {
    /// Legacy shape: the account already holds `max` live devices.
    DeviceLimitReached,
    /// v2: the token does not verify under the CURRENT epoch's issuer
    /// key (expired epoch token, or presented too early). Recovery: the
    /// exit presents the next epoch's token.
    WrongEpoch,
    /// v2: the token is malformed or its signature does not verify.
    InvalidToken,
    /// v2: another live lease already holds this token serial (a
    /// double-spend from a different exit).
    SerialInUse,
    /// Legacy shape: the server no longer admits wallet-signed sessions for
    /// this account. The exit refuses the session like a device limit.
    WalletSessionsRetired,
    /// v2: the calling exit process was replaced by a later process of the
    /// same exit (warren-core doc 107 section 23.17), which released this
    /// process's leases. Only an exit that sends
    /// [`SessionOpenRequest::instance_id`] is ever told this; it ends the
    /// session rather than keep serving a serial the API freed.
    InstanceRetired,
    /// Forward compatibility: a reason this build does not know.
    #[serde(other)]
    Unknown,
}

/// `POST /v1/session/open` response body. Always returned with HTTP 200;
/// the exit acts on `admitted`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionOpenResponse {
    /// `true` if the device was admitted (fresh lease or renewal).
    pub admitted: bool,
    /// Cap in force (echoed for logging / client display). Always 1 for
    /// the v2 token shape (one live lease per serial).
    pub max: u32,
    /// Distinct live devices currently leased for this account. Equals
    /// `max` when `admitted` is `false`.
    pub current: u32,
    /// Why admission was refused; absent when `admitted` is `true` (and
    /// on responses from pre-v2 servers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<SessionRejectReason>,
}

/// `POST /v1/port-entitlements/spend` request body (exit -> API).
///
/// One entitlement buys one forwarded port. The exit verifies the credential
/// offline, then spends it here so the cap is fleet-wide: a serial already
/// spent on another exit is refused, which is what stops one subscriber from
/// holding its whole budget on every node at once.
#[derive(Clone, Serialize, Deserialize)]
pub struct PortEntitlementSpendRequest {
    /// Full Privacy Pass entitlement (base64url, no pad), as presented by
    /// the client in the NAT-PMP credential trailer.
    pub token_b64: String,
    /// Exit spending it, for diagnostics and for the release path. An
    /// operator label like `exit-sg-sin1`.
    pub exit_id: String,
    /// The spending exit process, [`RegisterExitRequest::instance_id`]: the
    /// spend is recorded under it, as a session lease is. 0 (omitted) from
    /// an exit that predates the field.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub instance_id: u64,
}

impl fmt::Debug for PortEntitlementSpendRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortEntitlementSpendRequest")
            // Redacted: a spendable bearer credential must never appear in a
            // log, and unlike a session token it is worth a port to whoever
            // reads it.
            .field("token_b64", &"<redacted>")
            .field("exit_id", &self.exit_id)
            .field("has_instance_id", &(self.instance_id != 0))
            .finish()
    }
}

/// `POST /v1/port-entitlements/spend` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortEntitlementSpendResponse {
    /// `true` when this entitlement now buys one port on this exit.
    pub granted: bool,
    /// Why it was refused. Absent on success, and absent from a server that
    /// predates the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<PortEntitlementRejectReason>,
}

/// Why a port entitlement was refused (`granted == false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PortEntitlementRejectReason {
    /// The serial is already spent, here or on another exit. The subscriber
    /// is at its fleet-wide port budget.
    AlreadySpent,
    /// Does not verify under the current epoch's issuer key. Recovery: the
    /// client presents an entitlement for the current epoch.
    WrongEpoch,
    /// Does not verify at all: not issued by this API, or malformed.
    NotIssued,
    /// The spending exit process was replaced by a later process of the same
    /// exit (warren-core doc 107 section 23.17). Only an exit that sends
    /// [`PortEntitlementSpendRequest::instance_id`] is ever told this; it
    /// removes the forward rather than keep serving it.
    InstanceRetired,
    /// Forward compatibility: a reason this build does not know. The exit
    /// reads it as a refusal.
    #[serde(other)]
    Unknown,
}

/// `POST /v1/port-entitlements/release` request body (exit -> API).
///
/// Returns a spent entitlement to the subscriber's budget once the mapping it
/// bought is gone, so moving a port costs nothing. The exit derives the
/// serial offline from the credential it admitted.
#[derive(Clone, Serialize, Deserialize)]
pub struct PortEntitlementReleaseRequest {
    /// Entitlement serial being released (32 bytes, 64 lowercase hex).
    pub serial_hex: String,
    /// Exit releasing it, matching the spend.
    pub exit_id: String,
    /// The releasing exit process, [`RegisterExitRequest::instance_id`]: a
    /// release reaches only a spend that process recorded, so a release an
    /// earlier process sent before it died never frees what its successor
    /// spent since. 0 (omitted) from an exit that predates the field, whose
    /// release is not bound to a process.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub instance_id: u64,
}

impl fmt::Debug for PortEntitlementReleaseRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortEntitlementReleaseRequest")
            .field("serial_hex", &self.serial_hex)
            .field("exit_id", &self.exit_id)
            .field("has_instance_id", &(self.instance_id != 0))
            .finish()
    }
}

/// `POST /v1/session/close` request body (graceful disconnect reported
/// by the exit). Dual-shape like [`SessionOpenRequest`]: legacy closes
/// by `(pubkey_ss58, device_id_hex)`, v2 closes by `(serial_hex,
/// exit_id)` (the lease slot the open was recorded under).
#[derive(Clone, Serialize, Deserialize)]
pub struct SessionCloseRequest {
    /// CLIENT wallet SS58 pubkey whose lease is released. Legacy shape
    /// only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey_ss58: Option<PubkeySs58>,
    /// Device id whose lease is released (16 bytes, 32 lowercase hex).
    /// Legacy shape only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id_hex: Option<String>,
    /// Token serial whose lease is released (32 bytes, 64 lowercase
    /// hex). v2 shape only. The exit computes it offline from the token
    /// it admitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    /// The closing exit's label, matching the `exit_id` the lease was
    /// opened under. v2 shape only. Ignored by a current server, which
    /// closes the slot of the caller's authenticated key (doc 107 section
    /// 8.6); kept for servers that predate it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_id: Option<String>,
    /// The closing exit process, [`RegisterExitRequest::instance_id`]. v2
    /// shape: the close reaches only a lease that process holds, so a close
    /// an earlier process sent before it died never ends the lease its
    /// successor opened since. 0 (omitted) from an exit that predates the
    /// field, and on the legacy shape, closes as before.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub instance_id: u64,
}

impl fmt::Debug for SessionCloseRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionCloseRequest")
            .field("pubkey_ss58", &self.pubkey_ss58)
            .field("device_id_hex", &self.device_id_hex)
            .field("serial_hex", &self.serial_hex)
            .field("exit_id", &self.exit_id)
            .field("has_instance_id", &(self.instance_id != 0))
            .finish()
    }
}

// ---- Route admission by anchor (warren-core doc 107 section 8.2) ----
//
// Four exit-signed endpoints, registry-gated like `session/open`. None of
// them names an exit: the API takes the caller's label and multihop exit id
// from its authenticated key, so a locator sealed for one exit opens only
// when that exit presents it. Every refusal is a 200 with a typed reason.
//
// No-log: serials, route serials and sealed blobs are anchor handles. The
// manual `Debug` impls below render counts and verdicts only, never one of
// them, not even a prefix (doc 107 section 8.7).

/// Length of a `SealedToApi` blob: `key_id` (1 byte), the HPKE `enc` (32),
/// and the ChaCha20-Poly1305 ciphertext of the 32-byte anchor secret with
/// its tag (48), as a fixed tuple with no length prefix (doc 107 section
/// 6.3).
pub const SEALED_TO_API_LEN: usize = 81;

/// Length of the header of a route admission `v2` blob: the
/// [`warrenguard_suite::KemSuite`] id (u16 big-endian) and the `key_id`.
const SEALED_TO_API_V2_HEADER_LEN: usize = 3;

/// Length of the anchor secret sealed with its tag, after the KEM
/// ciphertext of a `v2` blob.
const SEALED_SECRET_LEN: usize = 48;

/// Length of a route admission `v2` blob sealed under `suite`: the header,
/// the suite's KEM ciphertext and the sealed anchor secret
/// (`vectors/route_admission_v2.json`).
#[must_use]
pub const fn sealed_to_api_v2_len(suite: warrenguard_suite::KemSuite) -> usize {
    SEALED_TO_API_V2_HEADER_LEN + suite.ciphertext_len() + SEALED_SECRET_LEN
}

/// The route admission version a sealed blob of `bytes` carries, read from
/// its shape: exactly [`SEALED_TO_API_LEN`] bytes is the frozen `v1` blob,
/// which names no suite; any other blob is `v2` and must open with the id of
/// a post-quantum suite of the registry followed by exactly as many bytes as
/// that suite seals to. `None` for anything else.
#[must_use]
pub fn sealed_to_api_version(bytes: &[u8]) -> Option<u32> {
    use warrenguard_suite::KemSuite;
    if bytes.len() == SEALED_TO_API_LEN {
        return Some(1);
    }
    let id = u16::from_be_bytes([*bytes.first()?, *bytes.get(1)?]);
    // The classical suite has its frozen `v1` form and never a `v2` one.
    let suite = KemSuite::try_from(id)
        .ok()
        .filter(|s| *s != KemSuite::Dhkem)?;
    (bytes.len() == sealed_to_api_v2_len(suite)).then_some(2)
}

/// A sealed route blob (the anchor secret sealed to the API route KEM key):
/// the `v1` `SealedToApi` blob or a route admission `v2` blob, carried in
/// JSON as base64url without padding. Only its shape is checked here
/// ([`sealed_to_api_version`]); the API opens it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SealedToApiBlob(Vec<u8>);

impl SealedToApiBlob {
    /// Wraps the raw encoding of a `v1` sealed blob.
    #[must_use]
    pub fn from_bytes(bytes: [u8; SEALED_TO_API_LEN]) -> Self {
        Self(bytes.to_vec())
    }

    /// Wraps the raw encoding of a sealed blob of either version.
    ///
    /// # Errors
    ///
    /// [`ValidationError::InvalidSealedToApi`] when `bytes` has the shape of
    /// neither version.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, ValidationError> {
        sealed_to_api_version(bytes)
            .map(|_| Self(bytes.to_vec()))
            .ok_or(ValidationError::InvalidSealedToApi)
    }

    /// The raw encoding, for the API to open.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The route admission version of the blob, `1` or `2`.
    #[must_use]
    pub fn version(&self) -> u32 {
        // Every constructor checked the shape.
        sealed_to_api_version(&self.0).unwrap_or(1)
    }
}

impl TryFrom<String> for SealedToApiBlob {
    type Error = ValidationError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s.as_bytes())
            .map_err(|_| ValidationError::InvalidSealedToApi)?;
        Self::from_slice(&bytes)
    }
}

impl From<SealedToApiBlob> for String {
    fn from(blob: SealedToApiBlob) -> Self {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(blob.0)
    }
}

impl fmt::Debug for SealedToApiBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealedToApiBlob(<redacted>)")
    }
}

/// `true` if `s` is exactly 64 lowercase hex chars (= a 32-byte route
/// serial `r`, doc 107 section 6.4). Checked at the handler boundary, same
/// posture as [`is_valid_token_serial_hex`], which covers anchor serials.
#[must_use]
pub fn is_valid_route_serial_hex(s: &str) -> bool {
    is_lower_hex(s, TOKEN_SERIAL_HEX_LEN)
}

/// `POST /v1/session/route-anchor` request body (main exit -> API):
/// registers, re-homes or confirms the anchor of one of the caller's live
/// v7 main sessions.
#[derive(Clone, Serialize, Deserialize)]
pub struct SessionRouteAnchorRequest {
    /// Token serial the main session was admitted on (32 bytes, 64
    /// lowercase hex). The caller must hold its live lease, and the API
    /// rebuilds the blob's associated data from it.
    pub serial_hex: String,
    /// The anchor secret sealed by the client to the API route KEM key,
    /// bound to `serial_hex`.
    pub sealed_anchor_b64: SealedToApiBlob,
}

impl fmt::Debug for SessionRouteAnchorRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRouteAnchorRequest")
            .field("serial_hex", &"<redacted>")
            .field("sealed_anchor_b64", &self.sealed_anchor_b64)
            .finish()
    }
}

/// Verdict of a `session/route-anchor` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RouteAnchorStatus {
    /// The anchor is attached to the caller's main session (first attach,
    /// re-home or confirmation).
    Bound,
    /// Refused; the reason says why.
    Refused,
    /// Forward compatibility: a status this build does not know.
    #[serde(other)]
    Unknown,
}

/// Why a `session/route-anchor` was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RouteAnchorRefusal {
    /// The ledger holds no live lease of `serial_hex` held by the caller.
    /// The exit asks the client for a current token.
    NoLease,
    /// The sealed blob does not open under the route KEM key with the
    /// associated data of `serial_hex`.
    InvalidSeal,
    /// The anchor store is at capacity; renewals continue.
    StoreFull,
    /// Forward compatibility: a reason this build does not know.
    #[serde(other)]
    Unknown,
}

/// `POST /v1/session/route-anchor` response body (always HTTP 200 once the
/// caller is admitted to the endpoint).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRouteAnchorResponse {
    /// Verdict.
    pub status: RouteAnchorStatus,
    /// Why it was refused; absent when bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<RouteAnchorRefusal>,
    /// R in force, relayed to the client in the anchor acknowledgement.
    pub max_routes: u32,
}

/// `POST /v1/session/route-open` request body (route exit -> API): admits
/// or renews a route session presented with a locator.
#[derive(Clone, Serialize, Deserialize)]
pub struct SessionRouteOpenRequest {
    /// The anchor secret sealed by the client to the API route KEM key,
    /// bound to the route exit's id. The body names no exit: the API
    /// rebuilds the associated data from the caller's registry record.
    pub locator_b64: SealedToApiBlob,
    /// The serving exit process, [`RegisterExitRequest::instance_id`]: the
    /// route lease is recorded under it, so a release of the exit's earlier
    /// instances never touches it. 0 (omitted) from an exit that predates
    /// the field.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub instance_id: u64,
}

impl fmt::Debug for SessionRouteOpenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRouteOpenRequest")
            .field("locator_b64", &self.locator_b64)
            .field("has_instance_id", &(self.instance_id != 0))
            .finish()
    }
}

/// Why a `session/route-open` was refused (`admitted == false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RouteOpenRefusal {
    /// No anchor, and the API is still inside its restore window after a
    /// restart: the exit keeps the session and retries.
    Restoring,
    /// No live anchor behind the locator: the exit ends the route session.
    AnchorUnknown,
    /// The anchor already holds R route leases.
    RouteLimit,
    /// The locator does not open for the caller's exit id.
    InvalidLocator,
    /// The calling exit process was replaced by a later process of the same
    /// exit (warren-core doc 107 section 23.17).
    InstanceRetired,
    /// Forward compatibility: a reason this build does not know.
    #[serde(other)]
    Unknown,
}

/// `POST /v1/session/route-open` response body (always HTTP 200 once the
/// caller is admitted to the endpoint).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRouteOpenResponse {
    /// `true` when the route lease is held by the caller (fresh or renewed).
    pub admitted: bool,
    /// The route serial `r` (32 bytes, 64 lowercase hex), stable for this
    /// anchor and this exit: the exit's sticky allocation key, and the
    /// handle it renews and closes. Present when admitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_serial_hex: Option<String>,
    /// Why admission was refused; absent when admitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<RouteOpenRefusal>,
}

impl fmt::Debug for SessionRouteOpenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRouteOpenResponse")
            .field("admitted", &self.admitted)
            .field(
                "route_serial_hex",
                &self.route_serial_hex.as_ref().map(|_| "<redacted>"),
            )
            .field("reason", &self.reason)
            .finish()
    }
}

/// `POST /v1/session/route-renew` request body (exit -> API, every renewal
/// tick). Each list holds at most the server's batch cap
/// (`ROUTE_RENEW_BATCH_MAX` in warren-config); an absent list reads as
/// empty.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRouteRenewRequest {
    /// Token serials of the caller's anchored main sessions (64 lowercase
    /// hex each).
    #[serde(default)]
    pub anchor_serials_hex: Vec<String>,
    /// Route serials of the caller's live route sessions (64 lowercase hex
    /// each).
    #[serde(default)]
    pub route_serials_hex: Vec<String>,
}

impl fmt::Debug for SessionRouteRenewRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRouteRenewRequest")
            .field("anchor_serials", &self.anchor_serials_hex.len())
            .field("route_serials", &self.route_serials_hex.len())
            .finish()
    }
}

/// `POST /v1/session/route-renew` response body: the entries of the request
/// the API does not hold for the caller. Everything else was extended.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRouteRenewResponse {
    /// Anchor serials with no anchor attached to (serial, caller). The main
    /// exit tells the client its anchor is lost.
    #[serde(default)]
    pub unknown_anchor_serials_hex: Vec<String>,
    /// Route serials the caller holds no lease for. The route exit
    /// re-submits its retained locator to `session/route-open`.
    #[serde(default)]
    pub unknown_route_serials_hex: Vec<String>,
}

impl fmt::Debug for SessionRouteRenewResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRouteRenewResponse")
            .field(
                "unknown_anchor_serials",
                &self.unknown_anchor_serials_hex.len(),
            )
            .field(
                "unknown_route_serials",
                &self.unknown_route_serials_hex.len(),
            )
            .finish()
    }
}

/// `POST /v1/session/route-close` request body (route exit -> API, answered
/// 204). Removes the caller's route leases; idempotent. There is no anchor
/// close: an anchor outlives its main by the anchor TTL so a reconnecting
/// main can re-home it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRouteCloseRequest {
    /// Route serials to release (64 lowercase hex each).
    pub route_serials_hex: Vec<String>,
    /// The closing exit process, [`RegisterExitRequest::instance_id`]: the
    /// close reaches only a route lease that process holds, so a close an
    /// earlier process sent before it died never ends the route its
    /// successor reopened since. 0 (omitted) from an exit that predates the
    /// field, closes as before.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub instance_id: u64,
}

impl fmt::Debug for SessionRouteCloseRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRouteCloseRequest")
            .field("route_serials", &self.route_serials_hex.len())
            .field("has_instance_id", &(self.instance_id != 0))
            .finish()
    }
}

// ---- Anonymous session credentials (Privacy Pass, ADR-0006 / doc 64) ----

/// `POST /v1/tokens/issue` request body (wallet-signed by the client).
///
/// One entry per epoch the client wants tokens for. Each entry MUST carry
/// exactly `warren_config::TOKEN_QUOTA_PER_EPOCH` blinded messages: a fixed
/// batch so the request pattern reveals no device-count signal. Blinded
/// messages and blind signatures are base64url (no padding).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenIssueRequest {
    /// Per-epoch blinded batches.
    pub epochs: Vec<TokenEpochRequest>,
    /// The registered device asking (warren-core doc 115). Absent from the
    /// wire when `None`, so an unregistered client sends the original body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<DeviceId>,
}

/// One epoch's blinded batch in a [`TokenIssueRequest`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenEpochRequest {
    /// Epoch index (`unix_secs / TOKEN_EPOCH_SECS`) the tokens are for.
    pub epoch: u64,
    /// Base64url (no pad) blinded messages, one per requested token.
    pub blinded: Vec<String>,
    /// Hex `token_key_id` of the directory key the messages were blinded
    /// under, when the client chose one. Absent, the issuer signs under the
    /// epoch's default-class key, which is what an older client blinds for.
    /// A key that is not the account's rate class is refused `rate_class`,
    /// the refusal naming the right key in its `token_key_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_key_id: Option<String>,
}

// ---- Device registry (warren-core doc 115) ----

/// Length in bytes of a [`DeviceId`].
pub const DEVICE_ID_LEN: usize = 16;

/// Random identifier of one install, drawn by the client and kept in its
/// state directory. Base64url without padding on the wire. Names an install
/// to its own account only: it never reaches an exit and is never derived
/// from the wallet.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DeviceId([u8; DEVICE_ID_LEN]);

impl DeviceId {
    /// Wraps raw bytes (the client draws them from its CSPRNG).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DEVICE_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DEVICE_ID_LEN] {
        &self.0
    }
}

impl TryFrom<String> for DeviceId {
    type Error = ValidationError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s.as_bytes())
            .map_err(|_| ValidationError::InvalidDeviceId)?;
        <[u8; DEVICE_ID_LEN]>::try_from(bytes.as_slice())
            .map(Self)
            .map_err(|_| ValidationError::InvalidDeviceId)
    }
}

impl From<DeviceId> for String {
    fn from(id: DeviceId) -> Self {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(id.0)
    }
}

impl fmt::Debug for DeviceId {
    // A short prefix is enough to tell two devices apart in a test failure.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({:02x}{:02x}..)", self.0[0], self.0[1])
    }
}

/// The platform a device runs on, as its list line shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevicePlatform {
    /// Android app.
    Android,
    /// iOS app.
    Ios,
    /// macOS desktop app.
    Macos,
    /// Windows desktop app.
    Windows,
    /// Linux desktop app.
    Linux,
    /// A command-line client (warren-cli, wclaude).
    Cli,
    /// The browser extension's helper.
    Browser,
    /// A platform this build does not know, so a newer server's list still
    /// parses.
    #[serde(other)]
    Other,
}

/// `POST /v1/devices` body (wallet-signed): registers the install, or
/// refreshes its name, version and last-seen day when it is known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRegistration {
    /// The install.
    pub device_id: DeviceId,
    /// Generated at install time from a word list, renamable.
    pub name: String,
    /// Where it runs.
    pub platform: DevicePlatform,
    /// The app version, semver.
    pub app_version: String,
}

/// One device of an account, as `GET /v1/devices` and `POST /v1/devices`
/// answer it. Dates are `YYYY-MM-DD` (UTC): the registry keeps no finer
/// activity than the day.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceView {
    /// The install.
    pub device_id: DeviceId,
    /// Its name.
    pub name: String,
    /// Where it runs.
    pub platform: DevicePlatform,
    /// The app version it last registered with.
    pub app_version: String,
    /// The day it registered.
    pub registered_on: String,
    /// The last day it was seen.
    pub last_seen_on: String,
    /// Whether it is the device that signed this request.
    pub this_device: bool,
}

/// `GET /v1/devices` response (wallet-signed request).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceListResponse {
    /// The account's active devices.
    pub devices: Vec<DeviceView>,
    /// The last day an older client of the account (one that does not
    /// register) had its token reservation superseded by a registered device.
    /// Absent when none ever was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub older_client_seen_on: Option<String>,
}

/// `PATCH /v1/devices/{device_id}` body (wallet-signed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRename {
    /// The new name.
    pub name: String,
}

/// A device revocation signed by the wallet holder (audit finding X-01): the
/// body of the wallet-signed `DELETE /v1/devices/{device_id}`, and the
/// `revocation` member of [`IssuanceRefusal::DeviceRevoked`], the 403 body the
/// API answers that device with. The message it signs is built by
/// [`crate::device_revocation::signed_message`]; frozen by
/// `vectors/device_revocation_v1.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRevocation {
    /// The UTC day the holder revoked the device, as the unix seconds of its
    /// 00:00 ([`crate::device_revocation::revocation_day`]): the registry keeps
    /// no finer time than the day, and the API refuses a statement that is
    /// not on a day boundary.
    pub revoked_at_unix_secs: u64,
    /// Ed25519 signature by the wallet key, 128 lowercase hex characters.
    pub signature_hex: String,
}

/// The holder's signed revocation of one device under authentication
/// `/v2`: the account's login key signs
/// [`crate::device_revocation::signed_message_v2`] as a signature set. Sent
/// as the body of `DELETE /v1/devices/{device_id}` by a client whose
/// account has a registered key set; frozen by
/// `vectors/device_revocation_v2.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRevocationV2 {
    /// As [`DeviceRevocation::revoked_at_unix_secs`].
    pub revoked_at_unix_secs: u64,
    /// The signature set of the account's login key.
    pub signatures: Vec<warrenguard_suite::signature::JsonSetEntry>,
    /// The account's key history up to the generation that signed: the
    /// signed succession statements of generations 2 to that one, hex, in
    /// order. Empty, and absent on the wire, for a revocation signed at
    /// generation 1. The API attaches it; a verifier holding an earlier
    /// generation (the revoked device holds the generation 1 its seed
    /// derives) walks it before verifying, see
    /// [`crate::device_revocation::verify_v2`]. Frozen by
    /// `vectors/device_revocation_v2_history.json`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_history: Vec<String>,
}

/// `POST /v1/tokens/issue` response body (always HTTP 200; per-epoch outcome
/// in the body). An epoch the policy refused carries `issued=false` and a
/// `reject_reason`, so a partially-covered request still returns the epochs
/// that could be signed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenIssueResponse {
    /// Per-epoch results, aligned by `epoch` with the request.
    pub epochs: Vec<TokenEpochResponse>,
}

/// One epoch's issuance outcome in a [`TokenIssueResponse`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenEpochResponse {
    /// Epoch index this result is for.
    pub epoch: u64,
    /// `true` if the batch was signed.
    pub issued: bool,
    /// Base64url (no pad) blind signatures, aligned with the request's
    /// `blinded` order. Empty when `issued` is `false`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blind_signatures: Vec<String>,
    /// Hex `token_key_id` the batch was signed under, so the client knows
    /// which epoch key to finalize/verify against. On a `rate_class`
    /// refusal, the key the client must blind under instead. `None` on any
    /// other refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_key_id: Option<String>,
    /// Machine-readable refusal reason when `issued` is `false`
    /// (`out_of_window` | `not_subscribed` | `already_issued` | `bad_batch` |
    /// `rate_class` | `account_quota`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reject_reason: Option<String>,
    /// Port-entitlement class only: one attribution tag per blind
    /// signature, in the same order, which the client pairs with the
    /// token it unblinds from that signature. Empty, and absent from the
    /// wire, for session tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attribution_tags: Vec<AttributionTag>,
    /// On a `rate_class` or `account_quota` refusal: how many messages the
    /// account's batch carries for this epoch, when it differs from the
    /// directory's `quota_per_epoch` (an operator gave the account a device
    /// limit of its own). The client blinds that many under `token_key_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<u32>,
}

/// `GET /v1/tokens/keys` response: the issuer public keys for the currently
/// spendable/verifiable window, so an exit or a client can fetch the key for
/// the epoch it needs without contacting the issuer per redemption.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenIssuerDirectory {
    /// The issuer name pinned into every `TokenChallenge`.
    pub issuer_name: String,
    /// Privacy Pass token type (always `2`).
    pub token_type: u16,
    /// Epoch length in seconds, so a verifier can compute the current epoch.
    pub epoch_secs: u64,
    /// Domain-separator label hashed (with the epoch index) into every
    /// token's `redemption_context`. Published here so clients rebuild the
    /// challenge from the directory alone, with no hardcoded copy to drift.
    pub context_label: String,
    /// Exact number of blinded messages an issue request must carry per
    /// epoch (the fixed batch size; also the device cap).
    pub quota_per_epoch: u32,
    /// How many epochs ahead of the current one the issuer signs.
    pub prefetch_epochs: u64,
    /// One key per epoch in the published window: the default rate class.
    pub keys: Vec<TokenIssuerKey>,
    /// Session directory only: per epoch, one key per bandwidth rate class
    /// (each naming its `rate_bps`). Kept out of `keys` so that list stays
    /// one key per epoch for every client that reads it so; absent when the
    /// issuer has no class.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rate_class_keys: Vec<TokenIssuerKey>,
    /// Port-entitlement directory only: the Ed25519 key attribution tags
    /// are verified against (decode with
    /// [`crate::pf_attribution::verifying_key`]). Absent for session
    /// tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution_verifying_key_hex: Option<PubkeyHex>,
    /// Session directory only: route admission by anchor (warren-core doc
    /// 107 section 8.1). Absent when the server has it off, and absent from
    /// every server that predates it, so a document without it is
    /// byte-identical to the one older clients already parse.
    ///
    /// Decoded leniently: a block this build cannot read (a later `version`
    /// with a different shape, a malformed key or exit id) reads as `None`
    /// instead of failing the directory, because every main session needs
    /// this document for its tokens and a route falls back to a token route
    /// when the feature is absent. A block that decodes is still untrusted
    /// until [`crate::route_kem::verify`] accepts its signature.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_route_admission"
    )]
    pub route_admission: Option<RouteAdmissionInfo>,
}

/// Version of the [`RouteAdmissionInfo`] block this build implements. A
/// client uses the block only when its `version` equals this value.
pub const ROUTE_ADMISSION_VERSION: u32 = 1;

/// Route admission parameters served in the session token directory
/// (`GET /v1/tokens/keys`, warren-core doc 107 section 8.1).
///
/// The document travels over TLS only, and the KEM key is what every anchor
/// and route locator is sealed to: whoever could serve a key of its own
/// would open them and link a device's main session to its routes across
/// exits. So a client seals to the key only once [`crate::route_kem::verify`]
/// has checked [`Self::kem_signature`] against the server key it pins; an
/// absent or invalid signature makes route admission unavailable. The other
/// fields are not signed: a forged route limit or exit list can only make a
/// client try route admission where it then fails (and falls back to a token
/// route) or not try it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteAdmissionInfo {
    /// Block version, [`ROUTE_ADMISSION_VERSION`] for this shape.
    pub version: u32,
    /// `key_id` of the API route KEM key below, carried in every sealed
    /// blob so the API opens it with the right key across a rotation.
    pub kem_key_id: u8,
    /// The API route KEM public key (X25519, 32 bytes as 64 lowercase hex)
    /// that anchor registrations and route locators are sealed to. Its
    /// validity as a curve point is checked by the client, not here.
    pub kem_pubkey_hex: PubkeyHex,
    /// R: the most route sessions one anchor may hold at once.
    pub max_routes_per_anchor: u32,
    /// Exits currently admitting route sessions (active, fresh, and
    /// reporting [`RegisterExitRequest::route_admission`]), as the 16-byte
    /// multihop [`ExitId`] a locator is sealed to (32 lowercase hex each).
    pub exit_ids_hex: Vec<ExitId>,
    /// The API server key's signature over the KEM key (warren-core doc 107
    /// section 6.5). Absent from a server that predates it, and then the key
    /// is not used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_signature: Option<RouteKemSignature>,
    /// The same vouching as a signature set under the server anchor
    /// ([`crate::route_kem_v2`]): an envelope whose body names the KEM key
    /// and its validity. Absent from a server that predates it; a client
    /// that holds the anchor table checks this one and ignores
    /// [`Self::kem_signature`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_key_envelope: Option<crate::envelope::SignedEnvelope>,
    /// The route KEM keys of later route admission versions, each vouched
    /// for by its own envelope ([`crate::route_kem_v2::verify_key`]). The
    /// block's own key above stays the frozen `v1` key, so a client that
    /// knows only `v1` reads this block as before and ignores the list.
    /// Empty from a server that predates it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kem_keys: Vec<RouteKemKey>,
}

/// A route KEM key of route admission version [`Self::version`], served in
/// [`RouteAdmissionInfo::kem_keys`]. A client seals to the entry of the
/// highest version it implements whose envelope verifies, and to the `v1`
/// key of the block when none does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteKemKey {
    /// The route admission version of every blob sealed to this key
    /// ([`ROUTE_ADMISSION_VERSION_V2`] for the post-quantum key).
    pub version: u32,
    /// `key_id` of the key, carried in every blob sealed to it.
    pub kem_key_id: u8,
    /// The public key, lowercase hex. Its length and validity are checked by
    /// the client against the suite the version names, not here.
    pub kem_pubkey_hex: String,
    /// The server anchor's envelope over the key, schema
    /// [`crate::envelope::schema::ROUTE_KEM_KEY_V2`]. Without it the key is
    /// not used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_key_envelope: Option<crate::envelope::SignedEnvelope>,
}

/// Route admission version of the post-quantum route KEM key: blobs sealed
/// with [`warrenguard_suite::KemSuite::XWing768`], a suite id in their
/// header.
pub const ROUTE_ADMISSION_VERSION_V2: u32 = 2;

/// The API's Ed25519 signature over the route KEM key of a
/// [`RouteAdmissionInfo`], made and checked by [`crate::route_kem`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteKemSignature {
    /// Unix seconds from which the signature no longer vouches for the key
    /// (exclusive).
    pub valid_until: u64,
    /// 128 lowercase hex characters: the Ed25519 signature over
    /// [`crate::route_kem::signed_message`].
    pub signature_hex: String,
}

// JSON only: the lenient read buffers the block as a `serde_json::Value`,
// which needs a self-describing format. The directory is an HTTP document.
fn lenient_route_admission<'de, D>(deserializer: D) -> Result<Option<RouteAdmissionInfo>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let block = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(block.and_then(|v| serde_json::from_value(v).ok()))
}

// ---- Port-forward abuse accountability (warren-core doc 105) ----

/// Abuse category of a port-forward report. Stable snake_case wire names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AbuseCategory {
    /// Copyright infringement notice.
    Copyright,
    /// Malware distribution or command-and-control.
    MalwareC2,
    /// Spam.
    Spam,
    /// Scanning or intrusion attempts.
    Scanning,
    /// Phishing.
    Phishing,
    /// Child sexual abuse material.
    Csam,
    /// Anything else. A category this build does not know reads as this
    /// one, so a new category never breaks a deployed client.
    #[serde(other)]
    Other,
}

/// CRL reason token of a ban for port-forwarding abuse.
pub const CRL_REASON_PORT_FORWARDING_ABUSE: &str = "port-forwarding-abuse";

/// Why a wallet is banned, as the client is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum BanReasonCode {
    /// Three port-forward abuse strikes inside the sliding window.
    PortForwardingAbuse,
    /// Any other revocation, and any reason this build does not know.
    #[serde(other)]
    Other,
}

impl BanReasonCode {
    /// The code a CRL entry's free-form reason token maps to.
    #[must_use]
    pub fn from_crl_reason(reason: &str) -> Self {
        if reason == CRL_REASON_PORT_FORWARDING_ABUSE {
            Self::PortForwardingAbuse
        } else {
            Self::Other
        }
    }
}

/// Body of a `401` refusing a wallet-signed request for a reason the client
/// can act on. Internally tagged on `error`; a `401` with any other body (or
/// none) is a refusal the client cannot fix by itself (bad key, replay).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "error", rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuthRefusal {
    /// The request's timestamp is further than
    /// [`crate::auth::SIGNATURE_WINDOW_SECS`] from the server's clock: the
    /// device clock is off, and the key may well be fine.
    ClockSkew,
    /// This client's authentication is no longer accepted for this holder:
    /// the holder registered a post-quantum key set and authenticates under
    /// `/v2` only, or the server refuses `/v1` for everyone. The client
    /// cannot fix it by itself; the app shows "Update required".
    UpdateRequired,
    /// The session of an authentication `/v2` request is past its expiry,
    /// unknown to the server, or its device was revoked: the client logs in
    /// again (`POST /v2/auth/login`).
    SessionExpired,
    /// A login names a holder with no registered key set: the client
    /// registers one (`POST /v2/keys/register`), then logs in again.
    NotRegistered,
    /// The account moved to another address and is closed (decision D17).
    AccountClosed,
}

/// Body of a refused `POST /v1/tokens/issue` or
/// `POST /v1/port-entitlements/issue` (HTTP 403), so the app can show the
/// suspension without dialing an exit. Internally tagged on `error`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "error", rename_all = "snake_case")]
#[non_exhaustive]
pub enum IssuanceRefusal {
    /// The device named by the request was revoked from another device of
    /// the account. The client disconnects; it erases its identity only when
    /// `revocation` verifies ([`crate::device_revocation::verify_refusal`]).
    DeviceRevoked {
        /// The holder's signed statement, absent when the revocation was made
        /// without one (an older client) or by a server that predates it. An
        /// older client compares `error` and ignores this member.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revocation: Option<DeviceRevocation>,
        /// The statement signed by the account's key set, when the account
        /// has one ([`crate::device_revocation::verify_refusal_v2`]). A
        /// client without authentication `/v2` ignores this member and
        /// keeps its identity, which is the safe reading.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revocation_v2: Option<DeviceRevocationV2>,
    },
    /// The device named by the request is not registered: the client
    /// registers it (`POST /v1/devices`), then asks again.
    DeviceUnregistered,
    /// The wallet is on the CRL.
    Banned {
        /// Why.
        reason_code: BanReasonCode,
        /// When the ban lapses on its own. Absent for a ban that does not
        /// lapse.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lapses_at_unix_secs: Option<u64>,
    },
}

/// Response of the wallet-signed `GET /v1/account/standing`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountStandingResponse {
    /// Strikes still inside the window, oldest first.
    pub strikes: Vec<AccountStrike>,
    /// Live strikes that trigger a ban (3).
    pub threshold: u32,
    /// Length of the sliding strike window, in days (90).
    pub window_days: u32,
    /// The ban in force. Absent in good standing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ban: Option<AccountBan>,
}

/// One live strike in an [`AccountStandingResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountStrike {
    /// Day of the strike, as midnight UTC Unix seconds (DATE precision).
    pub day_unix_secs: u64,
    /// Category of the report behind it.
    pub category: AbuseCategory,
    /// Country of the exit that held the port, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_country: Option<CountryCode>,
    /// The forwarded port that was closed.
    pub port: u16,
    /// Case reference to quote when contesting the strike.
    pub case_reference: String,
}

/// A ban in an [`AccountStandingResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountBan {
    /// When the ban took effect, Unix seconds.
    pub banned_at_unix_secs: u64,
    /// When it lapses on its own, Unix seconds. Absent for a ban that
    /// does not lapse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lapses_at_unix_secs: Option<u64>,
    /// Why.
    pub reason_code: BanReasonCode,
}

/// One epoch's public key in a [`TokenIssuerDirectory`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenIssuerKey {
    /// Epoch this key signs/verifies.
    pub epoch: u64,
    /// Hex `token_key_id` (`SHA-256` of the RSASSA-PSS SPKI).
    pub token_key_id: String,
    /// Base64url (no pad) RSASSA-PSS `SubjectPublicKeyInfo` DER.
    pub spki_b64: String,
    /// First unix second the key is valid (epoch start).
    pub not_before: u64,
    /// Exclusive last unix second the key is valid (epoch end).
    pub not_after: u64,
    /// Session directory only: the bandwidth class a token signed under
    /// this key runs, in bits per second, `0` for unlimited. Absent on the
    /// epoch's default-class key, which runs the network default. Each
    /// epoch lists its default-class key first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_bps: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_telemetry_without_relay_legs_parses_and_stays_off_the_wire() {
        let legacy = serde_json::to_string(&ExitTelemetry::default()).expect("serialize");
        assert!(
            !legacy.contains("relay_legs"),
            "a heartbeat with no legs must be byte-identical to the pre-legs wire: {legacy}"
        );
        let parsed: ExitTelemetry =
            serde_json::from_str(&legacy).expect("pre-legs heartbeat must parse");
        assert!(parsed.relay_legs.is_none());
    }

    #[test]
    fn exit_telemetry_relay_legs_roundtrip() {
        let telemetry = ExitTelemetry {
            relay_legs: Some(vec![RelayLegTelemetry {
                exit_id: "aa".repeat(16),
                rtt_ms: 28,
                cwnd_bytes: 1_200_000,
                lost_packets: 3,
                congestion_events: 1,
            }]),
            ..ExitTelemetry::default()
        };
        let json = serde_json::to_string(&telemetry).expect("serialize");
        let back: ExitTelemetry = serde_json::from_str(&json).expect("parse");
        assert_eq!(back.relay_legs, telemetry.relay_legs);
    }

    #[test]
    fn invalid_pubkey_hex_error_redacts_the_value() {
        let bad = format!("{}Z", "a".repeat(63));
        let msg = PubkeyHex::try_from(bad.as_str())
            .expect_err("non-hex suffix must be rejected")
            .to_string();
        assert!(!msg.contains(&bad), "full value must not leak: {msg}");
        assert!(msg.contains("aaaaaaaa…"), "short prefix kept: {msg}");
    }

    #[test]
    fn invalid_pubkey_ss58_error_redacts_the_value() {
        let bad = "wbNotARealAddressNotARealAddressNotARealAddress";
        let msg = PubkeySs58::try_from(bad)
            .expect_err("bogus SS58 must be rejected")
            .to_string();
        assert!(!msg.contains(bad), "full value must not leak: {msg}");
        assert!(msg.contains("wbNotARe…"), "short prefix kept: {msg}");
    }

    #[test]
    fn invalid_token_id_error_redacts_the_value() {
        let bad = "AAAABBBBCCCC";
        let msg = TokenId::try_from(bad)
            .expect_err("uppercase token id must be rejected")
            .to_string();
        assert!(!msg.contains(bad), "full value must not leak: {msg}");
        assert!(msg.contains("AAAABBBB…"), "short prefix kept: {msg}");
    }

    #[test]
    fn invalid_country_code_error_redacts_the_value() {
        let bad = "NotACountryCode";
        let msg = CountryCode::try_from(bad)
            .expect_err("long string must be rejected")
            .to_string();
        assert!(!msg.contains(bad), "full value must not leak: {msg}");
        assert!(msg.contains("NotACoun…"), "short prefix kept: {msg}");
    }

    #[test]
    fn pricing_ladder_body_pins_its_wire_field_names() {
        let body: AdminPricingLadderBody = serde_json::from_str(
            r#"{"currency":"EUR","price_per_month_units":700,"max_months":36}"#,
        )
        .expect("wire form must deserialize");
        assert_eq!(body.currency, "EUR");
        assert_eq!(body.price_per_month_units, 700);
        assert_eq!(body.max_months, 36);
        let json = serde_json::to_string(&AdminPricingLadderResponse { tiers: 36 })
            .expect("serialize response");
        assert_eq!(json, r#"{"tiers":36}"#, "response wire shape is pinned");
    }

    #[test]
    fn payment_method_serializes_to_lowercase_wire_form() {
        for (variant, expected) in [
            (PaymentMethod::Lightning, "\"lightning\""),
            (PaymentMethod::Monero, "\"monero\""),
            (PaymentMethod::Card, "\"card\""),
            (PaymentMethod::Cash, "\"cash\""),
            (PaymentMethod::Bitcoin, "\"bitcoin\""),
            (PaymentMethod::Manual, "\"manual\""),
            (PaymentMethod::AppStore, "\"appstore\""),
            (PaymentMethod::GooglePlay, "\"googleplay\""),
            (PaymentMethod::Paypal, "\"paypal\""),
            (PaymentMethod::Polkadot, "\"polkadot\""),
            (PaymentMethod::Solana, "\"solana\""),
        ] {
            let json = serde_json::to_string(&variant).expect("serialize");
            assert_eq!(
                json, expected,
                "variant {variant:?} must serialize to {expected}"
            );
        }
    }

    #[test]
    fn payment_method_deserializes_from_lowercase_wire_form() {
        for (wire, expected) in [
            ("\"lightning\"", PaymentMethod::Lightning),
            ("\"monero\"", PaymentMethod::Monero),
            ("\"card\"", PaymentMethod::Card),
            ("\"cash\"", PaymentMethod::Cash),
            ("\"bitcoin\"", PaymentMethod::Bitcoin),
            ("\"manual\"", PaymentMethod::Manual),
            ("\"appstore\"", PaymentMethod::AppStore),
            ("\"googleplay\"", PaymentMethod::GooglePlay),
            ("\"paypal\"", PaymentMethod::Paypal),
            ("\"polkadot\"", PaymentMethod::Polkadot),
            ("\"solana\"", PaymentMethod::Solana),
            ("\"zcash\"", PaymentMethod::Zcash),
        ] {
            let pm: PaymentMethod = serde_json::from_str(wire).expect("deserialize");
            assert_eq!(pm, expected, "wire {wire:?} must parse to {expected:?}");
        }
    }

    #[test]
    fn payment_method_rejects_capitalized_or_unknown_inputs() {
        assert!(
            serde_json::from_str::<PaymentMethod>("\"Manual\"").is_err(),
            "capitalization must be rejected (rename_all = lowercase contract)",
        );
        assert!(
            serde_json::from_str::<PaymentMethod>("\"swift\"").is_err(),
            "unknown variant must be rejected",
        );
    }

    #[test]
    fn payment_method_from_wire_round_trips_with_as_wire() {
        for v in [
            PaymentMethod::Lightning,
            PaymentMethod::Monero,
            PaymentMethod::Card,
            PaymentMethod::Cash,
            PaymentMethod::Bitcoin,
            PaymentMethod::Manual,
            PaymentMethod::AppStore,
            PaymentMethod::GooglePlay,
            PaymentMethod::Paypal,
            PaymentMethod::Polkadot,
            PaymentMethod::Solana,
            PaymentMethod::Zcash,
        ] {
            let parsed = PaymentMethod::from_wire(v.as_wire()).expect("round-trip");
            assert_eq!(parsed, v);
        }
        assert!(PaymentMethod::from_wire("Manual").is_err());
        assert!(PaymentMethod::from_wire("").is_err());
    }

    #[test]
    fn mobile_payment_wire_types_round_trip() {
        let apple_init = InitApplePaymentResponse {
            app_account_token: "550e8400-e29b-41d4-a716-446655440000".to_owned(),
        };
        let json = serde_json::to_string(&apple_init).unwrap();
        let parsed: InitApplePaymentResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, apple_init);

        let apple_check = CheckApplePaymentRequest {
            jws_transaction: "eyJhbGciOiJFUzI1NiJ9.test.sig".to_owned(),
        };
        let json = serde_json::to_string(&apple_check).unwrap();
        let parsed: CheckApplePaymentRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.jws_transaction, apple_check.jws_transaction);

        let google_init = InitGooglePaymentResponse {
            obfuscated_account_id: "obf_abc123".to_owned(),
        };
        let json = serde_json::to_string(&google_init).unwrap();
        let parsed: InitGooglePaymentResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, google_init);

        let google_ack = AcknowledgeGooglePaymentRequest {
            purchase_token: "token_xyz".to_owned(),
        };
        let json = serde_json::to_string(&google_ack).unwrap();
        let parsed: AcknowledgeGooglePaymentRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.purchase_token, google_ack.purchase_token);

        let response = MobilePaymentResponse {
            expires_at: 1_700_000_000,
        };
        let json = serde_json::to_string(&response).unwrap();
        assert_eq!(json, r#"{"expires_at":1700000000}"#);
        let parsed: MobilePaymentResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, response);
    }

    #[test]
    fn withdrawal_row_crypto_fields_default_none_and_are_omitted_when_absent() {
        // Additive-field compat, both directions. A row from an older
        // warren-api (Stripe-only queue, no crypto fields) must parse with
        // both options off; a card-rail row serialized by a new server must
        // stay byte-identical to the historical shape (no `rail`/
        // `refund_address` keys), so nothing downstream sees a new field for
        // the Stripe rail.
        let legacy = r#"{"id":"ref1","payment_ref":"pi_a","status":"pending","created_at":1699920000,"processed_at":null}"#;
        let parsed: AdminWithdrawalRow =
            serde_json::from_str(legacy).expect("legacy JSON without crypto fields must parse");
        assert_eq!(parsed.rail, None, "absent rail must default to None");
        assert_eq!(
            parsed.refund_address, None,
            "absent refund_address must default to None"
        );

        let json = serde_json::to_string(&parsed).expect("serialize");
        assert!(
            !json.contains("rail") && !json.contains("refund_address"),
            "None crypto fields must be omitted so Stripe rows keep the historical shape: {json}"
        );

        let crypto = r#"{"id":"ref2","payment_ref":"00112233445566778899aabbccddeeff","status":"pending","created_at":1699920000,"processed_at":null,"rail":"monero","refund_address":"8xmrRefundAddr"}"#;
        let parsed: AdminWithdrawalRow =
            serde_json::from_str(crypto).expect("crypto row must parse");
        assert_eq!(parsed.rail.as_deref(), Some("monero"));
        assert_eq!(parsed.refund_address.as_deref(), Some("8xmrRefundAddr"));
        let json = serde_json::to_string(&parsed).expect("serialize");
        assert!(
            json.contains(r#""rail":"monero""#)
                && json.contains(r#""refund_address":"8xmrRefundAddr""#),
            "present crypto fields must round-trip: {json}"
        );
    }

    #[test]
    fn withdrawal_row_refund_modal_fields_default_none_and_round_trip() {
        // Additive-field compat for the amount/native/treasury facts the
        // admin refund modal needs: absent on a legacy row, present and
        // omitted-when-None like the other optional crypto fields.
        let legacy = r#"{"id":"ref3","payment_ref":"pi_a","status":"pending","created_at":1699920000,"processed_at":null}"#;
        let parsed: AdminWithdrawalRow =
            serde_json::from_str(legacy).expect("legacy JSON without modal fields must parse");
        assert_eq!(parsed.eur_amount_minor, None);
        assert_eq!(parsed.native_amount_display, None);
        assert_eq!(parsed.treasury_hint, None);
        let json = serde_json::to_string(&parsed).expect("serialize");
        assert!(
            !json.contains("eur_amount_minor")
                && !json.contains("native_amount_display")
                && !json.contains("treasury_hint"),
            "None modal fields must be omitted: {json}"
        );

        let full = AdminWithdrawalRow {
            id: "ref4".to_owned(),
            payment_ref: "00112233445566778899aabbccddeeff".to_owned(),
            status: "pending".to_owned(),
            created_at: 1_699_920_000,
            processed_at: None,
            rail: Some("solana".to_owned()),
            refund_address: Some("SolAddr".to_owned()),
            eur_amount_minor: Some(700),
            native_amount_display: Some("0.050000000 SOL".to_owned()),
            treasury_hint: Some("WarrenTreasuryAddr58".to_owned()),
        };
        let json = serde_json::to_string(&full).expect("serialize");
        let parsed: AdminWithdrawalRow = serde_json::from_str(&json).expect("round-trip parse");
        assert_eq!(parsed.eur_amount_minor, Some(700));
        assert_eq!(
            parsed.native_amount_display.as_deref(),
            Some("0.050000000 SOL")
        );
        assert_eq!(
            parsed.treasury_hint.as_deref(),
            Some("WarrenTreasuryAddr58")
        );
    }

    #[test]
    fn withdrawal_response_offset_and_limit_default_to_zero_on_legacy_json() {
        // A server that pre-dates pagination emits only `requests` and
        // `total`; a client built for the paginated wire must still parse
        // it, with offset/limit defaulting to 0 (a single unpaged page).
        let legacy = r#"{"requests":[],"total":3}"#;
        let parsed: AdminWithdrawalsResponse =
            serde_json::from_str(legacy).expect("legacy JSON without paging must parse");
        assert_eq!(parsed.total, 3);
        assert_eq!(parsed.offset, 0, "missing offset must default to 0");
        assert_eq!(parsed.limit, 0, "missing limit must default to 0");
    }

    #[test]
    fn withdrawal_response_offset_and_limit_round_trip() {
        let page = AdminWithdrawalsResponse {
            requests: vec![],
            total: 120,
            offset: 50,
            limit: 50,
        };
        let json = serde_json::to_string(&page).expect("serialize");
        let parsed: AdminWithdrawalsResponse = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.total, 120);
        assert_eq!(
            (parsed.offset, parsed.limit),
            (50, 50),
            "paging echoed back"
        );
    }

    #[test]
    fn withdrawal_refund_body_override_defaults_false_and_uses_wire_name() {
        // The admin refund POST historically has an empty body: `{}` (and an
        // absent field) must keep override off so old callers never bypass
        // the 14-day window check.
        let empty: AdminWithdrawalRefundBody =
            serde_json::from_str("{}").expect("empty object must parse");
        assert!(
            !empty.override_window,
            "absent override must default to false"
        );

        let on: AdminWithdrawalRefundBody = serde_json::from_str(r#"{"override":true}"#)
            .expect("override body must parse under the wire name");
        assert!(on.override_window, "explicit override:true must round-trip");

        let json = serde_json::to_string(&on).expect("serialize");
        assert_eq!(
            json, r#"{"override":true}"#,
            "the wire field must be named `override`"
        );
    }

    #[test]
    fn withdrawal_refund_body_sent_confirmed_defaults_false_on_legacy_json() {
        // A body from an older warren-admin (pre-checkbox) has no
        // `sent_confirmed` key at all: it must default to false, so the
        // crypto refund guard fails closed rather than silently passing.
        let legacy = r#"{"override":true}"#;
        let parsed: AdminWithdrawalRefundBody = serde_json::from_str(legacy).expect("parse");
        assert!(
            !parsed.sent_confirmed,
            "absent sent_confirmed must default to false (fail closed)"
        );
    }

    #[test]
    fn withdrawal_refund_body_sent_confirmed_round_trips_and_is_omitted_when_false() {
        let confirmed = AdminWithdrawalRefundBody {
            override_window: false,
            sent_confirmed: true,
        };
        let json = serde_json::to_string(&confirmed).expect("serialize");
        assert_eq!(json, r#"{"override":false,"sent_confirmed":true}"#);
        let parsed: AdminWithdrawalRefundBody = serde_json::from_str(&json).expect("parse");
        assert!(parsed.sent_confirmed);

        let unconfirmed = AdminWithdrawalRefundBody::default();
        let json = serde_json::to_string(&unconfirmed).expect("serialize");
        assert_eq!(
            json, r#"{"override":false}"#,
            "sent_confirmed:false must stay omitted, like override's own historical shape"
        );
    }

    #[test]
    fn withdrawal_out_of_window_error_pins_wire_shape() {
        let err = AdminWithdrawalOutOfWindow {
            error: "out_of_window".to_owned(),
            payment_age_days: 17,
        };
        let json = serde_json::to_string(&err).expect("serialize");
        assert_eq!(
            json, r#"{"error":"out_of_window","payment_age_days":17}"#,
            "the 422 body is machine-read by warren-admin; its shape is frozen"
        );
        let parsed: AdminWithdrawalOutOfWindow = serde_json::from_str(&json).expect("parse");
        assert_eq!(parsed.payment_age_days, 17);
        assert_eq!(parsed.error, "out_of_window");
    }

    #[test]
    fn withdrawal_process_response_age_unverified_defaults_false_on_legacy_json() {
        // Additive-field compat: a response from an older warren-api without
        // `age_unverified` must still parse, with the flag off.
        let legacy = r#"{"id":"ref1","status":"refunded","stripe_refund_id":"re_1"}"#;
        let parsed: AdminWithdrawalProcessResponse =
            serde_json::from_str(legacy).expect("legacy JSON without age_unverified must parse");
        assert!(
            !parsed.age_unverified,
            "absent age_unverified must default to false"
        );

        let with_field =
            r#"{"id":"ref1","status":"refunded","stripe_refund_id":"re_1","age_unverified":true}"#;
        let parsed: AdminWithdrawalProcessResponse =
            serde_json::from_str(with_field).expect("new JSON must parse");
        assert!(parsed.age_unverified, "explicit true must round-trip");
    }

    #[test]
    fn withdrawal_process_response_access_revoked_defaults_false_on_legacy_json() {
        // Additive-field compat: a warren-admin built against this crate must
        // still parse a response from an older warren-api that does not emit
        // `access_revoked` yet.
        let legacy = r#"{"id":"ref1","status":"refunded","stripe_refund_id":"re_1"}"#;
        let parsed: AdminWithdrawalProcessResponse =
            serde_json::from_str(legacy).expect("legacy JSON without access_revoked must parse");
        assert!(
            !parsed.access_revoked,
            "absent access_revoked must default to false"
        );

        let with_field =
            r#"{"id":"ref1","status":"refunded","stripe_refund_id":"re_1","access_revoked":true}"#;
        let parsed: AdminWithdrawalProcessResponse =
            serde_json::from_str(with_field).expect("new JSON must parse");
        assert!(parsed.access_revoked, "explicit true must round-trip");
    }

    #[test]
    fn admin_google_refund_response_pins_wire_shape() {
        let resp = AdminGoogleRefundResponse {
            refunded: true,
            subscription_expired: false,
        };
        let json = serde_json::to_string(&resp).expect("serialize");
        assert_eq!(
            json, r#"{"refunded":true,"subscription_expired":false}"#,
            "wire shape is pinned"
        );
        let parsed: AdminGoogleRefundResponse = serde_json::from_str(&json).expect("deserialize");
        assert!(parsed.refunded);
        assert!(!parsed.subscription_expired);
    }

    #[test]
    fn check_apple_payment_request_debug_redacts_jws() {
        let req = CheckApplePaymentRequest {
            jws_transaction: "secret-jws-data".to_owned(),
        };
        let debug = format!("{req:?}");
        assert!(
            !debug.contains("secret-jws-data"),
            "Debug must redact jws_transaction: {debug}"
        );
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn acknowledge_google_payment_request_debug_redacts_token() {
        let req = AcknowledgeGooglePaymentRequest {
            purchase_token: "secret-purchase-token".to_owned(),
        };
        let debug = format!("{req:?}");
        assert!(
            !debug.contains("secret-purchase-token"),
            "Debug must redact purchase_token: {debug}"
        );
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn subscription_response_round_trip() {
        let original = SubscriptionResponse {
            expires_at: 1_700_000_000,
        };
        let json = serde_json::to_string(&original).unwrap();
        assert_eq!(json, r#"{"expires_at":1700000000}"#);
        let parsed: SubscriptionResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.expires_at, original.expires_at);
    }

    #[test]
    fn register_account_response_round_trip_carries_added_secs() {
        let original = RegisterAccountResponse {
            expires_at: 1_700_000_000,
            added_secs: 2_592_000,
        };
        let json = serde_json::to_string(&original).unwrap();
        assert_eq!(
            json, r#"{"expires_at":1700000000,"added_secs":2592000}"#,
            "added_secs must be on the wire so the client shows the real granted duration"
        );
        let parsed: RegisterAccountResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, original);
    }

    #[test]
    fn register_account_response_defaults_added_secs_for_older_servers() {
        // A server that pre-dates the field emits only `expires_at`; the
        // client must still deserialize (added_secs falls back to 0).
        let parsed: RegisterAccountResponse =
            serde_json::from_str(r#"{"expires_at":1700000000}"#).unwrap();
        assert_eq!(parsed.expires_at, 1_700_000_000);
        assert_eq!(parsed.added_secs, 0);
    }

    #[test]
    fn admin_pricing_response_total_defaults_to_zero() {
        let parsed: AdminPricingResponse = serde_json::from_str(r#"{"tiers":[]}"#).unwrap();
        assert_eq!(
            parsed.total, 0,
            "missing `total` must deserialize to 0 to keep wire-compat with older servers"
        );
    }

    #[test]
    fn voucher_redemptions_response_carries_counts_and_no_account_handle() {
        // The whole point of the endpoint: a campaign's shape over time
        // without ever naming who redeemed it. If a field ever appears
        // here that can identify an account, this test is the tripwire.
        let raw = r#"{"days":[{"day":"2026-08-05","count":12},{"day":"2026-08-06","count":31}],"total":43}"#;
        let parsed: AdminVoucherRedemptionsResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.total, 43);
        assert_eq!(
            parsed.days,
            vec![
                AdminVoucherRedemptionDay {
                    day: "2026-08-05".to_owned(),
                    count: 12
                },
                AdminVoucherRedemptionDay {
                    day: "2026-08-06".to_owned(),
                    count: 31
                },
            ]
        );

        let round = serde_json::to_string(&parsed).unwrap();
        for banned in ["pubkey", "hash", "account", "ss58"] {
            assert!(
                !round.contains(banned),
                "serialized shape must expose no account handle, found {banned} in {round}"
            );
        }
    }

    #[test]
    fn admin_voucher_row_cancelled_at_defaults_to_none() {
        let raw = r#"{"secret_hash_hex":"deadbeef","duration_secs":3600,"payment_method":"manual","created_at":0,"redeemed_at":null,"is_redeemed":false,"redeemed_by_pubkey_ss58":null}"#;
        let parsed: AdminVoucherRow = serde_json::from_str(raw).unwrap();
        assert!(
            parsed.cancelled_at.is_none(),
            "missing `cancelled_at` must default to None for wire-compat with pre-cancel servers"
        );
    }

    #[test]
    fn admin_subscribers_page_response_round_trips_with_echoed_paging() {
        let page = AdminSubscribersPageResponse {
            subscribers: vec![AdminSubscriptionRow {
                pubkey_ss58: AccountSs58::try_from(crate::ss58::encode(&[0x11; 32]))
                    .expect("valid SS58"),
                expires_at: 1_800_000_000,
                is_active: true,
            }],
            total: 42,
            offset: 50,
            limit: 25,
        };
        let json = serde_json::to_string(&page).expect("serialize");
        let parsed: AdminSubscribersPageResponse =
            serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.subscribers.len(), 1, "page rows survive round-trip");
        assert_eq!(
            parsed.subscribers[0].pubkey_ss58, page.subscribers[0].pubkey_ss58,
            "subscriber pubkey round-trips"
        );
        assert_eq!(parsed.total, 42, "total is the full filtered count");
        assert_eq!(
            (parsed.offset, parsed.limit),
            (50, 25),
            "paging echoed back"
        );
    }

    fn subscriber_detail_fixture() -> AdminSubscriberDetailResponse {
        AdminSubscriberDetailResponse {
            subscription: AdminSubscriptionRow {
                pubkey_ss58: AccountSs58::try_from(crate::ss58::encode(&[0x22; 32]))
                    .expect("valid SS58"),
                expires_at: 1_800_000_000,
                is_active: true,
            },
            funding_vouchers: vec![AdminVoucherRow {
                secret_hash_hex: "deadbeef".to_owned(),
                duration_secs: 2_592_000,
                payment_method: PaymentMethod::Card,
                created_at: 1_700_000_000,
                redeemed_at: Some(1_700_000_500),
                is_redeemed: true,
                redeemed_by_pubkey_ss58: Some(
                    AccountSs58::try_from(crate::ss58::encode(&[0x22; 32])).expect("valid SS58"),
                ),
                cancelled_at: None,
                max_redemptions: Some(1),
                valid_until: None,
                redemptions_count: 0,
            }],
        }
    }

    #[test]
    fn admin_subscriber_detail_response_carries_join_panels() {
        let detail = subscriber_detail_fixture();
        let json = serde_json::to_string(&detail).expect("serialize");
        let parsed: AdminSubscriberDetailResponse =
            serde_json::from_str(&json).expect("deserialize");
        assert_eq!(
            parsed.funding_vouchers.len(),
            1,
            "the funding-vouchers join panel must survive the round-trip"
        );
        assert_eq!(parsed.subscription.expires_at, 1_800_000_000);
    }

    #[test]
    fn admin_subscriber_detail_response_names_no_port_of_the_subscriber() {
        let json = serde_json::to_value(subscriber_detail_fixture()).expect("serialize");
        assert!(
            json.get("port_forwards").is_none(),
            "no record links a forwarded port to an account outside the moment of \
             sanction, so the subscriber detail must not carry a port panel: {json}"
        );
    }

    #[test]
    fn admin_subscriber_detail_response_accepts_a_legacy_port_panel() {
        let mut legacy = serde_json::to_value(subscriber_detail_fixture()).expect("serialize");
        legacy["port_forwards"] = serde_json::json!([]);
        let parsed: AdminSubscriberDetailResponse =
            serde_json::from_value(legacy).expect("an older API still sending the panel parses");
        assert_eq!(parsed.subscription.expires_at, 1_800_000_000);
    }

    #[test]
    fn exit_port_forward_sync_request_round_trips() {
        let req = ExitPortForwardSyncRequest {
            instance_id: 0xDEAD_BEEF_CAFE_F00D,
            generation: 7,
            captured_at_unix_secs: 1_700_000_000,
            allocations: vec![ExitPortForwardAllocation {
                internal_ip: std::net::Ipv4Addr::new(10, 66, 0, 42),
                external_port: 49200,
                internal_port: 49200,
                proto: PortForwardProto::Tcp,
                expires_at_unix_secs: 1_700_003_600,
            }],
            metrics: None,
            abuse_acks: Vec::new(),
        };
        let json = serde_json::to_string(&req).expect("serialize");
        let parsed: ExitPortForwardSyncRequest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.instance_id, req.instance_id);
        assert_eq!(parsed.generation, req.generation);
        assert_eq!(parsed.captured_at_unix_secs, req.captured_at_unix_secs);
        assert_eq!(parsed.allocations.len(), 1);
        let alloc = &parsed.allocations[0];
        assert_eq!(alloc.external_port, 49200);
        assert_eq!(alloc.proto, PortForwardProto::Tcp);
        assert_eq!(
            alloc.internal_ip,
            std::net::Ipv4Addr::new(10, 66, 0, 42),
            "Ipv4Addr round-trips via its dotted-decimal Display form"
        );
    }

    #[test]
    fn admin_port_forward_metrics_response_round_trips() {
        let exit =
            PubkeySs58::try_from(crate::ss58::encode(&[0xbb; 32])).expect("valid SS58 address");
        let resp = AdminPortForwardMetricsResponse {
            metrics: vec![AdminPortForwardMetricsRow {
                exit_pubkey_ss58: exit.clone(),
                metrics: ExitPortForwardMetrics {
                    allocations_total: 12,
                    releases_total: 4,
                    evictions_total: 1,
                    quota_exceeded_total: 7,
                    rate_limited_total: 2,
                    exhausted_total: 5,
                    suggested_in_use_total: 9,
                },
            }],
            total: 1,
        };
        let json = serde_json::to_string(&resp).expect("serialize");
        let parsed: AdminPortForwardMetricsResponse =
            serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.total, 1);
        assert_eq!(parsed.metrics.len(), 1);
        assert_eq!(parsed.metrics[0].exit_pubkey_ss58, exit);
        assert_eq!(
            parsed.metrics[0].metrics.exhausted_total, 5,
            "the pool-exhaustion (port-conflict) counter must survive the round-trip"
        );
        assert_eq!(parsed.metrics[0].metrics.quota_exceeded_total, 7);
        assert_eq!(parsed.metrics[0].metrics.rate_limited_total, 2);
        assert_eq!(
            parsed.metrics[0].metrics.suggested_in_use_total, 9,
            "the refused-suggestion counter must survive the round-trip"
        );
    }

    #[test]
    fn exit_port_forward_metrics_tolerate_an_exit_without_the_refused_suggestion_counter() {
        // Wire-compat: an exit predating the counter omits the field, and a
        // fleet is never uniform mid-rollout. Missing must read as zero
        // rather than fail the whole metrics push.
        let raw = r#"{"allocations_total":3,"releases_total":1,"evictions_total":0,
                      "quota_exceeded_total":0,"rate_limited_total":0,"exhausted_total":0}"#;
        let parsed: ExitPortForwardMetrics =
            serde_json::from_str(raw).expect("deserialize without the counter");
        assert_eq!(parsed.allocations_total, 3);
        assert_eq!(parsed.suggested_in_use_total, 0);
    }

    #[test]
    fn exit_port_forward_sync_request_instance_id_defaults_to_zero() {
        // Wire-compat: a pre-instance-id exit omits the field. It must
        // deserialize to 0 rather than fail, so the API falls back to
        // the legacy generation-only behaviour for that exit.
        let raw = r#"{"generation":42,"captured_at_unix_secs":1700000000,"allocations":[]}"#;
        let parsed: ExitPortForwardSyncRequest =
            serde_json::from_str(raw).expect("deserialize without instance_id");
        assert_eq!(parsed.instance_id, 0);
        assert_eq!(parsed.generation, 42);
    }

    #[test]
    fn port_forward_proto_serializes_to_lowercase_wire_form() {
        for (variant, expected) in [
            (PortForwardProto::Tcp, "\"tcp\""),
            (PortForwardProto::Udp, "\"udp\""),
        ] {
            let json = serde_json::to_string(&variant).expect("serialize");
            assert_eq!(json, expected, "variant {variant:?} wire form");
        }
    }

    #[test]
    fn port_forward_proto_rejects_unknown_input() {
        assert!(
            serde_json::from_str::<PortForwardProto>("\"sctp\"").is_err(),
            "unknown protocol must be rejected by deserialization"
        );
    }

    #[test]
    fn incident_reason_round_trips_via_screaming_snake_case() {
        for (variant, expected) in [
            (IncidentReason::Timeout, "\"TIMEOUT\""),
            (IncidentReason::HandshakeFail, "\"HANDSHAKE_FAIL\""),
            (IncidentReason::AuthFail, "\"AUTH_FAIL\""),
        ] {
            let json = serde_json::to_string(&variant).expect("serialize");
            assert_eq!(json, expected, "variant {variant:?} wire form");
            let parsed: IncidentReason = serde_json::from_str(expected).expect("deserialize");
            assert_eq!(parsed, variant);
        }
    }

    #[test]
    fn incident_reason_rejects_unknown_variant() {
        assert!(
            serde_json::from_str::<IncidentReason>("\"NOPE\"").is_err(),
            "unknown variant must be rejected by deserialization (so the server returns 422)"
        );
    }

    /// One v4 ingress+egress endpoint on quic/h3:51820.
    fn sample_endpoints() -> Vec<RegisterEndpoint> {
        vec![RegisterEndpoint {
            addr: "198.51.100.1".to_owned(),
            family: "ipv4".to_owned(),
            ingress: true,
            egress: true,
            listeners: vec![RegisterListener {
                port: 51820,
                transport: "quic".to_owned(),
                alpn: "h3".to_owned(),
            }],
        }]
    }

    #[test]
    fn register_exit_request_endpoints_round_trip() {
        // The v6 register declares per-endpoint flags. A v4 egress
        // endpoint and a v6 non-egress endpoint (the FDC DAD-fail shape)
        // must both survive the wire round-trip with their flags intact.
        let mut endpoints = sample_endpoints();
        endpoints.push(RegisterEndpoint {
            addr: "2001:db8::2".to_owned(),
            family: "ipv6".to_owned(),
            ingress: true,
            egress: false,
            listeners: vec![RegisterListener {
                port: 51820,
                transport: "quic".to_owned(),
                alpn: "h3".to_owned(),
            }],
        });
        let req = RegisterExitRequest {
            telemetry: None,
            endpoints,
            country: CountryCode::try_from("FR").unwrap(),
            city: "Paris".to_owned(),
            weight: 100,
            active: true,
            exit_id: None,
            exit_x25519_multihop_pubkey_hex: None,
            exit_mlkem768_pubkey_hex: None,
            version: None,
            active_sessions: None,
            cover_domain: None,
            update_status: None,
            hwqual: None,
            edge_cert_sha256_hex: None,
            port_forward: None,
            tcp_fallback: None,
            route_admission: None,
            provider_code: None,
            provider: None,
            virt_code: None,
            virt: None,
            city_code: None,
            node_index: None,
            instance_id: 0,
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: RegisterExitRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.endpoints.len(), 2);
        assert!(parsed.endpoints[0].egress, "v4 endpoint egress survives");
        assert_eq!(parsed.endpoints[1].family, "ipv6");
        assert!(
            !parsed.endpoints[1].egress,
            "v6 non-egress flag must survive the round-trip"
        );
    }

    #[test]
    fn register_endpoint_flags_default_true_when_absent() {
        // ingress/egress default to true (the common single-IP node);
        // listeners default to empty. A minimal endpoint must decode.
        let raw = r#"{"addr":"198.51.100.1","family":"ipv4"}"#;
        let ep: RegisterEndpoint = serde_json::from_str(raw).unwrap();
        assert!(ep.ingress, "ingress defaults to true");
        assert!(ep.egress, "egress defaults to true");
        assert!(ep.listeners.is_empty(), "listeners default to empty");
    }

    #[test]
    fn register_exit_request_carries_optional_exit_id() {
        // Exit binaries that mint an exit_id locally must be able to
        // send it on every heartbeat so the API persists the value.
        let req = RegisterExitRequest {
            telemetry: None,
            endpoints: sample_endpoints(),
            country: CountryCode::try_from("FR").unwrap(),
            city: "Paris".to_owned(),
            weight: 100,
            active: true,
            exit_id: Some(ExitId::from_bytes([0xa1; 16])),
            exit_x25519_multihop_pubkey_hex: None,
            exit_mlkem768_pubkey_hex: None,
            version: None,
            active_sessions: None,
            cover_domain: None,
            update_status: None,
            hwqual: None,
            edge_cert_sha256_hex: None,
            port_forward: None,
            tcp_fallback: None,
            route_admission: None,
            provider_code: None,
            provider: None,
            virt_code: None,
            virt: None,
            city_code: None,
            node_index: None,
            instance_id: 0,
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(
            json.contains("\"exit_id\":"),
            "wire form must include exit_id when Some: {json}"
        );
        let parsed: RegisterExitRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.exit_id, Some(ExitId::from_bytes([0xa1; 16])));
    }

    #[test]
    fn register_exit_request_tolerates_absent_exit_id() {
        // Backward-compat: an exit that does not mint an exit_id omits
        // the field. The server falls back to enrollment-time storage or
        // a freshly generated value on its side.
        let raw = r#"{"endpoints":[{"addr":"198.51.100.1","family":"ipv4","ingress":true,"egress":true,"listeners":[{"port":51820,"transport":"quic","alpn":"h3"}]}],"country":"FR","city":"Paris","weight":100,"active":true}"#;
        let parsed: RegisterExitRequest = serde_json::from_str(raw).unwrap();
        assert!(
            parsed.exit_id.is_none(),
            "absent exit_id must deserialize to None"
        );
    }

    #[test]
    fn register_exit_request_omits_none_optional_fields_on_wire() {
        // `skip_serializing_if = Option::is_none` keeps the on-wire shape
        // narrow when the optional fields are absent.
        let req = RegisterExitRequest {
            telemetry: None,
            endpoints: sample_endpoints(),
            country: CountryCode::try_from("FR").unwrap(),
            city: "Paris".to_owned(),
            weight: 100,
            active: true,
            exit_id: None,
            exit_x25519_multihop_pubkey_hex: None,
            exit_mlkem768_pubkey_hex: None,
            version: None,
            active_sessions: None,
            cover_domain: None,
            update_status: None,
            hwqual: None,
            edge_cert_sha256_hex: None,
            port_forward: None,
            tcp_fallback: None,
            route_admission: None,
            provider_code: None,
            provider: None,
            virt_code: None,
            virt: None,
            city_code: None,
            node_index: None,
            instance_id: 0,
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(
            !json.contains("exit_id"),
            "None exit_id must NOT appear on the wire (skip_serializing_if): {json}"
        );
        assert!(
            !json.contains("version"),
            "None version must NOT appear on the wire (skip_serializing_if): {json}"
        );
        assert!(
            !json.contains("port_forward"),
            "None port_forward must NOT appear on the wire (skip_serializing_if): {json}"
        );
    }

    #[test]
    fn register_exit_request_version_round_trips() {
        // The exit binary advertises its build identifier on every
        // heartbeat so the admin panel can display fleet deployment
        // state. Absent field (legacy binary) must decode to None.
        let req = RegisterExitRequest {
            telemetry: None,
            endpoints: sample_endpoints(),
            country: CountryCode::try_from("FR").unwrap(),
            city: "Paris".to_owned(),
            weight: 100,
            active: true,
            exit_id: None,
            exit_x25519_multihop_pubkey_hex: None,
            exit_mlkem768_pubkey_hex: None,
            version: Some("v0.3.7-2-gabc1234".to_owned()),
            active_sessions: None,
            cover_domain: None,
            update_status: None,
            hwqual: None,
            edge_cert_sha256_hex: None,
            port_forward: None,
            tcp_fallback: None,
            route_admission: None,
            provider_code: None,
            provider: None,
            virt_code: None,
            virt: None,
            city_code: None,
            node_index: None,
            instance_id: 0,
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: RegisterExitRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(
            parsed.version.as_deref(),
            Some("v0.3.7-2-gabc1234"),
            "version must survive the wire round-trip"
        );

        let legacy = r#"{"endpoints":[{"addr":"198.51.100.1","family":"ipv4","ingress":true,"egress":true,"listeners":[{"port":51820,"transport":"quic","alpn":"h3"}]}],"country":"FR","city":"Paris","weight":100,"active":true}"#;
        let parsed: RegisterExitRequest = serde_json::from_str(legacy).unwrap();
        assert!(
            parsed.version.is_none(),
            "legacy heartbeat without version must decode to None"
        );
    }

    #[test]
    fn register_exit_request_edge_cert_sha256_hex_round_trips_and_omits_when_absent() {
        // The exit reports its ephemeral EdgeConnect cert pin on the heartbeat
        // so warren-api can overlay it into the signed multi-hop directory.
        // `Some(pin)` must survive the wire round-trip, a legacy heartbeat
        // that omits the key must decode to `None`, and `None` must not
        // appear on the wire (skip_serializing_if).
        let pin = "ab".repeat(32);
        let req = RegisterExitRequest {
            telemetry: None,
            endpoints: sample_endpoints(),
            country: CountryCode::try_from("FR").unwrap(),
            city: "Paris".to_owned(),
            weight: 100,
            active: true,
            exit_id: None,
            exit_x25519_multihop_pubkey_hex: None,
            exit_mlkem768_pubkey_hex: None,
            version: None,
            active_sessions: None,
            cover_domain: None,
            update_status: None,
            hwqual: None,
            edge_cert_sha256_hex: Some(pin.clone()),
            port_forward: None,
            tcp_fallback: None,
            route_admission: None,
            provider_code: None,
            provider: None,
            virt_code: None,
            virt: None,
            city_code: None,
            node_index: None,
            instance_id: 0,
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: RegisterExitRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(
            parsed.edge_cert_sha256_hex.as_deref(),
            Some(pin.as_str()),
            "edge_cert_sha256_hex must survive the wire round-trip"
        );

        let legacy = r#"{"endpoints":[{"addr":"198.51.100.1","family":"ipv4","ingress":true,"egress":true,"listeners":[{"port":51820,"transport":"quic","alpn":"h3"}]}],"country":"FR","city":"Paris","weight":100,"active":true}"#;
        let parsed: RegisterExitRequest = serde_json::from_str(legacy).unwrap();
        assert!(
            parsed.edge_cert_sha256_hex.is_none(),
            "legacy heartbeat without edge_cert_sha256_hex must decode to None"
        );

        let none_req = RegisterExitRequest {
            edge_cert_sha256_hex: None,
            ..req
        };
        let json = serde_json::to_string(&none_req).unwrap();
        assert!(
            !json.contains("edge_cert_sha256_hex"),
            "None edge_cert_sha256_hex must NOT appear on the wire: {json}"
        );
    }

    #[test]
    fn register_exit_request_port_forward_round_trips_and_defaults_none() {
        // doc 79: the exit reports whether its NAT-PMP port-forwarding gateway
        // is enabled. `Some(true)` and `Some(false)` must both survive the wire
        // round-trip (the client gates the feature on this), and a legacy
        // heartbeat that omits the field must decode to `None` (unknown), never
        // a misleading `false`.
        let req = RegisterExitRequest {
            telemetry: None,
            endpoints: sample_endpoints(),
            country: CountryCode::try_from("FR").unwrap(),
            city: "Paris".to_owned(),
            weight: 100,
            active: true,
            exit_id: None,
            exit_x25519_multihop_pubkey_hex: None,
            exit_mlkem768_pubkey_hex: None,
            version: None,
            active_sessions: None,
            cover_domain: None,
            update_status: None,
            hwqual: None,
            edge_cert_sha256_hex: None,
            port_forward: Some(true),
            tcp_fallback: None,
            route_admission: None,
            provider_code: None,
            provider: None,
            virt_code: None,
            virt: None,
            city_code: None,
            node_index: None,
            instance_id: 0,
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(
            json.contains("\"port_forward\":true"),
            "enabled NAT-PMP must appear on the wire: {json}"
        );
        let parsed: RegisterExitRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.port_forward, Some(true));

        let off = RegisterExitRequest {
            port_forward: Some(false),
            tcp_fallback: None,
            ..req
        };
        let json = serde_json::to_string(&off).unwrap();
        let parsed: RegisterExitRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(
            parsed.port_forward,
            Some(false),
            "an exit with NAT-PMP explicitly disabled must round-trip as Some(false)"
        );

        let legacy = r#"{"endpoints":[{"addr":"198.51.100.1","family":"ipv4","ingress":true,"egress":true,"listeners":[{"port":51820,"transport":"quic","alpn":"h3"}]}],"country":"FR","city":"Paris","weight":100,"active":true}"#;
        let parsed: RegisterExitRequest = serde_json::from_str(legacy).unwrap();
        assert!(
            parsed.port_forward.is_none(),
            "legacy heartbeat without port_forward must decode to None (unknown)"
        );
    }

    #[test]
    fn register_exit_request_mlkem768_pubkey_hex_round_trips_and_omits_when_absent() {
        // Post-quantum: the exit publishes its ML-KEM-768 encapsulation key
        // (the X-Wing PQ half, 1184 bytes hex-encoded) on the heartbeat so
        // warren-api can store it and the offline signer can mint PQ-bound
        // exit descriptors. Some(ek) must survive the wire round-trip, a
        // legacy heartbeat must decode to None, and None stays off the wire.
        let ek_hex = "ab".repeat(1184);
        let req = RegisterExitRequest {
            telemetry: None,
            endpoints: sample_endpoints(),
            country: CountryCode::try_from("FR").unwrap(),
            city: "Paris".to_owned(),
            weight: 100,
            active: true,
            exit_id: None,
            exit_x25519_multihop_pubkey_hex: None,
            exit_mlkem768_pubkey_hex: Some(ek_hex.clone()),
            version: None,
            active_sessions: None,
            cover_domain: None,
            update_status: None,
            hwqual: None,
            edge_cert_sha256_hex: None,
            port_forward: None,
            tcp_fallback: None,
            route_admission: None,
            provider_code: None,
            provider: None,
            virt_code: None,
            virt: None,
            city_code: None,
            node_index: None,
            instance_id: 0,
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: RegisterExitRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(
            parsed.exit_mlkem768_pubkey_hex.as_deref(),
            Some(ek_hex.as_str()),
            "exit_mlkem768_pubkey_hex must survive the wire round-trip"
        );

        let legacy = r#"{"endpoints":[{"addr":"198.51.100.1","family":"ipv4","ingress":true,"egress":true,"listeners":[{"port":51820,"transport":"quic","alpn":"h3"}]}],"country":"FR","city":"Paris","weight":100,"active":true}"#;
        let parsed: RegisterExitRequest = serde_json::from_str(legacy).unwrap();
        assert!(
            parsed.exit_mlkem768_pubkey_hex.is_none(),
            "legacy heartbeat without exit_mlkem768_pubkey_hex must decode to None"
        );

        let none_req = RegisterExitRequest {
            exit_mlkem768_pubkey_hex: None,
            ..req
        };
        let json = serde_json::to_string(&none_req).unwrap();
        assert!(
            !json.contains("exit_mlkem768_pubkey_hex"),
            "None exit_mlkem768_pubkey_hex must NOT appear on the wire: {json}"
        );
    }

    #[test]
    fn admin_exit_row_mlkem768_pubkey_hex_round_trips_and_tolerates_absence() {
        // The offline signer (wapi admin-publish-multihop-directory) reads the
        // exit's ML-KEM-768 key from the admin exit row to mint PQ-bound
        // descriptors. The field must round-trip, and a row emitted by a
        // pre-PQ server must decode to None.
        let pubkey_ss58 = crate::ss58::encode(&[0xbb; 32]);
        let ek_hex = "cd".repeat(1184);
        let raw = format!(
            r#"{{"pubkey_ss58":"{pubkey_ss58}","exit_id":"123456789abcdef01122334455667788","ip_addrs":["198.51.100.1:51820"],"country":"FR","city":"Paris","weight":100,"active":true,"last_seen":1700000000,"seconds_since_last_seen":42,"exit_mlkem768_pubkey_hex":"{ek_hex}"}}"#
        );
        let parsed: AdminExitRow = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            parsed.exit_mlkem768_pubkey_hex.as_deref(),
            Some(ek_hex.as_str()),
            "exit_mlkem768_pubkey_hex must reach the signer through the admin row"
        );
        let json = serde_json::to_string(&parsed).unwrap();
        let round: AdminExitRow = serde_json::from_str(&json).unwrap();
        assert_eq!(
            round.exit_mlkem768_pubkey_hex.as_deref(),
            Some(ek_hex.as_str()),
            "exit_mlkem768_pubkey_hex must survive the admin-row round-trip"
        );

        let legacy = format!(
            r#"{{"pubkey_ss58":"{pubkey_ss58}","exit_id":"123456789abcdef01122334455667788","ip_addrs":["198.51.100.1:51820"],"country":"FR","city":"Paris","weight":100,"active":true,"last_seen":1700000000,"seconds_since_last_seen":42}}"#
        );
        let parsed: AdminExitRow = serde_json::from_str(&legacy).unwrap();
        assert!(
            parsed.exit_mlkem768_pubkey_hex.is_none(),
            "row emitted by a pre-PQ server must decode with exit_mlkem768_pubkey_hex=None"
        );
    }

    fn sample_hwqual() -> ExitHwQual {
        ExitHwQual {
            verdict: ExitHwQualVerdict::Go,
            capacity_class: String::new(),
            est_clean_tunnel_gbps: 0.0,
            reasons: String::new(),
            cpu_model: "AMD EPYC 4484PX 12-Core Processor".to_owned(),
            cpu_cores: 24,
            aes_ni: true,
            aes256gcm_gbps_per_core: 45.2,
            nic_iface: "eno1".to_owned(),
            nic_speed_mbps: 10_000,
            udp_loopback_pps: 328_000,
            udp_loopback_gbps: 3.68,
            measured_at: 1_700_000_000,
        }
    }

    #[test]
    fn hwqual_evaluate_marks_a_capable_box_go_high_class() {
        let q = sample_hwqual().evaluate();
        assert_eq!(q.verdict, ExitHwQualVerdict::Go);
        assert_eq!(
            q.capacity_class, "high",
            "10G NIC + >=250k pps is high class"
        );
        assert!(q.reasons.is_empty());
        assert!(
            q.est_clean_tunnel_gbps > 7.0 && q.est_clean_tunnel_gbps <= 10.0,
            "estimate tracks 2x single-core capped at NIC, got {}",
            q.est_clean_tunnel_gbps
        );
    }

    #[test]
    fn hwqual_evaluate_fails_a_box_without_aes_ni() {
        let mut q = sample_hwqual();
        q.aes_ni = false;
        let q = q.evaluate();
        assert_eq!(q.verdict, ExitHwQualVerdict::NoGo);
        assert_eq!(q.capacity_class, "unfit");
        assert!(
            q.reasons.contains("AES-NI"),
            "reason names the missing AES-NI"
        );
        assert_eq!(q.est_clean_tunnel_gbps, 0.0, "NO_GO reports zero capacity");
    }

    #[test]
    fn hwqual_evaluate_fails_a_slow_datapath() {
        let mut q = sample_hwqual();
        q.udp_loopback_pps = 90_000; // below the 120k floor
        let q = q.evaluate();
        assert_eq!(q.verdict, ExitHwQualVerdict::NoGo);
        assert!(q.reasons.contains("120k"), "reason names the pps floor");
    }

    #[test]
    fn hwqual_round_trips_and_omits_none_on_register() {
        let q = sample_hwqual().evaluate();
        let json = serde_json::to_string(&q).unwrap();
        let parsed: ExitHwQual = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, q, "ExitHwQual survives the wire round-trip");
        // Absent on a legacy heartbeat -> None (no field required on the wire).
        let legacy = r#"{"endpoints":[{"addr":"198.51.100.1","family":"ipv4","ingress":true,"egress":true,"listeners":[]}],"country":"FR","city":"Paris","weight":100,"active":true}"#;
        let req: RegisterExitRequest = serde_json::from_str(legacy).unwrap();
        assert!(req.hwqual.is_none(), "legacy heartbeat has no hwqual");
    }

    #[test]
    fn admin_exit_row_round_trips_with_exit_id() {
        let pubkey_ss58 = crate::ss58::encode(&[0xaa; 32]);
        let raw = format!(
            r#"{{"pubkey_ss58":"{pubkey_ss58}","exit_id":"123456789abcdef01122334455667788","ip_addrs":["198.51.100.1:51820"],"country":"FR","city":"Paris","weight":100,"active":true,"last_seen":1700000000,"seconds_since_last_seen":42}}"#
        );
        let parsed: AdminExitRow = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed.pubkey_ss58.as_str(), pubkey_ss58);
        assert_eq!(parsed.exit_id.to_hex(), "123456789abcdef01122334455667788");
        assert_eq!(parsed.country.as_str(), "FR");
        assert!(
            parsed.version.is_none(),
            "row emitted by a pre-version server must decode with version=None"
        );
    }

    #[test]
    fn currency_round_trips_all_uppercase_tokens() {
        for (variant, expected) in [
            (Currency::EUR, "\"EUR\""),
            (Currency::USD, "\"USD\""),
            (Currency::BTC, "\"BTC\""),
            (Currency::XMR, "\"XMR\""),
            (Currency::SAT, "\"SAT\""),
            (Currency::RON, "\"RON\""),
            (Currency::CAD, "\"CAD\""),
            (Currency::GBP, "\"GBP\""),
            (Currency::CHF, "\"CHF\""),
            (Currency::DOT, "\"DOT\""),
            (Currency::SOL, "\"SOL\""),
            (Currency::ZEC, "\"ZEC\""),
            (Currency::USDC, "\"USDC\""),
            (Currency::USDT, "\"USDT\""),
            (Currency::USDG, "\"USDG\""),
            (Currency::USDS, "\"USDS\""),
            (Currency::EURC, "\"EURC\""),
            (Currency::ETH, "\"ETH\""),
            (Currency::BNB, "\"BNB\""),
            (Currency::XRP, "\"XRP\""),
        ] {
            let json = serde_json::to_string(&variant).expect("serialize");
            assert_eq!(json, expected, "variant {variant:?} wire form");
            let parsed: Currency = serde_json::from_str(expected).expect("deserialize");
            assert_eq!(parsed, variant);
        }
    }

    #[test]
    fn currency_rejects_lowercase_token() {
        assert!(
            serde_json::from_str::<Currency>("\"eur\"").is_err(),
            "lowercase must be rejected (rename_all = UPPERCASE contract)"
        );
    }

    #[test]
    fn currency_from_wire_round_trips_with_as_wire() {
        for v in [
            Currency::EUR,
            Currency::USD,
            Currency::BTC,
            Currency::XMR,
            Currency::SAT,
            Currency::RON,
            Currency::CAD,
            Currency::GBP,
            Currency::CHF,
            Currency::DOT,
            Currency::SOL,
            Currency::ZEC,
            Currency::USDC,
            Currency::USDT,
            Currency::USDG,
            Currency::USDS,
            Currency::EURC,
            Currency::ETH,
            Currency::BNB,
            Currency::XRP,
        ] {
            let parsed = Currency::from_wire(v.as_wire()).expect("round-trip");
            assert_eq!(parsed, v);
        }
        assert!(Currency::from_wire("eur").is_err());
        assert!(Currency::from_wire("").is_err());
    }

    #[test]
    fn notice_level_round_trips_lowercase_tokens() {
        for (variant, expected) in [
            (NoticeLevel::Info, "\"info\""),
            (NoticeLevel::Warning, "\"warning\""),
            (NoticeLevel::Error, "\"error\""),
        ] {
            let json = serde_json::to_string(&variant).expect("serialize");
            assert_eq!(json, expected, "variant {variant:?} wire form");
            let parsed: NoticeLevel = serde_json::from_str(expected).expect("deserialize");
            assert_eq!(parsed, variant);
        }
    }

    #[test]
    fn notice_level_rejects_uppercase_token() {
        assert!(
            serde_json::from_str::<NoticeLevel>("\"INFO\"").is_err(),
            "uppercase must be rejected (rename_all = lowercase contract)"
        );
    }

    #[test]
    fn exit_update_state_round_trips_all_known_tokens() {
        for (variant, expected) in [
            (ExitUpdateState::Idle, "\"idle\""),
            (ExitUpdateState::Staging, "\"staging\""),
            (ExitUpdateState::Staged, "\"staged\""),
            (ExitUpdateState::Swapping, "\"swapping\""),
            (ExitUpdateState::Applied, "\"applied\""),
            (ExitUpdateState::Failed, "\"failed\""),
            (ExitUpdateState::PersistPending, "\"persist_pending\""),
        ] {
            let json = serde_json::to_string(&variant).expect("serialize");
            assert_eq!(json, expected, "variant {variant:?} wire form");
            let parsed: ExitUpdateState = serde_json::from_str(expected).expect("deserialize");
            assert_eq!(parsed, variant);
        }
    }

    #[test]
    fn exit_update_state_unrecognized_token_deserializes_to_unknown() {
        let parsed: ExitUpdateState = serde_json::from_str("\"resharding\"").expect(
            "an unrecognized token must fall back to Unknown, never fail the whole heartbeat",
        );
        assert_eq!(parsed, ExitUpdateState::Unknown);
    }

    #[test]
    fn exit_update_state_unknown_serializes_as_unknown_token() {
        let json = serde_json::to_string(&ExitUpdateState::Unknown).expect("serialize");
        assert_eq!(json, "\"unknown\"");
    }

    #[test]
    fn crl_entry_rejects_reason_with_line_break() {
        let pubkey = crate::ss58::encode(&[0x11; 32]);
        let raw = format!(
            r#"{{"pubkey_ss58":"{pubkey}","revoked_at_unix_secs":1700000000,"reason":"line one\nline two"}}"#
        );
        assert!(
            serde_json::from_str::<CrlEntry>(&raw).is_err(),
            "a reason containing a line break must be rejected at deserialization"
        );
    }

    #[test]
    fn crl_entry_accepts_reason_with_colon() {
        let pubkey = crate::ss58::encode(&[0x11; 32]);
        let raw = format!(
            r#"{{"pubkey_ss58":"{pubkey}","revoked_at_unix_secs":1700000000,"reason":"chargeback: disputed"}}"#
        );
        let parsed: CrlEntry =
            serde_json::from_str(&raw).expect("colon in reason must be accepted");
        assert_eq!(parsed.reason, "chargeback: disputed");
    }

    #[test]
    fn admin_crl_revoke_request_rejects_reason_with_line_break() {
        let pubkey = crate::ss58::encode(&[0x22; 32]);
        let raw = format!(r#"{{"pubkey_ss58":"{pubkey}","reason":"abuse\nmore"}}"#);
        assert!(
            serde_json::from_str::<AdminCrlRevokeRequest>(&raw).is_err(),
            "a reason containing a line break must be rejected at deserialization"
        );
    }

    #[test]
    fn admin_crl_revoke_request_accepts_reason_with_colon() {
        let pubkey = crate::ss58::encode(&[0x22; 32]);
        let raw = format!(r#"{{"pubkey_ss58":"{pubkey}","reason":"abuse: repeated"}}"#);
        let parsed: AdminCrlRevokeRequest =
            serde_json::from_str(&raw).expect("colon in reason must be accepted");
        assert_eq!(parsed.reason, "abuse: repeated");
    }

    #[test]
    fn crl_canonical_message_is_sorted_by_pubkey_and_pinned() {
        let addr_a = crate::ss58::encode(&[0x00; 32]);
        let addr_b = crate::ss58::encode(&[0x07; 32]);
        assert_eq!(addr_a, "wb7kgy8FF4rx4tamkksPfoymeeeZVXLrnSjbBxCun3XhP9DnB");
        assert_eq!(addr_b, "wb7uuPeV524ZMHaQnrrsgXkRNirw6ntzcMaQ1vgcNsMEMRCDm");

        // Entries handed in reverse-sorted order to prove the function
        // sorts them by pubkey before building the preimage.
        let entries = vec![
            CrlEntry {
                pubkey_ss58: PubkeySs58::try_from(addr_b.clone()).unwrap(),
                revoked_at_unix_secs: 1_700_000_100,
                reason: "abuse".to_owned(),
            },
            CrlEntry {
                pubkey_ss58: PubkeySs58::try_from(addr_a.clone()).unwrap(),
                revoked_at_unix_secs: 1_700_000_000,
                reason: "chargeback".to_owned(),
            },
        ];
        let message = crl_canonical_message(3, 1_700_000_200, &entries);
        let expected = format!(
            "v1\n3\n1700000200\n{addr_a}:1700000000:chargeback\n{addr_b}:1700000100:abuse\n"
        );
        assert_eq!(String::from_utf8(message).unwrap(), expected);
    }

    #[test]
    fn enroll_exit_request_debug_redacts_token() {
        let req = EnrollExitRequest {
            token: "wkey-exit-abc123-supersecret".to_owned(),
        };
        let debug = format!("{req:?}");
        assert!(
            !debug.contains("supersecret"),
            "Debug must redact the enrollment token: {debug}"
        );
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn admin_create_voucher_response_debug_redacts_secret() {
        let resp = AdminCreateVoucherResponse {
            voucher_secret: "ABCD-EFGH-JKMN-PQRS".to_owned(),
            secret_hash_hex: "deadbeef".to_owned(),
            duration_secs: 3600,
            max_redemptions: Some(1),
            valid_until_unix_secs: None,
        };
        let debug = format!("{resp:?}");
        assert!(
            !debug.contains("ABCD-EFGH-JKMN-PQRS"),
            "Debug must redact the show-once voucher secret: {debug}"
        );
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn admin_create_enrollment_token_response_debug_redacts_token() {
        let resp = AdminCreateEnrollmentTokenResponse {
            token: "wkey-exit-abc123-supersecret".to_owned(),
            id: TokenId::from_hex_validated("abc123abc123".to_owned()),
            expires_at: 1_700_086_400,
            scope_country: CountryCode::try_from("FR").unwrap(),
            scope_city: "Paris".to_owned(),
            scope_weight: 100,
        };
        let debug = format!("{resp:?}");
        assert!(
            !debug.contains("supersecret"),
            "Debug must redact the show-once clear token: {debug}"
        );
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn port_entitlement_spend_request_debug_redacts_the_token() {
        // A spendable bearer credential must never reach a log, on any side.
        let req = PortEntitlementSpendRequest {
            token_b64: "c3VwZXItc2VjcmV0".to_owned(),
            exit_id: "exit-sg-sin1".to_owned(),
            instance_id: 0,
        };

        let rendered = format!("{req:?}");

        assert!(
            !rendered.contains("c3VwZXItc2VjcmV0"),
            "the token leaked into Debug: {rendered}"
        );
        assert!(rendered.contains("exit-sg-sin1"), "context must survive");
    }

    #[test]
    fn port_entitlement_spend_round_trips() {
        let req = PortEntitlementSpendRequest {
            token_b64: "dG9rZW4".to_owned(),
            exit_id: "exit-sg-sin1".to_owned(),
            instance_id: 0,
        };
        let parsed: PortEntitlementSpendRequest =
            serde_json::from_str(&serde_json::to_string(&req).expect("serialize"))
                .expect("deserialize");
        assert_eq!(parsed.token_b64, req.token_b64);
        assert_eq!(parsed.exit_id, req.exit_id);
    }

    #[test]
    fn a_granted_spend_needs_no_reason() {
        // The reason is only there to explain a refusal; a server that omits
        // it on success, or an older one that never sends it, must parse.
        let parsed: PortEntitlementSpendResponse =
            serde_json::from_str(r#"{"granted":true}"#).expect("deserialize");

        assert!(parsed.granted);
        assert_eq!(parsed.reason, None);
    }

    #[test]
    fn a_refused_spend_names_a_reason_the_exit_can_act_on() {
        let parsed: PortEntitlementSpendResponse =
            serde_json::from_str(r#"{"granted":false,"reason":"already_spent"}"#)
                .expect("deserialize");

        assert!(!parsed.granted);
        assert_eq!(
            parsed.reason,
            Some(PortEntitlementRejectReason::AlreadySpent)
        );
    }

    #[test]
    fn port_entitlement_release_round_trips() {
        // Releasing is what stops a user who moves a port from burning an
        // entitlement per change.
        let req = PortEntitlementReleaseRequest {
            serial_hex: "ab".repeat(32),
            exit_id: "exit-sg-sin1".to_owned(),
            instance_id: 0,
        };
        let parsed: PortEntitlementReleaseRequest =
            serde_json::from_str(&serde_json::to_string(&req).expect("serialize"))
                .expect("deserialize");
        assert_eq!(parsed.serial_hex, req.serial_hex);
    }

    #[test]
    fn requests_carrying_an_instance_id_debug_only_whether_one_is_set() {
        // The id carries the second its process started: a Debug line
        // must not print it, on any request that carries it.
        let id = exit_instance_id(1_796_515_200, 0x5eed_c0de);
        let register: RegisterExitRequest = serde_json::from_value(serde_json::json!({
            "endpoints": [],
            "country": "FR",
            "city": "Paris",
            "weight": 100,
            "instance_id": id,
        }))
        .expect("deserialize");
        let close = SessionCloseRequest {
            pubkey_ss58: None,
            device_id_hex: None,
            serial_hex: Some("ab".repeat(32)),
            exit_id: None,
            instance_id: id,
        };
        let release = PortEntitlementReleaseRequest {
            serial_hex: "cd".repeat(32),
            exit_id: "exit-sg-sin1".to_owned(),
            instance_id: id,
        };
        let sync = ExitPortForwardSyncRequest {
            instance_id: id,
            generation: 7,
            captured_at_unix_secs: 1_796_515_260,
            allocations: Vec::new(),
            metrics: None,
            abuse_acks: Vec::new(),
        };
        let rendered = [
            format!("{register:?}"),
            format!("{close:?}"),
            format!("{release:?}"),
            format!("{sync:?}"),
        ];
        for debug in &rendered {
            assert!(
                !debug.contains(&id.to_string()) && !debug.contains(&format!("{id:x}")),
                "the instance id leaked into Debug: {debug}"
            );
            assert!(
                debug.contains("has_instance_id: true"),
                "Debug must still say an id is set: {debug}"
            );
        }
        assert!(
            rendered[0].contains("Paris") && rendered[2].contains("exit-sg-sin1"),
            "context must survive"
        );
    }

    #[test]
    fn session_open_request_debug_redacts_token() {
        let req = SessionOpenRequest {
            pubkey_ss58: None,
            device_id_hex: None,
            exit_id: "exit-fr-1".to_owned(),
            max_devices: None,
            token_b64: Some("c3BlbmRhYmxlLXRva2VuLWJ5dGVz".to_owned()),
            instance_id: 0,
        };
        let debug = format!("{req:?}");
        assert!(
            !debug.contains("c3BlbmRhYmxlLXRva2VuLWJ5dGVz"),
            "Debug must redact the spendable session token: {debug}"
        );
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn hwqual_evaluate_marks_standard_class_for_mid_tier_nic() {
        let mut q = sample_hwqual();
        q.nic_speed_mbps = 2500;
        let q = q.evaluate();
        assert_eq!(q.verdict, ExitHwQualVerdict::Go);
        assert_eq!(
            q.capacity_class, "standard",
            "2.5G NIC is below the high-class 10G floor"
        );
    }

    #[test]
    fn hwqual_evaluate_marks_entry_class_for_1g_nic() {
        let mut q = sample_hwqual();
        q.nic_speed_mbps = 1_000;
        let q = q.evaluate();
        assert_eq!(q.verdict, ExitHwQualVerdict::Go);
        assert_eq!(
            q.capacity_class, "entry",
            "1G NIC clears the floor but is below the standard tier"
        );
    }

    #[test]
    fn hwqual_evaluate_fails_a_nic_below_the_floor() {
        let mut q = sample_hwqual();
        q.nic_speed_mbps = 999;
        let q = q.evaluate();
        assert_eq!(q.verdict, ExitHwQualVerdict::NoGo);
        assert!(
            q.reasons.contains("NIC below 1 Gbit/s"),
            "reason names the NIC floor: {}",
            q.reasons
        );
    }

    #[test]
    fn hwqual_evaluate_fails_a_box_with_too_few_cores() {
        let mut q = sample_hwqual();
        q.cpu_cores = 1;
        let q = q.evaluate();
        assert_eq!(q.verdict, ExitHwQualVerdict::NoGo);
        assert!(
            q.reasons.contains("fewer than 2 cores"),
            "reason names the core floor: {}",
            q.reasons
        );
    }

    #[test]
    fn hwqual_summary_go_one_liner_contains_class_and_go() {
        let q = sample_hwqual().evaluate();
        let summary = q.summary();
        assert!(summary.starts_with("GO:"), "summary: {summary}");
        assert!(summary.contains("high-class"), "summary: {summary}");
    }

    #[test]
    fn hwqual_summary_no_go_one_liner_contains_no_go_and_bracketed_reasons() {
        let mut q = sample_hwqual();
        q.aes_ni = false;
        let q = q.evaluate();
        let summary = q.summary();
        assert!(summary.starts_with("NO_GO:"), "summary: {summary}");
        assert!(
            summary.contains("[no AES-NI"),
            "summary must bracket the reasons: {summary}"
        );
    }

    #[test]
    fn pending_voucher_row_deserializes_legacy_json_without_payment_metadata() {
        // Rolling deploys: an older warren-api emits rows without the
        // payment-metadata fields; the newer admin client must keep parsing.
        let row: AdminPendingVoucherRow =
            serde_json::from_str(r#"{"pending_id":"pi_x","expires_at":123}"#)
                .expect("legacy wire form must keep deserializing");
        assert_eq!(row.pending_id, "pi_x");
        assert_eq!(row.expires_at, 123);
        assert_eq!(row.provider, None, "absent provider must default to None");
        assert_eq!(row.currency, None, "absent currency must default to None");
        assert_eq!(row.amount_units, None, "absent amount must default to None");
    }

    #[test]
    fn ledger_response_deserializes_legacy_json_without_totals() {
        // Rolling deploys: an older warren-api emits no `totals`; the newer
        // admin client must keep parsing and see an empty aggregate.
        let resp: AdminLedgerResponse = serde_json::from_str(
            r#"{"entries":[{"provider":"stripe","amount_minor":700,"currency":"EUR","created_at":0}],"total":1}"#,
        )
        .expect("legacy wire form must keep deserializing");
        assert_eq!(resp.total, 1);
        assert!(
            resp.totals.is_empty(),
            "absent totals must default to empty, not fail parsing"
        );
    }

    #[test]
    fn fiscal_invoice_admin_row_round_trips_with_customer_block() {
        let row = AdminFiscalInvoiceRow {
            series: "WB-2026".to_owned(),
            number: 3,
            doc_type: "invoice".to_owned(),
            origin_series: None,
            origin_number: None,
            issued_on: 1_784_246_400,
            designation: "Warren VPN subscription - 1 months".to_owned(),
            currency: "EUR".to_owned(),
            amount_minor: 700,
            vat_country: "FR".to_owned(),
            vat_rate_bps: 2000,
            vat_amount_minor: 117,
            regime: "oss".to_owned(),
            txn_ref: "pi_x".to_owned(),
            named: true,
            customer_block: Some("Jane\n1 Main St\nPT".to_owned()),
            evidence: Some("bin:FR".to_owned()),
        };
        let json = serde_json::to_string(&row).expect("serialize");
        let back: AdminFiscalInvoiceRow = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, row, "the admin register row must round-trip");
        assert!(
            json.contains(r#""named":true"#),
            "the named flag is on the wire: {json}"
        );
    }

    #[test]
    fn oss_register_response_pins_its_sections() {
        let resp = AdminOssRegisterResponse {
            quarter: "2026-Q3".to_owned(),
            oss: vec![AdminOssRegisterLine {
                country: "ES".to_owned(),
                invoice_count: 2,
                credit_note_count: 1,
                gross_minor: 700,
                vat_rate_bps: 2100,
                taxable_base_minor: 579,
                vat_minor: 121,
            }],
            oss_detail: vec![],
            uk: vec![],
            uk_detail: vec![],
        };
        let json = serde_json::to_string(&resp).expect("serialize");
        assert!(
            json.starts_with(r#"{"quarter":"2026-Q3","oss":[{"country":"ES""#),
            "wire shape is pinned: {json}"
        );
        let back: AdminOssRegisterResponse = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.oss, resp.oss);
    }

    #[test]
    fn efactura_response_round_trips_with_counts() {
        let resp = AdminEfacturaResponse {
            rows: vec![AdminEfacturaRow {
                invoice_series: "WB-2026".to_owned(),
                invoice_number: 4,
                due_by: 1_784_246_400,
                status: "pending".to_owned(),
                attempts: 2,
                last_error: Some("unavailable: timed out".to_owned()),
                provider_ref: None,
                created_at: 1_784_000_000,
                sent_at: None,
                overdue: true,
            }],
            pending: 1,
            overdue: 1,
            sent: 0,
        };
        let json = serde_json::to_string(&resp).expect("serialize");
        let back: AdminEfacturaResponse = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.rows, resp.rows);
        assert_eq!((back.pending, back.overdue, back.sent), (1, 1, 0));
    }

    #[test]
    fn payment_node_health_row_pins_its_wire_field_names() {
        let row: AdminPaymentNodeHealthRow = serde_json::from_str(
            r#"{"node":"btcpay","status":"healthy","detail":"synced","checked_at_unix":9}"#,
        )
        .expect("wire form must deserialize");
        assert_eq!(row.node, "btcpay");
        assert_eq!(row.status, "healthy");
        assert_eq!(row.detail, "synced");
        assert_eq!(row.checked_at_unix, Some(9));
        let json = serde_json::to_string(&AdminPaymentNodesHealthResponse { nodes: vec![row] })
            .expect("serialize response");
        assert!(
            json.starts_with(r#"{"nodes":[{"node":"btcpay""#),
            "response wire shape is pinned: {json}"
        );
    }

    #[test]
    fn wpid_lookup_response_round_trips_and_carries_no_address_field() {
        let resp = AdminWpidLookupResponse {
            bindings: vec![AdminWpidInvoiceBindingRow {
                rail: "monero".to_owned(),
                expires_at_unix: Some(99),
                locked_amount_native: Some(1_000),
                granted_duration_secs: Some(2_592_000),
            }],
            settled: true,
            voucher_pull_pending: false,
            voucher_redeemed: Some(true),
        };
        let json = serde_json::to_string(&resp).expect("serialize");
        // The payment address / subaddress / reference is deliberately NOT
        // part of this contract: support needs statuses, not watch keys.
        assert!(!json.contains("address"), "no address may leak: {json}");
        let parsed: AdminWpidLookupResponse = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.bindings.len(), 1);
        assert_eq!(parsed.bindings[0].rail, "monero");
        assert!(parsed.settled);
        assert!(!parsed.voucher_pull_pending);
        assert_eq!(parsed.voucher_redeemed, Some(true));
        let body: AdminWpidLookupBody =
            serde_json::from_str(r#"{"wpid":"wp_abc"}"#).expect("body wire form");
        assert_eq!(body.wpid, "wp_abc");
    }

    #[test]
    fn incident_exit_down_request_round_trips() {
        let req = IncidentExitDownRequest {
            exit_pubkey_hex: PubkeyHex::try_from(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )
            .expect("test fixture: 64-hex"),
            reason_code: IncidentReason::HandshakeFail,
            ts_unix: 1_700_000_000,
        };
        let json = serde_json::to_string(&req).expect("serialize");
        let parsed: IncidentExitDownRequest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.exit_pubkey_hex, req.exit_pubkey_hex);
        assert_eq!(parsed.reason_code, req.reason_code);
        assert_eq!(parsed.ts_unix, req.ts_unix);
    }

    fn full_announcement() -> Announcement {
        Announcement {
            id: "0000000000000001".to_owned(),
            headline: "Warren production is open".to_owned(),
            body: "Your beta account gets one free month on production.".to_owned(),
            level: NoticeLevel::Info,
            cta: Some(AnnouncementCta {
                label: "Open the download page".to_owned(),
                url: "https://warren.ro/download".to_owned(),
            }),
            voucher_campaign_id: Some("prod-launch".to_owned()),
            min_client_version: Some("1.1.0".to_owned()),
            max_client_version: Some("2.0.0".to_owned()),
            expires_at: Some(1_700_021_600),
        }
    }

    fn minimal_announcement() -> Announcement {
        Announcement {
            id: "0000000000000002".to_owned(),
            headline: "Scheduled maintenance".to_owned(),
            body: "The API is unavailable tonight.".to_owned(),
            level: NoticeLevel::Warning,
            cta: None,
            voucher_campaign_id: None,
            min_client_version: None,
            max_client_version: None,
            expires_at: None,
        }
    }

    #[test]
    fn announcement_full_wire_shape_is_frozen() {
        assert_eq!(
            serde_json::to_value(full_announcement()).expect("serialize"),
            serde_json::json!({
                "id": "0000000000000001",
                "headline": "Warren production is open",
                "body": "Your beta account gets one free month on production.",
                "level": "info",
                "cta": {
                    "label": "Open the download page",
                    "url": "https://warren.ro/download"
                },
                "voucher_campaign_id": "prod-launch",
                "min_client_version": "1.1.0",
                "max_client_version": "2.0.0",
                "expires_at": 1_700_021_600
            }),
            "the announcement wire shape is inside a signed preimage: any drift breaks every deployed client"
        );
    }

    #[test]
    fn announcement_minimal_wire_shape_keeps_explicit_nulls() {
        assert_eq!(
            serde_json::to_value(minimal_announcement()).expect("serialize"),
            serde_json::json!({
                "id": "0000000000000002",
                "headline": "Scheduled maintenance",
                "body": "The API is unavailable tonight.",
                "level": "warning",
                "cta": null,
                "voucher_campaign_id": null,
                "min_client_version": null,
                "max_client_version": null,
                "expires_at": null
            }),
            "absent optionals stay explicit nulls, exactly as Notice encodes them"
        );
    }

    #[test]
    fn the_offer_is_the_campaign_id_so_it_cannot_be_promised_without_one() {
        assert!(
            full_announcement().offers_voucher(),
            "a campaign id present is an offer the client can go and claim"
        );
        assert!(
            !minimal_announcement().offers_voucher(),
            "no campaign id is no offer: there is no third state to render"
        );
    }

    #[test]
    fn announcement_round_trips_through_the_wire() {
        for a in [full_announcement(), minimal_announcement()] {
            let json = serde_json::to_string(&a).expect("serialize");
            let back: Announcement = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, a, "the signed preimage is rebuilt from this struct");
        }
    }

    #[test]
    fn a_cta_url_must_be_https() {
        assert!(validate_cta_url("https://warren.ro/download").is_ok());
        for bad in [
            "http://warren.ro/download",
            "javascript:alert(1)",
            "file:///etc/passwd",
            // A data URL renders attacker-authored markup under the app's
            // own chrome, so it stays refused even if this guard is ever
            // relaxed into a scheme allowlist.
            "data:text/html;base64,PHNjcmlwdD4x",
            "HTTPS://warren.ro/download",
            "//warren.ro/download",
        ] {
            assert!(
                matches!(
                    validate_cta_url(bad),
                    Err(ValidationError::InvalidCtaUrl(_))
                ),
                "a clickable control on every home screen must be https: {bad}"
            );
        }
    }

    #[test]
    fn a_cta_url_carrying_credentials_is_refused() {
        for bad in [
            "https://user:pass@warren.ro/",
            "https://warren.ro@evil.example/",
            "https://warren.ro\\@evil.example/",
        ] {
            assert!(
                matches!(
                    validate_cta_url(bad),
                    Err(ValidationError::InvalidCtaUrl(_))
                ),
                "userinfo hides the real host from the reader: {bad}"
            );
        }
    }

    #[test]
    fn a_cta_url_with_control_characters_or_no_host_is_refused() {
        for bad in [
            "https://",
            "https://warren.ro/a\nb",
            "https://warren.ro/ b",
            "https://wärren.ro/",
        ] {
            assert!(
                matches!(
                    validate_cta_url(bad),
                    Err(ValidationError::InvalidCtaUrl(_))
                ),
                "a smuggled character must not reach an href: {bad}"
            );
        }
    }

    #[test]
    fn a_cta_url_above_the_cap_is_refused() {
        let long = format!(
            "https://warren.ro/{}",
            "a".repeat(MAX_ANNOUNCEMENT_CTA_URL_LEN)
        );
        assert!(
            matches!(
                validate_cta_url(&long),
                Err(ValidationError::InvalidCtaUrl(_))
            ),
            "the URL cap is refused at publication, not truncated on screen"
        );
    }

    #[test]
    fn an_invalid_cta_url_error_redacts_the_value() {
        let bad = "http://warren.ro/a-very-long-path-that-must-not-be-echoed";
        let msg = validate_cta_url(bad)
            .expect_err("must be refused")
            .to_string();
        assert!(!msg.contains(bad), "full value must not leak: {msg}");
        assert!(msg.contains("http://w…"), "short prefix kept: {msg}");
    }

    #[test]
    fn an_unsafe_cta_is_withheld_from_the_renderer() {
        let mut a = full_announcement();
        assert!(a.displayable_cta().is_some(), "a safe link is rendered");
        a.cta = Some(AnnouncementCta {
            label: "Claim your month".to_owned(),
            url: "http://warren.ro.evil.example/".to_owned(),
        });
        assert!(
            a.displayable_cta().is_none(),
            "a signed but unsafe link must not become a button, and must not hide the announcement"
        );
    }

    fn publish_request_with_campaign() -> AdminPublishAnnouncementRequest {
        AdminPublishAnnouncementRequest {
            headline: "Warren production is open".to_owned(),
            body: "Your beta account gets one free month on production.".to_owned(),
            level: NoticeLevel::Info,
            cta: Some(AnnouncementCta {
                label: "Open the download page".to_owned(),
                url: "https://warren.ro/download".to_owned(),
            }),
            campaign: Some(AdminAnnouncementCampaign {
                campaign_id: "prod-launch".to_owned(),
                pool: vec!["ABCDEFGHJKMNPQRS".to_owned(), "0123456789ABCDEF".to_owned()],
            }),
            min_client_version: None,
            max_client_version: None,
            expires_at: Some(1_700_021_600),
        }
    }

    #[test]
    fn a_publish_request_round_trips_through_the_wire() {
        let mut without = publish_request_with_campaign();
        without.campaign = None;
        for req in [publish_request_with_campaign(), without] {
            let json = serde_json::to_string(&req).expect("serialize");
            let back: AdminPublishAnnouncementRequest =
                serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, req, "the admin panel and warren-api share this shape");
        }
    }

    #[test]
    fn the_pool_travels_with_the_campaign_it_belongs_to() {
        let json = serde_json::to_value(publish_request_with_campaign()).expect("serialize");
        assert_eq!(
            json["campaign"]["campaign_id"], "prod-launch",
            "one optional object, so a pool without a campaign to look it up under, \
             and a campaign with no pool, are both unrepresentable"
        );
        assert_eq!(json["campaign"]["pool"].as_array().expect("pool").len(), 2);
    }

    #[test]
    fn a_campaign_never_renders_a_code_in_its_debug() {
        let campaign = AdminAnnouncementCampaign {
            campaign_id: "prod-launch".to_owned(),
            pool: vec!["ABCDEFGHJKMNPQRS".to_owned()],
        };
        let rendered = format!("{campaign:?}");
        assert!(
            !rendered.contains("ABCDEFGHJKMNPQRS"),
            "a pool entry is a production bearer token, and a panel error path \
             that formats the request would otherwise write it to a log: {rendered}"
        );
        assert!(
            rendered.contains("prod-launch") && rendered.contains('1'),
            "the campaign and the pool size are the whole diagnostic: {rendered}"
        );
    }

    #[test]
    fn a_publish_request_debug_carries_no_code_either() {
        let rendered = format!("{:?}", publish_request_with_campaign());
        assert!(
            !rendered.contains("ABCDEFGHJKMNPQRS"),
            "the request wraps the campaign, so it must not undo its redaction: {rendered}"
        );
    }

    #[test]
    fn a_granted_code_never_renders_in_debug() {
        let response = CampaignVoucherResponse {
            code: "ABCDEFGHJKMNPQRS".to_owned(),
        };
        assert_eq!(
            serde_json::to_value(&response).expect("serialize")["code"],
            "ABCDEFGHJKMNPQRS",
            "the account that owns the code is the one place it belongs"
        );
        assert!(
            !format!("{response:?}").contains("ABCDEFGHJKMNPQRS"),
            "everywhere else, including a Debug in an error path, it stays out"
        );
    }

    #[test]
    fn a_refusal_carries_counts_and_a_machine_reason() {
        let json = serde_json::to_value(AdminAnnouncementRefusalResponse {
            refusal: AnnouncementRefusal::PoolTooSmall { pool: 3, cohort: 3 },
            error: "voucher pool of 3 must be strictly larger than the cohort of 3".to_owned(),
        })
        .expect("serialize");

        assert_eq!(
            json["reason"], "pool_too_small",
            "the panel renders the outcome from this token, not from the sentence"
        );
        assert_eq!(json["pool"], 3);
        assert_eq!(json["cohort"], 3);
    }

    #[test]
    fn every_refusal_reason_is_a_distinct_token() {
        let tokens: Vec<String> = [
            AnnouncementRefusal::PoolTooSmall { pool: 1, cohort: 1 },
            AnnouncementRefusal::DuplicateCode,
            AnnouncementRefusal::MalformedCode,
            AnnouncementRefusal::CampaignNeedsDeadline,
            AnnouncementRefusal::CampaignExists,
        ]
        .into_iter()
        .map(|r| {
            serde_json::to_value(r).expect("serialize")["reason"]
                .as_str()
                .expect("tagged")
                .to_owned()
        })
        .collect();
        let unique: std::collections::BTreeSet<&String> = tokens.iter().collect();
        assert_eq!(
            unique.len(),
            tokens.len(),
            "an operator who cannot tell two refusals apart retries the wrong fix: {tokens:?}"
        );
    }

    #[test]
    fn the_admin_listing_and_the_counters_round_trip() {
        let listing = AdminAnnouncementsResponse {
            announcements: vec![AdminAnnouncement {
                id: "0000000000000001".to_owned(),
                headline: "Warren production is open".to_owned(),
                body: "one free month".to_owned(),
                level: NoticeLevel::Info,
                cta: None,
                voucher_campaign_id: Some("prod-launch".to_owned()),
                min_client_version: None,
                max_client_version: None,
                expires_at: Some(1_700_021_600),
                created_at: 1_700_000_000,
            }],
            generation: 4,
        };
        let back: AdminAnnouncementsResponse =
            serde_json::from_str(&serde_json::to_string(&listing).expect("serialize"))
                .expect("deserialize");
        assert_eq!(back, listing);

        let counters = CampaignCountersResponse {
            pool_size: 12,
            assigned: 11,
            cohort_size: 11,
        };
        let json = serde_json::to_value(counters).expect("serialize");
        assert_eq!(json.as_object().expect("object").len(), 3);
        assert_eq!(json["pool_size"], 12);
        assert_eq!(json["assigned"], 11);
        assert_eq!(json["cohort_size"], 11);
    }
}

#[cfg(test)]
mod pf_accountability_tests {
    use super::*;
    use crate::pf_attribution::{AttributionTag, TAG_LEN, TAG_VERSION};

    fn tag(fill: u8) -> AttributionTag {
        let mut raw = [fill; TAG_LEN];
        raw[0] = TAG_VERSION;
        AttributionTag::from_bytes(&raw).expect("well-formed tag")
    }

    #[test]
    fn session_token_epoch_response_stays_byte_identical_without_tags() {
        let epoch = TokenEpochResponse {
            epoch: 7,
            issued: true,
            blind_signatures: vec!["c2ln".to_owned()],
            token_key_id: Some("ab".repeat(32)),
            reject_reason: None,
            attribution_tags: Vec::new(),
            quota: None,
        };
        let json = serde_json::to_string(&epoch).expect("serialize");
        assert!(
            !json.contains("attribution_tags"),
            "a session-token batch carries no tag, and its bytes must not change: {json}"
        );
        let legacy = r#"{"epoch":7,"issued":true,"blind_signatures":["c2ln"]}"#;
        let parsed: TokenEpochResponse = serde_json::from_str(legacy).expect("pre-tag response");
        assert!(parsed.attribution_tags.is_empty());
    }

    #[test]
    fn port_entitlement_epoch_response_carries_one_tag_per_blind_signature_in_order() {
        let epoch = TokenEpochResponse {
            epoch: 7,
            issued: true,
            blind_signatures: vec!["YQ".to_owned(), "Yg".to_owned()],
            token_key_id: Some("ab".repeat(32)),
            reject_reason: None,
            attribution_tags: vec![tag(0x01), tag(0x02)],
            quota: None,
        };
        let value = serde_json::to_value(&epoch).expect("serialize");
        let tags = value["attribution_tags"].as_array().expect("array");
        assert_eq!(tags.len(), 2);
        assert!(
            tags.iter()
                .all(|t| t.as_str().is_some_and(|s| !s.contains('='))),
            "base64url without padding, like the blind signatures: {tags:?}"
        );
        let back: TokenEpochResponse = serde_json::from_value(value).expect("deserialize");
        assert_eq!(
            back.attribution_tags,
            vec![tag(0x01), tag(0x02)],
            "the SDK pairs tag i with signature i, so order is load-bearing"
        );
    }

    #[test]
    fn issuer_directory_attribution_key_is_absent_for_session_tokens_and_hex_when_published() {
        let dir = TokenIssuerDirectory {
            issuer_name: "warren".to_owned(),
            token_type: 2,
            epoch_secs: 3600,
            context_label: "l".to_owned(),
            quota_per_epoch: 5,
            prefetch_epochs: 1,
            keys: Vec::new(),
            rate_class_keys: Vec::new(),
            attribution_verifying_key_hex: None,
            route_admission: None,
        };
        let json = serde_json::to_string(&dir).expect("serialize");
        assert!(!json.contains("attribution"), "{json}");
        let parsed: TokenIssuerDirectory = serde_json::from_str(&json).expect("pre-key directory");
        assert!(parsed.attribution_verifying_key_hex.is_none());

        let key = PubkeyHex::try_from("cd".repeat(32).as_str()).expect("hex");
        let published = TokenIssuerDirectory {
            attribution_verifying_key_hex: Some(key.clone()),
            ..dir
        };
        let value = serde_json::to_value(&published).expect("serialize");
        assert_eq!(value["attribution_verifying_key_hex"], "cd".repeat(32));
        let back: TokenIssuerDirectory = serde_json::from_value(value).expect("deserialize");
        assert_eq!(back.attribution_verifying_key_hex, Some(key));
    }

    #[test]
    fn abuse_category_wire_names_are_stable_snake_case() {
        for (category, wire) in [
            (AbuseCategory::Copyright, "copyright"),
            (AbuseCategory::MalwareC2, "malware_c2"),
            (AbuseCategory::Spam, "spam"),
            (AbuseCategory::Scanning, "scanning"),
            (AbuseCategory::Phishing, "phishing"),
            (AbuseCategory::Csam, "csam"),
            (AbuseCategory::Other, "other"),
        ] {
            assert_eq!(
                serde_json::to_value(category).expect("serialize"),
                wire,
                "{category:?}"
            );
            assert_eq!(
                serde_json::from_value::<AbuseCategory>(wire.into()).expect("deserialize"),
                category
            );
        }
        assert_eq!(
            serde_json::from_value::<AbuseCategory>("botnet".into()).expect("deserialize"),
            AbuseCategory::Other,
            "a category a deployed app does not know must not fail its whole standing view"
        );
    }

    #[test]
    fn account_standing_response_wire_shape() {
        let standing = AccountStandingResponse {
            strikes: vec![AccountStrike {
                day_unix_secs: 1_758_758_400,
                category: AbuseCategory::Copyright,
                exit_country: Some(CountryCode::try_from("NL").expect("country")),
                port: 51_234,
                case_reference: "case-0001".to_owned(),
            }],
            threshold: 3,
            window_days: 90,
            ban: Some(AccountBan {
                banned_at_unix_secs: 1_758_800_000,
                lapses_at_unix_secs: Some(1_790_336_000),
                reason_code: BanReasonCode::PortForwardingAbuse,
            }),
        };
        assert_eq!(
            serde_json::to_string(&standing).expect("serialize"),
            r#"{"strikes":[{"day_unix_secs":1758758400,"category":"copyright","exit_country":"NL","port":51234,"case_reference":"case-0001"}],"threshold":3,"window_days":90,"ban":{"banned_at_unix_secs":1758800000,"lapses_at_unix_secs":1790336000,"reason_code":"port_forwarding_abuse"}}"#
        );
        let clean = r#"{"strikes":[],"threshold":3,"window_days":90}"#;
        let parsed: AccountStandingResponse = serde_json::from_str(clean).expect("good standing");
        assert!(parsed.ban.is_none() && parsed.strikes.is_empty());
        assert_eq!(serde_json::to_string(&parsed).expect("serialize"), clean);
    }

    #[test]
    fn banned_issuance_refusal_wire_shape() {
        let refusal = IssuanceRefusal::Banned {
            reason_code: BanReasonCode::PortForwardingAbuse,
            lapses_at_unix_secs: Some(1_790_336_000),
        };
        assert_eq!(
            serde_json::to_string(&refusal).expect("serialize"),
            r#"{"error":"banned","reason_code":"port_forwarding_abuse","lapses_at_unix_secs":1790336000}"#
        );
        let permanent = r#"{"error":"banned","reason_code":"chargeback"}"#;
        assert_eq!(
            serde_json::from_str::<IssuanceRefusal>(permanent).expect("deserialize"),
            IssuanceRefusal::Banned {
                reason_code: BanReasonCode::Other,
                lapses_at_unix_secs: None,
            },
            "a reason code this build does not know still reads as a ban"
        );
    }

    #[test]
    fn ban_reason_code_maps_the_crl_reason_token() {
        assert_eq!(
            BanReasonCode::from_crl_reason(CRL_REASON_PORT_FORWARDING_ABUSE),
            BanReasonCode::PortForwardingAbuse
        );
        assert_eq!(CRL_REASON_PORT_FORWARDING_ABUSE, "port-forwarding-abuse");
        assert_eq!(
            BanReasonCode::from_crl_reason("chargeback"),
            BanReasonCode::Other
        );
    }

    #[test]
    fn sync_response_carries_abuse_revokes_and_stays_identical_without_them() {
        let steady = ExitPortForwardSyncResponse::default();
        let json = serde_json::to_string(&steady).expect("serialize");
        assert_eq!(json, r#"{"pending_revoke_ports":[]}"#);
        let legacy: ExitPortForwardSyncResponse =
            serde_json::from_str(r#"{"pending_revoke_ports":[50000]}"#).expect("pre-abuse server");
        assert!(legacy.pending_abuse_revokes.is_empty());

        let with_case = ExitPortForwardSyncResponse {
            pending_revoke_ports: Vec::new(),
            pending_abuse_revokes: vec![PortForwardAbuseRevoke {
                case_id: "case-0001".to_owned(),
                port: 51_234,
            }],
        };
        assert_eq!(
            serde_json::to_string(&with_case).expect("serialize"),
            r#"{"pending_revoke_ports":[],"pending_abuse_revokes":[{"case_id":"case-0001","port":51234}]}"#
        );
    }

    #[test]
    fn sync_request_carries_abuse_acks_with_an_optional_tag() {
        let revoked = PortForwardAbuseAck {
            case_id: "case-0001".to_owned(),
            outcome: AbuseRevokeOutcome::Revoked,
            holder_since_unix_secs: Some(1_758_700_000),
            tag: Some(tag(0x03)),
        };
        let idle = PortForwardAbuseAck {
            case_id: "case-0002".to_owned(),
            outcome: AbuseRevokeOutcome::NotAllocated,
            holder_since_unix_secs: None,
            tag: None,
        };
        let value = serde_json::to_value([&revoked, &idle]).expect("serialize");
        assert_eq!(value[0]["outcome"], "revoked");
        assert_eq!(
            value[0]["holder_since_unix_secs"], 1_758_700_000,
            "the API compares it with the incident time before striking anyone"
        );
        assert_eq!(value[1]["outcome"], "not_allocated");
        assert!(
            value[1].get("tag").is_none() && value[1].get("holder_since_unix_secs").is_none(),
            "no port held, no holder and no tag: {value}"
        );
        let back: Vec<PortForwardAbuseAck> = serde_json::from_value(value).expect("deserialize");
        assert_eq!(back, vec![revoked, idle]);

        let newer = r#"{"case_id":"case-0003","outcome":"quarantined_elsewhere"}"#;
        assert_eq!(
            serde_json::from_str::<PortForwardAbuseAck>(newer)
                .expect("an outcome from a newer exit must not drop the whole push")
                .outcome,
            AbuseRevokeOutcome::Unknown
        );

        let legacy = r#"{"generation":1,"captured_at_unix_secs":1700000000,"allocations":[]}"#;
        let parsed: ExitPortForwardSyncRequest =
            serde_json::from_str(legacy).expect("pre-ack exit");
        assert!(parsed.abuse_acks.is_empty());
        assert!(
            !serde_json::to_string(&parsed)
                .expect("serialize")
                .contains("abuse_acks"),
            "an exit with nothing to acknowledge pushes the pre-ack bytes"
        );
    }

    #[test]
    fn mirror_rows_carry_no_account_and_still_parse_a_legacy_exit_push() {
        let account = crate::ss58::encode(&[0xd2; 32]);
        let legacy_alloc = r#"{"internal_ip":"10.66.0.42","external_port":49200,"internal_port":49200,"proto":"tcp","expires_at_unix_secs":1700003600,"client_pubkey_ss58":"ACCOUNT"}"#
            .replace("ACCOUNT", &account);
        let alloc: ExitPortForwardAllocation =
            serde_json::from_str(&legacy_alloc).expect("an exit still on the old build");
        let json = serde_json::to_string(&alloc).expect("serialize");
        assert!(!json.contains("pubkey"), "{json}");

        let legacy_row = r#"{"exit_pubkey_ss58":"EXIT","port":49200,"expires_at":1700003600,"client_pubkey_ss58":"ACCOUNT"}"#
            .replace("EXIT", &crate::ss58::encode(&[0xee; 32]))
            .replace("ACCOUNT", &account);
        let row: AdminPortForwardRow = serde_json::from_str(&legacy_row).expect("legacy row");
        let json = serde_json::to_string(&row).expect("serialize");
        assert!(
            !json.contains("client_pubkey"),
            "the mirror never binds a port to an account: {json}"
        );
    }
}

/// The subscriber feeds with a key-set account (`wq…`), replayed through
/// the shapes an exit built before key-set addresses deserializes: the
/// members of that release, copied here as they were, with `PubkeySs58`
/// for every key member and no `deny_unknown_fields`.
#[cfg(test)]
mod keyset_accounts_in_the_feeds {
    use serde::Deserialize;

    use super::{
        AccountSs58, ActiveSubscribersResponse, KeySetAccountAdd, KeySetAddressSs58, PubkeySs58,
        SubscriberDeltaAdd, SubscriberRateOverride, SubscribersDeltaResponse,
    };
    use crate::ss58::AccountAddress;

    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct OldActiveSubscribersResponse {
        generation: u64,
        now_unix_secs: u64,
        active_pubkeys: Vec<PubkeySs58>,
        #[serde(default)]
        default_rate_bps: Option<u64>,
        #[serde(default)]
        rate_overrides: Option<Vec<SubscriberRateOverride>>,
    }

    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct OldSubscribersDeltaResponse {
        from_generation: u64,
        to_generation: u64,
        now_unix_secs: u64,
        added: Vec<SubscriberDeltaAdd>,
        removed: Vec<PubkeySs58>,
        #[serde(default)]
        default_rate_bps: Option<u64>,
    }

    fn wb() -> PubkeySs58 {
        PubkeySs58::try_from(crate::ss58::encode(&[0xa1; 32])).expect("wb")
    }

    fn wq() -> KeySetAddressSs58 {
        KeySetAddressSs58::try_from(AccountAddress::KeySet([0x5c; 32]).encode()).expect("wq")
    }

    #[test]
    fn an_exit_built_before_keyset_addresses_still_reads_the_snapshot() {
        let feed = ActiveSubscribersResponse {
            generation: 3,
            now_unix_secs: 1_000,
            active_pubkeys: vec![wb()],
            default_rate_bps: None,
            rate_overrides: None,
            active_keyset_accounts: vec![wq()],
        };
        let json = serde_json::to_string(&feed).expect("serialize");
        let old: OldActiveSubscribersResponse =
            serde_json::from_str(&json).expect("the old exit reads the new snapshot");
        assert_eq!(old.active_pubkeys, vec![wb()]);
        let new: ActiveSubscribersResponse = serde_json::from_str(&json).expect("round trip");
        assert_eq!(new, feed);
    }

    #[test]
    fn an_exit_built_before_keyset_addresses_still_reads_the_delta() {
        let feed = SubscribersDeltaResponse {
            from_generation: 1,
            to_generation: 3,
            now_unix_secs: 1_000,
            added: vec![SubscriberDeltaAdd {
                pubkey_ss58: wb(),
                expires_at: 5_000,
                rate_bps: None,
            }],
            removed: Vec::new(),
            default_rate_bps: None,
            added_keyset_accounts: vec![KeySetAccountAdd {
                address: wq(),
                expires_at: 5_000,
            }],
            removed_keyset_accounts: vec![wq()],
        };
        let json = serde_json::to_string(&feed).expect("serialize");
        let old: OldSubscribersDeltaResponse =
            serde_json::from_str(&json).expect("the old exit reads the new delta");
        assert_eq!(old.added.len(), 1);
        assert!(old.removed.is_empty());
        let new: SubscribersDeltaResponse = serde_json::from_str(&json).expect("round trip");
        assert_eq!(new, feed);
    }

    #[test]
    fn a_wq_address_is_no_key_and_a_wb_key_is_no_keyset_account() {
        let wq = AccountAddress::KeySet([0x5c; 32]).encode();
        let wb = crate::ss58::encode(&[0xa1; 32]);
        assert!(PubkeySs58::try_from(wq.as_str()).is_err());
        assert!(KeySetAddressSs58::try_from(wb.as_str()).is_err());
        assert!(AccountSs58::try_from(wq.as_str()).is_ok());
        assert!(AccountSs58::try_from(wb.as_str()).is_ok());
        assert!(AccountSs58::try_from("wbnot-an-address").is_err());
    }

    #[test]
    fn empty_keyset_members_keep_the_old_bytes() {
        let feed = ActiveSubscribersResponse {
            generation: 3,
            now_unix_secs: 1_000,
            active_pubkeys: vec![wb()],
            default_rate_bps: None,
            rate_overrides: None,
            active_keyset_accounts: Vec::new(),
        };
        let json = serde_json::to_string(&feed).expect("serialize");
        assert!(!json.contains("keyset"), "{json}");
    }
}
