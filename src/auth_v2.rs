//! Authentication `/v2`: one login signed by the holder's composite key,
//! answered with a short-lived session bound to a device and an audience,
//! then one symmetric tag per request.
//!
//! The `/v1` rule signs every request with the address key, and its
//! canonical message carries no audience (`crate::auth`). Here:
//!
//! - **Login.** The holder signs, with the login key of its key set
//!   ([`crate::account_keys`]), the text
//!
//!   ```text
//!   warren/auth/login/v2\n<kind>\n<subject>\n<device>\n<audience>\n<timestamp>\n<nonce_hex>\n<client>
//!   ```
//!
//!   as a signature set (plan rule R3), sent as [`LoginRequest`] to
//!   `POST /v2/auth/login` of the service named by `audience`. `<device>` is
//!   the base64url device id, or `-` for a holder that has none. The service
//!   answers a [`SessionGrant`].
//! - **Request.** Each request carries [`HEADER_SESSION`], the
//!   `X-Warren-Timestamp` and `X-Warren-Nonce` of `/v1`, and [`HEADER_TAG`],
//!   the session key's tag over
//!
//!   ```text
//!   warren/auth/request/v2\n<audience>\n<method>\n<path>\n<timestamp>\n<nonce_hex>\n<sha256(body) hex>
//!   ```
//!
//! A composite signature (3373 bytes) is therefore paid once per session,
//! and a session, or a tag, granted for one audience is refused by every
//! other. Frozen by `vectors/auth_v2.json`.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use warrenguard_suite::session::{SESSION_ID_LEN, SESSION_KEY_LEN, SessionKey};
use warrenguard_suite::signature::{JsonSetEntry, SignatureSet, SigningKey};

use crate::account_keys::{Hedge, KeyHolder, KeySet};
use crate::dto::DeviceId;

pub use crate::auth::{HEADER_NONCE, HEADER_TIMESTAMP, SIGNATURE_WINDOW_SECS};

/// The session id, 32 hex characters.
pub const HEADER_SESSION: &str = "X-Warren-Session";
/// The request tag, 64 hex characters.
pub const HEADER_TAG: &str = "X-Warren-Tag";
/// Optional on a `/v1` request: `<client name>/<semver>`, read only to count
/// `/v1` requests per client version ([`client_label`]). Never logged.
pub const HEADER_CLIENT: &str = "X-Warren-Client";

/// The audience of the account API (warren-api).
pub const AUDIENCE_API: &str = "warren-api";
/// The audience of the forum identity broker (warren-connect).
pub const AUDIENCE_FORUM: &str = "warren-connect";

/// How long a session lives. A client logs in again when its session is
/// within [`SESSION_RENEW_MARGIN_SECS`] of this, or answered
/// [`crate::dto::AuthRefusal::SessionExpired`].
pub const SESSION_TTL_SECS: u64 = 3600;

/// How long before its expiry a client replaces a session, so a request
/// built just before the end is not refused in flight.
pub const SESSION_RENEW_MARGIN_SECS: u64 = 120;

/// Placeholder of the device field for a holder that has no device.
pub const NO_DEVICE: &str = "-";

const LOGIN_DOMAIN: &str = "warren/auth/login/v2";
const REQUEST_DOMAIN: &str = "warren/auth/request/v2";

/// Longest field of a login, so a server parses no unbounded text before
/// it has verified anything.
pub const MAX_LOGIN_FIELD_LEN: usize = 128;

/// Why a login or a request is refused. The `Display` form is the stable
/// code of the vectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AuthV2Error {
    /// A field is empty, too long, holds a newline or a character outside
    /// printable ASCII, or a hex field is not of its length.
    #[error("malformed")]
    Malformed,
    /// The holder kind is not one this build knows.
    #[error("unknown_kind")]
    UnknownKind,
    /// The login names another audience than the service verifying it.
    #[error("wrong_audience")]
    WrongAudience,
    /// The login names another holder than the key set it is checked
    /// against.
    #[error("wrong_subject")]
    WrongSubject,
    /// The login's signature set leaves the holder's login row uncovered.
    #[error("bad_signature")]
    BadSignature,
    /// The request tag does not verify.
    #[error("bad_tag")]
    BadTag,
}

/// `POST /v2/auth/login` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginRequest {
    /// [`KeyHolder::text_id`].
    pub kind: String,
    /// The holder's address: `wb…` or `wq…` for an account, the node's or
    /// the administrator's `wb…` address.
    pub subject: String,
    /// The device the session is bound to, absent for a holder that has
    /// none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<DeviceId>,
    /// The service the session is for.
    pub audience: String,
    /// Unix seconds the login was signed at, within
    /// [`SIGNATURE_WINDOW_SECS`] of the server's clock.
    pub timestamp: u64,
    /// 16 random bytes, 32 lowercase hex characters, single use.
    pub nonce_hex: String,
    /// The client and its version, `<name>/<semver>`: the server counts
    /// logins by it, aggregated, and never stores it with the holder.
    pub client: String,
    /// The login key's signature set over [`login_message`].
    pub signatures: Vec<JsonSetEntry>,
}

/// `POST /v2/auth/login` answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionGrant {
    /// The session id, 32 lowercase hex characters.
    pub session_id_hex: String,
    /// The session key, 64 lowercase hex characters. Sent once, here.
    pub session_key_hex: String,
    /// The audience the session is valid at.
    pub audience: String,
    /// Unix seconds after which the session is refused.
    pub expires_at_unix_secs: u64,
}

fn field_ok(field: &str) -> bool {
    !field.is_empty()
        && field.len() <= MAX_LOGIN_FIELD_LEN
        && field.bytes().all(|b| b.is_ascii_graphic())
}

fn hex_ok(field: &str, bytes: usize) -> bool {
    field.len() == bytes * 2
        && field
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn device_field(device: Option<&DeviceId>) -> String {
    device.map_or_else(|| NO_DEVICE.to_owned(), |id| String::from(*id))
}

/// The text a login's signature set covers.
///
/// # Errors
///
/// [`AuthV2Error::Malformed`] for a field that is empty, longer than
/// [`MAX_LOGIN_FIELD_LEN`], or not printable ASCII without space or
/// newline, or a nonce that is not 32 lowercase hex characters.
pub fn login_message(
    kind: KeyHolder,
    subject: &str,
    device: Option<&DeviceId>,
    audience: &str,
    timestamp: u64,
    nonce_hex: &str,
    client: &str,
) -> Result<String, AuthV2Error> {
    let well_formed =
        field_ok(subject) && field_ok(audience) && field_ok(client) && hex_ok(nonce_hex, NONCE_LEN);
    if !well_formed {
        return Err(AuthV2Error::Malformed);
    }
    Ok(format!(
        "{LOGIN_DOMAIN}\n{}\n{subject}\n{}\n{audience}\n{timestamp}\n{nonce_hex}\n{client}",
        kind.text_id(),
        device_field(device),
    ))
}

/// Length of a request or login nonce.
pub const NONCE_LEN: usize = 16;

/// The inputs of one login.
#[derive(Debug, Clone, Copy)]
pub struct LoginFields<'a> {
    /// The holder kind.
    pub kind: KeyHolder,
    /// Its address.
    pub subject: &'a str,
    /// The device, if the holder has one.
    pub device: Option<&'a DeviceId>,
    /// The service.
    pub audience: &'a str,
    /// Unix seconds.
    pub timestamp: u64,
    /// The nonce.
    pub nonce: [u8; NONCE_LEN],
    /// `<name>/<semver>`.
    pub client: &'a str,
}

/// Sign a login with the holder's login key.
///
/// # Errors
///
/// As [`login_message`], and [`AuthV2Error::BadSignature`] when the key
/// cannot sign.
pub fn sign_login(
    login_key: &SigningKey,
    fields: &LoginFields<'_>,
    hedge: &Hedge,
) -> Result<LoginRequest, AuthV2Error> {
    let nonce_hex = hex::encode(fields.nonce);
    let message = login_message(
        fields.kind,
        fields.subject,
        fields.device,
        fields.audience,
        fields.timestamp,
        &nonce_hex,
        fields.client,
    )?;
    let mut set = SignatureSet::default();
    set.sign(login_key, message.as_bytes(), hedge)
        .map_err(|_| AuthV2Error::BadSignature)?;
    Ok(LoginRequest {
        kind: fields.kind.text_id().to_owned(),
        subject: fields.subject.to_owned(),
        device_id: fields.device.copied(),
        audience: fields.audience.to_owned(),
        timestamp: fields.timestamp,
        nonce_hex,
        client: fields.client.to_owned(),
        signatures: set.to_json_entries(),
    })
}

impl LoginRequest {
    /// The holder kind the request names.
    ///
    /// # Errors
    ///
    /// [`AuthV2Error::UnknownKind`].
    pub fn holder(&self) -> Result<KeyHolder, AuthV2Error> {
        KeyHolder::from_text_id(&self.kind).ok_or(AuthV2Error::UnknownKind)
    }

    /// Check the request against the service's `audience` and the holder's
    /// current key set: its fields, its audience, its subject and its
    /// signature. The clock window and the nonce are the server's to check.
    ///
    /// # Errors
    ///
    /// The [`AuthV2Error`] of the first check that fails.
    pub fn verify(&self, audience: &str, keys: &KeySet) -> Result<(), AuthV2Error> {
        let holder = self.holder()?;
        let message = login_message(
            holder,
            &self.subject,
            self.device_id.as_ref(),
            &self.audience,
            self.timestamp,
            &self.nonce_hex,
            &self.client,
        )?;
        if self.audience != audience {
            return Err(AuthV2Error::WrongAudience);
        }
        if holder != keys.holder() || self.subject != keys.address().encode() {
            return Err(AuthV2Error::WrongSubject);
        }
        let set = SignatureSet::from_json_entries(&self.signatures)
            .map_err(|_| AuthV2Error::Malformed)?;
        keys.verify_object(message.as_bytes(), &set)
            .map_err(|_| AuthV2Error::BadSignature)
    }
}

/// The text a request tag covers.
#[must_use]
pub fn request_message(
    audience: &str,
    method: &str,
    path: &str,
    timestamp: u64,
    nonce_hex: &str,
    body: &[u8],
) -> String {
    let body_hash_hex = hex::encode(Sha256::digest(body));
    format!(
        "{REQUEST_DOMAIN}\n{audience}\n{method}\n{path}\n{timestamp}\n{nonce_hex}\n{body_hash_hex}"
    )
}

/// A session as a client holds it.
#[derive(Clone)]
pub struct SessionCredential {
    id: [u8; SESSION_ID_LEN],
    key: SessionKey,
    audience: String,
    expires_at_unix_secs: u64,
}

impl core::fmt::Debug for SessionCredential {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionCredential")
            .field("audience", &self.audience)
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .finish_non_exhaustive()
    }
}

/// The headers of one request under a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionHeaders {
    /// [`HEADER_SESSION`].
    pub session_id_hex: String,
    /// [`HEADER_TAG`].
    pub tag_hex: String,
    /// `X-Warren-Timestamp`.
    pub timestamp: u64,
    /// `X-Warren-Nonce`.
    pub nonce_hex: String,
}

impl SessionHeaders {
    /// The four headers as `(name, value)` pairs, in a stable order.
    #[must_use]
    pub fn headers(&self) -> [(&'static str, String); 4] {
        [
            (HEADER_SESSION, self.session_id_hex.clone()),
            (HEADER_TAG, self.tag_hex.clone()),
            (HEADER_TIMESTAMP, self.timestamp.to_string()),
            (HEADER_NONCE, self.nonce_hex.clone()),
        ]
    }
}

impl SessionCredential {
    /// The credential a grant carries, for `audience`.
    ///
    /// # Errors
    ///
    /// [`AuthV2Error::Malformed`] for an id or key that is not lowercase hex
    /// of its length, [`AuthV2Error::WrongAudience`] for a grant of another
    /// audience.
    pub fn from_grant(grant: &SessionGrant, audience: &str) -> Result<Self, AuthV2Error> {
        if grant.audience != audience {
            return Err(AuthV2Error::WrongAudience);
        }
        if !hex_ok(&grant.session_id_hex, SESSION_ID_LEN)
            || !hex_ok(&grant.session_key_hex, SESSION_KEY_LEN)
        {
            return Err(AuthV2Error::Malformed);
        }
        let mut id = [0u8; SESSION_ID_LEN];
        hex::decode_to_slice(&grant.session_id_hex, &mut id).map_err(|_| AuthV2Error::Malformed)?;
        let mut key = zeroize::Zeroizing::new([0u8; SESSION_KEY_LEN]);
        hex::decode_to_slice(&grant.session_key_hex, key.as_mut_slice())
            .map_err(|_| AuthV2Error::Malformed)?;
        Ok(Self {
            id,
            key: SessionKey::from_bytes(*key),
            audience: grant.audience.clone(),
            expires_at_unix_secs: grant.expires_at_unix_secs,
        })
    }

    /// The audience.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Unix seconds of the expiry.
    #[must_use]
    pub const fn expires_at_unix_secs(&self) -> u64 {
        self.expires_at_unix_secs
    }

    /// Whether the client should log in again before a request at `now`.
    #[must_use]
    pub const fn needs_renewal(&self, now_unix_secs: u64) -> bool {
        now_unix_secs.saturating_add(SESSION_RENEW_MARGIN_SECS) >= self.expires_at_unix_secs
    }

    /// The headers of a request.
    #[must_use]
    pub fn sign_request(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        timestamp: u64,
        nonce: [u8; NONCE_LEN],
    ) -> SessionHeaders {
        let nonce_hex = hex::encode(nonce);
        let message = request_message(&self.audience, method, path, timestamp, &nonce_hex, body);
        SessionHeaders {
            session_id_hex: hex::encode(self.id),
            tag_hex: hex::encode(self.key.tag(message.as_bytes())),
            timestamp,
            nonce_hex,
        }
    }
}

/// The server's grant of a session `session_id` for `audience`, from its
/// secret.
#[must_use]
pub fn grant_session(
    server_secret: &[u8],
    audience: &str,
    session_id: &[u8; SESSION_ID_LEN],
    expires_at_unix_secs: u64,
) -> SessionGrant {
    let key = SessionKey::derive(server_secret, audience, session_id);
    SessionGrant {
        session_id_hex: hex::encode(session_id),
        session_key_hex: hex::encode(key.as_bytes()),
        audience: audience.to_owned(),
        expires_at_unix_secs,
    }
}

/// The session id a [`HEADER_SESSION`] value names.
///
/// # Errors
///
/// [`AuthV2Error::Malformed`] for anything but 32 lowercase hex characters.
pub fn parse_session_id(value: &str) -> Result<[u8; SESSION_ID_LEN], AuthV2Error> {
    if !hex_ok(value, SESSION_ID_LEN) {
        return Err(AuthV2Error::Malformed);
    }
    let mut id = [0u8; SESSION_ID_LEN];
    hex::decode_to_slice(value, &mut id).map_err(|_| AuthV2Error::Malformed)?;
    Ok(id)
}

/// Verify a request's tag, on the server: the key is re-derived from its
/// secret, the session id and the audience it serves.
///
/// # Errors
///
/// [`AuthV2Error::Malformed`] for a nonce or tag that is not lowercase hex
/// of its length, [`AuthV2Error::BadTag`] otherwise.
#[allow(clippy::too_many_arguments)]
pub fn verify_request_tag(
    server_secret: &[u8],
    audience: &str,
    session_id: &[u8; SESSION_ID_LEN],
    method: &str,
    path: &str,
    timestamp: u64,
    nonce_hex: &str,
    body: &[u8],
    tag_hex: &str,
) -> Result<(), AuthV2Error> {
    if !hex_ok(nonce_hex, NONCE_LEN)
        || !hex_ok(tag_hex, warrenguard_suite::session::SESSION_TAG_LEN)
    {
        return Err(AuthV2Error::Malformed);
    }
    let tag = hex::decode(tag_hex).map_err(|_| AuthV2Error::Malformed)?;
    let key = SessionKey::derive(server_secret, audience, session_id);
    let message = request_message(audience, method, path, timestamp, nonce_hex, body);
    if key.verify(message.as_bytes(), &tag) {
        Ok(())
    } else {
        Err(AuthV2Error::BadTag)
    }
}

/// Normalize a login's `client` field to a counter label: `<name>/<major>.<minor>.<patch>`
/// for a name of lowercase letters, digits and dashes and a numeric
/// version, `other` for anything else. The label set stays bounded by the
/// releases that exist, and carries nothing of the holder.
#[must_use]
pub fn client_label(client: &str) -> String {
    let Some((name, version)) = client.split_once('/') else {
        return "other".to_owned();
    };
    let name_ok = !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let core = version.split(['-', '+']).next().unwrap_or_default();
    let parts: Vec<&str> = core.split('.').collect();
    let version_ok = parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit()));
    if name_ok && version_ok {
        format!("{name}/{core}")
    } else {
        "other".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_label_keeps_name_and_numeric_version_only() {
        assert_eq!(client_label("warren-app/1.1.66"), "warren-app/1.1.66");
        assert_eq!(
            client_label("warren-app/1.1.66-beta.2"),
            "warren-app/1.1.66"
        );
        assert_eq!(client_label("warren-app"), "other");
        assert_eq!(client_label("Warren/1.0.0"), "other");
        assert_eq!(client_label("warren-app/1.0"), "other");
        assert_eq!(client_label("warren-app/wb7kgy8FF4rx.0.0"), "other");
    }

    #[test]
    fn a_login_field_with_a_newline_or_a_space_is_malformed() {
        let nonce = "00".repeat(NONCE_LEN);
        for bad in ["", "a\nb", "a b", &"x".repeat(MAX_LOGIN_FIELD_LEN + 1)] {
            assert_eq!(
                login_message(
                    KeyHolder::Account,
                    bad,
                    None,
                    AUDIENCE_API,
                    1,
                    &nonce,
                    "c/1.0.0"
                ),
                Err(AuthV2Error::Malformed),
                "{bad:?}"
            );
        }
        assert_eq!(
            login_message(
                KeyHolder::Account,
                "wb",
                None,
                AUDIENCE_API,
                1,
                "00",
                "c/1.0.0"
            ),
            Err(AuthV2Error::Malformed)
        );
    }

    #[test]
    fn a_session_is_renewed_before_it_ends() {
        let grant = grant_session(b"secret", AUDIENCE_API, &[1; SESSION_ID_LEN], 10_000);
        let credential = SessionCredential::from_grant(&grant, AUDIENCE_API).expect("a credential");
        assert!(!credential.needs_renewal(10_000 - SESSION_RENEW_MARGIN_SECS - 1));
        assert!(credential.needs_renewal(10_000 - SESSION_RENEW_MARGIN_SECS));
        assert_eq!(
            SessionCredential::from_grant(&grant, AUDIENCE_FORUM).err(),
            Some(AuthV2Error::WrongAudience)
        );
    }

    #[test]
    fn a_tag_verifies_only_at_the_audience_and_on_the_request_it_covers() {
        let id = [9; SESSION_ID_LEN];
        let grant = grant_session(b"secret", AUDIENCE_API, &id, u64::MAX);
        let credential = SessionCredential::from_grant(&grant, AUDIENCE_API).expect("a credential");
        let headers = credential.sign_request("GET", "/v1/subscription", b"", 5, [3; NONCE_LEN]);
        let verify = |audience: &str, path: &str| {
            verify_request_tag(
                b"secret",
                audience,
                &id,
                "GET",
                path,
                5,
                &headers.nonce_hex,
                b"",
                &headers.tag_hex,
            )
        };
        assert_eq!(verify(AUDIENCE_API, "/v1/subscription"), Ok(()));
        assert_eq!(
            verify(AUDIENCE_FORUM, "/v1/subscription"),
            Err(AuthV2Error::BadTag)
        );
        assert_eq!(
            verify(AUDIENCE_API, "/v1/devices"),
            Err(AuthV2Error::BadTag)
        );
    }
}
