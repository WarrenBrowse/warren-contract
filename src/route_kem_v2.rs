//! The API's signature over its route KEM key as a [`SignedEnvelope`] of
//! schema [`schema::ROUTE_KEM_KEY_V2`], carried in
//! [`RouteAdmissionInfo::kem_key_envelope`] beside the frozen Ed25519
//! [`crate::route_kem`] signature.
//!
//! The body is [`RouteKemKeyV2`]: the block version, the key id, the key and
//! the instant the vouching ends. The verifier checks the envelope under the
//! server anchor, then requires the body to name the key the block serves:
//! an envelope signed for another key, another id or another block version
//! vouches for nothing here. As in v1, `max_routes_per_anchor` and
//! `exit_ids_hex` are not covered (see [`crate::route_kem`]).
//!
//! The layout is frozen by `vectors/route_kem_signature_v2.json`.

use serde::{Deserialize, Serialize};
use warrenguard_suite::signature::{Hedge, SigningKey};

use crate::dto::{RouteAdmissionInfo, RouteKemKey};
use crate::envelope::{EnvelopeError, EnvelopeTrust, SignedEnvelope, schema};

/// The body of a route KEM key envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteKemKeyV2 {
    /// [`RouteAdmissionInfo::version`] of the block the key is served in.
    pub version: u32,
    /// [`RouteAdmissionInfo::kem_key_id`].
    pub kem_key_id: u8,
    /// [`RouteAdmissionInfo::kem_pubkey_hex`], lowercase hex.
    pub kem_pubkey_hex: String,
    /// Unix seconds from which the envelope no longer vouches for the key
    /// (exclusive).
    pub valid_until: u64,
}

/// Why a route KEM key is not vouched for by its envelope. Every variant
/// means the same to a client: route admission is unavailable, and routes
/// run on tokens.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RouteKemKeyV2Error {
    /// The block carries no envelope (a server that predates it).
    #[error("route KEM key carries no envelope")]
    Unsigned,
    /// The envelope is refused.
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// The envelope vouches for another key, key id or block version.
    #[error("route KEM key envelope names another key")]
    KeyMismatch,
    /// The vouching ended: `now >= valid_until`.
    #[error("route KEM key envelope has expired")]
    Expired,
}

fn body_of(info: &RouteAdmissionInfo, valid_until: u64) -> RouteKemKeyV2 {
    RouteKemKeyV2 {
        version: info.version,
        kem_key_id: info.kem_key_id,
        kem_pubkey_hex: info.kem_pubkey_hex.as_str().to_owned(),
        valid_until,
    }
}

fn key_body_of(key: &RouteKemKey, valid_until: u64) -> RouteKemKeyV2 {
    RouteKemKeyV2 {
        version: key.version,
        kem_key_id: key.kem_key_id,
        kem_pubkey_hex: key.kem_pubkey_hex.clone(),
        valid_until,
    }
}

/// The body [`sign_key`] signs for an entry of
/// [`RouteAdmissionInfo::kem_keys`], as JSON text: the same body as the
/// block's own key, its `version` being the entry's route admission version.
///
/// # Errors
///
/// [`EnvelopeError::Body`], which a body of integers and hex cannot cause.
pub fn key_envelope_body(key: &RouteKemKey, valid_until: u64) -> Result<String, EnvelopeError> {
    serde_json::to_string(&key_body_of(key, valid_until)).map_err(EnvelopeError::Body)
}

/// Sign an entry of [`RouteAdmissionInfo::kem_keys`], as [`sign`] signs the
/// block's own key. The caller stores the result in
/// [`RouteKemKey::kem_key_envelope`].
///
/// # Errors
///
/// [`EnvelopeError::Signing`] if a backend refuses.
pub fn sign_key(
    key: &RouteKemKey,
    signers: &[(&SigningKey, [u8; 32])],
    valid_until: u64,
) -> Result<SignedEnvelope, EnvelopeError> {
    SignedEnvelope::sign_hedged(
        schema::ROUTE_KEM_KEY_V2,
        key_envelope_body(key, valid_until)?,
        signers,
    )
}

/// Check that the server anchor in `trust` vouches, at `now_unix_secs`, for
/// an entry of [`RouteAdmissionInfo::kem_keys`]: its version, key id and key.
/// An envelope copied from another entry or from the block's own key names
/// another version or key and vouches for nothing here.
///
/// # Errors
///
/// [`RouteKemKeyV2Error`]: the client must not seal to this key.
pub fn verify_key(
    key: &RouteKemKey,
    trust: &EnvelopeTrust,
    now_unix_secs: u64,
) -> Result<(), RouteKemKeyV2Error> {
    let envelope = key
        .kem_key_envelope
        .as_ref()
        .ok_or(RouteKemKeyV2Error::Unsigned)?;
    let body: RouteKemKeyV2 = envelope.open(schema::ROUTE_KEM_KEY_V2, trust)?;
    if body != key_body_of(key, body.valid_until) {
        return Err(RouteKemKeyV2Error::KeyMismatch);
    }
    if now_unix_secs >= body.valid_until {
        return Err(RouteKemKeyV2Error::Expired);
    }
    Ok(())
}

/// Sign the route KEM key of `info` with the server's current keys, each
/// with the hedging bytes beside it, valid until `valid_until` (exclusive,
/// unix seconds). The caller stores the result in
/// [`RouteAdmissionInfo::kem_key_envelope`].
///
/// # Errors
///
/// [`EnvelopeError::Signing`] if a backend refuses.
pub fn sign(
    info: &RouteAdmissionInfo,
    signers: &[(&SigningKey, Hedge)],
    valid_until: u64,
) -> Result<SignedEnvelope, EnvelopeError> {
    SignedEnvelope::sign_hedged(
        schema::ROUTE_KEM_KEY_V2,
        envelope_body(info, valid_until)?,
        signers,
    )
}

/// The body [`sign`] signs, as JSON text, for a server that signs it
/// through its own envelope cache.
///
/// # Errors
///
/// [`EnvelopeError::Body`], which a body of integers and hex cannot cause.
pub fn envelope_body(info: &RouteAdmissionInfo, valid_until: u64) -> Result<String, EnvelopeError> {
    serde_json::to_string(&body_of(info, valid_until)).map_err(EnvelopeError::Body)
}

/// Check that the server anchor in `trust` vouches, at `now_unix_secs`, for
/// the route KEM key `info` serves. The checks run in the order of the
/// variants of [`RouteKemKeyV2Error`].
///
/// # Errors
///
/// [`RouteKemKeyV2Error`]: the client must not seal to this key.
pub fn verify(
    info: &RouteAdmissionInfo,
    trust: &EnvelopeTrust,
    now_unix_secs: u64,
) -> Result<(), RouteKemKeyV2Error> {
    let envelope = info
        .kem_key_envelope
        .as_ref()
        .ok_or(RouteKemKeyV2Error::Unsigned)?;
    let body: RouteKemKeyV2 = envelope.open(schema::ROUTE_KEM_KEY_V2, trust)?;
    if body != body_of(info, body.valid_until) {
        return Err(RouteKemKeyV2Error::KeyMismatch);
    }
    if now_unix_secs >= body.valid_until {
        return Err(RouteKemKeyV2Error::Expired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dto::{ExitId, PubkeyHex, ROUTE_ADMISSION_VERSION};
    use warrenguard_suite::signature::{AnchorKey, HolderSeed, KeyClass, KeyPurpose, TrustAnchor};
    use warrenguard_suite::{PolicyRow, SigAlg, SigPolicy};

    const NOW: u64 = 1_800_000_000;

    /// A composite server key from a test seed, or the legacy Ed25519 one
    /// (not derived by the labelled rule: its material is the seed).
    fn server_key(alg: SigAlg, seed: u8) -> SigningKey {
        if alg == SigAlg::Ed25519Legacy {
            return SigningKey::from_key_material(alg, KeyPurpose::Objects, &[seed; 32]).unwrap();
        }
        SigningKey::derive(
            &HolderSeed::from_bytes([seed; 32]),
            KeyClass::new("server").unwrap(),
            alg,
            KeyPurpose::Objects,
        )
        .expect("derivable suite")
    }

    fn trust(keys: &[&SigningKey]) -> EnvelopeTrust {
        EnvelopeTrust {
            anchor: TrustAnchor::new(
                b"warren/test/server".to_vec(),
                1,
                keys.iter()
                    .map(|key| AnchorKey {
                        key: key.public_key().clone(),
                        purpose: key.purpose(),
                    })
                    .collect(),
            ),
            row: PolicyRow::new(
                SigPolicy::Hybrid,
                vec![SigAlg::ANCHOR],
                vec![SigAlg::ANCHOR],
                vec![],
            )
            .unwrap(),
        }
    }

    fn info() -> RouteAdmissionInfo {
        RouteAdmissionInfo {
            version: ROUTE_ADMISSION_VERSION,
            kem_key_id: 1,
            kem_pubkey_hex: PubkeyHex::try_from("5a".repeat(32).as_str()).unwrap(),
            max_routes_per_anchor: 32,
            exit_ids_hex: vec![ExitId::from_bytes([1; 16])],
            kem_signature: None,
            kem_key_envelope: None,
            kem_keys: Vec::new(),
        }
    }

    fn signed(key: &SigningKey, valid_until: u64) -> RouteAdmissionInfo {
        let mut info = info();
        info.kem_key_envelope = Some(sign(&info, &[(key, [7; 32])], valid_until).unwrap());
        info
    }

    fn v2_key(signer: &SigningKey, valid_until: u64) -> RouteKemKey {
        let mut key = RouteKemKey {
            version: crate::dto::ROUTE_ADMISSION_VERSION_V2,
            kem_key_id: 1,
            kem_pubkey_hex: "6c".repeat(1216),
            kem_key_envelope: None,
        };
        key.kem_key_envelope = Some(sign_key(&key, &[(signer, [9; 32])], valid_until).unwrap());
        key
    }

    #[test]
    fn a_v2_key_entry_is_vouched_for_by_its_own_envelope_until_it_expires() {
        let signer = server_key(SigAlg::ANCHOR, 1);
        let key = v2_key(&signer, NOW + 10);
        verify_key(&key, &trust(&[&signer]), NOW + 9).unwrap();
        assert!(matches!(
            verify_key(&key, &trust(&[&signer]), NOW + 10),
            Err(RouteKemKeyV2Error::Expired)
        ));
        let stranger = server_key(SigAlg::ANCHOR, 2);
        assert!(matches!(
            verify_key(&key, &trust(&[&stranger]), NOW),
            Err(RouteKemKeyV2Error::Envelope(EnvelopeError::Refused(_)))
        ));
    }

    #[test]
    fn an_envelope_moved_between_the_v1_key_and_a_v2_entry_vouches_for_neither() {
        let signer = server_key(SigAlg::ANCHOR, 1);
        let mut key = v2_key(&signer, NOW + 10);
        let mut info = signed(&signer, NOW + 10);
        std::mem::swap(&mut key.kem_key_envelope, &mut info.kem_key_envelope);
        assert!(matches!(
            verify_key(&key, &trust(&[&signer]), NOW),
            Err(RouteKemKeyV2Error::KeyMismatch)
        ));
        assert!(matches!(
            verify(&info, &trust(&[&signer]), NOW),
            Err(RouteKemKeyV2Error::KeyMismatch)
        ));
        let mut downgraded = v2_key(&signer, NOW + 10);
        downgraded.version = ROUTE_ADMISSION_VERSION;
        assert!(matches!(
            verify_key(&downgraded, &trust(&[&signer]), NOW),
            Err(RouteKemKeyV2Error::KeyMismatch)
        ));
    }

    #[test]
    fn the_v2_keys_travel_beside_the_v1_key_and_an_older_block_reads_without_them() {
        let signer = server_key(SigAlg::ANCHOR, 1);
        let mut info = signed(&signer, NOW + 10);
        info.kem_keys.push(v2_key(&signer, NOW + 10));
        let wire = serde_json::to_string(&info).unwrap();
        let back: RouteAdmissionInfo = serde_json::from_str(&wire).unwrap();
        verify(&back, &trust(&[&signer]), NOW).unwrap();
        verify_key(&back.kem_keys[0], &trust(&[&signer]), NOW).unwrap();
        let older = serde_json::to_value(signed(&signer, NOW + 10)).unwrap();
        assert!(older.get("kem_keys").is_none());
        let read: RouteAdmissionInfo = serde_json::from_value(older).unwrap();
        assert!(read.kem_keys.is_empty());
    }

    #[test]
    fn a_composite_envelope_vouches_for_the_key_until_it_expires() {
        let key = server_key(SigAlg::ANCHOR, 1);
        let info = signed(&key, NOW + 10);
        verify(&info, &trust(&[&key]), NOW + 9).unwrap();
        assert!(matches!(
            verify(&info, &trust(&[&key]), NOW + 10),
            Err(RouteKemKeyV2Error::Expired)
        ));
    }

    #[test]
    fn an_envelope_for_another_key_is_refused() {
        let key = server_key(SigAlg::ANCHOR, 1);
        let mut info = signed(&key, NOW + 10);
        info.kem_pubkey_hex = PubkeyHex::try_from("6b".repeat(32).as_str()).unwrap();
        assert!(matches!(
            verify(&info, &trust(&[&key]), NOW),
            Err(RouteKemKeyV2Error::KeyMismatch)
        ));
        let mut info = signed(&key, NOW + 10);
        info.kem_key_id = 2;
        assert!(matches!(
            verify(&info, &trust(&[&key]), NOW),
            Err(RouteKemKeyV2Error::KeyMismatch)
        ));
    }

    #[test]
    fn the_exit_list_and_route_limit_are_not_signed() {
        let key = server_key(SigAlg::ANCHOR, 1);
        let mut info = signed(&key, NOW + 10);
        info.max_routes_per_anchor = 1;
        info.exit_ids_hex.clear();
        verify(&info, &trust(&[&key]), NOW).unwrap();
    }

    #[test]
    fn rejects_an_envelope_signed_by_the_legacy_key_alone() {
        let legacy = server_key(SigAlg::Ed25519Legacy, 1);
        let composite = server_key(SigAlg::ANCHOR, 1);
        let info = signed(&legacy, NOW + 10);
        assert!(matches!(
            verify(&info, &trust(&[&composite, &legacy]), NOW),
            Err(RouteKemKeyV2Error::Envelope(EnvelopeError::Refused(_)))
        ));
    }

    #[test]
    fn rejects_an_envelope_signed_by_a_key_outside_the_anchor() {
        let pinned = server_key(SigAlg::ANCHOR, 1);
        let stranger = server_key(SigAlg::ANCHOR, 2);
        let info = signed(&stranger, NOW + 10);
        assert!(matches!(
            verify(&info, &trust(&[&pinned]), NOW),
            Err(RouteKemKeyV2Error::Envelope(EnvelopeError::Refused(_)))
        ));
    }

    #[test]
    fn a_block_without_an_envelope_is_unsigned() {
        let key = server_key(SigAlg::ANCHOR, 1);
        assert!(matches!(
            verify(&info(), &trust(&[&key]), NOW),
            Err(RouteKemKeyV2Error::Unsigned)
        ));
    }

    #[test]
    fn the_envelope_travels_in_the_route_admission_block() {
        let key = server_key(SigAlg::ANCHOR, 1);
        let enveloped = signed(&key, NOW + 10);
        let wire = serde_json::to_string(&enveloped).unwrap();
        let back: RouteAdmissionInfo = serde_json::from_str(&wire).unwrap();
        verify(&back, &trust(&[&key]), NOW).unwrap();
        let legacy_wire = serde_json::to_value(info()).unwrap();
        assert!(legacy_wire.get("kem_key_envelope").is_none());
    }
}
