//! The wallet holder's signature over a device revocation (warren-core doc
//! 115, audit finding X-01), carried as [`DeviceRevocation`] in the body of
//! `DELETE /v1/devices/{device_id}` and in the 403
//! [`IssuanceRefusal::DeviceRevoked`] body.
//!
//! ```text
//! message = "warren/device-revocation/v1" (27 bytes) || wallet_pubkey:[u8; 32]
//!        || device_id:[u8; 16] || revoked_at:u64 BE                    83 bytes
//! ```
//!
//! A revoked device erases its identity on `device_revoked`. A bare answer
//! proves nothing about who asked: whoever can answer for the API, or write
//! its revocation column, could make every client erase its phrase. So the
//! holder signs the revocation with the wallet key, the X-Warren signing key
//! every device of the account holds, and the revoked device verifies the
//! statement with its own copy of that key and its own device id before it
//! erases anything. Any failure means: disconnect and keep the identity.
//!
//! The wallet key is in the message so a statement binds one account; the
//! device id binds one install, so the API cannot serve one device's genuine
//! revocation to a sibling. Nothing expires: a revocation is permanent.
//!
//! `revoked_at` is a day, the unix seconds of 00:00 UTC
//! ([`revocation_day`]): the registry records the revocation to the day and
//! no finer, so the statement it stores carries no time of day either.
//!
//! The layout is frozen by `vectors/device_revocation_v1.json`.

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};

use crate::dto::{DEVICE_ID_LEN, DeviceId, DeviceRevocation, IssuanceRefusal};

/// Domain separator opening the signed message.
pub const DOMAIN: &[u8] = b"warren/device-revocation/v1";

/// Length of the signed message.
pub const MESSAGE_LEN: usize = DOMAIN.len() + 32 + DEVICE_ID_LEN + 8;

const SIGNATURE_LEN: usize = 64;

/// Why a revoked device must not erase its identity. Every variant means the
/// same thing to the client: disconnect, keep the identity, say so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DeviceRevocationError {
    /// The refusal carries no statement: a server that predates it, or a
    /// revocation made by a client that did not sign one.
    #[error("device revocation is not signed")]
    Unsigned,
    /// The signature is not 64 bytes of hex.
    #[error("device revocation signature is malformed")]
    Malformed,
    /// The wallet key did not sign this revocation of this device.
    #[error("device revocation does not verify under this wallet for this device")]
    BadSignature,
    /// The refusal is not `device_revoked`.
    #[error("not a device_revoked refusal")]
    NotRevoked,
}

/// Seconds in the UTC day a revocation is dated to.
pub const DAY_SECS: u64 = 86_400;

/// The `revoked_at` of a revocation made at `now_unix_secs`: 00:00 UTC of
/// that day.
#[must_use]
pub const fn revocation_day(now_unix_secs: u64) -> u64 {
    now_unix_secs - now_unix_secs % DAY_SECS
}

/// The 83-byte message the wallet key signs.
#[must_use]
pub fn signed_message(
    wallet: &VerifyingKey,
    device_id: &DeviceId,
    revoked_at_unix_secs: u64,
) -> [u8; MESSAGE_LEN] {
    let mut message = [0u8; MESSAGE_LEN];
    let (domain, rest) = message.split_at_mut(DOMAIN.len());
    domain.copy_from_slice(DOMAIN);
    let (key, rest) = rest.split_at_mut(32);
    key.copy_from_slice(wallet.as_bytes());
    let (device, at) = rest.split_at_mut(DEVICE_ID_LEN);
    device.copy_from_slice(device_id.as_bytes());
    at.copy_from_slice(&revoked_at_unix_secs.to_be_bytes());
    message
}

/// Signs the revocation of `device_id` with the wallet key, as the revoking
/// device does before it sends `DELETE /v1/devices/{device_id}`, with
/// `revoked_at_unix_secs` from [`revocation_day`].
#[must_use]
pub fn sign(
    wallet: &SigningKey,
    device_id: &DeviceId,
    revoked_at_unix_secs: u64,
) -> DeviceRevocation {
    let message = signed_message(&wallet.verifying_key(), device_id, revoked_at_unix_secs);
    DeviceRevocation {
        revoked_at_unix_secs,
        signature_hex: hex::encode(wallet.sign(&message).to_bytes()),
    }
}

/// Checks that `wallet` signed the revocation of `device_id` in `statement`.
/// The API runs it on the request body against the signing wallet and the
/// path's device id; the revoked device runs it through [`verify_refusal`].
///
/// # Errors
///
/// [`DeviceRevocationError::Malformed`] or
/// [`DeviceRevocationError::BadSignature`].
pub fn verify(
    statement: &DeviceRevocation,
    wallet: &VerifyingKey,
    device_id: &DeviceId,
) -> Result<(), DeviceRevocationError> {
    let mut signature = [0u8; SIGNATURE_LEN];
    hex::decode_to_slice(&statement.signature_hex, &mut signature)
        .map_err(|_| DeviceRevocationError::Malformed)?;
    let message = signed_message(wallet, device_id, statement.revoked_at_unix_secs);
    wallet
        .verify_strict(&message, &Signature::from_bytes(&signature))
        .map_err(|_| DeviceRevocationError::BadSignature)
}

/// What the device `device_id` of `wallet` may conclude from a 403 refusal:
/// `Ok(())` only for a `device_revoked` carrying a statement this wallet
/// signed for this device, the one case in which it may erase its identity.
///
/// # Errors
///
/// [`DeviceRevocationError`]: disconnect and keep the identity.
pub fn verify_refusal(
    refusal: &IssuanceRefusal,
    wallet: &VerifyingKey,
    device_id: &DeviceId,
) -> Result<(), DeviceRevocationError> {
    let IssuanceRefusal::DeviceRevoked { revocation, .. } = refusal else {
        return Err(DeviceRevocationError::NotRevoked);
    };
    let statement = revocation.as_ref().ok_or(DeviceRevocationError::Unsigned)?;
    verify(statement, wallet, device_id)
}

/// Domain separator of the `/v2` statement, signed by the account's key set.
pub const DOMAIN_V2: &[u8] = b"warren/device-revocation/v2";

/// The message the account's login key signs under `/v2`: [`DOMAIN_V2`],
/// the 32-byte account id (the address's bytes, whichever its form), the
/// device id and `revoked_at` as u64 big-endian. Frozen by
/// `vectors/device_revocation_v2.json`.
#[must_use]
pub fn signed_message_v2(
    account: &crate::ss58::AccountAddress,
    device_id: &DeviceId,
    revoked_at_unix_secs: u64,
) -> Vec<u8> {
    let mut message = DOMAIN_V2.to_vec();
    message.extend_from_slice(account.id());
    message.extend_from_slice(device_id.as_bytes());
    message.extend_from_slice(&revoked_at_unix_secs.to_be_bytes());
    message
}

/// Sign the revocation of `device_id` with the account's login key, as the
/// revoking device does under `/v2`.
///
/// # Errors
///
/// [`DeviceRevocationError::Malformed`] when the key cannot sign.
pub fn sign_v2(
    login_key: &warrenguard_suite::signature::SigningKey,
    account: &crate::ss58::AccountAddress,
    device_id: &DeviceId,
    revoked_at_unix_secs: u64,
    hedge: &crate::account_keys::Hedge,
) -> Result<crate::dto::DeviceRevocationV2, DeviceRevocationError> {
    let mut set = warrenguard_suite::signature::SignatureSet::default();
    set.sign(
        login_key,
        &signed_message_v2(account, device_id, revoked_at_unix_secs),
        hedge,
    )
    .map_err(|_| DeviceRevocationError::Malformed)?;
    Ok(crate::dto::DeviceRevocationV2 {
        revoked_at_unix_secs,
        signatures: set.to_json_entries(),
        key_history: Vec::new(),
    })
}

/// Check that the account's key set signed the `/v2` revocation of
/// `device_id`, against the generation that signed it: the API runs it
/// against the account's registered set, the revoked device against the
/// set its own seed derives, and both walk the statement's
/// [`key_history`](crate::dto::DeviceRevocationV2::key_history) forward
/// from the generation they hold ([`key_set_that_signed`]).
///
/// # Errors
///
/// [`DeviceRevocationError::Malformed`] for a set or a history entry that
/// does not decode, [`DeviceRevocationError::BadSignature`] for a history
/// the account did not sign or a statement its set does not cover.
pub fn verify_v2(
    statement: &crate::dto::DeviceRevocationV2,
    keys: &crate::account_keys::KeySet,
    device_id: &DeviceId,
) -> Result<(), DeviceRevocationError> {
    let set = warrenguard_suite::signature::SignatureSet::from_json_entries(&statement.signatures)
        .map_err(|_| DeviceRevocationError::Malformed)?;
    let signer = key_set_that_signed(keys, &statement.key_history)?;
    signer
        .verify_object(
            &signed_message_v2(signer.address(), device_id, statement.revoked_at_unix_secs),
            &set,
        )
        .map_err(|_| DeviceRevocationError::BadSignature)
}

/// The key set `history` leads to from `keys`: each signed succession
/// statement (hex) of a generation above the one reached so far is applied
/// under the holder's succession row, so for an account only the composite
/// and the anchor together move it; the generations already held are
/// skipped.
///
/// # Errors
///
/// [`DeviceRevocationError::Malformed`] for an entry that does not decode,
/// [`DeviceRevocationError::BadSignature`] for one the chain refuses.
pub fn key_set_that_signed(
    keys: &crate::account_keys::KeySet,
    history: &[String],
) -> Result<crate::account_keys::KeySet, DeviceRevocationError> {
    use warrenguard_suite::signature::{SignedSuccession, SuccessionStatement};

    let mut reached = keys.clone();
    for entry in history {
        let signed = hex::decode(entry).map_err(|_| DeviceRevocationError::Malformed)?;
        let generation = SignedSuccession::decode(&signed)
            .and_then(|succession| SuccessionStatement::decode(succession.statement_bytes()))
            .map_err(|_| DeviceRevocationError::Malformed)?
            .generation;
        if generation <= reached.generation() {
            continue;
        }
        reached = reached
            .apply_succession(&signed)
            .map_err(|_| DeviceRevocationError::BadSignature)?;
    }
    Ok(reached)
}

/// What the device `device_id` of the account whose key set is `keys` may
/// conclude from a 403 refusal under `/v2`: `Ok(())` only for a
/// `device_revoked` carrying a `/v2` statement this account signed for this
/// device.
///
/// # Errors
///
/// [`DeviceRevocationError`]: disconnect and keep the identity.
pub fn verify_refusal_v2(
    refusal: &IssuanceRefusal,
    keys: &crate::account_keys::KeySet,
    device_id: &DeviceId,
) -> Result<(), DeviceRevocationError> {
    let IssuanceRefusal::DeviceRevoked { revocation_v2, .. } = refusal else {
        return Err(DeviceRevocationError::NotRevoked);
    };
    let statement = revocation_v2
        .as_ref()
        .ok_or(DeviceRevocationError::Unsigned)?;
    verify_v2(statement, keys, device_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    #[test]
    fn an_unregistered_refusal_never_allows_an_erase() {
        let wallet = key(1);
        let id = DeviceId::from_bytes([2; DEVICE_ID_LEN]);
        assert_eq!(
            verify_refusal(
                &IssuanceRefusal::DeviceUnregistered,
                &wallet.verifying_key(),
                &id
            ),
            Err(DeviceRevocationError::NotRevoked)
        );
    }

    #[test]
    fn a_revocation_is_dated_to_its_utc_day() {
        assert_eq!(revocation_day(1_794_960_000), 1_794_960_000);
        assert_eq!(revocation_day(1_794_960_000 + 86_399), 1_794_960_000);
        assert_eq!(revocation_day(1_794_960_000 + 86_400), 1_795_046_400);
    }

    #[test]
    fn a_statement_verifies_only_for_its_wallet_and_device() {
        let wallet = key(1);
        let id = DeviceId::from_bytes([2; DEVICE_ID_LEN]);
        let statement = sign(&wallet, &id, 10);
        assert_eq!(verify(&statement, &wallet.verifying_key(), &id), Ok(()));
        assert_eq!(
            verify(&statement, &key(3).verifying_key(), &id),
            Err(DeviceRevocationError::BadSignature)
        );
        assert_eq!(
            verify(
                &statement,
                &wallet.verifying_key(),
                &DeviceId::from_bytes([4; DEVICE_ID_LEN])
            ),
            Err(DeviceRevocationError::BadSignature)
        );
    }

    mod key_history {
        use warrenguard_suite::signature::{
            HolderSeed, SignedSuccession, SigningKey as SuiteKey, SuccessionStatement,
        };

        use super::super::{DeviceRevocationError, sign_v2, verify_v2};
        use crate::account_keys::{HolderKeys, KeyHolder, KeySet};
        use crate::dto::{DEVICE_ID_LEN, DeviceId};
        use crate::ss58::AccountAddress;

        const ADDRESS: AccountAddress = AccountAddress::Legacy([5; 32]);
        const REVOKED_AT: u64 = 1_794_960_000;

        struct Account {
            first: KeySet,
            anchor: SuiteKey,
            first_login: HolderKeys,
            second_login: HolderKeys,
        }

        fn login(byte: u8) -> HolderKeys {
            HolderKeys::derive(KeyHolder::Account, &HolderSeed::from_bytes([byte; 32]))
                .expect("login key")
        }

        /// An account at generation 1, its seed's login key and anchor, and
        /// the login key a succession hands generation 2.
        fn account() -> Account {
            let anchor = HolderKeys::derive_account_anchor(&HolderSeed::from_bytes([1; 32]))
                .expect("anchor");
            let first_login = login(1);
            let statement = SuccessionStatement {
                subject: ADDRESS.id().to_vec(),
                generation: 1,
                keys: first_login
                    .key_set(Some(anchor.public_key()))
                    .expect("key set"),
            };
            let first = KeySet::from_stored(KeyHolder::Account, ADDRESS, &statement.encode())
                .expect("stored set");
            Account {
                first,
                anchor,
                first_login,
                second_login: login(2),
            }
        }

        /// The signed succession of `account` to generation 2, by `signers`.
        fn succession(account: &Account, signers: &[&SuiteKey]) -> Vec<u8> {
            let statement = SuccessionStatement {
                subject: ADDRESS.id().to_vec(),
                generation: 2,
                keys: account
                    .second_login
                    .key_set(Some(account.anchor.public_key()))
                    .expect("key set"),
            };
            let signers: Vec<_> = signers.iter().map(|key| (*key, [7; 32])).collect();
            SignedSuccession::sign(&statement, &signers)
                .expect("signed succession")
                .encode()
        }

        fn device() -> DeviceId {
            DeviceId::from_bytes([3; DEVICE_ID_LEN])
        }

        #[test]
        fn a_revocation_signed_after_a_succession_verifies_on_the_revoked_device() {
            let account = account();
            let succession = succession(&account, &[account.first_login.login(), &account.anchor]);
            let mut statement = sign_v2(
                account.second_login.login(),
                &ADDRESS,
                &device(),
                REVOKED_AT,
                &[9; 32],
            )
            .expect("signed");
            statement.key_history = vec![hex::encode(&succession)];
            // The revoked device holds generation 1, the set its seed derives.
            assert_eq!(verify_v2(&statement, &account.first, &device()), Ok(()));
            // The API, already at generation 2, skips what it holds.
            let second = account
                .first
                .apply_succession(&succession)
                .expect("generation 2");
            assert_eq!(verify_v2(&statement, &second, &device()), Ok(()));
        }

        #[test]
        fn a_revocation_signed_after_a_succession_without_its_history_is_refused() {
            let account = account();
            let statement = sign_v2(
                account.second_login.login(),
                &ADDRESS,
                &device(),
                REVOKED_AT,
                &[9; 32],
            )
            .expect("signed");
            assert_eq!(
                verify_v2(&statement, &account.first, &device()),
                Err(DeviceRevocationError::BadSignature)
            );
        }

        #[test]
        fn a_key_history_the_anchor_did_not_sign_is_refused() {
            let account = account();
            let forged = succession(&account, &[account.first_login.login()]);
            let mut statement = sign_v2(
                account.second_login.login(),
                &ADDRESS,
                &device(),
                REVOKED_AT,
                &[9; 32],
            )
            .expect("signed");
            statement.key_history = vec![hex::encode(&forged)];
            assert_eq!(
                verify_v2(&statement, &account.first, &device()),
                Err(DeviceRevocationError::BadSignature)
            );
        }

        #[test]
        fn a_key_history_entry_that_does_not_decode_is_malformed() {
            let account = account();
            let mut statement = sign_v2(
                account.first_login.login(),
                &ADDRESS,
                &device(),
                REVOKED_AT,
                &[9; 32],
            )
            .expect("signed");
            statement.key_history = vec!["zz".to_owned()];
            assert_eq!(
                verify_v2(&statement, &account.first, &device()),
                Err(DeviceRevocationError::Malformed)
            );
        }

        #[test]
        fn a_revocation_without_a_history_keeps_its_wire_form() {
            let account = account();
            let statement = sign_v2(
                account.first_login.login(),
                &ADDRESS,
                &device(),
                REVOKED_AT,
                &[9; 32],
            )
            .expect("signed");
            let json = serde_json::to_value(&statement).expect("json");
            assert!(json.get("key_history").is_none());
            assert_eq!(verify_v2(&statement, &account.first, &device()), Ok(()));
        }
    }
}
