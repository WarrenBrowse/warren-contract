//! Key sets of the key holders that authenticate to Warren services: an
//! account, a node (exit or relay) and an administrator.
//!
//! A key holder is named by an address that never changes. Its keys change
//! through succession statements (plan rule R13): generation 0 is the
//! address itself, and every later generation is a statement naming the new
//! key set, signed by the generation it replaces.
//!
//! - **Registration** is generation 1. For a `wb…` address, the address key
//!   (the Ed25519 key the 32 bytes are) signs the statement once, alone, and
//!   the new composite key signs it too as proof of possession. From then on
//!   the address key authenticates nothing for that holder. For a `wq…`
//!   address, the address is a versioned hash of the first key set
//!   ([`keyset_account_id`]), so the statement certifies itself and carries
//!   the proof of possession alone.
//! - **Succession** is every later generation, verified as any anchor's: by
//!   the current key set under the holder's succession policy. For an
//!   account that policy requires the account anchor, the hash-based key its
//!   phrase derives, so a composite key that was stolen or broken cannot
//!   name its own successor.
//! - **Move** (decision D17) is a statement signed by the key set of one
//!   account and by the key set of another, which the server applies by
//!   moving the subscription, the devices and the sanctions in force to the
//!   second account and closing the first.
//!
//! The statement and signed forms are those of `warrenguard-suite`
//! (`"warren/succession/v1"` and a signature set over the statement bytes);
//! the shapes, the refusals and the move statement are frozen by
//! `vectors/account_keys_v1.json`.

use sha2::{Digest as _, Sha256};
use warrenguard_suite::signature::{
    AnchorKey, KeyClass, KeyError, KeyPurpose, PublicKey, SetRefusal, SignatureSet,
    SignedSuccession, SigningKey, SuccessionError, SuccessionStatement, TrustAnchor, Verification,
    evaluate,
};
use warrenguard_suite::{PolicyRow, SigAlg, SigPolicy};

use crate::ss58::{ACCOUNT_ID_LEN, AccountAddress};

/// Length of the hedging randomness every signing call takes: ML-DSA's
/// hedged mode reads all of it, SLH-DSA its first `n` bytes (plan section
/// 4.3, signing mode).
pub const HEDGE_LEN: usize = core::mem::size_of::<Hedge>();

/// Hedging randomness for one signature, the suite's.
pub use warrenguard_suite::signature::Hedge;

/// Domain of the hash a `wq…` address is.
const KEYSET_ID_DOMAIN: &[u8] = b"warren/account-id/v2";

/// Domain of a move statement.
const MOVE_DOMAIN: &[u8] = b"warren/account-move/v1";

/// Who holds a key set. Each kind has its own derivation class, its own
/// suite and its own shape of key set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyHolder {
    /// A wallet: keys derived from the recovery phrase.
    Account,
    /// An exit or relay: keys derived from the node seed.
    Node,
    /// The pinned administrator key or a delegated signer (warren-core doc
    /// 117): keys derived from an operator's random seed.
    Admin,
}

impl KeyHolder {
    /// Every kind, in a stable order.
    pub const ALL: [Self; 3] = [Self::Account, Self::Node, Self::Admin];

    /// The text id a request carries.
    #[must_use]
    pub const fn text_id(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Node => "node",
            Self::Admin => "admin",
        }
    }

    /// The kind a text id names, `None` for anything else, the empty string
    /// included: a reader takes no kind by default.
    #[must_use]
    pub fn from_text_id(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.text_id() == text)
    }

    /// The derivation class of the holder's keys (plan rule R7).
    ///
    /// # Errors
    ///
    /// [`KeyError::BadClass`], which the labels here never meet.
    pub fn key_class(self) -> Result<KeyClass, KeyError> {
        match self {
            Self::Account => Ok(KeyClass::IDENTITY),
            Self::Node => KeyClass::new("node"),
            Self::Admin => KeyClass::new("admin"),
        }
    }

    /// The suite of the key that authenticates the holder: the wallet
    /// composite for keys derived from a phrase or a node seed, the anchor
    /// composite for an operator's random seed (plan section 4.2, D14).
    #[must_use]
    pub const fn login_suite(self) -> SigAlg {
        match self {
            Self::Account | Self::Node => SigAlg::WALLET,
            Self::Admin => SigAlg::ANCHOR,
        }
    }

    /// The row a login, a device revocation or any other object of the
    /// holder is verified under.
    #[must_use]
    pub fn login_row(self) -> PolicyRow {
        let suite = self.login_suite();
        PolicyRow::new(SigPolicy::Hybrid, vec![suite], vec![suite], Vec::new())
            .unwrap_or_else(|_| PolicyRow::frozen_legacy(Vec::new()))
    }

    /// The row a succession of the holder's key set is verified under: an
    /// account's requires its hash-based anchor as well (policy `0x0003`).
    #[must_use]
    pub fn succession_row(self) -> PolicyRow {
        let suite = self.login_suite();
        let (policy, suites) = match self {
            Self::Account => (
                SigPolicy::HybridWithHashAnchor,
                vec![suite, SigAlg::ACCOUNT_HASH_ANCHOR],
            ),
            Self::Node | Self::Admin => (SigPolicy::Hybrid, vec![suite]),
        };
        PolicyRow::new(policy, suites.clone(), suites, Vec::new())
            .unwrap_or_else(|_| PolicyRow::frozen_legacy(Vec::new()))
    }

    /// Whether `keys` is a key set this holder may register or move to:
    /// one key that signs objects, of the holder's login suite, and for an
    /// account one key of the account anchor suite that signs successions
    /// only. No other key.
    fn accepts_shape(self, keys: &[AnchorKey]) -> bool {
        let objects = keys
            .iter()
            .filter(|key| key.purpose == KeyPurpose::Objects)
            .collect::<Vec<_>>();
        let anchors = keys
            .iter()
            .filter(|key| key.purpose == KeyPurpose::SuccessionOnly)
            .collect::<Vec<_>>();
        let one_login_key =
            objects.len() == 1 && objects.iter().all(|k| k.key.alg() == self.login_suite());
        match self {
            Self::Account => {
                one_login_key
                    && anchors.len() == 1
                    && anchors
                        .iter()
                        .all(|k| k.key.alg() == SigAlg::ACCOUNT_HASH_ANCHOR)
            }
            Self::Node | Self::Admin => one_login_key && anchors.is_empty(),
        }
    }
}

/// Why a registration, a succession or a move is refused. The `Display`
/// form is the stable code the vectors and the API answers carry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeySetError {
    /// Bytes that are not a signed statement, or a statement naming a key
    /// its suite's decoder refuses.
    #[error("malformed")]
    Malformed,
    /// The statement names another holder than the address.
    #[error("wrong_subject")]
    WrongSubject,
    /// A registration whose generation is not 1.
    #[error("wrong_generation")]
    WrongGeneration,
    /// A key set of a shape the holder may not hold.
    #[error("bad_key_set")]
    BadKeySet,
    /// The address key did not sign the registration.
    #[error("missing_address_signature")]
    MissingAddressSignature,
    /// The new key did not sign the registration.
    #[error("missing_proof_of_possession")]
    MissingProofOfPossession,
    /// The succession chain refused the statement.
    #[error("{0}")]
    Succession(SuccessionError),
    /// The key set of the account a move leaves did not sign it.
    #[error("old_account_not_signed")]
    OldAccountNotSigned,
    /// The key set of the account a move reaches did not sign it.
    #[error("new_account_not_signed")]
    NewAccountNotSigned,
    /// A move statement naming a generation the server does not hold.
    #[error("stale_generation")]
    StaleGeneration,
    /// A move from an account to itself, or between other kinds of holder.
    #[error("not_movable")]
    NotMovable,
}

/// `POST /v2/keys/register` and `POST /v2/keys/succession` body: a signed
/// statement about one holder.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KeyStatementRequest {
    /// [`KeyHolder::text_id`].
    pub kind: String,
    /// The holder's address.
    pub subject: String,
    /// The signed statement, lowercase hex.
    pub statement_hex: String,
}

/// Answer to a [`KeyStatementRequest`] the server applied, or already held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KeySetAnswer {
    /// The generation the holder's key set is at.
    pub generation: u64,
}

/// Body of a refused [`KeyStatementRequest`] or [`AccountMoveRequest`]
/// (HTTP 422): `{"error": "<code>"}` with the [`KeySetError`] code.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KeySetRefusal {
    /// The [`KeySetError`] code, or `conflict` for a registration of
    /// another key set than the one the holder registered.
    pub error: String,
}

/// `POST /v2/account/move` body (decision D17).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccountMoveRequest {
    /// The address the move leaves.
    pub from: String,
    /// The address it reaches.
    pub to: String,
    /// The signed move statement, lowercase hex.
    pub statement_hex: String,
}

/// The address a `wq…` account takes from its first key set: SHA-256 of
/// `"warren/account-id/v2"` and the statement encoding of the key set with
/// an empty subject at generation 1.
#[must_use]
pub fn keyset_account_id(keys: &[AnchorKey]) -> [u8; ACCOUNT_ID_LEN] {
    let body = SuccessionStatement {
        subject: Vec::new(),
        generation: 1,
        keys: keys.to_vec(),
    }
    .encode();
    let digest = Sha256::new()
        .chain_update(KEYSET_ID_DOMAIN)
        .chain_update(&body)
        .finalize();
    let mut id = [0u8; ACCOUNT_ID_LEN];
    id.copy_from_slice(&digest);
    id
}

/// A key holder's current key set, as a server holds it after verifying
/// its chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySet {
    holder: KeyHolder,
    address: AccountAddress,
    generation: u64,
    keys: Vec<AnchorKey>,
}

impl KeySet {
    /// The holder kind.
    #[must_use]
    pub const fn holder(&self) -> KeyHolder {
        self.holder
    }

    /// The address.
    #[must_use]
    pub const fn address(&self) -> &AccountAddress {
        &self.address
    }

    /// The generation of the set.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// The keys.
    #[must_use]
    pub fn keys(&self) -> &[AnchorKey] {
        &self.keys
    }

    /// The key that authenticates the holder.
    #[must_use]
    pub fn login_key(&self) -> Option<&PublicKey> {
        self.keys
            .iter()
            .find(|key| key.purpose == KeyPurpose::Objects)
            .map(|key| &key.key)
    }

    /// The statement body of the set, as a server stores it.
    #[must_use]
    pub fn statement_body(&self) -> Vec<u8> {
        SuccessionStatement {
            subject: self.address.id().to_vec(),
            generation: self.generation,
            keys: self.keys.clone(),
        }
        .encode()
    }

    /// A set the server stored with [`Self::statement_body`] after verifying
    /// it: no signature is checked here, the shape and the subject are.
    ///
    /// # Errors
    ///
    /// [`KeySetError::Malformed`], [`KeySetError::WrongSubject`] or
    /// [`KeySetError::BadKeySet`].
    pub fn from_stored(
        holder: KeyHolder,
        address: AccountAddress,
        statement_body: &[u8],
    ) -> Result<Self, KeySetError> {
        let statement =
            SuccessionStatement::decode(statement_body).map_err(|_| KeySetError::Malformed)?;
        if statement.subject.as_slice() != address.id() {
            return Err(KeySetError::WrongSubject);
        }
        if !holder.accepts_shape(&statement.keys) {
            return Err(KeySetError::BadKeySet);
        }
        Ok(Self {
            holder,
            address,
            generation: statement.generation,
            keys: statement.keys,
        })
    }

    /// Verify an object of the holder (a login, a revocation) under its
    /// login row: only the key that signs objects counts.
    ///
    /// # Errors
    ///
    /// The [`SetRefusal`] of the policy clause left uncovered.
    pub fn verify_object(&self, body: &[u8], set: &SignatureSet) -> Result<(), SetRefusal> {
        evaluate(
            &self.keys,
            &self.holder.login_row(),
            body,
            set,
            Verification::Object,
        )
    }

    /// The set after one signed succession statement.
    ///
    /// # Errors
    ///
    /// [`KeySetError::Succession`] for a statement the chain refuses,
    /// [`KeySetError::BadKeySet`] for a new set of a shape the holder may
    /// not hold.
    pub fn apply_succession(&self, signed: &[u8]) -> Result<Self, KeySetError> {
        let mut anchor = TrustAnchor::new(
            self.address.id().to_vec(),
            self.generation,
            self.keys.clone(),
        );
        anchor
            .apply(&self.holder.succession_row(), signed)
            .map_err(KeySetError::Succession)?;
        if !self.holder.accepts_shape(anchor.keys()) {
            return Err(KeySetError::BadKeySet);
        }
        Ok(Self {
            holder: self.holder,
            address: self.address,
            generation: anchor.generation(),
            keys: anchor.keys().to_vec(),
        })
    }
}

/// Verify a registration: generation 1 of `address`, held by `holder`.
///
/// # Errors
///
/// The [`KeySetError`] of the first check that fails, in this order: the
/// statement decodes, names the address at generation 1 and a key set of
/// the holder's shape; the address signed it (a `wb…` address) or is the
/// hash of its key set (a `wq…` address); the new login key signed it.
pub fn verify_registration(
    holder: KeyHolder,
    address: &AccountAddress,
    signed: &[u8],
) -> Result<KeySet, KeySetError> {
    let signed = SignedSuccession::decode(signed).map_err(|_| KeySetError::Malformed)?;
    let statement = SuccessionStatement::decode(signed.statement_bytes())
        .map_err(|_| KeySetError::Malformed)?;
    if statement.subject.as_slice() != address.id() {
        return Err(KeySetError::WrongSubject);
    }
    if statement.generation != 1 {
        return Err(KeySetError::WrongGeneration);
    }
    if !holder.accepts_shape(&statement.keys) {
        return Err(KeySetError::BadKeySet);
    }
    match address {
        AccountAddress::Legacy(id) => {
            let address_key = PublicKey::decode(SigAlg::FROZEN_FORMATS, id)
                .map_err(|_| KeySetError::MissingAddressSignature)?;
            // The address key is generation 0, a frozen-format key: its row
            // is the legacy one, named here and readable from no field.
            evaluate(
                &[AnchorKey {
                    key: address_key,
                    purpose: KeyPurpose::Objects,
                }],
                &PolicyRow::frozen_legacy(vec![SigAlg::FROZEN_FORMATS]),
                signed.statement_bytes(),
                signed.signatures(),
                Verification::Succession,
            )
            .map_err(|_| KeySetError::MissingAddressSignature)?;
        }
        AccountAddress::KeySet(id) => {
            if keyset_account_id(&statement.keys) != *id {
                return Err(KeySetError::WrongSubject);
            }
        }
    }
    evaluate(
        &statement.keys,
        &holder.login_row(),
        signed.statement_bytes(),
        signed.signatures(),
        Verification::Object,
    )
    .map_err(|_| KeySetError::MissingProofOfPossession)?;
    Ok(KeySet {
        holder,
        address: *address,
        generation: 1,
        keys: statement.keys,
    })
}

/// The keys a holder signs with, derived from its seed (plan rule R7).
pub struct HolderKeys {
    holder: KeyHolder,
    login: SigningKey,
}

impl core::fmt::Debug for HolderKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HolderKeys")
            .field("holder", &self.holder)
            .finish_non_exhaustive()
    }
}

impl HolderKeys {
    /// Derive the login key of `holder` from its 32-byte seed: an account's
    /// wallet seed, a node's seed, an administrator's seed.
    ///
    /// # Errors
    ///
    /// As [`SigningKey::derive`].
    pub fn derive(
        holder: KeyHolder,
        seed: &warrenguard_suite::signature::HolderSeed,
    ) -> Result<Self, KeyError> {
        let login = SigningKey::derive(
            seed,
            holder.key_class()?,
            holder.login_suite(),
            KeyPurpose::Objects,
        )?;
        Ok(Self { holder, login })
    }

    /// The account anchor of a wallet seed: the hash-based key that signs
    /// the successions of the account's key set and nothing else. Slow to
    /// derive (a hash-based key generation): derive it when a statement
    /// needs it, not at every start.
    ///
    /// # Errors
    ///
    /// As [`SigningKey::derive`].
    pub fn derive_account_anchor(
        seed: &warrenguard_suite::signature::HolderSeed,
    ) -> Result<SigningKey, KeyError> {
        SigningKey::derive(
            seed,
            KeyClass::IDENTITY,
            SigAlg::ACCOUNT_HASH_ANCHOR,
            KeyPurpose::SuccessionOnly,
        )
    }

    /// The holder kind.
    #[must_use]
    pub const fn holder(&self) -> KeyHolder {
        self.holder
    }

    /// The login key.
    #[must_use]
    pub const fn login(&self) -> &SigningKey {
        &self.login
    }

    /// The key set a registration names: the login key, and for an
    /// account the public half of its anchor.
    ///
    /// # Errors
    ///
    /// [`KeySetError::BadKeySet`] when an account is given no anchor, or
    /// another holder is given one.
    pub fn key_set(&self, anchor: Option<&PublicKey>) -> Result<Vec<AnchorKey>, KeySetError> {
        let mut keys = vec![AnchorKey {
            key: self.login.public_key().clone(),
            purpose: KeyPurpose::Objects,
        }];
        if let Some(anchor) = anchor {
            keys.push(AnchorKey {
                key: anchor.clone(),
                purpose: KeyPurpose::SuccessionOnly,
            });
        }
        if self.holder.accepts_shape(&keys) {
            Ok(keys)
        } else {
            Err(KeySetError::BadKeySet)
        }
    }

    /// The registration of a `wb…` address: generation 1 naming
    /// [`Self::key_set`], signed by the address key (from its 32-byte
    /// Ed25519 seed) and by the login key.
    ///
    /// # Errors
    ///
    /// [`KeySetError::BadKeySet`] as [`Self::key_set`],
    /// [`KeySetError::Malformed`] when a key cannot sign.
    pub fn register_legacy_address(
        &self,
        address_key_seed: &[u8],
        anchor: Option<&PublicKey>,
        hedges: [Hedge; 2],
    ) -> Result<Vec<u8>, KeySetError> {
        let address_key = SigningKey::from_key_material(
            SigAlg::FROZEN_FORMATS,
            KeyPurpose::Objects,
            address_key_seed,
        )
        .map_err(|_| KeySetError::Malformed)?;
        let statement = SuccessionStatement {
            subject: address_key.public_key().as_bytes().to_vec(),
            generation: 1,
            keys: self.key_set(anchor)?,
        };
        let [address_hedge, login_hedge] = hedges;
        SignedSuccession::sign(
            &statement,
            &[(&address_key, address_hedge), (&self.login, login_hedge)],
        )
        .map(|signed| signed.encode())
        .map_err(|_| KeySetError::Malformed)
    }

    /// The `wq…` address of this holder's first key set and its
    /// registration, signed by the login key alone.
    ///
    /// # Errors
    ///
    /// As [`Self::register_legacy_address`].
    pub fn register_keyset_address(
        &self,
        anchor: Option<&PublicKey>,
        hedge: Hedge,
    ) -> Result<(AccountAddress, Vec<u8>), KeySetError> {
        let keys = self.key_set(anchor)?;
        let id = keyset_account_id(&keys);
        let statement = SuccessionStatement {
            subject: id.to_vec(),
            generation: 1,
            keys,
        };
        let signed = SignedSuccession::sign(&statement, &[(&self.login, hedge)])
            .map_err(|_| KeySetError::Malformed)?;
        Ok((AccountAddress::KeySet(id), signed.encode()))
    }
}

/// A move of an account to another (decision D17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MoveStatement {
    /// The account the move leaves, closed once it is applied.
    pub from: [u8; ACCOUNT_ID_LEN],
    /// The generation of its key set the statement was signed under.
    pub from_generation: u64,
    /// The account the move reaches.
    pub to: [u8; ACCOUNT_ID_LEN],
    /// The generation of its key set the statement was signed under.
    pub to_generation: u64,
}

impl MoveStatement {
    /// The body both key sets sign: `"warren/account-move/v1"` then postcard
    /// `{from: bytes, from_generation: u64, to: bytes, to_generation: u64}`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MOVE_DOMAIN.to_vec();
        put_bytes(&mut out, &self.from);
        put_varint(&mut out, self.from_generation);
        put_bytes(&mut out, &self.to);
        put_varint(&mut out, self.to_generation);
        out
    }

    /// Decode a body, which must be consumed whole.
    ///
    /// # Errors
    ///
    /// [`KeySetError::Malformed`] for anything else.
    pub fn decode(body: &[u8]) -> Result<Self, KeySetError> {
        let mut rest = body
            .strip_prefix(MOVE_DOMAIN)
            .ok_or(KeySetError::Malformed)?;
        let from = take_id(&mut rest)?;
        let from_generation = take_varint(&mut rest)?;
        let to = take_id(&mut rest)?;
        let to_generation = take_varint(&mut rest)?;
        if !rest.is_empty() {
            return Err(KeySetError::Malformed);
        }
        Ok(Self {
            from,
            from_generation,
            to,
            to_generation,
        })
    }

    /// The signed form, postcard `{statement: bytes, signatures: set}`:
    /// signed by the old account's login key and anchor and by the new
    /// account's login key, each with its hedge.
    ///
    /// # Errors
    ///
    /// [`KeySetError::Malformed`] when a key cannot sign.
    pub fn sign(&self, signers: &[(&SigningKey, Hedge)]) -> Result<Vec<u8>, KeySetError> {
        let body = self.encode();
        let mut set = SignatureSet::default();
        for (key, hedge) in signers {
            set.sign(key, &body, hedge)
                .map_err(|_| KeySetError::Malformed)?;
        }
        let mut out = Vec::new();
        put_bytes(&mut out, &body);
        out.extend(set.encode().map_err(|_| KeySetError::Malformed)?);
        Ok(out)
    }
}

/// Verify a signed move from `old` to `new`, both accounts at the
/// generations the server holds.
///
/// # Errors
///
/// [`KeySetError::Malformed`], [`KeySetError::NotMovable`] (same account,
/// another holder kind), [`KeySetError::WrongSubject`] (a statement about
/// other accounts), [`KeySetError::StaleGeneration`],
/// [`KeySetError::OldAccountNotSigned`] (the old key set under its
/// succession row, its anchor included) or
/// [`KeySetError::NewAccountNotSigned`] (the new login key).
pub fn verify_move(
    old: &KeySet,
    new: &KeySet,
    signed: &[u8],
) -> Result<MoveStatement, KeySetError> {
    let mut rest = signed;
    let body = take_bytes(&mut rest)?;
    let set = SignatureSet::decode(rest).map_err(|_| KeySetError::Malformed)?;
    let statement = MoveStatement::decode(body)?;
    if old.holder != KeyHolder::Account
        || new.holder != KeyHolder::Account
        || old.address.id() == new.address.id()
    {
        return Err(KeySetError::NotMovable);
    }
    if statement.from != *old.address.id() || statement.to != *new.address.id() {
        return Err(KeySetError::WrongSubject);
    }
    if statement.from_generation != old.generation || statement.to_generation != new.generation {
        return Err(KeySetError::StaleGeneration);
    }
    evaluate(
        &old.keys,
        &old.holder.succession_row(),
        body,
        &set,
        Verification::Succession,
    )
    .map_err(|_| KeySetError::OldAccountNotSigned)?;
    new.verify_object(body, &set)
        .map_err(|_| KeySetError::NewAccountNotSigned)?;
    Ok(statement)
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// A postcard varint `u64`, read as postcard reads it (and as the
/// statement decoder of the suite does): at most ten bytes, the value within
/// 64 bits; a non-minimal encoding is accepted.
fn take_varint(rest: &mut &[u8]) -> Result<u64, KeySetError> {
    let mut value: u64 = 0;
    for index in 0..10 {
        let (&byte, tail) = rest.split_first().ok_or(KeySetError::Malformed)?;
        *rest = tail;
        let group = u64::from(byte & 0x7f);
        if index == 9 && group > 1 {
            return Err(KeySetError::Malformed);
        }
        value |= group << (7 * index);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(KeySetError::Malformed)
}

fn take_bytes<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], KeySetError> {
    let len = usize::try_from(take_varint(rest)?).map_err(|_| KeySetError::Malformed)?;
    if rest.len() < len {
        return Err(KeySetError::Malformed);
    }
    let (bytes, tail) = rest.split_at(len);
    *rest = tail;
    Ok(bytes)
}

fn take_id(rest: &mut &[u8]) -> Result<[u8; ACCOUNT_ID_LEN], KeySetError> {
    take_bytes(rest)?
        .try_into()
        .map_err(|_| KeySetError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_varint_round_trips_and_is_read_as_postcard_reads_it() {
        for value in [0u64, 1, 127, 128, 300, u64::from(u32::MAX), u64::MAX] {
            let mut out = Vec::new();
            put_varint(&mut out, value);
            let mut rest = out.as_slice();
            assert_eq!(take_varint(&mut rest), Ok(value));
            assert!(rest.is_empty());
        }
        let mut padded: &[u8] = &[0x80, 0x00];
        assert_eq!(take_varint(&mut padded), Ok(0));
        let mut endless: &[u8] = &[0xff; 11];
        assert_eq!(take_varint(&mut endless), Err(KeySetError::Malformed));
        let mut overflow: &[u8] = &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
        assert_eq!(take_varint(&mut overflow), Err(KeySetError::Malformed));
    }

    #[test]
    fn every_holder_kind_round_trips_through_its_text_id() {
        for kind in KeyHolder::ALL {
            assert_eq!(KeyHolder::from_text_id(kind.text_id()), Some(kind));
        }
        assert_eq!(KeyHolder::from_text_id(""), None);
        assert_eq!(KeyHolder::from_text_id("Account"), None);
    }

    #[test]
    fn the_holder_classes_are_their_labels() {
        let label = |kind: KeyHolder| kind.key_class().map(KeyClass::label);
        assert_eq!(label(KeyHolder::Account), Ok("identity"));
        assert_eq!(label(KeyHolder::Node), Ok("node"));
        assert_eq!(label(KeyHolder::Admin), Ok("admin"));
    }
}
