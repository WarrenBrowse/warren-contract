//! Replays the shared golden vector `vectors/account_keys_v1.json`: the two
//! address forms, registration of every key holder, the succession of an
//! account's key set and the account move (decision D17).

use serde::Deserialize;
use warren_contract::account_keys::{
    HolderKeys, KeyHolder, KeySet, KeySetError, keyset_account_id, verify_move, verify_registration,
};
use warren_contract::ss58::AccountAddress;
use warrenguard_suite::SigAlg;
use warrenguard_suite::signature::{AnchorKey, HolderSeed, KeyPurpose, PublicKey};

#[derive(Deserialize)]
struct Vectors {
    schema: String,
    ss58_prefixes: Prefixes,
    addresses: Vec<Address>,
    registrations: Vec<Registration>,
    successions: Vec<Succession>,
    moves: Vec<Move>,
}

#[derive(Deserialize)]
struct Prefixes {
    legacy: u16,
    keyset: u16,
}

#[derive(Deserialize)]
struct Address {
    name: String,
    form: String,
    id_hex: String,
    address: String,
    #[serde(default)]
    key_set: Option<Vec<KeyJson>>,
}

#[derive(Deserialize, Clone)]
struct KeyJson {
    alg: String,
    purpose: String,
    public_key_hex: String,
}

#[derive(Deserialize, Clone)]
struct KeySetJson {
    kind: String,
    subject: String,
    generation: u64,
    keys: Vec<KeyJson>,
}

#[derive(Deserialize)]
struct Registration {
    name: String,
    kind: String,
    subject: String,
    signed_hex: String,
    verdict: String,
    refusal: Option<String>,
    key_set: Option<KeySetJson>,
    request_json: String,
}

#[derive(Deserialize)]
struct Succession {
    name: String,
    from: KeySetJson,
    signed_hex: String,
    verdict: String,
    refusal: Option<String>,
    reached: Option<KeySetJson>,
}

#[derive(Deserialize)]
struct Move {
    name: String,
    old: KeySetJson,
    new: KeySetJson,
    signed_hex: String,
    verdict: String,
    refusal: Option<String>,
    request_json: String,
}

fn vectors() -> Vectors {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/account_keys_v1.json");
    let raw = std::fs::read_to_string(path)
        .expect("vectors/account_keys_v1.json (git submodule update --init)");
    let v: Vectors = serde_json::from_str(&raw).expect("account_keys_v1.json parses");
    assert_eq!(v.schema, "account_keys/v1");
    v
}

fn anchor_keys(keys: &[KeyJson]) -> Vec<AnchorKey> {
    keys.iter()
        .map(|k| AnchorKey {
            key: PublicKey::decode(
                SigAlg::from_text_id(&k.alg).expect("a registered suite"),
                &hex::decode(&k.public_key_hex).expect("hex"),
            )
            .expect("a key its decoder accepts"),
            purpose: match k.purpose.as_str() {
                "objects" => KeyPurpose::Objects,
                "succession_only" => KeyPurpose::SuccessionOnly,
                other => panic!("unknown purpose {other}"),
            },
        })
        .collect()
}

fn key_set(json: &KeySetJson) -> KeySet {
    let address = AccountAddress::decode(&json.subject).expect("an address");
    let statement = warrenguard_suite::signature::SuccessionStatement {
        subject: address.id().to_vec(),
        generation: json.generation,
        keys: anchor_keys(&json.keys),
    };
    KeySet::from_stored(
        KeyHolder::from_text_id(&json.kind).expect("a kind"),
        address,
        &statement.encode(),
    )
    .expect("a stored key set")
}

fn same(got: &KeySet, want: &KeySetJson) -> bool {
    got.holder().text_id() == want.kind
        && got.address().encode() == want.subject
        && got.generation() == want.generation
        && got.keys() == anchor_keys(&want.keys).as_slice()
}

fn code(error: &KeySetError) -> String {
    error.to_string()
}

#[test]
fn the_prefixes_are_the_contracts() {
    let v = vectors();
    assert_eq!(
        v.ss58_prefixes.legacy,
        warren_contract::ss58::WARREN_SS58_PREFIX
    );
    assert_eq!(
        v.ss58_prefixes.keyset,
        warren_contract::ss58::WARREN_KEYSET_SS58_PREFIX
    );
}

#[test]
fn a_v2_address_is_32_bytes_and_round_trips_ss58() {
    for a in vectors().addresses {
        let decoded = AccountAddress::decode(&a.address).expect(&a.name);
        assert_eq!(hex::encode(decoded.id()), a.id_hex, "{}", a.name);
        let form = match decoded {
            AccountAddress::Legacy(_) => "legacy",
            AccountAddress::KeySet(_) => "keyset",
        };
        assert_eq!(form, a.form, "{}", a.name);
        assert_eq!(decoded.encode(), a.address, "{}", a.name);
        if let Some(keys) = &a.key_set {
            assert_eq!(
                hex::encode(keyset_account_id(&anchor_keys(keys))),
                a.id_hex,
                "{}: a wq address is the hash of its first key set",
                a.name
            );
        }
    }
}

#[test]
fn every_registration_gets_the_vector_verdict() {
    for r in vectors().registrations {
        let holder = KeyHolder::from_text_id(&r.kind).expect("a kind");
        let address = AccountAddress::decode(&r.subject).expect("an address");
        let signed = hex::decode(&r.signed_hex).expect("hex");
        let got = verify_registration(holder, &address, &signed);
        match (&got, r.verdict.as_str()) {
            (Ok(keys), "valid") => assert!(
                same(
                    keys,
                    r.key_set.as_ref().expect("a valid case names its set")
                ),
                "{}",
                r.name
            ),
            (Err(error), "refused") => {
                assert_eq!(Some(code(error)), r.refusal, "{}", r.name);
            }
            _ => panic!("{}: got {got:?}, want {}", r.name, r.verdict),
        }
        let request: warren_contract::account_keys::KeyStatementRequest =
            serde_json::from_str(&r.request_json).expect("request parses");
        assert_eq!(
            serde_json::to_string(&request).expect("serializes"),
            r.request_json,
            "{}: the request body is byte-stable",
            r.name
        );
    }
}

#[test]
fn registering_a_pq_key_requires_a_signature_by_both_keys() {
    let v = vectors();
    let refusals: Vec<_> = v
        .registrations
        .iter()
        .filter(|r| {
            r.name == "registering_a_pq_key_requires_a_signature_by_both_keys"
                || r.name == "a_registration_without_the_address_key_is_refused"
        })
        .map(|r| r.refusal.clone())
        .collect();
    assert_eq!(
        refusals,
        vec![
            Some("missing_proof_of_possession".to_owned()),
            Some("missing_address_signature".to_owned())
        ]
    );
}

#[test]
fn every_succession_gets_the_vector_verdict() {
    for s in vectors().successions {
        let from = key_set(&s.from);
        let got = from.apply_succession(&hex::decode(&s.signed_hex).expect("hex"));
        match (&got, s.verdict.as_str()) {
            (Ok(reached), "valid") => {
                assert!(
                    same(reached, s.reached.as_ref().expect("reached")),
                    "{}",
                    s.name
                );
            }
            (Err(error), "refused") => assert_eq!(Some(code(error)), s.refusal, "{}", s.name),
            _ => panic!("{}: got {got:?}, want {}", s.name, s.verdict),
        }
    }
}

#[test]
fn a_key_succession_without_the_anchor_signature_is_refused() {
    let v = vectors();
    let case = v
        .successions
        .iter()
        .find(|s| s.name == "a_key_succession_without_the_anchor_signature_is_refused")
        .expect("the case");
    let got = key_set(&case.from).apply_succession(&hex::decode(&case.signed_hex).expect("hex"));
    assert_eq!(
        got.map(|_| ()).map_err(|e| e.to_string()),
        Err("uncovered:family:hash_functions:no_signature".to_owned()),
        "the composite alone must not name its successor"
    );
}

#[test]
fn every_move_gets_the_vector_verdict() {
    for m in vectors().moves {
        let got = verify_move(
            &key_set(&m.old),
            &key_set(&m.new),
            &hex::decode(&m.signed_hex).expect("hex"),
        );
        match (&got, m.verdict.as_str()) {
            (Ok(statement), "valid") => {
                assert_eq!(
                    statement.from.as_slice(),
                    key_set(&m.old).address().id(),
                    "{}",
                    m.name
                );
                assert_eq!(
                    statement.to.as_slice(),
                    key_set(&m.new).address().id(),
                    "{}",
                    m.name
                );
            }
            (Err(error), "refused") => assert_eq!(Some(code(error)), m.refusal, "{}", m.name),
            _ => panic!("{}: got {got:?}, want {}", m.name, m.verdict),
        }
        let request: warren_contract::account_keys::AccountMoveRequest =
            serde_json::from_str(&m.request_json).expect("request parses");
        assert_eq!(
            serde_json::to_string(&request).expect("serializes"),
            m.request_json
        );
    }
}

#[test]
fn the_contract_signs_registrations_the_vectors_accept() {
    // The client side: derive the login key from a seed, sign a registration
    // of a wb address and of a wq address; both verify where the vectors'
    // do, whatever hedges the client drew.
    let seed = HolderSeed::from_bytes([0x42; 32]);
    let keys = HolderKeys::derive(KeyHolder::Node, &seed).expect("node keys");
    let address_seed = [0x24u8; 32];
    let signed = keys
        .register_legacy_address(&address_seed, None, [[1; 32], [2; 32]])
        .expect("a registration");
    let address_key = warrenguard_suite::signature::SigningKey::from_key_material(
        SigAlg::Ed25519Legacy,
        KeyPurpose::Objects,
        &address_seed,
    )
    .expect("the address key");
    let address = AccountAddress::Legacy(
        address_key
            .public_key()
            .as_bytes()
            .try_into()
            .expect("32 bytes"),
    );
    let set = verify_registration(KeyHolder::Node, &address, &signed).expect("verifies");
    assert_eq!(set.generation(), 1);
    assert_eq!(
        verify_registration(KeyHolder::Account, &address, &signed),
        Err(KeySetError::BadKeySet),
        "a node's set is not an account's"
    );
    let (keyset_address, signed) = keys
        .register_keyset_address(None, [3; 32])
        .expect("a wq registration");
    assert!(keyset_address.encode().starts_with("wq"));
    assert!(verify_registration(KeyHolder::Node, &keyset_address, &signed).is_ok());
}
