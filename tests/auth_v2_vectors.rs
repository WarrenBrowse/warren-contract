//! Replays the shared golden vectors of authentication `/v2`:
//! `vectors/auth_v2.json`, `vectors/device_revocation_v2.json` and the
//! contract's half of `vectors/forum_login_v3.json` (the login to
//! warren-connect and the session tags of its requests).

use serde::Deserialize;
use warren_contract::account_keys::{KeyHolder, KeySet};
use warren_contract::auth_v2::{
    AUDIENCE_API, AUDIENCE_FORUM, AuthV2Error, HEADER_SESSION, HEADER_TAG, LoginFields,
    LoginRequest, SESSION_TTL_SECS, SessionCredential, SessionGrant, client_label, grant_session,
    login_message, parse_session_id, request_message, sign_login, verify_request_tag,
};
use warren_contract::device_revocation::{signed_message_v2, verify_refusal_v2, verify_v2};
use warren_contract::dto::{AuthRefusal, DeviceId, DeviceRevocationV2, IssuanceRefusal};
use warren_contract::ss58::AccountAddress;
use warrenguard_suite::SigAlg;
use warrenguard_suite::signature::{AnchorKey, KeyPurpose, PublicKey, SuccessionStatement};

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

fn key_set(json: &KeySetJson) -> KeySet {
    let address = AccountAddress::decode(&json.subject).expect("an address");
    let keys = json
        .keys
        .iter()
        .map(|k| AnchorKey {
            key: PublicKey::decode(
                SigAlg::from_text_id(&k.alg).expect("a suite"),
                &hex::decode(&k.public_key_hex).expect("hex"),
            )
            .expect("a key"),
            purpose: if k.purpose == "objects" {
                KeyPurpose::Objects
            } else {
                KeyPurpose::SuccessionOnly
            },
        })
        .collect();
    let body = SuccessionStatement {
        subject: address.id().to_vec(),
        generation: json.generation,
        keys,
    }
    .encode();
    KeySet::from_stored(
        KeyHolder::from_text_id(&json.kind).expect("a kind"),
        address,
        &body,
    )
    .expect("a key set")
}

fn read<T: serde::de::DeserializeOwned>(file: &str) -> T {
    let path = format!("{}/vectors/{file}", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("{path} (git submodule update --init)"));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{file} parses: {e}"))
}

#[derive(Deserialize)]
struct AuthV2 {
    schema: String,
    headers: Headers,
    audiences: Audiences,
    session_ttl_secs: u64,
    signature_window_secs: u64,
    logins: Vec<Login>,
    session: Session,
    refusals: std::collections::BTreeMap<String, Refusal>,
    client_labels: Vec<Label>,
}

#[derive(Deserialize)]
struct Headers {
    session: String,
    tag: String,
    timestamp: String,
    nonce: String,
}

#[derive(Deserialize)]
struct Audiences {
    api: String,
    forum: String,
}

#[derive(Deserialize)]
struct Login {
    name: String,
    verified_at: String,
    key_set: KeySetJson,
    request_json: String,
    verdict: String,
    refusal: Option<String>,
    #[serde(default)]
    message_utf8: Option<String>,
}

#[derive(Deserialize)]
struct Session {
    server_secret_hex: String,
    audience: String,
    session_id_hex: String,
    session_key_hex: String,
    expires_at_unix_secs: u64,
    grant_json: String,
    requests: Vec<TaggedRequest>,
    refusals: Vec<TagRefusal>,
}

#[derive(Deserialize)]
struct TaggedRequest {
    name: String,
    method: String,
    path: String,
    body_utf8: String,
    timestamp: u64,
    nonce_hex: String,
    message_utf8: String,
    tag_hex: String,
    headers: std::collections::BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct TagRefusal {
    name: String,
    verified_at: String,
    method: String,
    path: String,
    timestamp: u64,
    nonce_hex: String,
    body_utf8: String,
    tag_hex: String,
    refusal: String,
}

#[derive(Deserialize)]
struct Refusal {
    status: u16,
    body_utf8: String,
}

#[derive(Deserialize)]
struct Label {
    client: String,
    label: String,
}

fn auth_v2() -> AuthV2 {
    let v: AuthV2 = read("auth_v2.json");
    assert_eq!(v.schema, "auth/v2");
    v
}

#[test]
fn the_constants_are_the_vectors() {
    let v = auth_v2();
    assert_eq!(v.headers.session, HEADER_SESSION);
    assert_eq!(v.headers.tag, HEADER_TAG);
    assert_eq!(v.headers.timestamp, warren_contract::auth::HEADER_TIMESTAMP);
    assert_eq!(v.headers.nonce, warren_contract::auth::HEADER_NONCE);
    assert_eq!(v.audiences.api, AUDIENCE_API);
    assert_eq!(v.audiences.forum, AUDIENCE_FORUM);
    assert_eq!(v.session_ttl_secs, SESSION_TTL_SECS);
    assert_eq!(
        v.signature_window_secs,
        warren_contract::auth::SIGNATURE_WINDOW_SECS
    );
}

#[test]
fn every_login_gets_the_vector_verdict() {
    for login in auth_v2().logins {
        let request: LoginRequest = serde_json::from_str(&login.request_json).expect(&login.name);
        assert_eq!(
            serde_json::to_string(&request).expect("serializes"),
            login.request_json,
            "{}: the login body is byte-stable",
            login.name
        );
        if let Some(message) = &login.message_utf8 {
            let holder = request.holder().expect("a kind");
            assert_eq!(
                login_message(
                    holder,
                    &request.subject,
                    request.device_id.as_ref(),
                    &request.audience,
                    request.timestamp,
                    &request.nonce_hex,
                    &request.client
                )
                .as_deref(),
                Ok(message.as_str()),
                "{}",
                login.name
            );
        }
        let got = request.verify(&login.verified_at, &key_set(&login.key_set));
        match (got, login.verdict.as_str()) {
            (Ok(()), "valid") => {}
            (Err(error), "refused") => {
                assert_eq!(Some(error.to_string()), login.refusal, "{}", login.name);
            }
            (got, want) => panic!("{}: got {got:?}, want {want}", login.name),
        }
    }
}

#[test]
fn a_login_the_contract_signs_verifies_against_the_vector_key_set() {
    // The signing half: a login signed by sign_login verifies under the
    // same rule the vectors replay. The account's login key is derived from
    // the frozen phrase seed of key_derivation_v1.json.
    #[derive(Deserialize)]
    struct Kd {
        vectors: Vec<KdVector>,
    }
    #[derive(Deserialize)]
    struct KdVector {
        name: String,
        wallet_seed_hex: String,
    }
    let kd: Kd = read("key_derivation_v1.json");
    let wallet: [u8; 32] = hex::decode(
        &kd.vectors
            .iter()
            .find(|v| v.name == "twenty_four_words")
            .expect("the 24-word vector")
            .wallet_seed_hex,
    )
    .expect("hex")
    .try_into()
    .expect("32 bytes");
    let keys = warren_contract::account_keys::HolderKeys::derive(
        KeyHolder::Account,
        &warrenguard_suite::signature::HolderSeed::from_bytes(wallet),
    )
    .expect("account keys");
    let v = auth_v2();
    let login = v
        .logins
        .iter()
        .find(|l| l.name == "an_account_logs_in_with_its_composite_key")
        .expect("the case");
    let set = key_set(&login.key_set);
    let device = DeviceId::from_bytes([5; 16]);
    let request = sign_login(
        keys.login(),
        &LoginFields {
            kind: KeyHolder::Account,
            subject: &set.address().encode(),
            device: Some(&device),
            audience: AUDIENCE_API,
            timestamp: 1,
            nonce: [7; 16],
            client: "warren-sdk-rs/0.1.0",
        },
        &[9; 32],
    )
    .expect("signs");
    assert_eq!(request.verify(AUDIENCE_API, &set), Ok(()));
    assert_eq!(
        request.verify(AUDIENCE_FORUM, &set),
        Err(AuthV2Error::WrongAudience)
    );
}

#[test]
fn the_session_grant_and_every_request_tag_are_the_vectors() {
    let s = auth_v2().session;
    let secret = hex::decode(&s.server_secret_hex).expect("hex");
    let id = parse_session_id(&s.session_id_hex).expect("an id");
    let grant = grant_session(&secret, &s.audience, &id, s.expires_at_unix_secs);
    assert_eq!(grant.session_key_hex, s.session_key_hex);
    assert_eq!(
        serde_json::to_string(&grant).expect("serializes"),
        s.grant_json
    );
    let parsed: SessionGrant = serde_json::from_str(&s.grant_json).expect("parses");
    let credential = SessionCredential::from_grant(&parsed, &s.audience).expect("a credential");
    for r in &s.requests {
        assert_eq!(
            request_message(
                &s.audience,
                &r.method,
                &r.path,
                r.timestamp,
                &r.nonce_hex,
                r.body_utf8.as_bytes()
            ),
            r.message_utf8,
            "{}",
            r.name
        );
        let nonce: [u8; 16] = hex::decode(&r.nonce_hex)
            .expect("hex")
            .try_into()
            .expect("16 bytes");
        let headers = credential.sign_request(
            &r.method,
            &r.path,
            r.body_utf8.as_bytes(),
            r.timestamp,
            nonce,
        );
        assert_eq!(headers.tag_hex, r.tag_hex, "{}", r.name);
        for (name, value) in headers.headers() {
            assert_eq!(
                r.headers.get(name),
                Some(&value),
                "{}: header {name}",
                r.name
            );
        }
        assert_eq!(
            verify_request_tag(
                &secret,
                &s.audience,
                &id,
                &r.method,
                &r.path,
                r.timestamp,
                &r.nonce_hex,
                r.body_utf8.as_bytes(),
                &r.tag_hex
            ),
            Ok(()),
            "{}",
            r.name
        );
    }
}

#[test]
fn a_session_credential_is_refused_on_another_audience() {
    let s = auth_v2().session;
    let secret = hex::decode(&s.server_secret_hex).expect("hex");
    let id = parse_session_id(&s.session_id_hex).expect("an id");
    for r in &s.refusals {
        let got = verify_request_tag(
            &secret,
            &r.verified_at,
            &id,
            &r.method,
            &r.path,
            r.timestamp,
            &r.nonce_hex,
            r.body_utf8.as_bytes(),
            &r.tag_hex,
        );
        assert_eq!(
            got.map_err(|e| e.to_string()),
            Err(r.refusal.clone()),
            "{}",
            r.name
        );
    }
}

#[test]
fn the_refusal_bodies_are_the_contracts() {
    let refusals = auth_v2().refusals;
    for (code, variant) in [
        ("update_required", AuthRefusal::UpdateRequired),
        ("session_expired", AuthRefusal::SessionExpired),
        ("not_registered", AuthRefusal::NotRegistered),
        ("account_closed", AuthRefusal::AccountClosed),
        ("clock_skew", AuthRefusal::ClockSkew),
    ] {
        let want = refusals.get(code).expect(code);
        assert_eq!(want.status, 401);
        assert_eq!(
            serde_json::to_string(&variant).expect("serializes"),
            want.body_utf8
        );
        assert_eq!(
            serde_json::from_str::<AuthRefusal>(&want.body_utf8).ok(),
            Some(variant)
        );
    }
}

#[test]
fn every_client_label_is_the_vectors() {
    for l in auth_v2().client_labels {
        assert_eq!(client_label(&l.client), l.label, "{}", l.client);
    }
}

#[derive(Deserialize)]
struct RevocationV2 {
    schema: String,
    account: KeySetJson,
    device_id: String,
    revoked_at_unix_secs: u64,
    message_hex: String,
    statement_json: String,
    refusal_json: String,
    cases: Vec<RevocationCase>,
}

#[derive(Deserialize)]
struct RevocationCase {
    name: String,
    key_set: KeySetJson,
    device_id: String,
    statement_json: String,
    verdict: String,
    refusal: Option<String>,
}

fn device(text: &str) -> DeviceId {
    DeviceId::try_from(text.to_owned()).expect("a device id")
}

#[test]
fn the_v2_revocation_is_the_vectors() {
    let v: RevocationV2 = read("device_revocation_v2.json");
    assert_eq!(v.schema, "device_revocation/v2");
    let account = key_set(&v.account);
    assert_eq!(
        hex::encode(signed_message_v2(
            account.address(),
            &device(&v.device_id),
            v.revoked_at_unix_secs
        )),
        v.message_hex
    );
    let statement: DeviceRevocationV2 = serde_json::from_str(&v.statement_json).expect("parses");
    assert_eq!(
        serde_json::to_string(&statement).expect("serializes"),
        v.statement_json
    );
    let refusal = IssuanceRefusal::DeviceRevoked {
        revocation: None,
        revocation_v2: Some(statement),
    };
    assert_eq!(
        serde_json::to_string(&refusal).expect("serializes"),
        v.refusal_json
    );
    assert_eq!(
        verify_refusal_v2(&refusal, &account, &device(&v.device_id)),
        Ok(())
    );
    for case in v.cases {
        let statement: DeviceRevocationV2 =
            serde_json::from_str(&case.statement_json).expect(&case.name);
        let got = verify_v2(
            &statement,
            &key_set(&case.key_set),
            &device(&case.device_id),
        );
        match (got, case.verdict.as_str()) {
            (Ok(()), "valid") => {}
            (Err(error), "refused") => {
                let code = match error {
                    warren_contract::device_revocation::DeviceRevocationError::Malformed => {
                        "malformed"
                    }
                    warren_contract::device_revocation::DeviceRevocationError::BadSignature => {
                        "bad_signature"
                    }
                    other => panic!("{}: unexpected {other:?}", case.name),
                };
                assert_eq!(Some(code.to_owned()), case.refusal, "{}", case.name);
            }
            (got, want) => panic!("{}: got {got:?}, want {want}", case.name),
        }
    }
}

#[derive(Deserialize)]
struct RevocationV2History {
    schema: String,
    account: KeySetJson,
    device_id: String,
    succession_hex: String,
    statement_json: String,
    refusal_json: String,
    cases: Vec<RevocationCase>,
}

#[test]
fn the_v2_revocation_after_a_succession_is_the_vectors() {
    let v: RevocationV2History = read("device_revocation_v2_history.json");
    assert_eq!(v.schema, "device_revocation_v2_history/1");
    let account = key_set(&v.account);
    let statement: DeviceRevocationV2 = serde_json::from_str(&v.statement_json).expect("parses");
    assert_eq!(statement.key_history, vec![v.succession_hex.clone()]);
    assert_eq!(
        serde_json::to_string(&statement).expect("serializes"),
        v.statement_json
    );
    let refusal = IssuanceRefusal::DeviceRevoked {
        revocation: None,
        revocation_v2: Some(statement),
    };
    assert_eq!(
        serde_json::to_string(&refusal).expect("serializes"),
        v.refusal_json
    );
    assert_eq!(
        verify_refusal_v2(&refusal, &account, &device(&v.device_id)),
        Ok(())
    );
    assert_eq!(v.cases.len(), 6);
    for case in v.cases {
        let statement: DeviceRevocationV2 =
            serde_json::from_str(&case.statement_json).expect(&case.name);
        let got = verify_v2(
            &statement,
            &key_set(&case.key_set),
            &device(&case.device_id),
        )
        .map_err(|error| match error {
            warren_contract::device_revocation::DeviceRevocationError::Malformed => "malformed",
            warren_contract::device_revocation::DeviceRevocationError::BadSignature => {
                "bad_signature"
            }
            other => panic!("{}: unexpected {other:?}", case.name),
        });
        let want = if case.verdict == "valid" {
            Ok(())
        } else {
            Err(case.refusal.as_deref().expect("a refusal"))
        };
        assert_eq!(got, want, "{}", case.name);
    }
}

#[derive(Deserialize)]
struct ForumV3 {
    schema: String,
    login: ForumLogin,
    session: ForumSession,
    requests: Vec<TaggedRequest>,
    session_from_another_audience: ForumCross,
    responses: std::collections::BTreeMap<String, ForumAnswer>,
}

#[derive(Deserialize)]
struct ForumLogin {
    path: String,
    key_set: KeySetJson,
    message_utf8: String,
    request_json: String,
}

#[derive(Deserialize)]
struct ForumSession {
    server_secret_hex: String,
    session_id_hex: String,
    grant_json: String,
}

#[derive(Deserialize)]
struct ForumCross {
    tag_hex: String,
    of_request: String,
    refusal: String,
}

#[derive(Deserialize)]
struct ForumAnswer {
    status: u16,
    body_utf8: String,
}

#[test]
fn the_forum_login_v3_is_a_login_at_the_forum_audience() {
    let v: ForumV3 = read("forum_login_v3.json");
    assert_eq!(v.schema, "forum_login/v3");
    assert_eq!(v.login.path, "/v2/auth/login");
    let request: LoginRequest = serde_json::from_str(&v.login.request_json).expect("parses");
    let account = key_set(&v.login.key_set);
    assert_eq!(request.verify(AUDIENCE_FORUM, &account), Ok(()));
    assert_eq!(
        request.verify(AUDIENCE_API, &account),
        Err(AuthV2Error::WrongAudience)
    );
    assert_eq!(
        login_message(
            KeyHolder::Account,
            &request.subject,
            request.device_id.as_ref(),
            &request.audience,
            request.timestamp,
            &request.nonce_hex,
            &request.client
        )
        .as_deref(),
        Ok(v.login.message_utf8.as_str())
    );
    let secret = hex::decode(&v.session.server_secret_hex).expect("hex");
    let id = parse_session_id(&v.session.session_id_hex).expect("an id");
    let grant: SessionGrant = serde_json::from_str(&v.session.grant_json).expect("parses");
    let credential = SessionCredential::from_grant(&grant, AUDIENCE_FORUM).expect("a credential");
    for r in &v.requests {
        let nonce: [u8; 16] = hex::decode(&r.nonce_hex)
            .expect("hex")
            .try_into()
            .expect("16 bytes");
        let headers = credential.sign_request(
            &r.method,
            &r.path,
            r.body_utf8.as_bytes(),
            r.timestamp,
            nonce,
        );
        assert_eq!(headers.tag_hex, r.tag_hex, "{}", r.name);
        assert_eq!(
            verify_request_tag(
                &secret,
                AUDIENCE_FORUM,
                &id,
                &r.method,
                &r.path,
                r.timestamp,
                &r.nonce_hex,
                r.body_utf8.as_bytes(),
                &r.tag_hex
            ),
            Ok(())
        );
    }
    let cross = &v.session_from_another_audience;
    let of = v
        .requests
        .iter()
        .find(|r| r.name == cross.of_request)
        .expect("the request");
    assert_eq!(
        verify_request_tag(
            &secret,
            AUDIENCE_FORUM,
            &id,
            &of.method,
            &of.path,
            of.timestamp,
            &of.nonce_hex,
            of.body_utf8.as_bytes(),
            &cross.tag_hex
        )
        .map_err(|e| e.to_string()),
        Err(cross.refusal.clone())
    );
    for (code, answer) in &v.responses {
        assert_eq!(answer.status, 401);
        let parsed: AuthRefusal = serde_json::from_str(&answer.body_utf8).expect(code);
        assert_eq!(
            serde_json::to_string(&parsed).expect("serializes"),
            answer.body_utf8
        );
    }
}
