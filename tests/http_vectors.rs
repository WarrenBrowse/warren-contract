//! Golden HTTP `/v1` wire vectors. The DTOs are defined once here and consumed
//! by both the client SDK and the backend, so these freeze the JSON shape: any
//! accidental field rename/retype (which would break the deployed server or the
//! sibling-language SDKs) turns a green build red.

use warren_contract::dto::*;
use warren_contract::ss58;

fn json(v: &impl serde::Serialize) -> serde_json::Value {
    serde_json::to_value(v).unwrap()
}

fn roundtrips<T: serde::Serialize + serde::de::DeserializeOwned>(v: &T) {
    let s = serde_json::to_string(v).unwrap();
    let back: T = serde_json::from_str(&s).unwrap();
    assert_eq!(
        s,
        serde_json::to_string(&back).unwrap(),
        "round-trip changed the JSON"
    );
}

#[test]
fn register_account_request_shape() {
    let addr = ss58::encode(&[0x11; 32]);
    let req = RegisterAccountRequest {
        pubkey_ss58: PubkeySs58::try_from(addr.clone()).unwrap(),
        voucher_secret: Some("ABCD-EFGH-JKMN-PQRS".to_owned()),
        referral_code: None,
    };
    assert_eq!(
        json(&req),
        serde_json::json!({ "pubkey_ss58": addr, "voucher_secret": "ABCD-EFGH-JKMN-PQRS" }),
        "the with-voucher wire form must stay byte-identical to the pre-optional one"
    );
    roundtrips(&req);
}

#[test]
fn register_account_request_omits_absent_voucher_secret() {
    // Auto-voucher onboarding: the beta app registers with no code and
    // the server redeems its configured campaign voucher.
    let addr = ss58::encode(&[0x11; 32]);
    let req = RegisterAccountRequest {
        pubkey_ss58: PubkeySs58::try_from(addr.clone()).unwrap(),
        voucher_secret: None,
        referral_code: None,
    };
    assert_eq!(
        json(&req),
        serde_json::json!({ "pubkey_ss58": addr }),
        "an absent voucher_secret must be omitted from the wire, not null"
    );
    roundtrips(&req);

    let parsed: RegisterAccountRequest =
        serde_json::from_value(serde_json::json!({ "pubkey_ss58": addr }))
            .expect("a body without voucher_secret must deserialize");
    assert_eq!(parsed.voucher_secret, None);
}

#[test]
fn network_info_response_shape() {
    let resp = NetworkInfoResponse {
        environment: "beta".to_owned(),
        degraded: true,
        default_rate_bps: Some(20_000_000),
        payments_enabled: false,
    };
    assert_eq!(
        json(&resp),
        serde_json::json!({
            "environment": "beta",
            "degraded": true,
            "default_rate_bps": 20_000_000u64,
            "payments_enabled": false,
        })
    );
    roundtrips(&resp);
}

#[test]
fn network_info_response_omits_absent_default_rate() {
    let resp = NetworkInfoResponse {
        environment: "production".to_owned(),
        degraded: false,
        default_rate_bps: None,
        payments_enabled: true,
    };
    assert_eq!(
        json(&resp),
        serde_json::json!({
            "environment": "production",
            "degraded": false,
            "payments_enabled": true,
        }),
        "an uncapped environment must omit default_rate_bps"
    );
    roundtrips(&resp);
}

#[test]
fn subscription_response_shape() {
    let resp = SubscriptionResponse {
        expires_at: 1_700_000_000,
    };
    assert_eq!(
        json(&resp),
        serde_json::json!({ "expires_at": 1_700_000_000u64 })
    );
    roundtrips(&resp);
}

#[test]
fn check_response_shape() {
    let resp = CheckResponse {
        ip: "1.2.3.4".to_owned(),
        is_exit: false,
        exit_country: None,
        exit_city: None,
    };
    assert_eq!(
        json(&resp),
        serde_json::json!({ "ip": "1.2.3.4", "is_exit": false }),
        "optional exit_country/exit_city omitted when None"
    );
    roundtrips(&resp);
}

#[test]
fn session_open_response_shape() {
    let resp = SessionOpenResponse {
        admitted: true,
        max: 5,
        current: 1,
        reason: None,
    };
    assert_eq!(
        json(&resp),
        serde_json::json!({ "admitted": true, "max": 5, "current": 1 }),
        "reason must be omitted when None (pre-v2 exits pin this shape)"
    );
    roundtrips(&resp);
}

#[test]
fn a_retired_wallet_session_refusal_has_its_own_reason() {
    let resp = SessionOpenResponse {
        admitted: false,
        max: 0,
        current: 0,
        reason: Some(SessionRejectReason::WalletSessionsRetired),
    };
    assert_eq!(
        json(&resp)["reason"],
        "wallet_sessions_retired",
        "the exit counts a retirement apart from a device limit"
    );
    roundtrips(&resp);
}

#[test]
fn incident_reason_screaming_snake_case() {
    assert_eq!(json(&IncidentReason::Timeout), serde_json::json!("TIMEOUT"));
    assert_eq!(
        json(&IncidentReason::HandshakeFail),
        serde_json::json!("HANDSHAKE_FAIL")
    );
    assert_eq!(
        json(&IncidentReason::AuthFail),
        serde_json::json!("AUTH_FAIL")
    );
}

#[test]
fn register_exit_response_update_directive_shape() {
    // Doc 52: the heartbeat response optionally piggybacks the signed
    // release manifest, embedded verbatim (the node re-verifies it; the
    // transport adds no authority). Absent on a normal heartbeat, and a
    // default response stays the empty object older exits expect.
    let resp = RegisterExitResponse::default();
    assert_eq!(json(&resp), serde_json::json!({}));

    let manifest = warren_contract::release::sign_release_manifest(
        "v0.7.0-3-gabc1234",
        "canary",
        &"9f".repeat(32),
        42_000_000,
        7,
        1_700_000_000,
        1_700_086_400,
        &ed25519_dalek::SigningKey::from_bytes(&[0xab; 32]),
    );
    let resp = RegisterExitResponse {
        drain: None,
        update: Some(manifest.into()),
        epoch_lease_enforce: false,
        releases_earlier_instances: false,
    };
    let v = json(&resp);
    assert_eq!(v["update"]["release_version"], "v0.7.0-3-gabc1234");
    assert_eq!(v["update"]["generation"], 7);
    assert!(
        v.get("drain").is_none(),
        "absent drain must stay omitted next to a present update"
    );
    roundtrips(&resp);
}

#[test]
fn register_exit_response_epoch_lease_enforce_shape() {
    // Off, the flag stays off the wire, so every heartbeat response is
    // byte-identical to before the switch existed; on, it is a plain bool an
    // exit that predates it ignores.
    let off = RegisterExitResponse::default();
    assert!(!off.epoch_lease_enforce);
    assert_eq!(json(&off), serde_json::json!({}));
    let on = RegisterExitResponse {
        epoch_lease_enforce: true,
        ..RegisterExitResponse::default()
    };
    assert_eq!(
        json(&on),
        serde_json::json!({ "epoch_lease_enforce": true })
    );
    roundtrips(&on);
    let legacy: RegisterExitResponse =
        serde_json::from_value(serde_json::json!({})).expect("an API that predates the flag");
    assert!(!legacy.epoch_lease_enforce);
}

#[test]
fn register_exit_response_releases_earlier_instances_shape() {
    // The exit stops handing its leases back only on an API that says it
    // releases them: an API that predates the field answers `{}`, which must
    // read as `false`, and an API without the release keeps answering `{}`.
    let off = RegisterExitResponse::default();
    assert_eq!(json(&off), serde_json::json!({}));
    let on = RegisterExitResponse {
        releases_earlier_instances: true,
        ..RegisterExitResponse::default()
    };
    assert_eq!(
        json(&on),
        serde_json::json!({ "releases_earlier_instances": true })
    );
    roundtrips(&on);
    let legacy: RegisterExitResponse =
        serde_json::from_value(serde_json::json!({ "epoch_lease_enforce": true }))
            .expect("an API that predates the field");
    assert!(
        !legacy.releases_earlier_instances,
        "an API that does not say it releases must keep the exit's hand-back"
    );
}

#[test]
fn register_exit_request_instance_id_shape() {
    // 0 is the value of an exit that predates the field: it stays off the
    // wire, so such a heartbeat is byte-identical, and an absent field reads
    // as 0, which releases nothing.
    let body = serde_json::json!({
        "endpoints": [{"addr": "198.51.100.1", "family": "ipv4"}],
        "country": "FR",
        "city": "Paris",
        "weight": 100,
    });
    let legacy: RegisterExitRequest =
        serde_json::from_value(body.clone()).expect("a heartbeat without instance_id");
    assert_eq!(legacy.instance_id, 0);
    assert!(json(&legacy).get("instance_id").is_none());

    let mut with = body;
    with["instance_id"] = serde_json::json!(0xDEAD_BEEF_CAFE_F00D_u64);
    let current: RegisterExitRequest =
        serde_json::from_value(with).expect("a heartbeat with instance_id");
    assert_eq!(current.instance_id, 0xDEAD_BEEF_CAFE_F00D);
    assert_eq!(
        json(&current)["instance_id"],
        serde_json::json!(0xDEAD_BEEF_CAFE_F00D_u64),
        "a u64 above 2^53 must survive as a JSON number"
    );
    roundtrips(&current);
}

#[test]
fn session_open_and_spend_carry_the_instance_id_and_omit_zero() {
    let open = SessionOpenRequest {
        pubkey_ss58: None,
        device_id_hex: None,
        exit_id: "ab".repeat(32),
        max_devices: None,
        token_b64: Some("dG9rZW4".to_owned()),
        instance_id: 7,
    };
    assert_eq!(
        json(&open),
        serde_json::json!({ "exit_id": "ab".repeat(32), "token_b64": "dG9rZW4", "instance_id": 7 }),
    );
    roundtrips(&open);
    let legacy: SessionOpenRequest =
        serde_json::from_value(serde_json::json!({ "token_b64": "dG9rZW4" }))
            .expect("an open without instance_id");
    assert_eq!(legacy.instance_id, 0);

    let spend = PortEntitlementSpendRequest {
        token_b64: "dG9rZW4".to_owned(),
        exit_id: "exit-sg-sin1".to_owned(),
        instance_id: 0,
    };
    assert_eq!(
        json(&spend),
        serde_json::json!({ "token_b64": "dG9rZW4", "exit_id": "exit-sg-sin1" }),
        "instance 0 stays off the wire"
    );
    let spend = PortEntitlementSpendRequest {
        instance_id: 9,
        ..spend
    };
    assert_eq!(json(&spend)["instance_id"], serde_json::json!(9));
    roundtrips(&spend);
}

#[test]
fn exit_update_status_shape() {
    let st = ExitUpdateStatus {
        state: ExitUpdateState::Staged,
        target_version: Some("v0.7.0-3-gabc1234".to_owned()),
        error: None,
    };
    assert_eq!(
        json(&st),
        serde_json::json!({
            "state": "staged",
            "target_version": "v0.7.0-3-gabc1234",
        }),
        "state is lowercase snake_case; absent error is omitted"
    );
    roundtrips(&st);

    let failed = ExitUpdateStatus {
        state: ExitUpdateState::PersistPending,
        target_version: None,
        error: Some("slot bake unsupported (grub)".to_owned()),
    };
    assert_eq!(json(&failed)["state"], "persist_pending");
    roundtrips(&failed);
}

#[test]
fn legacy_register_exit_request_without_update_status_or_telemetry_still_parses() {
    // Wire-compat: exits that pre-date the update agent and the telemetry
    // block omit both fields.
    let legacy = serde_json::json!({
        "endpoints": [],
        "country": "SG",
        "city": "Singapore",
        "weight": 100,
    });
    let req: RegisterExitRequest = serde_json::from_value(legacy).unwrap();
    assert!(
        req.update_status.is_none(),
        "absent update_status must parse as None"
    );
    assert!(
        req.telemetry.is_none(),
        "absent telemetry must parse as None"
    );
}

#[test]
fn register_exit_fleet_identity_components_are_optional_and_roundtrip() {
    // A heartbeat from a binary that predates the fleet-identity work must
    // decode to None on every component, so the server's sticky COALESCE
    // preserves whatever it already stored instead of blanking it.
    let legacy = serde_json::json!({
        "endpoints": [],
        "country": "DE",
        "city": "Falkenstein",
        "weight": 100,
    });
    let parsed: RegisterExitRequest = serde_json::from_value(legacy).unwrap();
    for (name, present) in [
        ("provider_code", parsed.provider_code.is_some()),
        ("provider", parsed.provider.is_some()),
        ("virt_code", parsed.virt_code.is_some()),
        ("virt", parsed.virt.is_some()),
        ("city_code", parsed.city_code.is_some()),
        ("node_index", parsed.node_index.is_some()),
    ] {
        assert!(!present, "absent {name} must parse as None");
    }

    // A reporting node carries the letters AND the plaintext: neither is
    // derivable from the other (FDCservers is `d` because `f` is FlokiNet,
    // and `fsn` is a datacenter code, not a truncation of "Falkenstein").
    let full = serde_json::json!({
        "endpoints": [],
        "country": "DE",
        "city": "Falkenstein",
        "weight": 100,
        "provider_code": "h",
        "provider": "Hetzner",
        "virt_code": "v",
        "virt": "KVM",
        "city_code": "fsn",
        "node_index": 1,
    });
    let parsed: RegisterExitRequest = serde_json::from_value(full).unwrap();
    assert_eq!(parsed.provider_code.as_deref(), Some("h"));
    assert_eq!(parsed.provider.as_deref(), Some("Hetzner"));
    assert_eq!(parsed.virt_code.as_deref(), Some("v"));
    assert_eq!(parsed.virt.as_deref(), Some("KVM"));
    assert_eq!(parsed.city_code.as_deref(), Some("fsn"));
    assert_eq!(parsed.node_index, Some(1));
}

#[test]
fn exit_telemetry_shape() {
    // Counters are cumulative since process start; the server derives rates
    // by delta and treats a decreasing counter as a process restart.
    let full = ExitTelemetry {
        bytes_tx_total: 10,
        bytes_rx_total: 20,
        datagrams_tx_total: 3,
        datagrams_rx_total: 4,
        clients_connected: 2,
        handshakes_total: 7,
        handshake_failures_total: 1,
        rtt_p50_ms: Some(12),
        rtt_p95_ms: Some(80),
        quic_lost_packets_total: 5,
        quic_congestion_events_total: 6,
        cpu_percent: Some(37.5),
        steal_percent: Some(0.5),
        dns_resolver_ok: Some(false),
        conntrack_available: Some(false),
        flow_worker_alive: Some(true),
        flow_ends_abandoned_total: Some(3),
        tunnel_address_young_draws_total: Some(9),
        crl_age_secs: Some(120),
        allowlist_age_secs: Some(30),
        ipv6_egress_ok: Some(false),
        port_forward_sync_failures: Some(4),
        mem_rss_bytes: Some(52_428_800),
        load1_milli: Some(410),
        nic_tx_bytes_total: Some(1_000),
        nic_rx_bytes_total: Some(2_000),
        nic_speed_mbps: Some(1_000),
        uptime_secs: 3_600,
        drain_clients_remaining: None,
        relay_legs: None,
        admissions: Some(ExitAdmissionTelemetry {
            wallet_admitted_total: 40,
            wallet_refused_total: 2,
            wallet_device_limit_total: 3,
            wallet_retired_total: 0,
            token_admitted_total: 900,
            token_refused_total: 7,
        }),
        lease_refresh: Some(ExitLeaseRefreshTelemetry {
            announced_total: 850,
            refreshed_total: 800,
            refused_total: 12,
            stale_capable_total: 810,
            stale_incapable_total: 90,
            expired_total: 4,
        }),
    };
    let v = json(&full);
    assert_eq!(
        v["lease_refresh"],
        serde_json::json!({
            "announced_total": 850,
            "refreshed_total": 800,
            "refused_total": 12,
            "stale_capable_total": 810,
            "stale_incapable_total": 90,
            "expired_total": 4,
        }),
        "epoch lease refresh events ride the heartbeat as cumulative counters"
    );
    assert_eq!(
        v["admissions"],
        serde_json::json!({
            "wallet_admitted_total": 40,
            "wallet_refused_total": 2,
            "wallet_device_limit_total": 3,
            "wallet_retired_total": 0,
            "token_admitted_total": 900,
            "token_refused_total": 7,
        }),
        "setups by admission kind ride the heartbeat as cumulative counters"
    );
    assert_eq!(
        v["bytes_tx_total"], 10,
        "cumulative counters are plain u64 fields"
    );
    assert_eq!(v["rtt_p50_ms"], 12);
    // Steal is carried beside cpu_percent, never folded into it: cpu_percent
    // is derived from idle, so a node starved by its hypervisor reads as busy
    // there and only this field can tell the two apart.
    assert_eq!(v["steal_percent"], 0.5);
    assert_eq!(v["cpu_percent"], 37.5, "the two are independent gauges");
    // A resolver that stopped answering is a false, never an omission: an
    // omitted field means an exit binary that does not probe, and the alert
    // must not read that as healthy or as broken.
    assert_eq!(v["dns_resolver_ok"], false);
    // The flow worker's verdict and the address pool's count, node totals:
    // a tool that cannot run is a false, never an omission, for the same
    // reason as the resolver.
    assert_eq!(v["conntrack_available"], false);
    assert_eq!(v["flow_worker_alive"], true);
    assert_eq!(v["flow_ends_abandoned_total"], 3);
    assert_eq!(v["tunnel_address_young_draws_total"], 9);
    // How old the revocation list and the allowlist the exit enforces are,
    // in seconds since each was last applied: an exit that stopped applying
    // either one says so only here.
    assert_eq!(v["crl_age_secs"], 120);
    assert_eq!(v["allowlist_age_secs"], 30);
    // A lost IPv6 egress is a false, never an omission (same reason as the
    // resolver): an omitted field means an exit that does not probe.
    assert_eq!(v["ipv6_egress_ok"], false);
    // Consecutive failed port-forward pushes since the last one that landed.
    assert_eq!(v["port_forward_sync_failures"], 4);
    assert_eq!(
        v.get("drain_clients_remaining"),
        None,
        "absent optional telemetry fields are omitted from the wire"
    );
    roundtrips(&full);

    // A minimal block from a box where /proc sampling is unavailable.
    let sparse = ExitTelemetry::default();
    let v = json(&sparse);
    assert_eq!(v["bytes_tx_total"], 0);
    assert_eq!(v.get("cpu_percent"), None, "None system gauges are omitted");
    assert_eq!(
        v.get("steal_percent"),
        None,
        "an exit binary predating steal_percent omits it, so the wire is unchanged for old nodes"
    );
    assert_eq!(
        v.get("dns_resolver_ok"),
        None,
        "an exit binary predating the resolver probe omits it"
    );
    for field in [
        "conntrack_available",
        "flow_worker_alive",
        "flow_ends_abandoned_total",
        "tunnel_address_young_draws_total",
        "crl_age_secs",
        "allowlist_age_secs",
        "ipv6_egress_ok",
        "port_forward_sync_failures",
    ] {
        assert_eq!(
            v.get(field),
            None,
            "an exit binary predating {field} omits it, so the wire is unchanged for old nodes"
        );
    }
    assert_eq!(
        v.get("admissions"),
        None,
        "an exit binary predating the admission counters omits them"
    );
    assert_eq!(
        v.get("lease_refresh"),
        None,
        "an exit binary predating the lease refresh counters omits them"
    );
    roundtrips(&sparse);
}

#[test]
fn register_exit_request_telemetry_roundtrips() {
    let req = serde_json::json!({
        "endpoints": [],
        "country": "SG",
        "city": "Singapore",
        "weight": 100,
        "telemetry": { "bytes_tx_total": 1, "bytes_rx_total": 2,
            "datagrams_tx_total": 0, "datagrams_rx_total": 0,
            "clients_connected": 1, "handshakes_total": 0,
            "handshake_failures_total": 0, "quic_lost_packets_total": 0,
            "quic_congestion_events_total": 0, "uptime_secs": 60 }
    });
    let parsed: RegisterExitRequest = serde_json::from_value(req).unwrap();
    let telemetry = parsed.telemetry.expect("telemetry block must parse");
    assert_eq!(telemetry.bytes_tx_total, 1);
    assert_eq!(telemetry.clients_connected, 1);
    assert!(telemetry.rtt_p50_ms.is_none());
}

// ---------------------------------------------------------------------------
// Doc-54 fleet-rollout admin DTOs.
// ---------------------------------------------------------------------------

#[test]
fn admin_release_row_and_response_shape() {
    let hash = "9f".repeat(32);
    let row = AdminReleaseRow {
        version: "v0.7.0-3-gabc1234".to_owned(),
        channel: "stable".to_owned(),
        binary_sha256_hex: hash.clone(),
        binary_size: 42_000_000,
        generation: 7,
        expires_at: 1_700_086_400,
        created_at: 1_700_000_000,
        binary_uploaded: true,
    };
    assert_eq!(
        json(&row),
        serde_json::json!({
            "version": "v0.7.0-3-gabc1234",
            "channel": "stable",
            "binary_sha256_hex": hash,
            "binary_size": 42_000_000u64,
            "generation": 7u64,
            "expires_at": 1_700_086_400u64,
            "created_at": 1_700_000_000u64,
            "binary_uploaded": true,
        })
    );
    roundtrips(&row);

    let resp = AdminReleasesResponse {
        releases: vec![row],
    };
    assert_eq!(json(&resp)["releases"].as_array().unwrap().len(), 1);
    roundtrips(&resp);
}

#[test]
fn admin_create_release_request_embeds_the_signed_manifest() {
    let manifest = warren_contract::release::sign_release_manifest(
        "v0.7.0-3-gabc1234",
        "canary",
        &"9f".repeat(32),
        42_000_000,
        7,
        1_700_000_000,
        1_700_086_400,
        &ed25519_dalek::SigningKey::from_bytes(&[0xab; 32]),
    );
    let req = AdminCreateReleaseRequest {
        manifest: manifest.into(),
    };
    let v = json(&req);
    assert_eq!(v["manifest"]["release_version"], "v0.7.0-3-gabc1234");
    assert_eq!(v["manifest"]["generation"], 7);
    assert_eq!(
        v.as_object().unwrap().len(),
        1,
        "manifest is the sole top-level field: {v}"
    );
    roundtrips(&req);
}

#[test]
fn admin_create_rollout_request_omits_absent_canary() {
    let req = AdminCreateRolloutRequest {
        version: "v0.7.0-3-gabc1234".to_owned(),
        canary_pubkey_ss58: None,
    };
    assert_eq!(
        json(&req),
        serde_json::json!({ "version": "v0.7.0-3-gabc1234" }),
        "canary_pubkey_ss58 must be omitted when None"
    );
    roundtrips(&req);
}

#[test]
fn admin_create_rollout_request_carries_canary_when_present() {
    let addr = ss58::encode(&[0x33; 32]);
    let req = AdminCreateRolloutRequest {
        version: "v0.7.0-3-gabc1234".to_owned(),
        canary_pubkey_ss58: Some(PubkeySs58::try_from(addr.clone()).unwrap()),
    };
    assert_eq!(
        json(&req),
        serde_json::json!({ "version": "v0.7.0-3-gabc1234", "canary_pubkey_ss58": addr })
    );
    roundtrips(&req);
}

#[test]
fn admin_rollout_response_shape() {
    let addr = ss58::encode(&[0x44; 32]);
    let node = AdminRolloutNodeRow {
        pubkey_ss58: PubkeySs58::try_from(addr.clone()).unwrap(),
        is_canary: true,
        state: "verifying".to_owned(),
        previous_version: Some("v0.6.9".to_owned()),
        error: None,
        updated_at: 1_700_000_100,
    };
    assert_eq!(
        json(&node),
        serde_json::json!({
            "pubkey_ss58": addr,
            "is_canary": true,
            "state": "verifying",
            "previous_version": "v0.6.9",
            "updated_at": 1_700_000_100u64,
        }),
        "error must be omitted when None"
    );
    roundtrips(&node);

    let resp = AdminRolloutResponse {
        id: 12,
        version: "v0.7.0-3-gabc1234".to_owned(),
        status: "active".to_owned(),
        created_at: 1_700_000_000,
        nodes: vec![node],
    };
    let v = json(&resp);
    assert_eq!(v["id"], 12);
    assert_eq!(v["status"], "active");
    assert_eq!(v["nodes"].as_array().unwrap().len(), 1);
    roundtrips(&resp);
}

#[test]
fn admin_rollout_audit_response_shape() {
    let row = AdminRolloutAuditRow {
        at: 1_700_000_000,
        actor: "controller".to_owned(),
        action: "swap_applied".to_owned(),
        detail_json: r#"{"node":"wbAAA"}"#.to_owned(),
    };
    assert_eq!(
        json(&row),
        serde_json::json!({
            "at": 1_700_000_000u64,
            "actor": "controller",
            "action": "swap_applied",
            "detail_json": r#"{"node":"wbAAA"}"#,
        })
    );
    roundtrips(&row);

    let resp = AdminRolloutAuditResponse { rows: vec![row] };
    assert_eq!(json(&resp)["rows"].as_array().unwrap().len(), 1);
    roundtrips(&resp);
}

// ---------------------------------------------------------------------------
// Campaign voucher DTOs.
// ---------------------------------------------------------------------------

#[test]
fn admin_create_voucher_request_omits_false_unlimited_and_absent_optionals() {
    let req = AdminCreateVoucherRequest {
        duration_secs: 2_592_000,
        payment_method: PaymentMethod::Manual,
        max_redemptions: None,
        unlimited_redemptions: false,
        valid_until_unix_secs: None,
    };
    assert_eq!(
        json(&req),
        serde_json::json!({ "duration_secs": 2_592_000u64, "payment_method": "manual" }),
        "false unlimited_redemptions and absent max_redemptions/valid_until must be omitted"
    );
    roundtrips(&req);
}

#[test]
fn admin_create_voucher_request_carries_true_unlimited_and_deadline() {
    let req = AdminCreateVoucherRequest {
        duration_secs: 2_592_000,
        payment_method: PaymentMethod::Manual,
        max_redemptions: None,
        unlimited_redemptions: true,
        valid_until_unix_secs: Some(1_700_086_400),
    };
    assert_eq!(
        json(&req),
        serde_json::json!({
            "duration_secs": 2_592_000u64,
            "payment_method": "manual",
            "unlimited_redemptions": true,
            "valid_until_unix_secs": 1_700_086_400u64,
        }),
        "true unlimited_redemptions must be present on the wire"
    );
    roundtrips(&req);
}

#[test]
fn admin_create_voucher_response_defaults_max_redemptions_to_single_use() {
    // A server response that pre-dates campaign vouchers omits the field.
    let raw = r#"{"voucher_secret":"ABCD-EFGH-JKMN-PQRS","secret_hash_hex":"deadbeef","duration_secs":3600}"#;
    let parsed: AdminCreateVoucherResponse = serde_json::from_str(raw).unwrap();
    assert_eq!(
        parsed.max_redemptions,
        Some(1),
        "absent max_redemptions must default to single-use"
    );
    assert!(parsed.valid_until_unix_secs.is_none());
}

#[test]
fn admin_create_voucher_response_full_shape() {
    let resp = AdminCreateVoucherResponse {
        voucher_secret: "ABCD-EFGH-JKMN-PQRS".to_owned(),
        secret_hash_hex: "deadbeef".to_owned(),
        duration_secs: 3600,
        max_redemptions: None,
        valid_until_unix_secs: Some(1_700_086_400),
    };
    assert_eq!(
        json(&resp),
        serde_json::json!({
            "voucher_secret": "ABCD-EFGH-JKMN-PQRS",
            "secret_hash_hex": "deadbeef",
            "duration_secs": 3600u64,
            "max_redemptions": null,
            "valid_until_unix_secs": 1_700_086_400u64,
        })
    );
    roundtrips(&resp);
}

// ---------------------------------------------------------------------------
// Unknown-field tolerance: the tolerant-reader posture is part of the wire
// contract. If someone adds `deny_unknown_fields` to one of these DTOs,
// these tests must break.
// ---------------------------------------------------------------------------

#[test]
fn register_account_request_tolerates_unknown_field() {
    let addr = ss58::encode(&[0x55; 32]);
    let raw = serde_json::json!({
        "pubkey_ss58": addr,
        "voucher_secret": "ABCD-EFGH-JKMN-PQRS",
        "unexpected_future_field": "surprise",
    });
    let parsed: RegisterAccountRequest = serde_json::from_value(raw)
        .expect("an unknown field must not break deserialization (tolerant reader)");
    assert_eq!(
        parsed.voucher_secret.as_deref(),
        Some("ABCD-EFGH-JKMN-PQRS")
    );
}

// ---------------------------------------------------------------------------
// Subscribers feed: bandwidth-rate extensions. Old exits must keep parsing
// (they ignore the new fields); new servers must stay byte-identical to the
// legacy payload when the rate feature is unused.
// ---------------------------------------------------------------------------

#[test]
fn active_subscribers_response_legacy_payload_still_parses() {
    let addr = ss58::encode(&[0x66; 32]);
    let raw = serde_json::json!({
        "generation": 7u64,
        "now_unix_secs": 1_700_000_000u64,
        "active_pubkeys": [addr],
    });
    let parsed: ActiveSubscribersResponse =
        serde_json::from_value(raw).expect("a pre-rate payload must deserialize");
    assert_eq!(parsed.default_rate_bps, None);
    assert_eq!(parsed.rate_overrides, None);
}

#[test]
fn active_subscribers_response_without_rates_matches_legacy_bytes() {
    let addr = ss58::encode(&[0x66; 32]);
    let resp = ActiveSubscribersResponse {
        generation: 7,
        now_unix_secs: 1_700_000_000,
        active_pubkeys: vec![PubkeySs58::try_from(addr.clone()).unwrap()],
        default_rate_bps: None,
        rate_overrides: None,
        active_keyset_accounts: vec![],
    };
    assert_eq!(
        json(&resp),
        serde_json::json!({
            "generation": 7u64,
            "now_unix_secs": 1_700_000_000u64,
            "active_pubkeys": [addr],
        }),
        "unused rate fields must be absent, keeping the payload legacy-identical"
    );
    roundtrips(&resp);
}

#[test]
fn active_subscribers_response_carries_default_rate_and_overrides() {
    let addr = ss58::encode(&[0x66; 32]);
    let resp = ActiveSubscribersResponse {
        generation: 8,
        now_unix_secs: 1_700_000_000,
        active_pubkeys: vec![PubkeySs58::try_from(addr.clone()).unwrap()],
        default_rate_bps: Some(20_000_000),
        rate_overrides: Some(vec![SubscriberRateOverride {
            pubkey_ss58: PubkeySs58::try_from(addr.clone()).unwrap(),
            rate_bps: 0,
        }]),
        active_keyset_accounts: vec![],
    };
    assert_eq!(
        json(&resp),
        serde_json::json!({
            "generation": 8u64,
            "now_unix_secs": 1_700_000_000u64,
            "active_pubkeys": [addr],
            "default_rate_bps": 20_000_000u64,
            "rate_overrides": [ { "pubkey_ss58": addr, "rate_bps": 0u64 } ],
        }),
        "rate_bps 0 is the on-wire unlimited (exempt) marker"
    );
    roundtrips(&resp);
}

#[test]
fn subscribers_delta_add_without_rate_matches_legacy_bytes() {
    let addr = ss58::encode(&[0x77; 32]);
    let add = SubscriberDeltaAdd {
        pubkey_ss58: PubkeySs58::try_from(addr.clone()).unwrap(),
        expires_at: 1_700_086_400,
        rate_bps: None,
    };
    assert_eq!(
        json(&add),
        serde_json::json!({ "pubkey_ss58": addr, "expires_at": 1_700_086_400u64 }),
        "an entry on the default rate must serialize exactly as before"
    );
    roundtrips(&add);
}

#[test]
fn subscribers_delta_response_carries_default_rate_and_per_entry_override() {
    let addr = ss58::encode(&[0x77; 32]);
    let resp = SubscribersDeltaResponse {
        from_generation: 3,
        to_generation: 5,
        now_unix_secs: 1_700_000_000,
        added: vec![SubscriberDeltaAdd {
            pubkey_ss58: PubkeySs58::try_from(addr.clone()).unwrap(),
            expires_at: 1_700_086_400,
            rate_bps: Some(0),
        }],
        removed: vec![],
        default_rate_bps: Some(20_000_000),
        added_keyset_accounts: vec![],
        removed_keyset_accounts: vec![],
    };
    assert_eq!(
        json(&resp),
        serde_json::json!({
            "from_generation": 3u64,
            "to_generation": 5u64,
            "now_unix_secs": 1_700_000_000u64,
            "added": [ { "pubkey_ss58": addr, "expires_at": 1_700_086_400u64, "rate_bps": 0u64 } ],
            "removed": [],
            "default_rate_bps": 20_000_000u64,
        })
    );
    roundtrips(&resp);

    // A pre-rate delta payload must keep parsing.
    let legacy = serde_json::json!({
        "from_generation": 3u64,
        "to_generation": 5u64,
        "now_unix_secs": 1_700_000_000u64,
        "added": [ { "pubkey_ss58": addr, "expires_at": 1_700_086_400u64 } ],
        "removed": [],
    });
    let parsed: SubscribersDeltaResponse =
        serde_json::from_value(legacy).expect("a pre-rate delta must deserialize");
    assert_eq!(parsed.default_rate_bps, None);
    assert_eq!(parsed.added[0].rate_bps, None);
}

// ---------------------------------------------------------------------------
// Admin: network settings.
// ---------------------------------------------------------------------------

#[test]
fn admin_network_response_shape() {
    let addr = ss58::encode(&[0x88; 32]);
    let resp = AdminNetworkResponse {
        environment: "beta".to_owned(),
        degraded: true,
        payments_enabled: false,
        default_rate_bps: Some(20_000_000),
        auto_voucher_fingerprint: Some("sha256:1a2b3c4d".to_owned()),
        rate_overrides: vec![AdminRateOverrideRow {
            pubkey_ss58: PubkeySs58::try_from(addr.clone()).unwrap(),
            rate_bps: 0,
        }],
    };
    assert_eq!(
        json(&resp),
        serde_json::json!({
            "environment": "beta",
            "degraded": true,
            "payments_enabled": false,
            "default_rate_bps": 20_000_000u64,
            "auto_voucher_fingerprint": "sha256:1a2b3c4d",
            "rate_overrides": [ { "pubkey_ss58": addr, "rate_bps": 0u64 } ],
        })
    );
    roundtrips(&resp);
}

#[test]
fn admin_network_update_request_null_clears_the_cap() {
    let parsed: AdminNetworkUpdateRequest = serde_json::from_str(r#"{}"#).unwrap();
    assert_eq!(
        parsed.default_rate_bps, None,
        "an absent default_rate_bps must parse as clear-the-cap"
    );
    let req = AdminNetworkUpdateRequest {
        default_rate_bps: Some(20_000_000),
    };
    assert_eq!(
        json(&req),
        serde_json::json!({ "default_rate_bps": 20_000_000u64 })
    );
    roundtrips(&req);
}

#[test]
fn admin_rate_limit_shape() {
    let set = AdminRateLimit {
        rate_bps: Some(5_000_000),
    };
    assert_eq!(json(&set), serde_json::json!({ "rate_bps": 5_000_000u64 }));
    roundtrips(&set);

    let cleared: AdminRateLimit = serde_json::from_str(r#"{}"#).unwrap();
    assert_eq!(
        cleared.rate_bps, None,
        "an absent rate_bps must parse as use-the-default-policy"
    );
}

#[test]
fn subscription_response_tolerates_unknown_field() {
    let raw = serde_json::json!({
        "expires_at": 1_700_000_000u64,
        "unexpected_future_field": "surprise",
    });
    let parsed: SubscriptionResponse = serde_json::from_value(raw)
        .expect("an unknown field must not break deserialization (tolerant reader)");
    assert_eq!(parsed.expires_at, 1_700_000_000);
}

// ---------------------------------------------------------------------------
// Session-cap open/close.
// ---------------------------------------------------------------------------

#[test]
fn session_open_request_omits_absent_max_devices() {
    let addr = ss58::encode(&[0x66; 32]);
    let device_id_hex = "a".repeat(32);
    let req = SessionOpenRequest {
        pubkey_ss58: Some(PubkeySs58::try_from(addr.clone()).unwrap()),
        device_id_hex: Some(device_id_hex.clone()),
        exit_id: "exit-fr-1".to_owned(),
        max_devices: None,
        token_b64: None,
        instance_id: 0,
    };
    assert_eq!(
        json(&req),
        serde_json::json!({
            "pubkey_ss58": addr,
            "device_id_hex": device_id_hex,
            "exit_id": "exit-fr-1",
        }),
        "max_devices and the v2 token field must be omitted when None"
    );
    roundtrips(&req);
}

#[test]
fn session_open_request_carries_max_devices_when_present() {
    let addr = ss58::encode(&[0x77; 32]);
    let device_id_hex = "b".repeat(32);
    let req = SessionOpenRequest {
        pubkey_ss58: Some(PubkeySs58::try_from(addr.clone()).unwrap()),
        device_id_hex: Some(device_id_hex.clone()),
        exit_id: "exit-fr-1".to_owned(),
        max_devices: Some(3),
        token_b64: None,
        instance_id: 0,
    };
    assert_eq!(
        json(&req),
        serde_json::json!({
            "pubkey_ss58": addr,
            "device_id_hex": device_id_hex,
            "exit_id": "exit-fr-1",
            "max_devices": 3u32,
        })
    );
    roundtrips(&req);
}

// ---------------------------------------------------------------------------
// Session label hardening (warren-core doc 107 section 8.6).
// ---------------------------------------------------------------------------

#[test]
fn session_open_request_still_parses_without_the_ignored_exit_id() {
    // The server derives the lease slot from the caller's authenticated key,
    // so an exit may one day stop sending the label; the body must stay valid.
    let token_b64 = "dG9rZW4".to_owned();
    let req: SessionOpenRequest =
        serde_json::from_value(serde_json::json!({ "token_b64": token_b64 }))
            .expect("a v2 body without exit_id must deserialize");
    assert_eq!(req.exit_id, "", "an absent exit_id reads as empty");
    assert_eq!(req.token_b64.as_deref(), Some("dG9rZW4"));
}

#[test]
fn session_open_request_keeps_sending_exit_id_for_older_servers() {
    // A server that predates the hardening requires the field: the
    // serialized body must keep it even though a current server ignores it.
    let req = SessionOpenRequest {
        pubkey_ss58: None,
        device_id_hex: None,
        exit_id: "ab".repeat(32),
        max_devices: None,
        token_b64: Some("dG9rZW4".to_owned()),
        instance_id: 0,
    };
    assert_eq!(
        json(&req),
        serde_json::json!({ "exit_id": "ab".repeat(32), "token_b64": "dG9rZW4" }),
    );
}

// ---------------------------------------------------------------------------
// Route admission by anchor (warren-core doc 107): token directory block,
// exit heartbeat flag, and the four exit-signed session/route-* endpoints.
// ---------------------------------------------------------------------------

fn issuer_directory(route_admission: Option<RouteAdmissionInfo>) -> TokenIssuerDirectory {
    TokenIssuerDirectory {
        issuer_name: "warren".to_owned(),
        token_type: 2,
        epoch_secs: 3600,
        context_label: "warren/session-token/v1".to_owned(),
        quota_per_epoch: 3,
        prefetch_epochs: 1,
        keys: vec![TokenIssuerKey {
            epoch: 7,
            token_key_id: "11".repeat(32),
            spki_b64: "c3BraQ".to_owned(),
            not_before: 25_200,
            not_after: 28_800,
            rate_bps: None,
        }],
        rate_class_keys: Vec::new(),
        attribution_verifying_key_hex: None,
        route_admission,
    }
}

fn route_admission_info() -> RouteAdmissionInfo {
    RouteAdmissionInfo {
        version: ROUTE_ADMISSION_VERSION,
        kem_key_id: 1,
        kem_pubkey_hex: PubkeyHex::try_from("5a".repeat(32).as_str()).unwrap(),
        max_routes_per_anchor: 32,
        exit_ids_hex: vec![
            ExitId::from_bytes([0x01; 16]),
            ExitId::from_bytes([0xfe; 16]),
        ],
        kem_signature: None,
        kem_key_envelope: None,
        kem_keys: Vec::new(),
    }
}

fn today_directory_json() -> serde_json::Value {
    serde_json::json!({
        "issuer_name": "warren",
        "token_type": 2,
        "epoch_secs": 3600,
        "context_label": "warren/session-token/v1",
        "quota_per_epoch": 3,
        "prefetch_epochs": 1,
        "keys": [{
            "epoch": 7,
            "token_key_id": "11".repeat(32),
            "spki_b64": "c3BraQ",
            "not_before": 25_200,
            "not_after": 28_800,
        }],
    })
}

#[test]
fn token_directory_without_route_admission_is_byte_identical_to_today() {
    let dir = issuer_directory(None);
    assert_eq!(
        json(&dir),
        today_directory_json(),
        "a server with route admission off must serve exactly today's document"
    );
    let parsed: TokenIssuerDirectory = serde_json::from_value(today_directory_json()).unwrap();
    assert!(parsed.route_admission.is_none());
    roundtrips(&dir);
}

#[test]
fn token_directory_route_admission_shape() {
    let dir = issuer_directory(Some(route_admission_info()));
    let mut expected = today_directory_json();
    expected["route_admission"] = serde_json::json!({
        "version": 1,
        "kem_key_id": 1,
        "kem_pubkey_hex": "5a".repeat(32),
        "max_routes_per_anchor": 32,
        "exit_ids_hex": ["01".repeat(16), "fe".repeat(16)],
    });
    assert_eq!(json(&dir), expected);
    let back: TokenIssuerDirectory = serde_json::from_value(expected).unwrap();
    assert_eq!(back.route_admission, Some(route_admission_info()));
    roundtrips(&dir);
}

#[test]
fn token_directory_route_admission_carries_the_kem_signature() {
    let mut info = route_admission_info();
    info.kem_signature = Some(RouteKemSignature {
        valid_until: 1_790_035_200,
        signature_hex: "d5".repeat(64),
    });
    let dir = issuer_directory(Some(info.clone()));
    let value = json(&dir);
    assert_eq!(
        value["route_admission"]["kem_signature"],
        serde_json::json!({ "valid_until": 1_790_035_200_u64, "signature_hex": "d5".repeat(64) }),
    );
    let back: TokenIssuerDirectory = serde_json::from_value(value).unwrap();
    assert_eq!(back.route_admission, Some(info));
    roundtrips(&dir);
}

#[test]
fn route_admission_version_is_one() {
    assert_eq!(
        ROUTE_ADMISSION_VERSION, 1,
        "doc 107 freezes the first route admission block as version 1"
    );
}

#[test]
fn a_malformed_route_admission_block_withdraws_the_feature_without_failing_the_directory() {
    // The token directory is on the critical path of every main session: a
    // route admission block this build cannot read must cost the client route
    // admission (token routes take over), never its tokens.
    let malformed = [
        serde_json::json!({ "version": 1 }),
        serde_json::json!("not an object"),
        serde_json::json!({
            "version": 1, "kem_key_id": 1, "kem_pubkey_hex": "zz",
            "max_routes_per_anchor": 32, "exit_ids_hex": [],
        }),
        serde_json::json!({
            "version": 1, "kem_key_id": 1, "kem_pubkey_hex": "5a".repeat(32),
            "max_routes_per_anchor": 32, "exit_ids_hex": ["short"],
        }),
        serde_json::json!({
            "version": 2, "kem_key_id": 300, "kem_pubkey_hex": "5a".repeat(32),
            "max_routes_per_anchor": 32, "exit_ids_hex": [],
        }),
        serde_json::json!({
            "version": 1, "kem_key_id": 1, "kem_pubkey_hex": "5a".repeat(32),
            "max_routes_per_anchor": 32, "exit_ids_hex": [],
            "kem_signature": { "signature_hex": "00".repeat(64) },
        }),
        serde_json::Value::Null,
    ];
    for block in malformed {
        let mut doc = today_directory_json();
        doc["route_admission"] = block.clone();
        let parsed: TokenIssuerDirectory = serde_json::from_value(doc)
            .unwrap_or_else(|e| panic!("directory must survive route_admission {block}: {e}"));
        assert!(
            parsed.route_admission.is_none(),
            "an unreadable block reads as absent: {block}"
        );
        assert_eq!(parsed.keys.len(), 1, "the issuer keys are intact");
    }
}

#[test]
fn route_admission_block_tolerates_a_future_field() {
    let mut doc = today_directory_json();
    doc["route_admission"] = serde_json::json!({
        "version": 1,
        "kem_key_id": 1,
        "kem_pubkey_hex": "5a".repeat(32),
        "max_routes_per_anchor": 32,
        "exit_ids_hex": ["01".repeat(16), "fe".repeat(16)],
        "a_field_from_a_later_server": true,
    });
    let parsed: TokenIssuerDirectory = serde_json::from_value(doc).unwrap();
    assert_eq!(parsed.route_admission, Some(route_admission_info()));
}

#[test]
fn register_exit_request_route_admission_flag_is_optional() {
    let legacy = serde_json::json!({
        "endpoints": [],
        "country": "FI",
        "city": "Helsinki",
        "weight": 100,
    });
    let mut req: RegisterExitRequest = serde_json::from_value(legacy.clone()).unwrap();
    assert_eq!(req.route_admission, None, "an older exit omits the flag");
    let value = json(&req);
    assert!(
        value.get("route_admission").is_none(),
        "an absent flag stays off the wire: {value}"
    );

    req.route_admission = Some(true);
    let value = json(&req);
    assert_eq!(value["route_admission"], serde_json::json!(true));
    let back: RegisterExitRequest = serde_json::from_value(value).unwrap();
    assert_eq!(back.route_admission, Some(true));
    roundtrips(&back);
}

#[test]
fn sealed_to_api_blob_is_81_bytes_base64url_without_padding() {
    let mut bytes = [0u8; SEALED_TO_API_LEN];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap().wrapping_mul(37);
    }
    let blob = SealedToApiBlob::from_bytes(bytes);
    let value = json(&blob);
    let s = value.as_str().expect("a JSON string");
    assert_eq!(s.len(), 108, "81 bytes are 108 base64 chars, no padding");
    assert!(
        s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "url-safe alphabet: {s}"
    );
    let back: SealedToApiBlob = serde_json::from_value(value).unwrap();
    assert_eq!(back.as_bytes(), &bytes);
    assert_eq!(SEALED_TO_API_LEN, 81, "doc 107 section 6.3");
}

#[test]
fn sealed_to_api_blob_rejects_every_other_shape() {
    // 0xfb bytes encode to both url-safe characters, so the standard
    // alphabet rewrite below really differs from the accepted form.
    let good = SealedToApiBlob::from_bytes([0xfb; SEALED_TO_API_LEN]);
    let good_str = json(&good).as_str().unwrap().to_owned();
    assert!(
        good_str.contains('-') && good_str.contains('_'),
        "{good_str}"
    );
    let bad = [
        String::new(),
        good_str[..104].to_owned(),                   // 78 bytes
        format!("{good_str}AAAA"),                    // 84 bytes
        format!("{}=", &good_str[..107]),             // padding
        good_str.replace('-', "+").replace('_', "/"), // standard alphabet
        "!".repeat(108),
    ];
    for s in bad {
        let err = serde_json::from_value::<SealedToApiBlob>(serde_json::json!(s)).unwrap_err();
        assert!(
            !err.to_string().contains(&good_str[..16]),
            "the error must not echo the blob: {err}"
        );
    }
}

#[test]
fn a_v2_sealed_blob_names_a_post_quantum_suite_and_has_its_exact_length() {
    use warren_contract::dto::sealed_to_api_version;
    // suite 0x0002 (X-Wing) || key_id || 1120-byte ciphertext || 48-byte
    // sealed secret (`vectors/route_admission_v2.json`).
    let mut v2 = vec![0x00, 0x02, 0x01];
    v2.resize(1171, 0x5d);
    assert_eq!(sealed_to_api_version(&v2), Some(2));
    let blob = SealedToApiBlob::from_slice(&v2).unwrap();
    assert_eq!(blob.version(), 2);
    let back: SealedToApiBlob = serde_json::from_value(json(&blob)).unwrap();
    assert_eq!(back.as_bytes(), v2.as_slice());
    assert_eq!(
        SealedToApiBlob::from_bytes([7; SEALED_TO_API_LEN]).version(),
        1
    );

    let mut short = v2.clone();
    short.pop();
    let mut classical = v2.clone();
    classical[1] = 0x01;
    let mut reserved = v2.clone();
    reserved[1] = 0x03;
    let mut unknown = v2.clone();
    unknown[0] = 0x7f;
    for bad in [short, classical, reserved, unknown, vec![0x00, 0x02]] {
        assert_eq!(sealed_to_api_version(&bad), None);
        assert!(SealedToApiBlob::from_slice(&bad).is_err());
    }
}

#[test]
fn session_route_anchor_request_shape() {
    let req = SessionRouteAnchorRequest {
        serial_hex: "0a".repeat(32),
        sealed_anchor_b64: SealedToApiBlob::from_bytes([0x33; SEALED_TO_API_LEN]),
    };
    let value = json(&req);
    assert_eq!(
        value,
        serde_json::json!({
            "serial_hex": "0a".repeat(32),
            "sealed_anchor_b64": json(&SealedToApiBlob::from_bytes([0x33; SEALED_TO_API_LEN])),
        })
    );
    roundtrips(&req);
}

#[test]
fn session_route_anchor_response_shapes() {
    let bound = SessionRouteAnchorResponse {
        status: RouteAnchorStatus::Bound,
        reason: None,
        max_routes: 32,
    };
    assert_eq!(
        json(&bound),
        serde_json::json!({ "status": "bound", "max_routes": 32 })
    );
    roundtrips(&bound);

    let refused = SessionRouteAnchorResponse {
        status: RouteAnchorStatus::Refused,
        reason: Some(RouteAnchorRefusal::NoLease),
        max_routes: 32,
    };
    assert_eq!(
        json(&refused),
        serde_json::json!({ "status": "refused", "reason": "no_lease", "max_routes": 32 })
    );
    roundtrips(&refused);
}

#[test]
fn route_anchor_refusal_wire_names_are_frozen() {
    for (reason, wire) in [
        (RouteAnchorRefusal::NoLease, "no_lease"),
        (RouteAnchorRefusal::InvalidSeal, "invalid_seal"),
        (RouteAnchorRefusal::StoreFull, "store_full"),
    ] {
        assert_eq!(json(&reason), serde_json::json!(wire));
    }
    assert_eq!(json(&RouteAnchorStatus::Bound), serde_json::json!("bound"));
    assert_eq!(
        json(&RouteAnchorStatus::Refused),
        serde_json::json!("refused")
    );
}

#[test]
fn unknown_route_anchor_status_and_reason_decode_as_unknown() {
    let resp: SessionRouteAnchorResponse = serde_json::from_value(serde_json::json!({
        "status": "a_later_status",
        "reason": "a_later_reason",
        "max_routes": 32,
    }))
    .expect("a later server's verdict must not fail the exit's decode");
    assert_eq!(resp.status, RouteAnchorStatus::Unknown);
    assert_eq!(resp.reason, Some(RouteAnchorRefusal::Unknown));
}

#[test]
fn an_unknown_entitlement_refusal_decodes_as_unknown() {
    // The exit parses the spend answer: a reason a later API adds must
    // read as a refusal, never fail the whole decode.
    let resp: PortEntitlementSpendResponse = serde_json::from_value(serde_json::json!({
        "granted": false,
        "reason": "a_later_reason",
    }))
    .expect("a later server's refusal must not fail the exit's decode");
    assert!(!resp.granted);
    assert_eq!(resp.reason, Some(PortEntitlementRejectReason::Unknown));
}

#[test]
fn session_route_open_request_shape() {
    let blob = SealedToApiBlob::from_bytes([0x44; SEALED_TO_API_LEN]);
    let req = SessionRouteOpenRequest {
        locator_b64: blob.clone(),
        instance_id: 0,
    };
    assert_eq!(
        json(&req),
        serde_json::json!({ "locator_b64": json(&blob) }),
        "the route exit names no exit: the API takes it from the caller's key"
    );
    roundtrips(&req);
}

#[test]
fn session_route_open_response_shapes() {
    let admitted = SessionRouteOpenResponse {
        admitted: true,
        route_serial_hex: Some("7e".repeat(32)),
        reason: None,
    };
    assert_eq!(
        json(&admitted),
        serde_json::json!({ "admitted": true, "route_serial_hex": "7e".repeat(32) })
    );
    roundtrips(&admitted);

    let refused = SessionRouteOpenResponse {
        admitted: false,
        route_serial_hex: None,
        reason: Some(RouteOpenRefusal::RouteLimit),
    };
    assert_eq!(
        json(&refused),
        serde_json::json!({ "admitted": false, "reason": "route_limit" })
    );
    roundtrips(&refused);
}

#[test]
fn route_open_refusal_wire_names_are_frozen() {
    for (reason, wire) in [
        (RouteOpenRefusal::Restoring, "restoring"),
        (RouteOpenRefusal::AnchorUnknown, "anchor_unknown"),
        (RouteOpenRefusal::RouteLimit, "route_limit"),
        (RouteOpenRefusal::InvalidLocator, "invalid_locator"),
    ] {
        assert_eq!(json(&reason), serde_json::json!(wire));
    }
    let later: RouteOpenRefusal = serde_json::from_value(serde_json::json!("a_later_reason"))
        .expect("an unknown reason must decode");
    assert_eq!(later, RouteOpenRefusal::Unknown);
}

#[test]
fn session_route_renew_shapes() {
    let req = SessionRouteRenewRequest {
        anchor_serials_hex: vec!["01".repeat(32)],
        route_serials_hex: vec!["02".repeat(32), "03".repeat(32)],
    };
    assert_eq!(
        json(&req),
        serde_json::json!({
            "anchor_serials_hex": ["01".repeat(32)],
            "route_serials_hex": ["02".repeat(32), "03".repeat(32)],
        })
    );
    roundtrips(&req);

    let resp = SessionRouteRenewResponse {
        unknown_anchor_serials_hex: Vec::new(),
        unknown_route_serials_hex: vec!["03".repeat(32)],
    };
    assert_eq!(
        json(&resp),
        serde_json::json!({
            "unknown_anchor_serials_hex": [],
            "unknown_route_serials_hex": ["03".repeat(32)],
        }),
        "both lists are always written, empty included"
    );
    roundtrips(&resp);
}

#[test]
fn session_route_renew_lists_default_to_empty_when_absent() {
    let req: SessionRouteRenewRequest =
        serde_json::from_value(serde_json::json!({ "route_serials_hex": ["02".repeat(32)] }))
            .unwrap();
    assert!(req.anchor_serials_hex.is_empty());
    assert_eq!(req.route_serials_hex.len(), 1);
    let resp: SessionRouteRenewResponse = serde_json::from_value(serde_json::json!({})).unwrap();
    assert!(resp.unknown_anchor_serials_hex.is_empty());
    assert!(resp.unknown_route_serials_hex.is_empty());
}

#[test]
fn session_route_close_request_shape() {
    let req = SessionRouteCloseRequest {
        route_serials_hex: vec!["04".repeat(32)],
        instance_id: 0,
    };
    assert_eq!(
        json(&req),
        serde_json::json!({ "route_serials_hex": ["04".repeat(32)] })
    );
    roundtrips(&req);
}

#[test]
fn route_dtos_never_print_a_serial_or_a_blob() {
    let serial = "9d".repeat(32);
    let blob = SealedToApiBlob::from_bytes([0x5c; SEALED_TO_API_LEN]);
    let blob_str = json(&blob).as_str().unwrap().to_owned();
    let rendered = [
        format!("{blob:?}"),
        format!(
            "{:?}",
            SessionRouteAnchorRequest {
                serial_hex: serial.clone(),
                sealed_anchor_b64: blob.clone(),
            }
        ),
        format!(
            "{:?}",
            SessionRouteOpenRequest {
                locator_b64: blob.clone(),
                instance_id: 0,
            }
        ),
        format!(
            "{:?}",
            SessionRouteOpenResponse {
                admitted: true,
                route_serial_hex: Some(serial.clone()),
                reason: None,
            }
        ),
        format!(
            "{:?}",
            SessionRouteRenewRequest {
                anchor_serials_hex: vec![serial.clone()],
                route_serials_hex: vec![serial.clone()],
            }
        ),
        format!(
            "{:?}",
            SessionRouteRenewResponse {
                unknown_anchor_serials_hex: vec![serial.clone()],
                unknown_route_serials_hex: vec![serial.clone()],
            }
        ),
        format!(
            "{:?}",
            SessionRouteCloseRequest {
                route_serials_hex: vec![serial.clone()],
                instance_id: 0,
            }
        ),
    ];
    for line in rendered {
        assert!(
            !line.contains(&serial[..8]) && !line.contains(&blob_str[..8]),
            "doc 107 section 8.7: no serial, prefix of a serial or blob in any log: {line}"
        );
    }
}

#[test]
fn route_serial_hex_validator_accepts_exactly_64_lowercase_hex() {
    assert!(is_valid_route_serial_hex(&"ab".repeat(32)));
    assert!(!is_valid_route_serial_hex(&"AB".repeat(32)));
    assert!(!is_valid_route_serial_hex(&"ab".repeat(31)));
    assert!(!is_valid_route_serial_hex(&"ab".repeat(33)));
    assert!(!is_valid_route_serial_hex(&"zz".repeat(32)));
}

// ---------------------------------------------------------------------------
// Crypto payment rails (doc 91). The tokens and the DTO shapes already
// exercised in src/dto.rs are not re-pinned here; what follows covers only
// the assertions this file adds: the no-log redaction of a rejected rail
// token, the explicit-null serialization of the optional payment fields,
// and the previously untested withdrawal request/ack pair.
// ---------------------------------------------------------------------------

#[test]
fn payment_method_rejects_an_unknown_token_redacted() {
    // The rejected value is untrusted (could be a mispasted secret), so
    // the error carries only the 8-char redacted prefix.
    let err = PaymentMethod::from_wire("a-very-long-mispasted-secret-value").unwrap_err();
    assert_eq!(err.to_string(), "unknown payment method: a-very-l…");
}

#[test]
fn admin_pending_voucher_row_serializes_absent_rail_metadata_as_null() {
    // Rows recorded before the provider/currency metadata existed omit
    // the fields; `serde(default)` keeps them parseable as None. On
    // serialize the attrs are parse-side only, so a None field writes an
    // explicit null and consumers may rely on the keys being present.
    // Full-document equality: indexing a missing key also yields Null, so
    // a per-field compare could not pin the explicit nulls.
    let legacy = serde_json::json!({
        "pending_id": "pv_legacy_01",
        "expires_at": 1_700_086_400u64,
    });
    let parsed: AdminPendingVoucherRow =
        serde_json::from_value(legacy).expect("a pre-metadata row must deserialize");
    assert_eq!(parsed.provider, None);
    assert_eq!(parsed.currency, None);
    assert_eq!(parsed.amount_units, None);
    assert_eq!(
        json(&parsed),
        serde_json::json!({
            "pending_id": "pv_legacy_01",
            "expires_at": 1_700_086_400u64,
            "provider": null,
            "currency": null,
            "amount_units": null,
        }),
        "None rail metadata serializes as explicit nulls, not omitted keys"
    );
}

#[test]
fn admin_wpid_invoice_binding_row_serializes_absent_fields_as_null() {
    // The btcpay rail is priced at settlement, so it locks neither the
    // native amount nor the duration; the invoice expiry is still carried.
    let btcpay_binding = AdminWpidInvoiceBindingRow {
        rail: "btcpay".to_owned(),
        expires_at_unix: Some(1_700_086_400),
        locked_amount_native: None,
        granted_duration_secs: None,
    };
    assert_eq!(
        json(&btcpay_binding),
        serde_json::json!({
            "rail": "btcpay",
            "expires_at_unix": 1_700_086_400u64,
            "locked_amount_native": null,
            "granted_duration_secs": null,
        }),
        "absent binding fields serialize as nulls, not omitted keys"
    );
    roundtrips(&btcpay_binding);
}

#[test]
fn admin_wpid_lookup_response_serializes_unredeemed_voucher_as_null() {
    // voucher_redeemed is None while nothing has settled; it must reach
    // the wire as an explicit null, not an omitted key.
    let open = AdminWpidLookupResponse {
        bindings: vec![AdminWpidInvoiceBindingRow {
            rail: "solana".to_owned(),
            expires_at_unix: Some(1_700_086_400),
            locked_amount_native: Some(5_000_000_000),
            granted_duration_secs: Some(2_592_000),
        }],
        settled: false,
        voucher_pull_pending: false,
        voucher_redeemed: None,
    };
    assert_eq!(
        json(&open),
        serde_json::json!({
            "bindings": [{
                "rail": "solana",
                "expires_at_unix": 1_700_086_400u64,
                "locked_amount_native": 5_000_000_000u64,
                "granted_duration_secs": 2_592_000u64,
            }],
            "settled": false,
            "voucher_pull_pending": false,
            "voucher_redeemed": null,
        })
    );
    roundtrips(&open);
}

#[test]
fn admin_voucher_row_legacy_parse_defaults_single_redemption() {
    // A row that pre-dates the cancel/campaign fields still parses, with
    // single-use as the assumed redemption cap.
    let legacy = serde_json::json!({
        "secret_hash_hex": "deadbeef",
        "duration_secs": 2_592_000u64,
        "payment_method": "lightning",
        "created_at": 1_700_000_000u64,
        "redeemed_at": null,
        "is_redeemed": false,
        "redeemed_by_pubkey_ss58": null,
    });
    let parsed: AdminVoucherRow =
        serde_json::from_value(legacy).expect("a pre-campaign row must deserialize");
    assert_eq!(parsed.payment_method, PaymentMethod::Lightning);
    assert_eq!(parsed.cancelled_at, None);
    assert_eq!(parsed.max_redemptions, Some(1));
    assert_eq!(parsed.redemptions_count, 0);
}

#[test]
fn withdrawal_request_and_ack_shape() {
    // The no-auth website-facing body carries only the payment
    // reference; identity stays with the PSP.
    let req = WithdrawalRequestBody {
        payment_ref: "pi_3PqExample".to_owned(),
    };
    assert_eq!(
        json(&req),
        serde_json::json!({ "payment_ref": "pi_3PqExample" })
    );
    roundtrips(&req);

    let ack = WithdrawalAck {
        reference: "wda_01".to_owned(),
        ..WithdrawalAck::default()
    };
    assert_eq!(json(&ack), serde_json::json!({ "reference": "wda_01" }));
    roundtrips(&ack);
}

#[test]
fn withdrawal_ack_carries_the_declaration_time_and_the_refund_owed() {
    // The acknowledgement is the consumer's durable-medium proof (CRD art.
    // 11a): it names when the declaration was made and, when the server can
    // resolve it, what will be refunded once the share of service supplied
    // is kept.
    let ack = WithdrawalAck {
        reference: "wda_02".to_owned(),
        submitted_at: Some("2026-10-14T09:30:00Z".to_owned()),
        refund_amount_minor: Some(467),
        currency: Some("EUR".to_owned()),
    };
    assert_eq!(
        json(&ack),
        serde_json::json!({
            "reference": "wda_02",
            "submitted_at": "2026-10-14T09:30:00Z",
            "refund_amount_minor": 467,
            "currency": "EUR"
        })
    );
    roundtrips(&ack);

    // A server that predates these fields still parses: they are optional.
    let legacy: WithdrawalAck =
        serde_json::from_value(serde_json::json!({ "reference": "wda_03" }))
            .expect("a pre-field acknowledgement must deserialize");
    assert_eq!(legacy.submitted_at, None);
    assert_eq!(legacy.refund_amount_minor, None);
    assert_eq!(legacy.currency, None);
}

#[test]
fn signed_crypto_refund_request_shape() {
    // POST /v1/account/refund/by-wpid: the wallet signature is the proof of
    // purchase, so the body carries only the order and the payout address.
    let req = SignedCryptoRefundRequest {
        wpid: "0123456789abcdef0123456789abcdef".to_owned(),
        refund_address: Some("bc1qexampleaddress".to_owned()),
    };
    assert_eq!(
        json(&req),
        serde_json::json!({
            "wpid": "0123456789abcdef0123456789abcdef",
            "refund_address": "bc1qexampleaddress"
        })
    );
    roundtrips(&req);

    let bare = SignedCryptoRefundRequest {
        wpid: "0123456789abcdef0123456789abcdef".to_owned(),
        refund_address: None,
    };
    assert_eq!(
        json(&bare),
        serde_json::json!({ "wpid": "0123456789abcdef0123456789abcdef" })
    );
    roundtrips(&bare);
}

#[test]
fn clock_skew_refusal_is_the_connect_token_byte_for_byte() {
    // The forum broker already answers a stamp outside its window with these
    // exact bytes (forum_login_v1 vectors), and the clients match them as a
    // body token. warren-api answers the same refusal the same way, so one
    // client check covers both hosts.
    let body = r#"{"error":"clock_skew"}"#;
    assert_eq!(
        serde_json::to_string(&AuthRefusal::ClockSkew).unwrap(),
        body
    );
    assert_eq!(
        serde_json::from_str::<AuthRefusal>(body).unwrap(),
        AuthRefusal::ClockSkew
    );
    assert!(
        serde_json::from_str::<AuthRefusal>(r#"{"error":"banned","reason_code":"other"}"#).is_err(),
        "another refusal must not read as a clock refusal"
    );
}

// ---- Device registry (warren-core doc 115) ----

const DEVICE_ID_B64: &str = "AAECAwQFBgcICQoLDA0ODw";

fn device_id() -> DeviceId {
    DeviceId::try_from(DEVICE_ID_B64.to_owned()).expect("16 bytes, base64url")
}

#[test]
fn a_device_id_is_sixteen_bytes_of_base64url() {
    assert_eq!(
        device_id().as_bytes(),
        &core::array::from_fn::<u8, 16, _>(|i| i as u8)
    );
    assert_eq!(String::from(device_id()), DEVICE_ID_B64);
    assert!(
        DeviceId::try_from("AAECAwQFBgcICQoLDA0O".to_owned()).is_err(),
        "15 bytes"
    );
    assert!(
        DeviceId::try_from("AAECAwQFBgcICQoLDA0ODxA".to_owned()).is_err(),
        "17 bytes"
    );
    assert!(DeviceId::try_from("not base64url!".to_owned()).is_err());
}

#[test]
fn device_registration_shape() {
    let req = DeviceRegistration {
        device_id: device_id(),
        name: "Lapin Rapide".to_owned(),
        platform: DevicePlatform::Android,
        app_version: "1.1.55".to_owned(),
    };
    assert_eq!(
        json(&req),
        serde_json::json!({
            "device_id": DEVICE_ID_B64,
            "name": "Lapin Rapide",
            "platform": "android",
            "app_version": "1.1.55"
        })
    );
    roundtrips(&req);
}

#[test]
fn a_platform_this_build_does_not_know_reads_as_other() {
    // A newer server may list a platform an older client never heard of; the
    // list must still parse.
    let platform: DevicePlatform =
        serde_json::from_value(serde_json::json!("vision_os")).expect("tolerated");
    assert_eq!(platform, DevicePlatform::Other);
    for (p, wire) in [
        (DevicePlatform::Android, "android"),
        (DevicePlatform::Ios, "ios"),
        (DevicePlatform::Macos, "macos"),
        (DevicePlatform::Windows, "windows"),
        (DevicePlatform::Linux, "linux"),
        (DevicePlatform::Cli, "cli"),
        (DevicePlatform::Browser, "browser"),
    ] {
        assert_eq!(json(&p), serde_json::json!(wire));
    }
}

#[test]
fn device_list_shape() {
    let list = DeviceListResponse {
        devices: vec![DeviceView {
            device_id: device_id(),
            name: "Lapin Rapide".to_owned(),
            platform: DevicePlatform::Macos,
            app_version: "1.1.55".to_owned(),
            registered_on: "2026-10-28".to_owned(),
            last_seen_on: "2026-10-29".to_owned(),
            this_device: true,
        }],
        older_client_seen_on: Some("2026-10-29".to_owned()),
    };
    assert_eq!(
        json(&list),
        serde_json::json!({
            "devices": [{
                "device_id": DEVICE_ID_B64,
                "name": "Lapin Rapide",
                "platform": "macos",
                "app_version": "1.1.55",
                "registered_on": "2026-10-28",
                "last_seen_on": "2026-10-29",
                "this_device": true
            }],
            "older_client_seen_on": "2026-10-29"
        })
    );
    roundtrips(&list);

    // No older client seen: the field is absent, and its absence parses.
    let quiet = DeviceListResponse {
        devices: Vec::new(),
        older_client_seen_on: None,
    };
    assert_eq!(json(&quiet), serde_json::json!({ "devices": [] }));
    roundtrips(&quiet);
}

#[test]
fn device_rename_shape() {
    let req = DeviceRename {
        name: "Bureau".to_owned(),
    };
    assert_eq!(json(&req), serde_json::json!({ "name": "Bureau" }));
    roundtrips(&req);
}

#[test]
fn an_epoch_request_names_its_issuer_key_only_when_the_client_chose_one() {
    let unnamed = TokenEpochRequest {
        epoch: 498112,
        blinded: vec!["YmxpbmQ".to_owned()],
        token_key_id: None,
    };
    assert_eq!(
        json(&unnamed),
        serde_json::json!({ "epoch": 498112, "blinded": ["YmxpbmQ"] }),
        "an older client's epoch request must stay byte-identical"
    );
    let named = TokenEpochRequest {
        token_key_id: Some("22".repeat(32)),
        ..unnamed
    };
    assert_eq!(
        json(&named),
        serde_json::json!({
            "epoch": 498112,
            "blinded": ["YmxpbmQ"],
            "token_key_id": "22".repeat(32),
        })
    );
    roundtrips(&named);
}

#[test]
fn an_epoch_refusal_names_the_account_quota_only_when_it_carries_one() {
    let refused = TokenEpochResponse {
        epoch: 498112,
        issued: false,
        blind_signatures: Vec::new(),
        token_key_id: Some("22".repeat(32)),
        reject_reason: Some("account_quota".to_owned()),
        attribution_tags: Vec::new(),
        quota: None,
    };
    assert_eq!(
        json(&refused),
        serde_json::json!({
            "epoch": 498112,
            "issued": false,
            "token_key_id": "22".repeat(32),
            "reject_reason": "account_quota",
        }),
        "a refusal without a quota must stay byte-identical"
    );
    let with_quota = TokenEpochResponse {
        quota: Some(12),
        ..refused
    };
    assert_eq!(json(&with_quota)["quota"], 12);
    let parsed: TokenEpochResponse =
        serde_json::from_value(json(&with_quota)).expect("a refusal naming a quota parses");
    assert_eq!(parsed.quota, Some(12));
}

#[test]
fn rate_class_keys_ride_beside_the_one_key_per_epoch() {
    let mut directory = issuer_directory(None);
    assert_eq!(
        json(&directory),
        today_directory_json(),
        "a directory without rate classes must stay byte-identical"
    );
    directory.rate_class_keys.push(TokenIssuerKey {
        rate_bps: Some(0),
        ..directory.keys[0].clone()
    });
    let wire = json(&directory);
    assert_eq!(
        wire["keys"].as_array().map(Vec::len),
        Some(1),
        "every deployed client reads one key per epoch from `keys`"
    );
    assert_eq!(wire["rate_class_keys"][0]["rate_bps"], 0);
    let parsed: TokenIssuerDirectory =
        serde_json::from_value(wire).expect("a classed directory parses");
    assert_eq!(parsed.keys[0].rate_bps, None);
    assert_eq!(parsed.rate_class_keys[0].rate_bps, Some(0));
}

#[test]
fn a_token_issue_request_names_its_device_only_when_it_has_one() {
    let epochs = vec![TokenEpochRequest {
        epoch: 498112,
        blinded: vec!["YmxpbmQ".to_owned()],
        token_key_id: None,
    }];
    // An unregistered client's body is byte-identical to the original wire.
    let anonymous = TokenIssueRequest {
        epochs: epochs.clone(),
        device_id: None,
    };
    assert_eq!(
        json(&anonymous),
        serde_json::json!({ "epochs": [{ "epoch": 498112, "blinded": ["YmxpbmQ"] }] })
    );
    let legacy: TokenIssueRequest =
        serde_json::from_value(json(&anonymous)).expect("a body without device_id must parse");
    assert!(legacy.device_id.is_none());

    let identified = TokenIssueRequest {
        epochs,
        device_id: Some(device_id()),
    };
    assert_eq!(
        json(&identified)["device_id"],
        serde_json::json!(DEVICE_ID_B64)
    );
    roundtrips(&identified);
}

#[test]
fn a_revoked_or_unregistered_device_is_refused_by_name() {
    assert_eq!(
        json(&IssuanceRefusal::DeviceRevoked {
            revocation: None,
            revocation_v2: None
        }),
        serde_json::json!({ "error": "device_revoked" })
    );
    assert_eq!(
        json(&IssuanceRefusal::DeviceUnregistered),
        serde_json::json!({ "error": "device_unregistered" })
    );
    roundtrips(&IssuanceRefusal::DeviceRevoked {
        revocation: None,
        revocation_v2: None,
    });
    roundtrips(&IssuanceRefusal::DeviceUnregistered);
}

#[test]
fn session_close_and_entitlement_release_carry_the_instance_id_and_omit_zero() {
    let close = SessionCloseRequest {
        pubkey_ss58: None,
        device_id_hex: None,
        serial_hex: Some("ab".repeat(32)),
        exit_id: None,
        instance_id: 0,
    };
    assert_eq!(
        json(&close),
        serde_json::json!({ "serial_hex": "ab".repeat(32) }),
        "instance 0 stays off the wire"
    );
    let close = SessionCloseRequest {
        instance_id: 5,
        ..close
    };
    assert_eq!(json(&close)["instance_id"], serde_json::json!(5));
    roundtrips(&close);

    let release = PortEntitlementReleaseRequest {
        serial_hex: "cd".repeat(32),
        exit_id: "exit-sg-sin1".to_owned(),
        instance_id: 6,
    };
    assert_eq!(json(&release)["instance_id"], serde_json::json!(6));
    roundtrips(&release);
    let legacy: PortEntitlementReleaseRequest = serde_json::from_value(
        serde_json::json!({ "serial_hex": "cd".repeat(32), "exit_id": "exit-sg-sin1" }),
    )
    .expect("a release without instance_id");
    assert_eq!(legacy.instance_id, 0);
}

#[test]
fn an_exit_instance_id_carries_its_start_second_above_its_random_bits() {
    // Frozen layout (warren-core doc 107 section 23.17): the API orders two
    // processes of one exit by the start in the high 32 bits, so the layout
    // is the wire. 2026-12-06T00:00:00Z with random bits 0xDEADBEEF.
    let id = exit_instance_id(1_796_515_200, 0xDEAD_BEEF);
    assert_eq!(id, 0x6B14_A580_DEAD_BEEF);
    assert_eq!(exit_instance_started_at(id), 1_796_515_200);
    assert_eq!(EXIT_INSTANCE_RANDOM_BITS, 32);
    assert!(
        exit_instance_id(1_796_515_201, 0) > exit_instance_id(1_796_515_200, u32::MAX),
        "a later start always reads as a larger id, whatever the random bits"
    );
    assert_eq!(
        exit_instance_started_at(exit_instance_id(u64::MAX, 7)),
        u64::from(u32::MAX),
        "a start past the field saturates"
    );
}

#[test]
fn a_retired_exit_process_is_refused_with_its_own_reason() {
    // Only an exit that sends an instance id can be retired, and such an
    // exit knows this reason; an older reader maps the session one to
    // `unknown`.
    let open = SessionOpenResponse {
        admitted: false,
        max: 1,
        current: 1,
        reason: Some(SessionRejectReason::InstanceRetired),
    };
    assert_eq!(json(&open)["reason"], "instance_retired");
    roundtrips(&open);
    let spend = PortEntitlementSpendResponse {
        granted: false,
        reason: Some(PortEntitlementRejectReason::InstanceRetired),
    };
    assert_eq!(json(&spend)["reason"], "instance_retired");
    roundtrips(&spend);
    let route = SessionRouteOpenResponse {
        admitted: false,
        route_serial_hex: None,
        reason: Some(RouteOpenRefusal::InstanceRetired),
    };
    assert_eq!(json(&route)["reason"], "instance_retired");
    roundtrips(&route);
}

#[test]
fn route_open_and_close_carry_the_instance_id_and_omit_zero() {
    let blob = SealedToApiBlob::from_bytes([0x44; SEALED_TO_API_LEN]);
    let open: SessionRouteOpenRequest =
        serde_json::from_value(serde_json::json!({ "locator_b64": json(&blob) }))
            .expect("a route open without instance_id");
    assert_eq!(open.instance_id, 0);
    assert!(
        json(&open).get("instance_id").is_none(),
        "0 stays off the wire"
    );
    let open = SessionRouteOpenRequest {
        instance_id: 9,
        ..open
    };
    assert_eq!(json(&open)["instance_id"], 9);
    roundtrips(&open);

    let close = SessionRouteCloseRequest {
        route_serials_hex: vec!["ab".repeat(32)],
        instance_id: 0,
    };
    assert!(json(&close).get("instance_id").is_none());
    let close = SessionRouteCloseRequest {
        instance_id: 9,
        ..close
    };
    assert_eq!(json(&close)["instance_id"], 9);
    roundtrips(&close);
}
