//! 状态监控桥接插件全链路测试：覆盖清单校验、内网隔离、脱敏断言、缓存复用与 RPC v7 协议往返

use std::collections::{HashMap, HashSet};

use cpr_status_bridge::{
    AUTHOR_MANIFEST_JSON, build_plugin,
    collector::{
        find_degradation_extension_base, parse_admin_account_policies, summarize_degradation_jobs,
        summarize_degradation_jobs_for_accounts, summarize_quota, summarize_quota_with_policies,
        summarize_usage,
    },
    config::StatusBridgeConfig,
    http::is_internal_caller,
};
use gateway_plugin_sdk::{
    CallContext, Frame, Handshake, Manifest, Message, PROTOCOL_VERSION, RequestContext, Stage,
    call::{
        data::{QuotaCredits, QuotaDetails, QuotaFactsQuery, QuotaWindowDetails},
        host::{self, AuthListResult, AuthRuntimeAccount},
        middleware::{HANDLE_METHOD, http as http_wire},
        services::usage::{
            UsageCost, UsageCount, UsageOutcome, UsageReadBatch, UsageReadItem,
            UsageReadObservation, UsageReadOpened, UsageRecordData, UsageRecordFact, UsageTokens,
        },
    },
    client::{PluginSession, SessionConfig, read_frame, write_frame},
};
use semver::Version;
use serde_json::{Value, json};
use tokio::io::{AsyncWrite, DuplexStream};

fn sample_account(
    id: &str,
    email: &str,
    enabled: bool,
    credential_state: &str,
) -> AuthRuntimeAccount {
    AuthRuntimeAccount {
        account_id: id.to_owned(),
        provider_id: "openai".to_owned(),
        credential_revision: 1,
        name: format!("secret-name-{id}"),
        email: Some(email.to_owned()),
        upstream_user_id: Some("usr_secret_123".to_owned()),
        upstream_account_id: Some("org_secret_456".to_owned()),
        plan_type: Some("plus".to_owned()),
        authentication_kind: "oauth".to_owned(),
        enabled,
        credential_state: credential_state.to_owned(),
        has_refresh_token: true,
        access_token_expires_at_ms: None,
        next_refresh_at_ms: None,
    }
}

fn sample_quota(
    account_id: &str,
    five_hour_used: f64,
    weekly_used: f64,
    limit_reached: bool,
    reset_at_ms: Option<i64>,
) -> QuotaDetails {
    QuotaDetails {
        schema_version: 1,
        account_id: account_id.to_owned(),
        observed_at_ms: Some(1_700_000_000_000),
        limit_reached,
        windows: vec![
            QuotaWindowDetails {
                key: "five_hour".to_owned(),
                group: "codex".to_owned(),
                label: "5h".to_owned(),
                limit_id: None,
                limit_name: None,
                role: None,
                window_seconds: Some(18_000),
                used_percent: Some(five_hour_used),
                reset_at_ms,
                limit_reached,
            },
            QuotaWindowDetails {
                key: "weekly".to_owned(),
                group: "codex".to_owned(),
                label: "7d".to_owned(),
                limit_id: None,
                limit_name: None,
                role: None,
                window_seconds: Some(604_800),
                used_percent: Some(weekly_used),
                reset_at_ms: None,
                limit_reached: false,
            },
        ],
        credits: None,
    }
}

fn sample_usage(
    id: &str,
    model: &str,
    outcome: UsageOutcome,
    latency_ms: i64,
    input: u64,
    cached: u64,
    output: u64,
) -> UsageRecordFact {
    UsageRecordFact {
        id: id.to_owned(),
        data: UsageRecordData {
            client_key_ref: "key_secret_999".to_owned(),
            provider: Some("openai".to_owned()),
            account_ref: Some("acct_secret_1".to_owned()),
            requested_model: Some(model.to_owned()),
            model: Some(model.to_owned()),
            protocol: "openai".to_owned(),
            operation: "generate".to_owned(),
            endpoint: "/v1/responses".to_owned(),
            client_transport: "http_sse".to_owned(),
            service_tier: None,
            started_at_ms: 1_700_000_000_000,
            completed_at_ms: Some(1_700_000_000_000 + latency_ms),
            outcome,
            tokens: UsageTokens {
                input_tokens: Some(UsageCount::from(input)),
                output_tokens: Some(UsageCount::from(output)),
                cached_input_tokens: Some(UsageCount::from(cached)),
                cache_write_input_tokens: None,
                reasoning_output_tokens: None,
                image_input_tokens: None,
                image_output_tokens: None,
                total_tokens: Some(UsageCount::from(input + output)),
            },
            cost: UsageCost::Unavailable,
        },
        user_agent: None,
        reasoning_effort: None,
        subagent_kind: None,
        request_kind: None,
        routing_scope: None,
        routing_group_refs: Vec::new(),
        recovered: false,
        request_counted: true,
        usage_counted: outcome == UsageOutcome::Succeeded,
    }
}

#[test]
fn manifest_semver_and_internal_ip_guard_are_strict() {
    let manifest = Manifest::from_author_slice(AUTHOR_MANIFEST_JSON).expect("manifest valid");
    manifest.validate().expect("normalized manifest valid");
    assert_eq!(manifest.plugin_id().unwrap(), "community.status-bridge");
    assert!(
        manifest
            .engines
            .codex_proxy_rs
            .matches(&Version::parse("3.65.0").unwrap())
    );
    assert!(
        manifest
            .engines
            .codex_proxy_rs
            .matches(&Version::parse("3.68.0").unwrap())
    );
    assert!(
        manifest
            .engines
            .codex_proxy_rs
            .matches(&Version::parse("3.69.0").unwrap())
    );
    assert!(
        !manifest
            .engines
            .codex_proxy_rs
            .matches(&Version::parse("4.0.0").unwrap())
    );
    build_plugin(StatusBridgeConfig::default()).expect("plugin builder succeeds");

    let mk_ctx = |peer: Option<&str>, client: Option<&str>| RequestContext {
        method: "GET".to_owned(),
        uri: "/_status/summary".to_owned(),
        http_version: "HTTP/1.1".to_owned(),
        headers: Vec::new(),
        peer_addr: peer.map(str::to_owned),
        client_ip: client.map(str::to_owned),
    };

    // Docker 内网与回环允许
    assert!(is_internal_caller(Some(&mk_ctx(
        Some("172.19.0.5:48812"),
        Some("172.19.0.5")
    ))));
    assert!(is_internal_caller(Some(&mk_ctx(
        Some("127.0.0.1:52000"),
        None
    ))));
    // 公网直连或经反代传入公网 client_ip 必须拒绝
    assert!(!is_internal_caller(Some(&mk_ctx(
        Some("203.0.113.9:12345"),
        Some("203.0.113.9")
    ))));
    assert!(!is_internal_caller(Some(&mk_ctx(
        Some("172.18.0.1:41234"),
        Some("198.51.100.9")
    ))));
    // 伪造转发头为内网但 peer 为公网也必须拒绝
    assert!(!is_internal_caller(Some(&mk_ctx(
        Some("203.0.113.9:12345"),
        Some("127.0.0.1")
    ))));
    assert!(!is_internal_caller(None));
}

#[test]
fn pure_aggregators_compute_accurate_metrics_without_leaking_secrets() {
    let records = vec![
        sample_usage(
            "r1",
            "gpt-6.3-astra",
            UsageOutcome::Succeeded,
            1_000,
            100_000,
            95_000,
            300,
        ),
        sample_usage(
            "r2",
            "gpt-6.3-astra",
            UsageOutcome::Succeeded,
            3_000,
            100_000,
            90_000,
            400,
        ),
        sample_usage(
            "r3",
            "gpt-6.1-sol",
            UsageOutcome::Succeeded,
            5_000,
            50_000,
            40_000,
            200,
        ),
        sample_usage("r4", "gpt-6.1-sol", UsageOutcome::Failed, 200, 10_000, 0, 0),
    ];
    let (activity, latency) = summarize_usage(&records, false, 60);
    assert_eq!(activity.requests_total, 4);
    assert_eq!(activity.requests_succeeded, 3);
    assert_eq!(activity.requests_failed, 1);
    // 3/4 = 75% -> 低于 80% 阈值应判定 degraded
    assert_eq!(activity.success_rate_percent, 75.0);
    assert!(!activity.healthy);
    assert_eq!(activity.status, "degraded");
    assert_eq!(latency.avg_latency_ms, Some(3_000));
    assert_eq!(latency.p50_latency_ms, Some(3_000));
    assert_eq!(latency.p95_latency_ms, Some(5_000));
    assert_eq!(latency.cache_hit_rate_percent, Some(90.0));

    let accounts = vec![
        sample_account("acct-1", "alice@secret.example", true, "active"),
        sample_account("acct-2", "bob@secret.example", true, "active"),
        sample_account("acct-3", "carol@secret.example", true, "banned"),
        sample_account("acct-4", "dave@secret.example", false, "active"),
    ];
    let mut quotas = HashMap::new();
    let mut q1 = sample_quota("acct-1", 95.0, 90.0, false, Some(1_700_050_000_000));
    q1.credits = Some(QuotaCredits {
        has_credits: true,
        unlimited: false,
        balance: Some("34351.8544740000".to_owned()),
    });
    quotas.insert("acct-1".to_owned(), q1);
    quotas.insert(
        "acct-2".to_owned(),
        sample_quota("acct-2", 100.0, 98.0, true, Some(1_700_003_600_000)),
    );
    let quota_summary = summarize_quota(&accounts, &quotas, StatusBridgeConfig::default());
    assert_eq!(quota_summary.accounts_total, 4);
    assert_eq!(quota_summary.accounts_enabled, 3);
    assert_eq!(quota_summary.accounts_available, 1);
    assert_eq!(quota_summary.accounts_limit_reached, 1);
    assert_eq!(quota_summary.accounts_credential_unhealthy, 1);
    assert_eq!(quota_summary.accounts_with_credits, 1);
    assert_eq!(quota_summary.accounts_low_quota, 0);
    assert_eq!(quota_summary.earliest_reset_at_ms, Some(1_700_003_600_000));
    // acct-1 具备有效 Credits 余额且在役可用 -> healthy 保持 true（不误报故障），且默认隐藏余额数值
    assert!(quota_summary.healthy);
    assert_eq!(quota_summary.status, "healthy");
    assert_eq!(quota_summary.accounts.len(), 4);
    assert_eq!(quota_summary.accounts[0].slot, 1);
    assert_eq!(quota_summary.accounts[0].status, "available");
    assert!(quota_summary.accounts[0].has_credits);
    assert!(!quota_summary.accounts[0].low_quota);
    assert_eq!(quota_summary.accounts[0].credit_balance, None);
    assert_eq!(quota_summary.accounts[1].status, "limit_reached");
    assert_eq!(quota_summary.accounts[2].status, "credential_unhealthy");
    assert_eq!(quota_summary.accounts[3].status, "disabled");

    // 显式开启 show_credit_balance 时输出紧凑脱敏余额
    let cfg_show_credits = StatusBridgeConfig {
        show_credit_balance: true,
        ..StatusBridgeConfig::default()
    };
    let quota_with_bal = summarize_quota(&accounts, &quotas, cfg_show_credits);
    assert_eq!(
        quota_with_bal.accounts[0].credit_balance.as_deref(),
        Some("34.4K")
    );

    // 单个无 Credits 账号低余量 -> healthy 仍为 true（status=partial_low），不污染 Gatus 可用率
    let two_active = vec![
        sample_account("acct-1", "alice@secret.example", true, "active"),
        sample_account("acct-2", "bob@secret.example", true, "active"),
    ];
    let mut two_quotas = HashMap::new();
    let mut qa = sample_quota("acct-1", 20.0, 90.0, false, Some(1_700_050_000_000));
    qa.credits = Some(QuotaCredits {
        has_credits: true,
        unlimited: false,
        balance: Some("34351.8544740000".to_owned()),
    });
    two_quotas.insert("acct-1".to_owned(), qa);
    two_quotas.insert(
        "acct-2".to_owned(),
        sample_quota("acct-2", 50.0, 98.0, false, Some(1_700_040_000_000)),
    );
    let partial_low = summarize_quota(&two_active, &two_quotas, StatusBridgeConfig::default());
    assert!(partial_low.healthy);
    assert_eq!(partial_low.status, "partial_low");
    assert_eq!(partial_low.accounts_available, 2);
    assert_eq!(partial_low.accounts_low_quota, 1);
    assert!(!partial_low.accounts[0].low_quota);
    assert!(partial_low.accounts[1].low_quota);

    // 全池可用账号低于下限时才判定 healthy=false (exhausted)
    let mut exhausted_quotas = HashMap::new();
    exhausted_quotas.insert(
        "acct-1".to_owned(),
        sample_quota("acct-1", 100.0, 100.0, true, Some(1_700_050_000_000)),
    );
    exhausted_quotas.insert(
        "acct-2".to_owned(),
        sample_quota("acct-2", 100.0, 100.0, true, Some(1_700_040_000_000)),
    );
    let exhausted = summarize_quota(
        &two_active,
        &exhausted_quotas,
        StatusBridgeConfig::default(),
    );
    assert!(!exhausted.healthy);
    assert_eq!(exhausted.status, "exhausted");

    // 上限校准与暂停语义验证（例如 95% / 97% 停止线、autoUseQuotaCredits=false、敏感字段严禁泄露）
    let mut cal_quotas = HashMap::new();
    let mut q_pro = sample_quota("acct-1", 20.0, 90.0, false, Some(1_700_050_000_000));
    q_pro.windows[1].key = "codex:604800s".to_owned();
    q_pro.credits = Some(QuotaCredits {
        has_credits: true,
        unlimited: false,
        balance: Some("9999.0".to_owned()),
    });
    let mut q_lite = sample_quota("acct-2", 10.0, 98.0, false, Some(1_700_040_000_000));
    q_lite.windows[1].key = "codex:604800s".to_owned();
    q_lite.windows[1].reset_at_ms = Some(1_700_030_000_000);
    q_lite.credits = Some(QuotaCredits {
        has_credits: true,
        unlimited: false,
        balance: Some("50.0".to_owned()),
    });
    cal_quotas.insert("acct-1".to_owned(), q_pro);
    cal_quotas.insert("acct-2".to_owned(), q_lite);

    let admin_items = vec![
        json!({
            "id": "acct-1",
            "name": "secret-admin-name-1",
            "email": "secret1@admin.test",
            "notes": "private-note-xyz",
            "outboundProxyEndpoint": "socks5://proxy-secret:1080",
            "status": "normal",
            "autoUseQuotaCredits": true,
            "quotaSettings": {
                "codex:604800s": { "limitPercent": 97, "warmup": null }
            }
        }),
        json!({
            "id": "acct-2",
            "name": "secret-admin-name-2",
            "email": "secret2@admin.test",
            "status": "quota_paused",
            "autoUseQuotaCredits": false,
            "quotaSettings": {
                "codex:604800s": { "limitPercent": 95, "warmup": null }
            }
        }),
    ];
    let policies = parse_admin_account_policies(&admin_items);
    let calibrated = summarize_quota_with_policies(
        &two_active,
        &cal_quotas,
        &policies,
        &HashMap::new(),
        StatusBridgeConfig::default(),
    );
    assert!(calibrated.healthy);
    assert_eq!(calibrated.status, "partial_paused");
    assert_eq!(calibrated.accounts_available, 1);
    assert_eq!(calibrated.accounts_quota_paused, 1);
    assert_eq!(calibrated.accounts_with_credits, 1); // acct-2 autoUseQuotaCredits=false 不计入有效兜底
    assert_eq!(calibrated.earliest_reset_at_ms, Some(1_700_030_000_000));

    // acct-1: limitPercent=97, used=90% -> calibrated remaining = (97-90)/97*100 = 7.2%, raw=10.0%
    let slot1 = &calibrated.accounts[0];
    assert_eq!(slot1.status, "available");
    assert!(!slot1.quota_paused);
    assert!(!slot1.low_quota); // 有启用中的 Credits 兜底
    assert!(slot1.credits_auto_enabled);
    assert_eq!(slot1.windows[1].limit_percent, Some(97));
    assert_eq!(slot1.windows[1].reserve_percent, Some(3));
    assert_eq!(slot1.windows[1].raw_remaining_percent, 10.0);
    assert_eq!(slot1.windows[1].remaining_percent, 7.2);
    assert!(!slot1.windows[1].paused_by_limit);

    // acct-2: limitPercent=95, used=98% -> paused_by_limit=true, remaining=0.0%, raw=2.0%
    let slot2 = &calibrated.accounts[1];
    assert_eq!(slot2.status, "quota_paused");
    assert!(slot2.quota_paused);
    assert!(!slot2.credits_auto_enabled);
    assert_eq!(slot2.windows[1].limit_percent, Some(95));
    assert_eq!(slot2.windows[1].reserve_percent, Some(5));
    assert_eq!(slot2.windows[1].raw_remaining_percent, 2.0);
    assert_eq!(slot2.windows[1].remaining_percent, 0.0);
    assert!(slot2.windows[1].paused_by_limit);

    // 确认关闭 Credits 后，7.2% 校准余量（尽管原始余量 10.0% 未低于 10%）会触发 low_quota
    let mut policies_no_credits = policies.clone();
    policies_no_credits
        .get_mut("acct-1")
        .unwrap()
        .auto_use_quota_credits = Some(false);
    let calibrated_low = summarize_quota_with_policies(
        &two_active,
        &cal_quotas,
        &policies_no_credits,
        &HashMap::new(),
        StatusBridgeConfig::default(),
    );
    assert!(calibrated_low.healthy);
    assert_eq!(calibrated_low.status, "low");
    assert_eq!(calibrated_low.accounts_low_quota, 1);
    assert!(calibrated_low.accounts[0].low_quota);

    // 若全部账号均达上限暂停，可用数低于下限 -> healthy=false, status="paused"
    let mut all_paused_policies = policies;
    all_paused_policies
        .get_mut("acct-1")
        .unwrap()
        .window_limits
        .insert("codex:604800s".to_owned(), 90);
    let all_paused = summarize_quota_with_policies(
        &two_active,
        &cal_quotas,
        &all_paused_policies,
        &HashMap::new(),
        StatusBridgeConfig::default(),
    );
    assert!(!all_paused.healthy);
    assert_eq!(all_paused.status, "paused");
    assert_eq!(all_paused.accounts_available, 0);
    assert_eq!(all_paused.accounts_quota_paused, 2);

    let calibrated_json = serde_json::to_string(&calibrated).unwrap();
    for forbidden in [
        "secret-admin-name-1",
        "secret1@admin.test",
        "private-note-xyz",
        "socks5://proxy-secret:1080",
        "9999.0",
    ] {
        assert!(
            !calibrated_json.contains(forbidden),
            "calibrated quota leaked sensitive field: {forbidden}"
        );
    }

    // 兼容旧版 v0.1.1 握手配置（不含 showCreditBalance 字段）
    let legacy_cfg = StatusBridgeConfig::from_handshake(&json!({
        "enabled": true,
        "cacheTtlSeconds": 15,
        "activityWindowMinutes": 60,
        "minAvailableAccounts": 1,
        "minQuotaRemainingPercent": 10,
        "allowPublicAccess": false
    }))
    .expect("legacy v0.1.1 config must deserialize cleanly");
    assert!(!legacy_cfg.show_credit_balance);

    let ext_doc = json!({
        "ok": true,
        "data": [{
            "target": { "instanceId": "inst-jzjc", "artifactSha256": "deadbeef", "revision": 7 },
            "name": "账号降智检测",
            "pages": [{ "id": "modeltrace-health", "title": "账号降智检测", "entry": "web/index.html" }]
        }]
    });
    assert_eq!(
        find_degradation_extension_base(&ext_doc).as_deref(),
        Some("/api/admin/plugins/extensions/inst-jzjc/deadbeef/7")
    );

    let jobs_doc = json!({
        "jobs": [
            { "id": "j1", "accountId": "acct-1", "accountName": "alice", "status": "completed", "verdict": "degraded", "finishedAt": 1_700_000_001_i64 },
            { "id": "j2", "accountId": "acct-1", "accountName": "alice", "status": "completed", "verdict": "no_match", "finishedAt": 1_700_000_002_i64 },
            { "id": "j3", "accountId": "acct-2", "accountName": "bob", "status": "completed", "verdict": "degraded", "finishedAt": 1_700_000_003_i64 },
            { "id": "j4", "accountId": "acct-3", "accountName": "carol", "status": "running", "verdict": "", "finishedAt": null }
        ]
    });
    let deg = summarize_degradation_jobs(&jobs_doc);
    assert!(!deg.healthy);
    assert_eq!(deg.status, "degraded");
    assert_eq!(deg.accounts_checked, 2);
    assert_eq!(deg.accounts_healthy, 1);
    assert_eq!(deg.accounts_degraded, 1);
    assert_eq!(deg.running_jobs, 1);
    assert_eq!(deg.last_checked_at_ms, Some(1_700_000_003_000));

    // 停用/登出冷却中的降智账号不触发在役号池告警
    let active_only: HashSet<String> = ["acct-1".to_owned()].into_iter().collect();
    let deg_active = summarize_degradation_jobs_for_accounts(&jobs_doc, Some(&active_only));
    assert!(deg_active.healthy);
    assert_eq!(deg_active.status, "healthy");
    assert_eq!(deg_active.accounts_checked, 1);
    assert_eq!(deg_active.accounts_healthy, 1);
    assert_eq!(deg_active.accounts_degraded, 0);
    assert_eq!(deg_active.running_jobs, 0);
    assert_eq!(deg_active.last_checked_at_ms, Some(1_700_000_002_000));

    let serialized = format!(
        "{}{}{}",
        serde_json::to_string(&activity).unwrap(),
        serde_json::to_string(&quota_summary).unwrap(),
        serde_json::to_string(&deg).unwrap(),
    );
    for forbidden in [
        "alice@secret.example",
        "bob@secret.example",
        "secret-name",
        "acct-1",
        "acct-2",
        "key_secret_999",
        "usr_secret_123",
        "34351.8544740000",
        "34.4K",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "status payload leaked sensitive value: {forbidden}"
        );
    }
}

async fn send_result(
    stream: &mut (impl AsyncWrite + Unpin),
    id: u64,
    result: Value,
    payload: Vec<u8>,
) {
    write_frame(
        stream,
        &Frame {
            message: Message::Result { id, result },
            payload,
        },
    )
    .await
    .unwrap();
}

async fn spawn_plugin(config: StatusBridgeConfig) -> (DuplexStream, tokio::task::JoinHandle<()>) {
    let (mut host_stream, plugin_stream) = tokio::io::duplex(256 * 1024);
    let manifest = Manifest::from_author_slice(AUTHOR_MANIFEST_JSON).unwrap();
    let handshake = Handshake {
        protocol_version: PROTOCOL_VERSION,
        artifact_sha256: "c".repeat(64),
        plugin_id: "community.status-bridge".to_owned(),
        instance_id: "inst-status".to_owned(),
        generation: 1,
        incarnation: "inc-1".to_owned(),
        configuration: serde_json::to_value(config).unwrap(),
        contributes: manifest.contributes,
    };
    let task = tokio::spawn(async move {
        let (reader, writer) = tokio::io::split(plugin_stream);
        let session = PluginSession::accept(reader, writer, SessionConfig::default())
            .await
            .unwrap();
        let cfg = StatusBridgeConfig::from_handshake(&session.handshake().configuration).unwrap();
        let plugin = build_plugin(cfg).unwrap();
        let _ = session.run(plugin).await;
    });
    write_frame(
        &mut host_stream,
        &Frame::control(Message::Hello { handshake }),
    )
    .await
    .unwrap();
    let ready = read_frame(&mut host_stream).await.unwrap();
    assert!(matches!(ready.message, Message::Ready { .. }));
    (host_stream, task)
}

async fn call_http(
    stream: &mut DuplexStream,
    call_id: u64,
    uri: &str,
    peer_ip: &str,
    client_ip: &str,
    host_rpc_counter: &mut usize,
) -> (u16, Value) {
    let ctx = CallContext {
        request: Some(std::sync::Arc::new(RequestContext {
            method: "GET".to_owned(),
            uri: uri.to_owned(),
            http_version: "HTTP/1.1".to_owned(),
            headers: Vec::new(),
            peer_addr: Some(format!("{peer_ip}:40000")),
            client_ip: Some(client_ip.to_owned()),
        })),
        call_id,
        instance_id: "inst-status".to_owned(),
        generation: 1,
        incarnation: "inc-1".to_owned(),
        stage: Stage::Http,
        timeout_ms: 10_000,
        resource_stream: true,
        resource_scope_id: format!("scope-{call_id}"),
        request_id: Some(format!("req-{call_id}")),
        attempt_id: None,
        account_id: None,
        credential_revision: None,
    };
    let call_params = http_wire::Call {
        settings_sources: Value::Null,
        request_id: format!("req-{call_id}"),
        call_id: format!("http-{call_id}"),
        parent_call_id: None,
        request: http_wire::Request {
            settings: Value::Null,
            method: "GET".to_owned(),
            uri: uri.to_owned(),
            version: http_wire::Version::Http11,
            headers: Vec::new(),
            timeout_ms: Some(10_000),
            body: http_wire::Body::Empty,
        },
    };
    write_frame(
        stream,
        &Frame {
            message: Message::Call {
                id: call_id,
                method: HANDLE_METHOD.to_owned(),
                context: ctx,
                params: serde_json::to_value(call_params).unwrap(),
            },
            payload: Vec::new(),
        },
    )
    .await
    .unwrap();
    write_frame(
        stream,
        &Frame::control(Message::Credit {
            id: call_id,
            bytes: 1024 * 1024,
            frames: 16,
        }),
    )
    .await
    .unwrap();

    let mut pending_bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut response_status = 0_u16;
    let mut response_payload = Vec::new();

    loop {
        let frame = read_frame(stream).await.unwrap();
        match frame.message {
            Message::Callback {
                id, method, params, ..
            } => {
                *host_rpc_counter += 1;
                match method.as_str() {
                    gateway_plugin_sdk::call::services::usage::RECORDS_SCAN => {
                        let opened = UsageReadOpened {
                            reader: None,
                            batch: UsageReadBatch {
                                observation: UsageReadObservation {
                                    generated_at_ms: 1_700_000_010_000,
                                    analytics: None,
                                    total_groups: None,
                                },
                                items: vec![UsageReadItem::Record(Box::new(sample_usage(
                                    "req-live-1",
                                    "gpt-6.3-astra",
                                    UsageOutcome::Succeeded,
                                    2_400,
                                    100_000,
                                    96_000,
                                    250,
                                )))],
                                complete: true,
                            },
                        };
                        send_result(stream, id, json!({}), serde_json::to_vec(&opened).unwrap())
                            .await;
                    }
                    host::AUTH_LIST => {
                        let list = AuthListResult {
                            accounts: vec![
                                sample_account("acct-live-1", "owner@private.test", true, "active"),
                                sample_account(
                                    "acct-paused-2",
                                    "paused@private.test",
                                    true,
                                    "active",
                                ),
                                sample_account(
                                    "acct-cooling-3",
                                    "cooling@private.test",
                                    true,
                                    "expired",
                                ),
                            ],
                            next_cursor: None,
                        };
                        send_result(stream, id, json!({}), serde_json::to_vec(&list).unwrap())
                            .await;
                    }
                    gateway_plugin_sdk::call::data::QUOTA_DETAILS => {
                        let q: QuotaFactsQuery = serde_json::from_slice(&frame.payload).unwrap();
                        let mut details = if q.account_id == "acct-paused-2" {
                            sample_quota(&q.account_id, 10.0, 98.0, false, None)
                        } else {
                            sample_quota(&q.account_id, 18.0, 25.0, false, None)
                        };
                        details.windows[1].key = "codex:604800s".to_owned();
                        send_result(stream, id, json!({}), serde_json::to_vec(&details).unwrap())
                            .await;
                    }
                    http_wire::DISPATCH_METHOD => {
                        let req: http_wire::Request = serde_json::from_value(params).unwrap();
                        let handle = format!("body-{id}");
                        let body = if req.uri == "/api/admin/accounts?page=1&pageSize=200" {
                            serde_json::to_vec(&json!({
                                "ok": true,
                                "data": {
                                    "items": [
                                        {
                                            "id": "acct-live-1",
                                            "name": "live-secret-name",
                                            "email": "owner@private.test",
                                            "outboundProxyEndpoint": "http://user:pass@1.2.3.4:8080",
                                            "status": "normal",
                                            "autoUseQuotaCredits": true,
                                            "quotaSettings": {}
                                        },
                                        {
                                            "id": "acct-paused-2",
                                            "name": "paused-secret-name",
                                            "email": "paused@private.test",
                                            "status": "quota_paused",
                                            "autoUseQuotaCredits": false,
                                            "quotaSettings": {
                                                "codex:604800s": { "limitPercent": 95, "warmup": null }
                                            }
                                        },
                                        {
                                            "id": "acct-cooling-3",
                                            "name": "cooling-secret-name",
                                            "email": "cooling@private.test",
                                            "status": "error",
                                            "autoUseQuotaCredits": false,
                                            "quotaSettings": {}
                                        }
                                    ],
                                    "page": { "hasNext": false }
                                }
                            }))
                            .unwrap()
                        } else if req.uri == "/api/admin/plugins/extensions" {
                            serde_json::to_vec(&json!({
                                "ok": true,
                                "data": [{
                                    "target": {
                                        "instanceId": "inst-jzjc",
                                        "artifactSha256": "abc123",
                                        "revision": 2
                                    },
                                    "name": "账号降智检测",
                                    "pages": [{
                                        "id": "modeltrace-health",
                                        "title": "账号降智检测",
                                        "entry": "web/index.html"
                                    }]
                                }]
                            }))
                            .unwrap()
                        } else if req.uri
                            == "/api/admin/plugins/extensions/inst-jzjc/abc123/2/api/api/jobs"
                        {
                            serde_json::to_vec(&json!({
                                "jobs": [
                                    {
                                        "id": "job-1",
                                        "accountId": "acct-live-1",
                                        "accountName": "owner",
                                        "status": "completed",
                                        "verdict": "no_match",
                                        "finishedAt": 1_700_000_009_000_i64
                                    },
                                    {
                                        "id": "job-2",
                                        "accountId": "acct-cooling-3",
                                        "accountName": "cooling",
                                        "status": "completed",
                                        "verdict": "degraded",
                                        "finishedAt": 1_700_000_008_000_i64
                                    }
                                ]
                            }))
                            .unwrap()
                        } else {
                            panic!("unexpected dispatch uri: {}", req.uri);
                        };
                        pending_bodies.insert(handle.clone(), body);
                        let resp = http_wire::Response {
                            status: 200,
                            version: http_wire::Version::Http11,
                            headers: Vec::new(),
                            body: http_wire::Body::Handle { handle },
                            response: None,
                            session: false,
                        };
                        send_result(stream, id, serde_json::to_value(resp).unwrap(), Vec::new())
                            .await;
                    }
                    http_wire::BODY_READ_METHOD => {
                        let handle = params["handle"].as_str().unwrap().to_owned();
                        if let Some(bytes) = pending_bodies.remove(&handle) {
                            let read = http_wire::BodyRead {
                                eof: false,
                                trailers: None,
                            };
                            send_result(stream, id, serde_json::to_value(read).unwrap(), bytes)
                                .await;
                        } else {
                            let read = http_wire::BodyRead {
                                eof: true,
                                trailers: None,
                            };
                            send_result(
                                stream,
                                id,
                                serde_json::to_value(read).unwrap(),
                                Vec::new(),
                            )
                            .await;
                        }
                    }
                    other => panic!("unexpected callback: {other}"),
                }
            }
            Message::Result { id, result } if id == call_id => {
                let resp: http_wire::Response = serde_json::from_value(result).unwrap();
                response_status = resp.status;
                response_payload = frame.payload;
            }
            Message::End { id, error } if id == call_id => {
                assert!(error.is_none(), "unexpected end error: {error:?}");
                break;
            }
            Message::Suspend { .. } | Message::CallbackConsumed { .. } => {}
            Message::Resume { id, epoch } => {
                write_frame(stream, &Frame::control(Message::Resumed { id, epoch }))
                    .await
                    .unwrap();
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    let parsed: Value = serde_json::from_slice(&response_payload).unwrap();
    (response_status, parsed)
}

#[tokio::test]
async fn rpc_v7_http_endpoints_aggregate_cache_and_block_public_ips() {
    let (mut stream, task) = spawn_plugin(StatusBridgeConfig::default()).await;
    let mut rpc_count = 0;

    // 1. 公网 IP 访问 -> 直接 403 且 0 次宿主 RPC
    let (status_pub, body_pub) = call_http(
        &mut stream,
        1,
        "/_status/summary",
        "172.18.0.1",
        "198.51.100.9",
        &mut rpc_count,
    )
    .await;
    assert_eq!(status_pub, 403);
    assert_eq!(rpc_count, 0);
    assert!(body_pub["error"].as_str().unwrap().contains("internal"));

    // 2. Docker 内网访问 /_status/summary -> 200 完整聚合，且严格脱敏
    let (status_ok, summary) = call_http(
        &mut stream,
        3,
        "/_status/summary",
        "172.19.0.9",
        "172.19.0.9",
        &mut rpc_count,
    )
    .await;
    assert_eq!(status_ok, 200);
    assert!(rpc_count > 0);
    assert_eq!(summary["ok"], true);
    assert_eq!(summary["activity"]["requests_total"], 1);
    assert_eq!(summary["latency"]["p50_latency_ms"], 2_400);
    assert_eq!(summary["latency"]["cache_hit_rate_percent"], 96.0);
    assert_eq!(summary["quota"]["accounts_available"], 1);
    assert_eq!(summary["quota"]["accounts_quota_paused"], 1);
    assert_eq!(summary["quota"]["status"], "partial_paused");
    assert_eq!(summary["quota"]["avg_five_hour_remaining_percent"], 86.0);
    assert_eq!(summary["quota"]["accounts"].as_array().unwrap().len(), 3);
    assert_eq!(summary["quota"]["accounts"][0]["slot"], 1);
    assert_eq!(
        summary["quota"]["accounts"][0]["status"],
        "credential_unhealthy"
    );
    assert_eq!(summary["quota"]["accounts"][1]["slot"], 2);
    assert_eq!(summary["quota"]["accounts"][1]["status"], "available");
    assert_eq!(
        summary["quota"]["accounts"][1]["degradation_status"],
        "healthy"
    );
    assert_eq!(summary["quota"]["accounts"][2]["slot"], 3);
    assert_eq!(summary["quota"]["accounts"][2]["status"], "quota_paused");
    assert_eq!(summary["quota"]["accounts"][2]["quota_paused"], true);
    assert_eq!(
        summary["quota"]["accounts"][2]["windows"][1]["remaining_percent"],
        0.0
    );
    assert_eq!(
        summary["quota"]["accounts"][2]["windows"][1]["raw_remaining_percent"],
        2.0
    );
    assert_eq!(
        summary["quota"]["accounts"][2]["windows"][1]["limit_percent"],
        95
    );
    assert_eq!(
        summary["quota"]["accounts"][2]["windows"][1]["paused_by_limit"],
        true
    );
    assert_eq!(summary["degradation"]["accounts_healthy"], 1);
    assert_eq!(summary["degradation"]["accounts_degraded"], 0);
    let raw = serde_json::to_string(&summary).unwrap();
    for forbidden in [
        "owner@private.test",
        "paused@private.test",
        "acct-live-1",
        "acct-paused-2",
        "live-secret-name",
        "http://user:pass@1.2.3.4:8080",
    ] {
        assert!(!raw.contains(forbidden), "E2E leaked: {forbidden}");
    }

    // 3. TTL 缓存期内访问各子端点 -> 0 次额外宿主 RPC
    let after_first = rpc_count;
    for (idx, path) in [
        (5, "/_status/activity"),
        (7, "/_status/latency"),
        (9, "/_status/quota"),
        (11, "/_status/degradation"),
    ] {
        let (st, sub) = call_http(
            &mut stream,
            idx,
            path,
            "172.19.0.9",
            "172.19.0.9",
            &mut rpc_count,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(sub["healthy"], true);
    }
    assert_eq!(
        rpc_count, after_first,
        "sub-endpoint reads within cache TTL must not trigger extra host RPCs"
    );

    drop(stream);
    let _ = task.await;
}
