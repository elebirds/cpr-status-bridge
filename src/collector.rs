//! 脱敏聚合采集器：汇总接口活跃度、真实延迟、热缓存命中率、号池额度与降智检测状态

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::RwLock,
    time::{SystemTime, UNIX_EPOCH},
};

use gateway_plugin_sdk::{
    call::{
        data::QuotaDetails,
        host::AuthRuntimeAccount,
        services::usage::{UsageOutcome, UsageRecordFact},
    },
    client::HostClient,
};
use serde::Serialize;
use serde_json::Value;

use crate::{config::StatusBridgeConfig, host_rpc};

/// 完整脱敏状态快照（绝不含账号 ID、名称、邮箱、API Key 或上游凭据）
#[derive(Debug, Clone, Serialize)]
pub struct StatusSummary {
    pub ok: bool,
    pub generated_at_ms: i64,
    pub activity: ActivitySummary,
    pub latency: LatencySummary,
    pub quota: QuotaSummary,
    pub degradation: DegradationSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActivitySummary {
    pub healthy: bool,
    pub status: &'static str,
    pub window_minutes: u64,
    pub requests_total: u64,
    pub requests_succeeded: u64,
    pub requests_failed: u64,
    pub requests_cancelled: u64,
    pub success_rate_percent: f64,
    pub total_input_tokens: u64,
    pub total_cached_tokens: u64,
    pub total_output_tokens: u64,
    pub active_model_count: usize,
    pub active_models: Vec<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LatencySummary {
    pub healthy: bool,
    pub status: &'static str,
    pub window_minutes: u64,
    pub sample_count: usize,
    pub avg_latency_ms: Option<u64>,
    pub p50_latency_ms: Option<u64>,
    pub p95_latency_ms: Option<u64>,
    pub cache_hit_rate_percent: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct QuotaSummary {
    pub healthy: bool,
    pub status: &'static str,
    pub accounts_total: usize,
    pub accounts_enabled: usize,
    pub accounts_available: usize,
    pub accounts_quota_paused: usize,
    pub accounts_off_duty: usize,
    pub accounts_limit_reached: usize,
    pub accounts_credential_unhealthy: usize,
    pub accounts_with_quota_snapshot: usize,
    pub accounts_with_credits: usize,
    pub accounts_low_quota: usize,
    pub avg_five_hour_remaining_percent: Option<f64>,
    pub min_five_hour_remaining_percent: Option<f64>,
    pub avg_weekly_remaining_percent: Option<f64>,
    pub min_weekly_remaining_percent: Option<f64>,
    pub overall_min_remaining_percent: Option<f64>,
    pub earliest_reset_at_ms: Option<i64>,
    pub accounts: Vec<AccountSlotSummary>,
}

/// 匿名单账号槽位状态（绝不含 account_id、名称、邮箱或凭据）
#[derive(Debug, Clone, Serialize)]
pub struct AccountSlotSummary {
    pub slot: usize,
    pub provider: String,
    pub plan_type: Option<String>,
    pub status: &'static str,
    pub enabled: bool,
    pub low_quota: bool,
    pub quota_paused: bool,
    pub limit_reached: bool,
    pub has_credits: bool,
    pub credits_auto_enabled: bool,
    pub unlimited_credits: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credit_balance: Option<String>,
    pub windows: Vec<AccountQuotaWindowSummary>,
    pub five_hour_remaining_percent: Option<f64>,
    pub five_hour_reset_at_ms: Option<i64>,
    pub weekly_remaining_percent: Option<f64>,
    pub weekly_reset_at_ms: Option<i64>,
    pub degradation_status: &'static str,
    pub degradation_checked_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountQuotaWindowSummary {
    pub kind: &'static str,
    pub label: String,
    /// 经 CPR 窗口停止上限校准后的真实可用余量百分比（0.0..=100.0）
    pub remaining_percent: f64,
    /// 上游原始剩余百分比（100 - used_percent，未扣除预留保护区）
    pub raw_remaining_percent: f64,
    /// 管理员配置的窗口停止上限（1..100），未配置或 100% 时省略
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_percent: Option<u8>,
    /// 对应预留保护百分比（100 - limit_percent），未配置时省略
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reserve_percent: Option<u8>,
    /// 当前窗口是否已触及上限暂停线（used >= limit_percent）
    pub paused_by_limit: bool,
    pub reset_at_ms: Option<i64>,
    pub limit_reached: bool,
}

/// 内部内存专用的账号额度策略投影（绝不序列化，绝不保留邮箱、账号名、备注或代理）
#[derive(Debug, Clone, Default)]
pub struct AccountQuotaPolicy {
    pub admin_status: Option<String>,
    pub auto_use_quota_credits: Option<bool>,
    pub schedule_duty: Option<String>,
    pub window_limits: HashMap<String, u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DegradationSummary {
    pub healthy: bool,
    pub status: &'static str,
    pub plugin_detected: bool,
    pub accounts_checked: usize,
    pub accounts_healthy: usize,
    pub accounts_suspected: usize,
    pub accounts_degraded: usize,
    pub accounts_inconclusive: usize,
    pub running_jobs: usize,
    pub last_checked_at_ms: Option<i64>,
}

struct CachedSummary {
    expires_at_ms: i64,
    summary: StatusSummary,
}

/// 带短时内存缓存的聚合服务，避免状态页并发轮询放大宿主查询压力
pub struct StatusCollector {
    config: StatusBridgeConfig,
    cache: RwLock<Option<CachedSummary>>,
}

impl StatusCollector {
    #[must_use]
    pub const fn new(config: StatusBridgeConfig) -> Self {
        Self {
            config,
            cache: RwLock::new(None),
        }
    }

    #[must_use]
    pub const fn config(&self) -> StatusBridgeConfig {
        self.config
    }

    /// 读取缓存或实时采集一份完整脱敏快照
    pub async fn get_or_collect(&self, host: &HostClient) -> StatusSummary {
        let now_ms = now_unix_ms();
        {
            let guard = self
                .cache
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cached) = guard.as_ref()
                && now_ms < cached.expires_at_ms
            {
                return cached.summary.clone();
            }
        }

        let summary = self.collect_fresh(host, now_ms).await;
        let ttl_ms =
            i64::try_from(self.config.cache_ttl_seconds.saturating_mul(1_000)).unwrap_or(15_000);
        *self
            .cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(CachedSummary {
            expires_at_ms: now_ms.saturating_add(ttl_ms),
            summary: summary.clone(),
        });
        summary
    }

    async fn collect_fresh(&self, host: &HostClient, now_ms: i64) -> StatusSummary {
        let window_ms = i64::try_from(self.config.activity_window_minutes.saturating_mul(60_000))
            .unwrap_or(3_600_000);
        let start_ms = now_ms.saturating_sub(window_ms);

        let (usage_res, accounts_res, admin_policy_items, degradation_fetch) = tokio::join!(
            host_rpc::scan_recent_usage_records(host, start_ms, now_ms),
            host_rpc::list_all_runtime_accounts(host),
            host_rpc::list_admin_account_policies(host),
            fetch_degradation_jobs(host),
        );
        let policies = parse_admin_account_policies(&admin_policy_items);

        let (activity, latency) = match usage_res {
            Ok((records, truncated)) => {
                summarize_usage(&records, truncated, self.config.activity_window_minutes)
            }
            Err(_) => (
                ActivitySummary {
                    healthy: false,
                    status: "unavailable",
                    window_minutes: self.config.activity_window_minutes,
                    requests_total: 0,
                    requests_succeeded: 0,
                    requests_failed: 0,
                    requests_cancelled: 0,
                    success_rate_percent: 0.0,
                    total_input_tokens: 0,
                    total_cached_tokens: 0,
                    total_output_tokens: 0,
                    active_model_count: 0,
                    active_models: Vec::new(),
                    truncated: false,
                },
                LatencySummary {
                    healthy: false,
                    status: "unavailable",
                    window_minutes: self.config.activity_window_minutes,
                    sample_count: 0,
                    avg_latency_ms: None,
                    p50_latency_ms: None,
                    p95_latency_ms: None,
                    cache_hit_rate_percent: None,
                },
            ),
        };

        let (accounts_opt, snapshots, active_account_ids) = match accounts_res {
            Ok(accounts) => {
                let mut snapshots = HashMap::new();
                let mut active_ids = HashSet::new();
                for account in &accounts {
                    if account.enabled {
                        let admin_is_error = policies
                            .get(&account.account_id)
                            .and_then(|p| p.admin_status.as_deref())
                            == Some("error");
                        if !is_credential_unhealthy(&account.credential_state) && !admin_is_error {
                            active_ids.insert(account.account_id.clone());
                        }
                        if let Some(details) =
                            host_rpc::get_quota_details(host, &account.account_id).await
                        {
                            snapshots.insert(account.account_id.clone(), details);
                        }
                    }
                }
                (Some(accounts), snapshots, Some(active_ids))
            }
            Err(_) => (None, HashMap::new(), None),
        };

        let (degradation, per_account_degradation) = match degradation_fetch {
            DegradationFetch::Jobs(jobs_doc) => {
                summarize_degradation_with_map(&jobs_doc, active_account_ids.as_ref())
            }
            DegradationFetch::Unavailable { plugin_detected } => (
                DegradationSummary::unavailable(plugin_detected),
                HashMap::new(),
            ),
        };

        let quota = match accounts_opt {
            Some(accounts) => summarize_quota_with_policies(
                &accounts,
                &snapshots,
                &policies,
                &per_account_degradation,
                self.config,
            ),
            None => QuotaSummary {
                healthy: false,
                status: "unavailable",
                accounts_total: 0,
                accounts_enabled: 0,
                accounts_available: 0,
                accounts_quota_paused: 0,
                accounts_off_duty: 0,
                accounts_limit_reached: 0,
                accounts_credential_unhealthy: 0,
                accounts_with_quota_snapshot: 0,
                accounts_with_credits: 0,
                accounts_low_quota: 0,
                avg_five_hour_remaining_percent: None,
                min_five_hour_remaining_percent: None,
                avg_weekly_remaining_percent: None,
                min_weekly_remaining_percent: None,
                overall_min_remaining_percent: None,
                earliest_reset_at_ms: None,
                accounts: Vec::new(),
            },
        };

        let ok = activity.healthy && latency.healthy && quota.healthy && degradation.healthy;
        StatusSummary {
            ok,
            generated_at_ms: now_ms,
            activity,
            latency,
            quota,
            degradation,
        }
    }
}

/// 纯函数聚合请求活跃度、真实延迟分位与缓存命中率
#[must_use]
pub fn summarize_usage(
    records: &[UsageRecordFact],
    truncated: bool,
    window_minutes: u64,
) -> (ActivitySummary, LatencySummary) {
    let mut requests_total = 0_u64;
    let mut requests_succeeded = 0_u64;
    let mut requests_failed = 0_u64;
    let mut requests_cancelled = 0_u64;
    let mut total_input_tokens = 0_u64;
    let mut total_cached_tokens = 0_u64;
    let mut total_output_tokens = 0_u64;
    let mut latencies_ms = Vec::new();
    let mut active_models = BTreeSet::new();

    for record in records {
        if !record.request_counted {
            continue;
        }
        requests_total += 1;
        match record.data.outcome {
            UsageOutcome::Succeeded => requests_succeeded += 1,
            UsageOutcome::Failed | UsageOutcome::Incomplete => requests_failed += 1,
            UsageOutcome::Cancelled => requests_cancelled += 1,
            UsageOutcome::Running => {}
        }
        if let Some(model) = record
            .data
            .requested_model
            .as_deref()
            .or(record.data.model.as_deref())
            .filter(|m| !m.is_empty())
        {
            active_models.insert(model.to_owned());
        }
        if let Some(completed_ms) = record.data.completed_at_ms
            && completed_ms >= record.data.started_at_ms
            && record.data.outcome == UsageOutcome::Succeeded
            && let Ok(elapsed) = u64::try_from(completed_ms - record.data.started_at_ms)
        {
            latencies_ms.push(elapsed);
        }
        if record.usage_counted {
            let input = record
                .data
                .tokens
                .input_tokens
                .map_or(0, |count| count.get());
            let cached = record
                .data
                .tokens
                .cached_input_tokens
                .map_or(0, |count| count.get())
                .min(input);
            let output = record
                .data
                .tokens
                .output_tokens
                .map_or(0, |count| count.get());
            total_input_tokens = total_input_tokens.saturating_add(input);
            total_cached_tokens = total_cached_tokens.saturating_add(cached);
            total_output_tokens = total_output_tokens.saturating_add(output);
        }
    }

    let decided = requests_succeeded + requests_failed;
    let success_rate_percent = if decided == 0 {
        100.0
    } else {
        round1((requests_succeeded as f64 * 100.0) / decided as f64)
    };

    let (activity_healthy, activity_status) = if decided == 0 {
        (true, "idle")
    } else if success_rate_percent >= 80.0 {
        (true, "healthy")
    } else {
        (false, "degraded")
    };

    latencies_ms.sort_unstable();
    let sample_count = latencies_ms.len();
    let avg_latency_ms = if sample_count == 0 {
        None
    } else {
        let sum: u128 = latencies_ms.iter().map(|&ms| u128::from(ms)).sum();
        u64::try_from(sum / sample_count as u128).ok()
    };
    let p50_latency_ms = percentile(&latencies_ms, 50);
    let p95_latency_ms = percentile(&latencies_ms, 95);
    let cache_hit_rate_percent = (total_input_tokens > 0)
        .then(|| round1((total_cached_tokens as f64 * 100.0) / total_input_tokens as f64));

    let (latency_healthy, latency_status) = match p50_latency_ms {
        None => (true, "idle"),
        Some(p50) if p50 <= 60_000 => (true, "healthy"),
        Some(_) => (false, "slow"),
    };

    let active_models: Vec<String> = active_models.into_iter().take(16).collect();
    let active_model_count = active_models.len();

    (
        ActivitySummary {
            healthy: activity_healthy,
            status: activity_status,
            window_minutes,
            requests_total,
            requests_succeeded,
            requests_failed,
            requests_cancelled,
            success_rate_percent,
            total_input_tokens,
            total_cached_tokens,
            total_output_tokens,
            active_model_count,
            active_models,
            truncated,
        },
        LatencySummary {
            healthy: latency_healthy,
            status: latency_status,
            window_minutes,
            sample_count,
            avg_latency_ms,
            p50_latency_ms,
            p95_latency_ms,
            cache_hit_rate_percent,
        },
    )
}

/// 从 `/api/admin/accounts` 列表项提取纯非秘密额度策略映射（仅保留窗口上限、状态、班次与 Credits 开关）
#[must_use]
pub fn parse_admin_account_policies(items: &[Value]) -> HashMap<String, AccountQuotaPolicy> {
    let mut policies = HashMap::with_capacity(items.len());
    for item in items {
        let Some(id) = item
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        else {
            continue;
        };
        let admin_status = item
            .get("status")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let auto_use_quota_credits = item.get("autoUseQuotaCredits").and_then(Value::as_bool);
        let schedule_duty = item
            .get("scheduleDuty")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let mut window_limits = HashMap::new();
        if let Some(settings) = item.get("quotaSettings").and_then(Value::as_object) {
            for (window_key, bucket) in settings {
                if let Some(limit) = bucket
                    .get("limitPercent")
                    .and_then(Value::as_u64)
                    .and_then(|v| u8::try_from(v).ok())
                    .filter(|&v| (1..=100).contains(&v))
                {
                    window_limits.insert(window_key.clone(), limit);
                }
            }
        }
        policies.insert(
            id.to_owned(),
            AccountQuotaPolicy {
                admin_status,
                auto_use_quota_credits,
                schedule_duty,
                window_limits,
            },
        );
    }
    policies
}

/// 纯函数汇总号池可用性与分账号匿名槽位状态（绝不输出任何账号标识、名称或邮箱）
#[must_use]
pub fn summarize_quota(
    accounts: &[AuthRuntimeAccount],
    quotas: &HashMap<String, QuotaDetails>,
    config: StatusBridgeConfig,
) -> QuotaSummary {
    summarize_quota_with_policies(accounts, quotas, &HashMap::new(), &HashMap::new(), config)
}

/// 结合每账号降智结论汇总号池可用性与分账号匿名槽位状态（内部按 `account_id` 关联，输出严格脱敏）
#[must_use]
pub fn summarize_quota_with_degradation(
    accounts: &[AuthRuntimeAccount],
    quotas: &HashMap<String, QuotaDetails>,
    per_account_degradation: &HashMap<String, (&'static str, Option<i64>)>,
    config: StatusBridgeConfig,
) -> QuotaSummary {
    summarize_quota_with_policies(
        accounts,
        quotas,
        &HashMap::new(),
        per_account_degradation,
        config,
    )
}

/// 结合 CPR 窗口上限策略、暂停/班次状态与降智结论汇总脱敏号池与匿名槽位状态
#[must_use]
pub fn summarize_quota_with_policies(
    accounts: &[AuthRuntimeAccount],
    quotas: &HashMap<String, QuotaDetails>,
    policies: &HashMap<String, AccountQuotaPolicy>,
    per_account_degradation: &HashMap<String, (&'static str, Option<i64>)>,
    config: StatusBridgeConfig,
) -> QuotaSummary {
    let mut ordered: Vec<&AuthRuntimeAccount> = accounts.iter().collect();
    ordered.sort_by(|a, b| {
        a.provider_id
            .cmp(&b.provider_id)
            .then_with(|| a.account_id.cmp(&b.account_id))
    });

    let accounts_total = ordered.len();
    let mut accounts_enabled = 0_usize;
    let mut accounts_available = 0_usize;
    let mut accounts_quota_paused = 0_usize;
    let mut accounts_off_duty = 0_usize;
    let mut accounts_limit_reached = 0_usize;
    let mut accounts_credential_unhealthy = 0_usize;
    let mut accounts_with_quota_snapshot = 0_usize;
    let mut accounts_with_credits = 0_usize;
    let mut accounts_low_quota = 0_usize;

    let mut five_hour_remainings = Vec::new();
    let mut weekly_remainings = Vec::new();
    let mut all_remainings = Vec::new();
    let mut earliest_limited_reset_ms: Option<i64> = None;
    let mut earliest_any_reset_ms: Option<i64> = None;
    let mut slots = Vec::with_capacity(accounts_total);
    let threshold = f64::from(config.min_quota_remaining_percent);

    for (idx, account) in ordered.into_iter().enumerate() {
        let slot = idx + 1;
        let policy = policies.get(&account.account_id);
        let admin_status = policy.and_then(|p| p.admin_status.as_deref());
        let schedule_duty = policy.and_then(|p| p.schedule_duty.as_deref());
        let (deg_status, deg_checked_at_ms) = per_account_degradation
            .get(&account.account_id)
            .copied()
            .unwrap_or(("unchecked", None));

        if !account.enabled {
            slots.push(AccountSlotSummary {
                slot,
                provider: account.provider_id.clone(),
                plan_type: account.plan_type.clone(),
                status: "disabled",
                enabled: false,
                low_quota: false,
                quota_paused: false,
                limit_reached: false,
                has_credits: false,
                credits_auto_enabled: false,
                unlimited_credits: false,
                credit_balance: None,
                windows: Vec::new(),
                five_hour_remaining_percent: None,
                five_hour_reset_at_ms: None,
                weekly_remaining_percent: None,
                weekly_reset_at_ms: None,
                degradation_status: "unchecked",
                degradation_checked_at_ms: None,
            });
            continue;
        }
        accounts_enabled += 1;

        if is_credential_unhealthy(&account.credential_state) || admin_status == Some("error") {
            accounts_credential_unhealthy += 1;
            slots.push(AccountSlotSummary {
                slot,
                provider: account.provider_id.clone(),
                plan_type: account.plan_type.clone(),
                status: "credential_unhealthy",
                enabled: true,
                low_quota: false,
                quota_paused: false,
                limit_reached: false,
                has_credits: false,
                credits_auto_enabled: false,
                unlimited_credits: false,
                credit_balance: None,
                windows: Vec::new(),
                five_hour_remaining_percent: None,
                five_hour_reset_at_ms: None,
                weekly_remaining_percent: None,
                weekly_reset_at_ms: None,
                degradation_status: "unchecked",
                degradation_checked_at_ms: None,
            });
            continue;
        }

        let quota = quotas.get(&account.account_id);
        let (has_credits, unlimited_credits, credit_balance) = summarize_credits(
            quota.and_then(|d| d.credits.as_ref()),
            config.show_credit_balance,
        );
        let credits_auto_enabled = policy
            .and_then(|p| p.auto_use_quota_credits)
            .unwrap_or(true);
        let effective_credits_reserve = has_credits && credits_auto_enabled;
        if effective_credits_reserve {
            accounts_with_credits += 1;
        }

        let mut windows = Vec::new();
        let mut five_hour_remaining_percent: Option<f64> = None;
        let mut five_hour_reset_at_ms: Option<i64> = None;
        let mut weekly_remaining_percent: Option<f64> = None;
        let mut weekly_reset_at_ms: Option<i64> = None;
        let mut account_min_remaining: Option<f64> = None;
        let mut any_window_paused = false;

        if let Some(details) = quota {
            if !details.windows.is_empty() {
                accounts_with_quota_snapshot += 1;
            }
            for window in &details.windows {
                let reset_ms = window.reset_at_ms.map(normalize_timestamp_ms);
                let raw_limit = policy.and_then(|p| p.window_limits.get(&window.key).copied());
                let limit_percent = raw_limit.filter(|&limit| (1..100).contains(&limit));
                let reserve_percent = limit_percent.map(|limit| 100 - limit);

                let Some(used) = window.used_percent.filter(|v| v.is_finite()) else {
                    if let Some(ts) = reset_ms {
                        earliest_any_reset_ms =
                            Some(earliest_any_reset_ms.map_or(ts, |prev| prev.min(ts)));
                        if window.limit_reached {
                            earliest_limited_reset_ms =
                                Some(earliest_limited_reset_ms.map_or(ts, |prev| prev.min(ts)));
                        }
                    }
                    continue;
                };

                let raw_remaining_percent = round1((100.0 - used).clamp(0.0, 100.0));
                let paused_by_limit = raw_limit.is_some_and(|limit| used >= f64::from(limit));
                if paused_by_limit {
                    any_window_paused = true;
                }
                let remaining_percent = match limit_percent {
                    Some(limit) => {
                        let ceiling = f64::from(limit);
                        round1((((ceiling - used).max(0.0) / ceiling) * 100.0).clamp(0.0, 100.0))
                    }
                    None => raw_remaining_percent,
                };

                if let Some(ts) = reset_ms {
                    earliest_any_reset_ms =
                        Some(earliest_any_reset_ms.map_or(ts, |prev| prev.min(ts)));
                    if window.limit_reached || paused_by_limit {
                        earliest_limited_reset_ms =
                            Some(earliest_limited_reset_ms.map_or(ts, |prev| prev.min(ts)));
                    }
                }

                all_remainings.push(remaining_percent);
                account_min_remaining = Some(
                    account_min_remaining
                        .map_or(remaining_percent, |prev| prev.min(remaining_percent)),
                );

                let kind = if is_five_hour_window(&window.key, &window.label, window.window_seconds)
                {
                    five_hour_remainings.push(remaining_percent);
                    if five_hour_remaining_percent.is_none_or(|prev| remaining_percent < prev) {
                        five_hour_remaining_percent = Some(remaining_percent);
                        five_hour_reset_at_ms = reset_ms;
                    }
                    "five_hour"
                } else if is_weekly_window(&window.key, &window.label, window.window_seconds) {
                    weekly_remainings.push(remaining_percent);
                    if weekly_remaining_percent.is_none_or(|prev| remaining_percent < prev) {
                        weekly_remaining_percent = Some(remaining_percent);
                        weekly_reset_at_ms = reset_ms;
                    }
                    "weekly"
                } else {
                    "other"
                };

                let label = match kind {
                    "five_hour" => "5h".to_owned(),
                    "weekly" => "7d".to_owned(),
                    _ if !window.label.is_empty() => window.label.clone(),
                    _ => window.key.clone(),
                };
                windows.push(AccountQuotaWindowSummary {
                    kind,
                    label,
                    remaining_percent,
                    raw_remaining_percent,
                    limit_percent,
                    reserve_percent,
                    paused_by_limit,
                    reset_at_ms: reset_ms,
                    limit_reached: window.limit_reached,
                });
            }
        }

        // 严格对齐 CPR `resolve_account_status` + `ScheduleDuty` 优先级
        let limit_reached = quota.is_some_and(|details| details.limit_reached)
            || matches!(admin_status, Some("quota_exhausted" | "rate_limited"));
        let quota_paused =
            !limit_reached && (admin_status == Some("quota_paused") || any_window_paused);
        let off_duty = !limit_reached
            && !quota_paused
            && matches!(schedule_duty, Some("offDuty" | "quotaReached"));

        let slot_status = if limit_reached {
            accounts_limit_reached += 1;
            "limit_reached"
        } else if quota_paused {
            accounts_quota_paused += 1;
            "quota_paused"
        } else if off_duty {
            accounts_off_duty += 1;
            "off_duty"
        } else {
            accounts_available += 1;
            "available"
        };

        // 具备启用中的超额 Credits 兜底的可用账号，不因主周期窗口逼近上限而误报低余量
        let low_quota = slot_status == "available"
            && !effective_credits_reserve
            && account_min_remaining.is_some_and(|min| min < threshold);
        if low_quota {
            accounts_low_quota += 1;
        }

        slots.push(AccountSlotSummary {
            slot,
            provider: account.provider_id.clone(),
            plan_type: account.plan_type.clone(),
            status: slot_status,
            enabled: true,
            low_quota,
            quota_paused,
            limit_reached,
            has_credits,
            credits_auto_enabled,
            unlimited_credits,
            credit_balance,
            windows,
            five_hour_remaining_percent,
            five_hour_reset_at_ms,
            weekly_remaining_percent,
            weekly_reset_at_ms,
            degradation_status: deg_status,
            degradation_checked_at_ms: deg_checked_at_ms,
        });
    }

    let avg_five_hour_remaining_percent = average_opt(&five_hour_remainings);
    let min_five_hour_remaining_percent = min_opt(&five_hour_remainings);
    let avg_weekly_remaining_percent = average_opt(&weekly_remainings);
    let min_weekly_remaining_percent = min_opt(&weekly_remainings);
    let overall_min_remaining_percent = min_opt(&all_remainings);
    let earliest_reset_at_ms = earliest_limited_reset_ms.or(earliest_any_reset_ms);

    // 故障与低余量/单号上限暂停解耦：仅当真实可调度账号低于下限时 healthy=false
    let (healthy, status) = if accounts_total == 0 {
        (false, "empty")
    } else if accounts_available < config.min_available_accounts {
        if accounts_quota_paused > 0 && accounts_limit_reached == 0 {
            (false, "paused")
        } else {
            (false, "exhausted")
        }
    } else if accounts_low_quota == accounts_available && accounts_available > 0 {
        (true, "low")
    } else if accounts_low_quota > 0 {
        (true, "partial_low")
    } else if accounts_quota_paused > 0 {
        (true, "partial_paused")
    } else {
        (true, "healthy")
    };

    QuotaSummary {
        healthy,
        status,
        accounts_total,
        accounts_enabled,
        accounts_available,
        accounts_quota_paused,
        accounts_off_duty,
        accounts_limit_reached,
        accounts_credential_unhealthy,
        accounts_with_quota_snapshot,
        accounts_with_credits,
        accounts_low_quota,
        avg_five_hour_remaining_percent,
        min_five_hour_remaining_percent,
        avg_weekly_remaining_percent,
        min_weekly_remaining_percent,
        overall_min_remaining_percent,
        earliest_reset_at_ms,
        accounts: slots,
    }
}

fn summarize_credits(
    credits: Option<&gateway_plugin_sdk::call::data::QuotaCredits>,
    show_balance: bool,
) -> (bool, bool, Option<String>) {
    let Some(credits) = credits else {
        return (false, false, None);
    };
    let parsed_balance = credits
        .balance
        .as_deref()
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .filter(|value| value.is_finite());
    let has_positive_balance = parsed_balance.is_some_and(|value| value > 0.0);
    let has_credits = credits.unlimited
        || (credits.has_credits && (parsed_balance.is_none() || has_positive_balance));
    let balance_display = if show_balance && !credits.unlimited {
        parsed_balance
            .filter(|&value| value > 0.0)
            .map(format_compact_balance)
    } else {
        None
    };
    (has_credits, credits.unlimited, balance_display)
}

fn format_compact_balance(value: f64) -> String {
    if value >= 1_000_000.0 {
        format!("{:.1}M", value / 1_000_000.0)
    } else if value >= 1_000.0 {
        format!("{:.1}K", value / 1_000.0)
    } else if value >= 100.0 {
        format!("{value:.0}")
    } else {
        format!("{value:.1}")
    }
}

enum DegradationFetch {
    Jobs(Value),
    Unavailable { plugin_detected: bool },
}

fn is_credential_unhealthy(state: &str) -> bool {
    matches!(state, "expired" | "banned" | "invalid")
}

/// 自动发现已安装的 `cpr-jzjc`（`modeltrace-health`）并读取任务列表
/// CPR 扩展路由为 `/api/admin/plugins/extensions/{id}/{sha}/{rev}/api/{*path}`，
/// `cpr-jzjc` 内部路由带 `api/jobs` 前缀，因此优先请求 `/api/api/jobs` 并兼容 `/api/jobs`
async fn fetch_degradation_jobs(host: &HostClient) -> DegradationFetch {
    let Some(views_doc) =
        host_rpc::dispatch_internal_get_json(host, "/api/admin/plugins/extensions").await
    else {
        return DegradationFetch::Unavailable {
            plugin_detected: false,
        };
    };

    let Some(target_base) = find_degradation_extension_base(&views_doc) else {
        return DegradationFetch::Unavailable {
            plugin_detected: false,
        };
    };

    for suffix in ["/api/api/jobs", "/api/jobs"] {
        let jobs_uri = format!("{target_base}{suffix}");
        if let Some(jobs_doc) = host_rpc::dispatch_internal_get_json(host, &jobs_uri).await {
            return DegradationFetch::Jobs(jobs_doc);
        }
    }

    DegradationFetch::Unavailable {
        plugin_detected: true,
    }
}

/// 从 `/api/admin/plugins/extensions` 返回体定位降智检测插件的管理接口根路径
#[must_use]
pub fn find_degradation_extension_base(doc: &Value) -> Option<String> {
    let list = doc
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| doc.as_array())?;
    for view in list {
        let matches_page = view
            .get("pages")
            .and_then(Value::as_array)
            .is_some_and(|pages| {
                pages.iter().any(|page| {
                    page.get("id")
                        .and_then(Value::as_str)
                        .is_some_and(|id| id == "modeltrace-health")
                })
            });
        let matches_name = view
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|name| {
                name.contains("降智") || name.to_ascii_lowercase().contains("modeltrace")
            });
        if !matches_page && !matches_name {
            continue;
        }
        let target = view.get("target")?;
        let instance_id = target.get("instanceId").and_then(Value::as_str)?;
        let sha256 = target.get("artifactSha256").and_then(Value::as_str)?;
        let revision = target.get("revision").and_then(Value::as_u64)?;
        return Some(format!(
            "/api/admin/plugins/extensions/{instance_id}/{sha256}/{revision}"
        ));
    }
    None
}

/// 按每个账号最新一条已完成检测任务汇总降智结论（仅统计计数，绝不输出账号明细）
#[must_use]
pub fn summarize_degradation_jobs(doc: &Value) -> DegradationSummary {
    summarize_degradation_jobs_for_accounts(doc, None)
}

/// 按活跃服役账号集合过滤后汇总降智结论（已停用/登出冷却中的账号不触发在役降智告警）
#[must_use]
pub fn summarize_degradation_jobs_for_accounts(
    doc: &Value,
    active_account_ids: Option<&HashSet<String>>,
) -> DegradationSummary {
    summarize_degradation_with_map(doc, active_account_ids).0
}

type AccountDegradationMap = HashMap<String, (&'static str, Option<i64>)>;

fn summarize_degradation_with_map(
    doc: &Value,
    active_account_ids: Option<&HashSet<String>>,
) -> (DegradationSummary, AccountDegradationMap) {
    let Some(jobs) = doc.get("jobs").and_then(Value::as_array) else {
        return (DegradationSummary::unavailable(true), HashMap::new());
    };

    let mut running_jobs = 0_usize;
    let mut latest_by_account: HashMap<&str, (i64, &str)> = HashMap::new();
    let mut last_checked_at_ms: Option<i64> = None;

    for job in jobs {
        let account_id = job.get("accountId").and_then(Value::as_str);
        if let Some(active) = active_account_ids
            && let Some(id) = account_id
            && !active.contains(id)
        {
            continue;
        }
        let status = job.get("status").and_then(Value::as_str).unwrap_or("");
        if matches!(status, "queued" | "running") {
            running_jobs += 1;
            continue;
        }
        let verdict = job.get("verdict").and_then(Value::as_str).unwrap_or("");
        if !matches!(
            verdict,
            "no_match" | "degraded" | "suspected" | "low_confidence" | "inconclusive"
        ) {
            continue;
        }
        let Some(account_id) = account_id else {
            continue;
        };
        let raw_ts = job
            .get("finishedAt")
            .and_then(Value::as_i64)
            .or_else(|| job.get("createdAt").and_then(Value::as_i64))
            .unwrap_or(0);
        let ts = normalize_timestamp_ms(raw_ts);
        if ts > 0 {
            last_checked_at_ms = Some(last_checked_at_ms.map_or(ts, |prev| prev.max(ts)));
        }

        match latest_by_account.get(account_id) {
            Some(&(prev_ts, _)) if prev_ts > ts => {}
            _ => {
                latest_by_account.insert(account_id, (ts, verdict));
            }
        }
    }

    let mut accounts_healthy = 0_usize;
    let mut accounts_suspected = 0_usize;
    let mut accounts_degraded = 0_usize;
    let mut accounts_inconclusive = 0_usize;
    let mut per_account = HashMap::with_capacity(latest_by_account.len());

    for (account_id, &(ts, verdict)) in &latest_by_account {
        let normalized = match verdict {
            "no_match" => {
                accounts_healthy += 1;
                "healthy"
            }
            "degraded" => {
                accounts_degraded += 1;
                "degraded"
            }
            "suspected" | "low_confidence" => {
                accounts_suspected += 1;
                "suspected"
            }
            "inconclusive" => {
                accounts_inconclusive += 1;
                "inconclusive"
            }
            _ => "unchecked",
        };
        per_account.insert(
            (*account_id).to_owned(),
            (normalized, (ts > 0).then_some(ts)),
        );
    }

    let accounts_checked = latest_by_account.len();
    let (healthy, status) = if accounts_degraded > 0 {
        (false, "degraded")
    } else if accounts_suspected > 0 {
        (false, "suspected")
    } else if accounts_checked == 0 {
        (true, "unchecked")
    } else {
        (true, "healthy")
    };

    (
        DegradationSummary {
            healthy,
            status,
            plugin_detected: true,
            accounts_checked,
            accounts_healthy,
            accounts_suspected,
            accounts_degraded,
            accounts_inconclusive,
            running_jobs,
            last_checked_at_ms,
        },
        per_account,
    )
}

impl DegradationSummary {
    fn unavailable(plugin_detected: bool) -> Self {
        Self {
            healthy: true,
            status: if plugin_detected {
                "unavailable"
            } else {
                "not_installed"
            },
            plugin_detected,
            accounts_checked: 0,
            accounts_healthy: 0,
            accounts_suspected: 0,
            accounts_degraded: 0,
            accounts_inconclusive: 0,
            running_jobs: 0,
            last_checked_at_ms: None,
        }
    }
}

fn is_five_hour_window(key: &str, label: &str, seconds: Option<u64>) -> bool {
    if seconds == Some(18_000) {
        return true;
    }
    let key = key.to_ascii_lowercase();
    let label = label.to_ascii_lowercase();
    key.contains("five_hour") || key.contains("5h") || label.contains("5h")
}

fn is_weekly_window(key: &str, label: &str, seconds: Option<u64>) -> bool {
    if seconds == Some(604_800) {
        return true;
    }
    let key = key.to_ascii_lowercase();
    let label = label.to_ascii_lowercase();
    key.contains("week") || key.contains("7d") || label.contains("7d") || label.contains("week")
}

fn percentile(sorted: &[u64], p: usize) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = (sorted.len().saturating_mul(p)).div_ceil(100);
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    Some(sorted[idx])
}

fn average_opt(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let sum: f64 = values.iter().sum();
    Some(round1(sum / values.len() as f64))
}

fn min_opt(values: &[f64]) -> Option<f64> {
    values.iter().copied().reduce(f64::min).map(round1)
}

fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

fn normalize_timestamp_ms(ts: i64) -> i64 {
    if ts > 0 && ts < 10_000_000_000 {
        ts.saturating_mul(1_000)
    } else {
        ts
    }
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}
