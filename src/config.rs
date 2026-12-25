//! 状态监控桥接插件配置定义与握手解析

use gateway_plugin_sdk::client::SessionError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 状态监控桥接配置，字段与 `plugin.json` 中 `configurationSchema` 保持严格一致
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StatusBridgeConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_cache_ttl_seconds")]
    pub cache_ttl_seconds: u64,
    #[serde(default = "default_activity_window_minutes")]
    pub activity_window_minutes: u64,
    #[serde(default = "default_min_available_accounts")]
    pub min_available_accounts: usize,
    #[serde(default = "default_min_quota_remaining_percent")]
    pub min_quota_remaining_percent: u8,
    #[serde(default)]
    pub allow_public_access: bool,
    #[serde(default)]
    pub show_credit_balance: bool,
}

const fn default_true() -> bool {
    true
}

const fn default_cache_ttl_seconds() -> u64 {
    15
}

const fn default_activity_window_minutes() -> u64 {
    60
}

const fn default_min_available_accounts() -> usize {
    1
}

const fn default_min_quota_remaining_percent() -> u8 {
    10
}

impl Default for StatusBridgeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            cache_ttl_seconds: default_cache_ttl_seconds(),
            activity_window_minutes: default_activity_window_minutes(),
            min_available_accounts: default_min_available_accounts(),
            min_quota_remaining_percent: default_min_quota_remaining_percent(),
            allow_public_access: false,
            show_credit_balance: false,
        }
    }
}

impl StatusBridgeConfig {
    /// 从宿主握手配置对象解析并校验范围
    pub fn from_handshake(value: &Value) -> Result<Self, SessionError> {
        let config = if value.is_null() {
            Self::default()
        } else {
            serde_json::from_value::<Self>(value.clone())
                .map_err(|_| SessionError::Configuration)?
        };
        if !(5..=300).contains(&config.cache_ttl_seconds)
            || !(5..=1440).contains(&config.activity_window_minutes)
            || !(1..=100).contains(&config.min_available_accounts)
            || config.min_quota_remaining_percent > 100
        {
            return Err(SessionError::Configuration);
        }
        Ok(config)
    }
}
