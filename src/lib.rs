//! 状态监控桥接插件模块门面，统一暴露给二进制入口与集成测试

pub mod collector;
pub mod config;
pub mod host_rpc;
pub mod http;

use std::sync::Arc;

use gateway_plugin_sdk::client::{ComposedPlugin, HttpCall, PluginBuilder};

use crate::{collector::StatusCollector, config::StatusBridgeConfig};

/// 内嵌与 `cpr-plugin package --manifest` 一致的作者清单
pub const AUTHOR_MANIFEST_JSON: &[u8] = include_bytes!("../plugin.json");

/// 组装状态监控桥接插件实例
pub fn build_plugin(
    config: StatusBridgeConfig,
) -> Result<ComposedPlugin, gateway_plugin_sdk::client::AuthorError> {
    let collector = Arc::new(StatusCollector::new(config));
    PluginBuilder::from_json(AUTHOR_MANIFEST_JSON)?
        .middleware(move |call: HttpCall| {
            let collector = Arc::clone(&collector);
            async move { http::handle_http_call(&collector, call).await }
        })?
        .build()
}
