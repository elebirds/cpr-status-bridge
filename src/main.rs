//! 状态监控桥接插件可执行入口：通过标准输入输出运行 CPR RPC v7 协议

use cpr_status_bridge::{build_plugin, config::StatusBridgeConfig};
use gateway_plugin_sdk::client::{PluginSession, SessionConfig, SessionError};

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let session = match PluginSession::accept(
        tokio::io::stdin(),
        tokio::io::stdout(),
        SessionConfig::default(),
    )
    .await
    {
        Ok(session) => session,
        Err(SessionError::Closed) => return,
        Err(error) => {
            eprintln!("cpr-status-bridge handshake failed: {error}");
            std::process::exit(1);
        }
    };

    let config = match StatusBridgeConfig::from_handshake(&session.handshake().configuration) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("cpr-status-bridge invalid configuration: {error}");
            std::process::exit(1);
        }
    };

    let plugin = match build_plugin(config) {
        Ok(plugin) => plugin,
        Err(error) => {
            eprintln!("cpr-status-bridge build failed: {error}");
            std::process::exit(1);
        }
    };

    if let Err(error) = session.run(plugin).await
        && !matches!(error, SessionError::Closed)
    {
        eprintln!("cpr-status-bridge session terminated with error: {error}");
        std::process::exit(1);
    }
}
