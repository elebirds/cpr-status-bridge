//! `Stage::Http` 状态聚合路由与内网来源访问控制

use std::{net::IpAddr, sync::Arc};

use gateway_plugin_sdk::{
    PluginFault, RequestContext,
    call::middleware::MiddlewareHeader,
    client::{HttpBody, HttpCall, HttpResponse},
};
use serde::Serialize;
use serde_json::json;

use crate::collector::StatusCollector;

/// 处理命中 `/_status/*` 的 HTTP 中间件调用
pub async fn handle_http_call(
    collector: &Arc<StatusCollector>,
    call: HttpCall,
) -> Result<HttpResponse, PluginFault> {
    if !collector.config().enabled {
        return call.next.run(call.request).await;
    }

    let path = strip_query(&call.request.uri);
    if !path.starts_with("/_status/") {
        return call.next.run(call.request).await;
    }

    // 默认仅放行回环与 Docker/RFC1918 内网来源，避免状态聚合接口直接暴露在公网
    if !collector.config().allow_public_access
        && !is_internal_caller(call.context.request.as_deref())
    {
        return Ok(json_response(
            403,
            &json!({ "error": "status endpoint is restricted to internal network" }),
        ));
    }

    let method = call.request.method.as_str();
    if !matches!(method, "GET" | "HEAD") {
        return Ok(json_response(
            405,
            &json!({ "error": "method not allowed" }),
        ));
    }

    let summary = collector.get_or_collect(&call.host).await;
    let is_head = method == "HEAD";
    let response = match path {
        "/_status/summary" => json_response_maybe_head(200, &summary, is_head),
        "/_status/activity" => json_response_maybe_head(200, &summary.activity, is_head),
        "/_status/latency" => json_response_maybe_head(200, &summary.latency, is_head),
        "/_status/quota" => json_response_maybe_head(200, &summary.quota, is_head),
        "/_status/degradation" => json_response_maybe_head(200, &summary.degradation, is_head),
        _ => json_response_maybe_head(404, &json!({ "error": "unknown status endpoint" }), is_head),
    };
    Ok(response)
}

fn strip_query(uri: &str) -> &str {
    uri.split('?').next().unwrap_or(uri)
}

/// 判定请求来源是否属于回环地址或 RFC1918 / ULA 内网地址
/// 同时校核 `peer_addr` 与 `client_ip`（均存在时必须全部为内网），防止外部经反代或伪造转发头越权访问
#[must_use]
pub fn is_internal_caller(request: Option<&RequestContext>) -> bool {
    let Some(ctx) = request else {
        return false;
    };
    let peer = ctx.peer_addr.as_deref().and_then(parse_ip);
    let client = ctx.client_ip.as_deref().and_then(parse_ip);
    match (peer, client) {
        (Some(p), Some(c)) => is_internal_ip(p) && is_internal_ip(c),
        (Some(ip), None) | (None, Some(ip)) => is_internal_ip(ip),
        (None, None) => false,
    }
}

fn parse_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(socket) = trimmed.parse::<std::net::SocketAddr>() {
        return Some(socket.ip());
    }
    None
}

fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_loopback() || mapped.is_private() || mapped.is_link_local();
            }
            v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local()
        }
    }
}

fn json_response<T: Serialize>(status: u16, value: &T) -> HttpResponse {
    json_response_maybe_head(status, value, false)
}

fn json_response_maybe_head<T: Serialize>(status: u16, value: &T, is_head: bool) -> HttpResponse {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    let body = if is_head {
        HttpBody::empty()
    } else {
        HttpBody::from_bytes(bytes)
    };
    let mut response = HttpResponse::new(status, body);
    response.headers = vec![
        MiddlewareHeader {
            name: "content-type".to_owned(),
            value: b"application/json; charset=utf-8".to_vec(),
        },
        MiddlewareHeader {
            name: "cache-control".to_owned(),
            value: b"no-store".to_vec(),
        },
    ];
    response
}
