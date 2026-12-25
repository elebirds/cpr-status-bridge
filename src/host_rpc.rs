//! 宿主只读回调封装：账号运行投影、额度快照、用量扫描与内部管理接口分派

use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::{
        data::{QuotaDetails, QuotaFactsQuery},
        host::{self, AuthListRequest, AuthListResult, AuthRuntimeAccount},
        middleware::http as http_wire,
        services::usage::{
            ScanUsageRecords, UsageReadFilter, UsageReadItem, UsageRecordFact, UsageRecordFilter,
        },
    },
    client::{HostClient, HttpBody, HttpFrame, HttpRequest},
};
use serde_json::{Value, json};

const MAX_USAGE_SCAN_RECORDS: usize = 5_000;
const MAX_INTERNAL_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_ACCOUNT_PAGES: usize = 50;

/// 分页读取全部账号的非秘密运行投影（绝不请求原始凭据）
pub async fn list_all_runtime_accounts(
    host: &HostClient,
) -> Result<Vec<AuthRuntimeAccount>, PluginFault> {
    let mut accounts = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_ACCOUNT_PAGES {
        let payload = serde_json::to_vec(&AuthListRequest {
            provider_id: None,
            cursor: cursor.clone(),
            limit: 200,
        })
        .map_err(|_| PluginFault::new(ErrorCode::InvalidInput, "invalid auth list query"))?;
        let reply = host
            .call(host::AUTH_LIST, json!({}), payload)
            .await
            .map_err(gateway_plugin_sdk::client::SessionError::into_plugin_fault)?;
        let page: AuthListResult = serde_json::from_slice(&reply.payload)
            .map_err(|_| PluginFault::new(ErrorCode::Fault, "invalid auth list response"))?;
        accounts.extend(page.accounts);
        match page.next_cursor {
            Some(next) if cursor.as_deref() != Some(next.as_str()) => cursor = Some(next),
            _ => break,
        }
    }
    Ok(accounts)
}

/// 读取单账号的本地额度快照（不触发任何上游刷新请求）
pub async fn get_quota_details(host: &HostClient, account_id: &str) -> Option<QuotaDetails> {
    host.quota_details(QuotaFactsQuery {
        account_id: account_id.to_owned(),
    })
    .await
    .ok()
}

/// 扫描指定时间窗口内的原生请求明细事实（有界上限，保护响应速度）
pub async fn scan_recent_usage_records(
    host: &HostClient,
    start_ms: i64,
    end_ms: i64,
) -> Result<(Vec<UsageRecordFact>, bool), PluginFault> {
    let mut reader = host
        .scan_usage_records(ScanUsageRecords {
            filter: UsageReadFilter {
                records: UsageRecordFilter {
                    start_ms,
                    end_ms,
                    provider: None,
                    model: None,
                    account_ref: None,
                    client_key_ref: None,
                },
                routing_group_ref: None,
            },
            batch_size: Some(1024),
        })
        .await?;

    let mut records = Vec::new();
    let mut truncated = false;
    while let Some(batch) = reader.next_batch().await? {
        for item in batch.items {
            if let UsageReadItem::Record(record) = item {
                records.push(*record);
                if records.len() >= MAX_USAGE_SCAN_RECORDS {
                    truncated = true;
                    break;
                }
            }
        }
        if truncated {
            let _ = reader.close().await;
            break;
        }
    }
    Ok((records, truncated))
}

/// 通过宿主内部 `dispatch_http` 调用只读管理 JSON 接口（使用插件系统身份，不依赖 Cookie）
pub async fn dispatch_internal_get_json(host: &HostClient, uri: &str) -> Option<Value> {
    let mut response = host
        .dispatch_http(HttpRequest {
            settings: Value::Null,
            method: "GET".to_owned(),
            uri: uri.to_owned(),
            version: http_wire::Version::Http11,
            headers: Vec::new(),
            timeout_ms: Some(3_000),
            body: HttpBody::empty(),
        })
        .await
        .ok()?;
    if response.status < 200 || response.status >= 300 {
        let _ = response.body.close().await;
        return None;
    }
    let mut bytes = Vec::new();
    while let Ok(Some(frame)) = response.body.read().await {
        if let HttpFrame::Data(chunk) = frame {
            if bytes.len().saturating_add(chunk.len()) > MAX_INTERNAL_JSON_BYTES {
                let _ = response.body.close().await;
                return None;
            }
            bytes.extend_from_slice(&chunk);
        }
    }
    serde_json::from_slice(&bytes).ok()
}

/// 分页读取管理端账号列表中的非秘密额度策略投影（`status` / `quotaSettings` / `autoUseQuotaCredits` / `scheduleDuty`）
/// 仅用于本地内存校准各槽位真实可用余量，绝不保留或输出邮箱、账号名、备注或代理信息
pub async fn list_admin_account_policies(host: &HostClient) -> Vec<Value> {
    let mut items = Vec::new();
    for page in 1..=MAX_ACCOUNT_PAGES {
        let uri = format!("/api/admin/accounts?page={page}&pageSize=200");
        let Some(doc) = dispatch_internal_get_json(host, &uri).await else {
            break;
        };
        let data = doc.get("data").unwrap_or(&doc);
        let Some(page_items) = data.get("items").and_then(Value::as_array) else {
            break;
        };
        let count = page_items.len();
        items.extend(page_items.iter().cloned());
        let has_next = data
            .get("page")
            .and_then(|meta| meta.get("hasNext"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !has_next || count == 0 {
            break;
        }
    }
    items
}
