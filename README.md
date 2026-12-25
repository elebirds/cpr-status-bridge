# CPR 状态监控桥接插件（`community.status-bridge`）

适用于 [codex-proxy-rs](https://github.com/zyycn/codex-proxy-rs) 的独立网关插件，向内网状态页（如 Gatus）提供**严格脱敏**的实时聚合监控 JSON，并附带一套极简自适应状态页参考实现 [`web/status.html`](web/status.html)。

## 功能特性

- **零敏感信息泄露**：聚合结果绝不包含账号邮箱、账号名、`account_id`、上游用户/组织 ID、API Key、代理地址或原始凭据；Credits 余额数值默认隐藏，仅输出「Credits 可用」标识。
- **默认内网隔离**：`/_status/*` 默认仅放行回环与私网 / Docker 内网调用，并同时核对 `peer_addr` 与 `client_ip`，防转发头伪造。
- **CPR 额度上限与暂停校准**：
  - 自动读取每个账号的窗口停止上限（`quotaSettings.*.limitPercent`，例如设置 `95%` 留 `5%` 或 `97%` 留 `3%`），按停止线校准真实可调度余量百分比，同时保留上游原始余量用于对照；
  - 区分 `available`、`quota_paused`（达上限暂停）、`off_duty`（非班次）、`limit_reached`（触顶限流）、`credential_unhealthy`、`disabled`，达上限暂停账号不计入 `accounts_available`；
  - 结合 `autoUseQuotaCredits` 与 Credits 余额判定兜底能力，将「单号低余量 / 上限暂停」与「可用号池耗尽」解耦，避免误报宕机。
- **降智检测自动联动**：自动发现已安装的 `cpr-jzjc`（`modeltrace-health`）插件，汇总在役账号的最新降智巡检结果（已停用或凭据异常的冷却账号不触发在役告警）。
- **短时内存缓存**：内置可配置缓存 TTL（默认 `15s`），避免状态页多探针并发轮询放大宿主查询压力。

## 暴露端点

仅注册 HTTP 中间件路径 `/_status/*`：

| 路径 | 说明 |
| --- | --- |
| `GET /_status/summary` | 完整脱敏聚合快照（含 `activity`、`latency`、`quota`、`degradation`） |
| `GET /_status/activity` | 回溯窗口内请求量、成功率、Token 汇总与活跃模型列表 |
| `GET /_status/latency` | 成功请求端到端耗时 `avg` / `p50` / `p95` 与热缓存命中率 |
| `GET /_status/quota` | 号池可用汇总与按匿名槽位（`#1`、`#2`…）拆分的上限校准余量 |
| `GET /_status/degradation` | 在役账号的 `jzjc` 降智检测汇总 |

## 兼容性

- **宿主版本声明**：`engines.codex-proxy-rs: "<4.0.0"`（协议 `RPC v7`、清单 `v2`、`middleware v6`，兼容 CPR `v3.65.0` 及以上正式版至 `<4.0.0`）。
  > 注：受 Rust `semver` 规则限制，`<4.0.0` 不会自动匹配带 `-rc.*` 后缀的预发行版；若宿主运行 RC 版本，在 CPR 后台确认一次兼容提醒即可正常启动。
- **支持平台**：Release 预构建提供 `x86_64-unknown-linux-gnu`（Debian 12 / glibc 2.36+，匹配官方 Docker 镜像）。

## 安装方式

### 方式一：在 CPR 后台从 GitHub 安装（推荐）

1. 打开 CPR 管理后台 → **插件** → **安装插件** → **GitHub 仓库**。
2. 仓库填写：`elebirds/cpr-status-bridge`，标签留空（自动获取最新正式 Release）。
3. 安装启用后即可在宿主内网请求 `http://<cpr-host>:8317/_status/summary`。

### 方式二：手动上传 Release 安装包

前往本仓库 [Releases](https://github.com/elebirds/cpr-status-bridge/releases) 下载对应平台的 `.tar.gz` 与 `.sha256`，在 CPR 后台上传安装。

## 配置项

| 字段 | 界面标题 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `enabled` | 启用状态聚合端点 | `true` | 开启后响应 `/_status/*` |
| `cacheTtlSeconds` | 快照缓存秒数 | `15` | 内存快照缓存时长（`5..=300`） |
| `activityWindowMinutes` | 活跃度统计窗口（分钟） | `60` | 活跃度、延迟与热缓存回溯窗口（`5..=1440`） |
| `minAvailableAccounts` | 最小可用账号数 | `1` | 真实可调度账号低于该值时号池标记 `healthy: false` |
| `minQuotaRemainingPercent` | 剩余额度健康下限（%） | `10` | 无 Credits 兜底的可用账号校准余量低于该值时标记低余量 |
| `allowPublicAccess` | 允许公网直接访问 `/_status/*` | `false` | 默认仅允许内网与回环访问 |
| `showCreditBalance` | 输出账号 Credits 近似余额 | `false` | 默认关闭，仅展示「Credits 可用」标识 |

## 搭配 Gatus 与自定义状态页

仓库内 [`web/status.html`](web/status.html) 为零依赖单文件前端（支持明暗主题、移动端、50 格历史探测条、分账号匿名槽位与上限校准展示）：

1. 在 Gatus 中按 `5m` 间隔分别探测 `http://codex-proxy-rs:8317/_status/{activity,latency,quota,degradation}` 并断言 `[STATUS] == 200` 与 `[BODY].healthy == true`。
2. 在反向代理（如 Caddy / Nginx）中将 `/status` 指向 `web/status.html`，并将只读 `GET /status/api/summary` 转发至内网 `127.0.0.1:8317/_status/summary`（转发时剥离 `X-Forwarded-For` / `X-Real-IP` / `CF-Connecting-IP`，无需放开公网直接访问 `/_status/*`）。

## 从源码构建与打包

插件已固定引用上游 `gateway-plugin-sdk` 精确提交，可独立克隆构建：

```bash
cargo test --ignore-rust-version
cargo build --release --ignore-rust-version
```

使用 `codex-proxy-rs` 仓库中的 `cpr-plugin` CLI 打包：

```bash
cpr-plugin package \
  --manifest plugin.json \
  --binary target/release/cpr-status-bridge \
  --target x86_64-unknown-linux-gnu \
  --output-dir dist
```

## 开源协议

[Apache-2.0](LICENSE)
