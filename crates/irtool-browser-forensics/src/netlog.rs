//! Chromium NetLog (`edge://net-export` / `chrome://net-export`) JSON 离线解析器。
//!
//! ## 核心价值（补齐 DoH / `dns-prefetch` / 其他扩展 SW 三大盲区）
//! - **零重启、零安装**：直接在用户已告警的 Edge/Chrome 打开 `edge://net-export` 录制 JSON 即可导入分析；
//! - **全穿透 DoH**：解析 `HOST_RESOLVER_MANAGER_REQUEST` / `HOST_RESOLVER_IMPL_JOB` / `DNS_TASK`，
//!   可识别 DoH 加密查询（`secure: true` / `DOH`）与投机预解析（`is_speculative: true`，即 `<link rel="dns-prefetch">`）；
//! - **穿透扩展安全隔离**：从 `URL_REQUEST` 与 `NetworkIsolationKey` / `NetworkAnonymizationKey` / `Origin` / `Referer`
//!   中提取 `chrome-extension://<id>` 或顶层站点来源，连同 30x 重定向链与解析出的真实服务端 IP 一并还原。

use serde::{Deserialize, Serialize};
use serde_json::Value;
use specta::Type;
use std::collections::HashMap;
use std::path::Path;

use crate::evidence::AttributionLevel;
use crate::url_utils::domain_matches_url;

/// NetLog 解析后的单条归因记录（涵盖 HTTP/HTTPS/QUIC 请求与 DNS/DoH/Prefetch 解析）
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct NetLogAttributionEntry {
    /// 事件 Unix 毫秒时间戳
    pub timestamp_ms: u64,
    /// NetLog source ID（便于回溯同连接/同请求）
    pub source_id: u64,
    /// 记录类型：`"url_request"` | `"dns_query"` | `"dns_prefetch"` | `"doh_query"`
    pub entry_kind: String,
    /// HTTP 方法（DNS 类记录为 `"DNS"` / `"DOH"` / `"PREFETCH"`）
    pub method: String,
    /// 目标 URL 或主机名（DNS 类记录格式为 `dns://<host>`）
    pub url: String,
    /// 提取的主机名
    pub hostname: String,
    /// 来源上下文（Referer / Origin / Initiator / NetworkIsolationKey）
    pub initiator: Option<String>,
    /// 顶层站点或页面来源（来自 Referer 或 NetworkIsolationKey/NetworkAnonymizationKey）
    pub top_site: Option<String>,
    /// 30x 重定向前上一跳 URL
    pub redirect_from: Option<String>,
    /// 解析出的服务端 IP（来自 `address_list` / `endpoint` / `address`）
    pub server_ip: Option<String>,
    /// 是否经过 DoH 解析
    pub is_doh: bool,
    /// 是否为投机解析（`<link rel="dns-prefetch">` / preconnect）
    pub is_speculative: bool,
    /// 归因状态：`high-confidence` | `page-originated` | `browser-owned`
    pub attribution_status: String,
    /// 归因置信度
    pub level: AttributionLevel,
    /// 若可归因到扩展，记录 32 位扩展 ID
    pub extension_id: Option<String>,
    /// 扩展友好名称（由扩展清单映射填充）
    pub extension_name: Option<String>,
}

/// NetLog 导入解析汇总结果
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct NetLogAnalysisResult {
    /// 原始事件总数
    pub total_raw_events: usize,
    /// 归并后的请求/DNS 条目数（过滤后）
    pub entries: Vec<NetLogAttributionEntry>,
    /// 识别到的 DoH 解析条数
    pub doh_count: usize,
    /// 识别到的投机 DNS Prefetch 条数
    pub prefetch_count: usize,
    /// 归因到扩展的条数
    pub extension_count: usize,
}

/// 单个 `URL_REQUEST` source 的聚合中间态
#[derive(Default)]
struct UrlRequestAcc {
    timestamp_ms: u64,
    url: String,
    method: String,
    initiator: Option<String>,
    referer: Option<String>,
    origin: Option<String>,
    nik: Option<String>,
    redirect_from: Option<String>,
    redirects: Vec<(u64, String, String)>, // (ts, from_url, to_url)
    server_ip: Option<String>,
}

/// 单个 DNS/HostResolver source 的聚合中间态
#[derive(Default)]
struct DnsQueryAcc {
    timestamp_ms: u64,
    host: String,
    nik: Option<String>,
    is_speculative: bool,
    is_doh: bool,
    resolved_ip: Option<String>,
    parent_source_id: Option<u64>,
}

/// 从磁盘文件解析 Chromium NetLog JSON（`edge://net-export` / `chrome://net-export`）
pub fn parse_netlog_file(
    path: &Path,
    domain_filters: &[String],
    ext_names: &HashMap<String, String>,
) -> Result<NetLogAnalysisResult, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("failed to read NetLog file: {}", e))?;
    parse_netlog_str(&raw, domain_filters, ext_names)
}

/// 从 JSON 字符串解析 Chromium NetLog（自动兼容未正常点 Stop 导致的尾部截断）
pub fn parse_netlog_str(
    raw: &str,
    domain_filters: &[String],
    ext_names: &HashMap<String, String>,
) -> Result<NetLogAnalysisResult, String> {
    let doc: Value = serde_json::from_str(raw)
        .or_else(|_| {
            // NetLog 未点击 Stop 时末尾常缺少 "]}"，尝试轻量补齐
            let trimmed = raw.trim_end().trim_end_matches(',');
            serde_json::from_str::<Value>(&format!("{} ]}}", trimmed))
        })
        .map_err(|e| format!("invalid Chromium NetLog JSON: {}", e))?;

    let constants = doc.get("constants").ok_or("missing 'constants' in NetLog JSON")?;
    let time_tick_offset: i64 = constants
        .get("timeTickOffset")
        .and_then(|v| v.as_str().and_then(|s| s.parse::<i64>().ok()).or_else(|| v.as_i64()))
        .unwrap_or(0);

    // 反转 logEventTypes: id -> event_type_name
    let mut event_type_names: HashMap<u64, String> = HashMap::new();
    if let Some(obj) = constants.get("logEventTypes").and_then(|v| v.as_object()) {
        for (name, id_val) in obj {
            if let Some(id) = id_val.as_u64() {
                event_type_names.insert(id, name.clone());
            }
        }
    }

    // 反转 logSourceType: id -> source_type_name
    let mut source_type_names: HashMap<u64, String> = HashMap::new();
    if let Some(obj) = constants.get("logSourceType").and_then(|v| v.as_object()) {
        for (name, id_val) in obj {
            if let Some(id) = id_val.as_u64() {
                source_type_names.insert(id, name.clone());
            }
        }
    }

    let events = doc
        .get("events")
        .and_then(|v| v.as_array())
        .ok_or("missing 'events' array in NetLog JSON")?;
    let total_raw_events = events.len();

    let mut url_reqs: HashMap<u64, UrlRequestAcc> = HashMap::new();
    let mut dns_queries: HashMap<u64, DnsQueryAcc> = HashMap::new();
    let mut source_dep_to_parent: HashMap<u64, u64> = HashMap::new();

    for ev in events {
        let ev_type_id = ev.get("type").and_then(|v| v.as_u64()).unwrap_or(u64::MAX);
        let ev_name = event_type_names.get(&ev_type_id).map(String::as_str).unwrap_or("");
        let source = ev.get("source");
        let source_id = source.and_then(|s| s.get("id")).and_then(|v| v.as_u64()).unwrap_or(0);
        let source_type_id = source
            .and_then(|s| s.get("type"))
            .and_then(|v| v.as_u64())
            .unwrap_or(u64::MAX);
        let source_type_name = source_type_names.get(&source_type_id).map(String::as_str).unwrap_or("");

        let tick_ms = ev
            .get("time")
            .and_then(|v| v.as_str().and_then(|s| s.parse::<i64>().ok()).or_else(|| v.as_i64()))
            .unwrap_or(0);
        let timestamp_ms = (time_tick_offset.saturating_add(tick_ms)).max(0) as u64;
        let params = ev.get("params");

        // 记录 source_dependency 指向关系（如 URL_REQUEST → HOST_RESOLVER / HTTP_STREAM_JOB）
        if let Some(dep_id) = params
            .and_then(|p| p.get("source_dependency"))
            .and_then(|d| d.get("id"))
            .and_then(|v| v.as_u64())
        {
            source_dep_to_parent.entry(dep_id).or_insert(source_id);
        }

        // ── 1. URL_REQUEST 聚合 ──────────────────────────────
        if source_type_name == "URL_REQUEST" || ev_name.starts_with("URL_REQUEST") || ev_name == "REQUEST_ALIVE" {
            let acc = url_reqs.entry(source_id).or_default();
            if acc.timestamp_ms == 0 {
                acc.timestamp_ms = timestamp_ms;
            }
            if let Some(p) = params {
                if let Some(u) = p.get("url").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    if acc.url.is_empty() {
                        acc.url = u.to_string();
                    }
                }
                if let Some(m) = p.get("method").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    if acc.method.is_empty() {
                        acc.method = m.to_string();
                    }
                }
                if acc.initiator.is_none() {
                    acc.initiator = p
                        .get("initiator")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(String::from);
                }
                if acc.nik.is_none() {
                    acc.nik = extract_nik(p);
                }

                // HTTP/1.1 / HTTP/2 / QUIC 请求头中提取 Referer & Origin（不读 Cookie/Authorization）
                if ev_name.contains("SEND_REQUEST_HEADERS") {
                    if let Some(line) = p.get("line").and_then(|v| v.as_str()) {
                        if acc.method.is_empty() {
                            if let Some(m) = line.split_whitespace().next() {
                                acc.method = m.to_string();
                            }
                        }
                    }
                    if let Some(headers) = p.get("headers").and_then(|v| v.as_array()) {
                        for h in headers.iter().filter_map(|v| v.as_str()) {
                            let lower = h.to_ascii_lowercase();
                            if lower.starts_with("referer:") {
                                let val = h[8..].trim();
                                if !val.is_empty() && acc.referer.is_none() {
                                    acc.referer = Some(val.to_string());
                                }
                            } else if lower.starts_with("origin:") {
                                let val = h[7..].trim();
                                if !val.is_empty() && acc.origin.is_none() {
                                    acc.origin = Some(val.to_string());
                                }
                            } else if lower.starts_with(":method:") && acc.method.is_empty() {
                                acc.method = h[8..].trim().to_string();
                            }
                        }
                    }
                }

                // 30x 重定向追踪
                if ev_name == "URL_REQUEST_REDIRECTED" {
                    if let Some(loc) = p.get("location").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                        let prev = acc.url.clone();
                        if !prev.is_empty() {
                            acc.redirects.push((timestamp_ms, prev.clone(), loc.to_string()));
                            acc.redirect_from = Some(prev);
                        }
                        acc.url = loc.to_string();
                    }
                }

                // 服务端 IP 提取
                if acc.server_ip.is_none() {
                    acc.server_ip = extract_ip_from_params(p);
                }
            }
        }

        // ── 2. DNS / DoH / dns-prefetch 解析聚合 ─────────────
        let is_dns_event = ev_name.contains("HOST_RESOLVER")
            || ev_name.contains("DNS_TRANSACTION")
            || ev_name.contains("DOH")
            || source_type_name.contains("HOST_RESOLVER");

        if is_dns_event {
            if let Some(p) = params {
                let host = p
                    .get("host")
                    .or_else(|| p.get("dns_query_host"))
                    .or_else(|| p.get("hostname"))
                    .and_then(|v| v.as_str())
                    .map(strip_host_port)
                    .filter(|h| !h.is_empty());

                let acc = dns_queries.entry(source_id).or_default();
                if acc.timestamp_ms == 0 {
                    acc.timestamp_ms = timestamp_ms;
                }
                if let Some(h) = host {
                    if acc.host.is_empty() {
                        acc.host = h;
                    }
                }
                if acc.nik.is_none() {
                    acc.nik = extract_nik(p);
                }
                if p.get("is_speculative").and_then(|v| v.as_bool()) == Some(true) {
                    acc.is_speculative = true;
                }
                if p.get("secure").and_then(|v| v.as_bool()) == Some(true)
                    || p.get("secure_dns_mode")
                        .and_then(|v| v.as_str())
                        .is_some_and(|m| m.eq_ignore_ascii_case("secure"))
                    || ev_name.contains("DOH")
                    || ev_name.contains("HTTPS_ATTEMPT")
                {
                    acc.is_doh = true;
                }
                if acc.resolved_ip.is_none() {
                    acc.resolved_ip = extract_ip_from_params(p);
                }
                if acc.parent_source_id.is_none() {
                    if let Some(pid) = source_dep_to_parent.get(&source_id) {
                        acc.parent_source_id = Some(*pid);
                    }
                }
            }
        }
    }

    // 反向补全 URL_REQUEST 的 server_ip（通过关联的 DNS source）
    for dns in dns_queries.values() {
        if let (Some(pid), Some(ref ip)) = (dns.parent_source_id, &dns.resolved_ip) {
            if let Some(req) = url_reqs.get_mut(&pid) {
                if req.server_ip.is_none() {
                    req.server_ip = Some(ip.clone());
                }
            }
        }
    }

    let mut entries: Vec<NetLogAttributionEntry> = Vec::new();

    // 产出 URL_REQUEST 条目（含重定向每一跳）
    for (source_id, acc) in url_reqs {
        if acc.url.is_empty() || !is_network_url(&acc.url) {
            continue;
        }
        let method = if acc.method.is_empty() {
            "GET".to_string()
        } else {
            acc.method.clone()
        };

        // 先产出中间跳转记录（若有）
        for (redir_ts, from_u, to_u) in &acc.redirects {
            if !is_network_url(to_u) || !matches_filters(to_u, domain_filters) {
                continue;
            }
            entries.push(build_url_entry(
                *redir_ts,
                source_id,
                &method,
                to_u,
                &acc.initiator,
                &acc.referer,
                &acc.origin,
                &acc.nik,
                Some(from_u.clone()),
                acc.server_ip.clone(),
                ext_names,
            ));
        }

        // 若无重定向，或最终 URL 不在已输出的重定向末尾，则输出主请求
        let final_already_emitted = acc.redirects.last().is_some_and(|(_, _, to_u)| to_u == &acc.url);
        if !final_already_emitted && matches_filters(&acc.url, domain_filters) {
            entries.push(build_url_entry(
                acc.timestamp_ms,
                source_id,
                &method,
                &acc.url,
                &acc.initiator,
                &acc.referer,
                &acc.origin,
                &acc.nik,
                acc.redirect_from.clone(),
                acc.server_ip.clone(),
                ext_names,
            ));
        }
    }

    // 产出 DNS / DoH / dns-prefetch 条目
    for (source_id, dns) in dns_queries {
        if dns.host.is_empty() {
            continue;
        }
        let synthetic_url = format!("https://{}/", dns.host);
        if !matches_filters(&synthetic_url, domain_filters) {
            continue;
        }

        let (entry_kind, method) = if dns.is_speculative {
            ("dns_prefetch", "PREFETCH")
        } else if dns.is_doh {
            ("doh_query", "DOH")
        } else {
            ("dns_query", "DNS")
        };

        let parent_url_req = dns
            .parent_source_id
            .and_then(|pid| url_reqs_summary_site(pid, &entries));
        let top_site = dns
            .nik
            .as_deref()
            .and_then(extract_top_site_from_nik)
            .or(parent_url_req);
        let ext_id = dns
            .nik
            .as_deref()
            .and_then(extract_extension_id_from_text)
            .or_else(|| top_site.as_deref().and_then(extract_extension_id_from_text));
        let (status, level, ext_name) = classify_source(ext_id.as_deref(), top_site.as_deref(), ext_names);

        entries.push(NetLogAttributionEntry {
            timestamp_ms: dns.timestamp_ms,
            source_id,
            entry_kind: entry_kind.to_string(),
            method: method.to_string(),
            url: format!("dns://{}", dns.host),
            hostname: dns.host,
            initiator: dns.nik.clone(),
            top_site,
            redirect_from: None,
            server_ip: dns.resolved_ip,
            is_doh: dns.is_doh,
            is_speculative: dns.is_speculative,
            attribution_status: status,
            level,
            extension_id: ext_id,
            extension_name: ext_name,
        });
    }

    // 按时间倒序排列（最新在前）
    entries.sort_by_key(|b| std::cmp::Reverse(b.timestamp_ms));

    let doh_count = entries.iter().filter(|e| e.is_doh).count();
    let prefetch_count = entries.iter().filter(|e| e.is_speculative).count();
    let extension_count = entries.iter().filter(|e| e.extension_id.is_some()).count();

    Ok(NetLogAnalysisResult {
        total_raw_events,
        entries,
        doh_count,
        prefetch_count,
        extension_count,
    })
}

fn url_reqs_summary_site(parent_source_id: u64, entries: &[NetLogAttributionEntry]) -> Option<String> {
    entries
        .iter()
        .find(|e| e.source_id == parent_source_id && e.entry_kind == "url_request")
        .and_then(|e| e.top_site.clone().or_else(|| e.initiator.clone()))
}

#[allow(clippy::too_many_arguments)]
fn build_url_entry(
    timestamp_ms: u64,
    source_id: u64,
    method: &str,
    url: &str,
    initiator: &Option<String>,
    referer: &Option<String>,
    origin: &Option<String>,
    nik: &Option<String>,
    redirect_from: Option<String>,
    server_ip: Option<String>,
    ext_names: &HashMap<String, String>,
) -> NetLogAttributionEntry {
    let hostname = url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(String::from))
        .unwrap_or_default();

    let top_site = referer
        .clone()
        .or_else(|| origin.clone())
        .or_else(|| initiator.clone())
        .or_else(|| nik.as_deref().and_then(extract_top_site_from_nik));

    let ext_id = [initiator, origin, referer, nik]
        .into_iter()
        .flatten()
        .find_map(|s| extract_extension_id_from_text(s))
        .or_else(|| extract_extension_id_from_text(url));

    let (status, level, ext_name) = classify_source(ext_id.as_deref(), top_site.as_deref(), ext_names);

    NetLogAttributionEntry {
        timestamp_ms,
        source_id,
        entry_kind: "url_request".to_string(),
        method: method.to_string(),
        url: url.to_string(),
        hostname,
        initiator: initiator.clone().or_else(|| origin.clone()).or_else(|| referer.clone()),
        top_site,
        redirect_from,
        server_ip,
        is_doh: false,
        is_speculative: false,
        attribution_status: status,
        level,
        extension_id: ext_id,
        extension_name: ext_name,
    }
}

fn classify_source(
    ext_id: Option<&str>,
    top_site: Option<&str>,
    ext_names: &HashMap<String, String>,
) -> (String, AttributionLevel, Option<String>) {
    if let Some(id) = ext_id {
        let name = ext_names
            .get(id)
            .cloned()
            .unwrap_or_else(|| format!("chrome-extension://{}", id));
        return ("high-confidence".to_string(), AttributionLevel::Confirmed, Some(name));
    }
    if top_site.is_some_and(|s| s.starts_with("http://") || s.starts_with("https://")) {
        return ("page-originated".to_string(), AttributionLevel::Possible, None);
    }
    ("browser-owned".to_string(), AttributionLevel::Possible, None)
}

fn is_network_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://")
}

fn matches_filters(url: &str, domain_filters: &[String]) -> bool {
    if domain_filters.is_empty() {
        return true;
    }
    domain_filters.iter().any(|d| {
        let d = d.trim();
        if d.is_empty() {
            return false;
        }
        let target = d.strip_prefix("*.").unwrap_or(d);
        domain_matches_url(target, url)
    })
}

fn extract_nik(params: &Value) -> Option<String> {
    params
        .get("network_isolation_key")
        .or_else(|| params.get("network_anonymization_key"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && *s != "null" && *s != "empty")
        .map(String::from)
}

/// 从 Chromium `NetworkIsolationKey` / `NetworkAnonymizationKey`（如 `"https://example.org https://example.org"`）提取首个站点
fn extract_top_site_from_nik(nik: &str) -> Option<String> {
    nik.split_whitespace()
        .find(|tok| tok.starts_with("https://") || tok.starts_with("http://") || tok.starts_with("chrome-extension://"))
        .map(String::from)
}

/// 从任意文本中提取 32 位 `chrome-extension://<a-p>{32}` 扩展 ID
pub fn extract_extension_id_from_text(text: &str) -> Option<String> {
    const PREFIX: &str = "chrome-extension://";
    let idx = text.find(PREFIX)?;
    let rest = &text[idx + PREFIX.len()..];
    let candidate: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    if candidate.len() == 32 && candidate.chars().all(|c| ('a'..='p').contains(&c)) {
        Some(candidate)
    } else {
        None
    }
}

fn strip_host_port(raw: &str) -> String {
    // 兼容 "https://ip138.com:443" 或 "ip138.com:443" 或 "ip138.com"
    if let Ok(u) = url::Url::parse(raw) {
        if let Some(h) = u.host_str() {
            return h.to_lowercase();
        }
    }
    if let Some((host, _port)) = raw.rsplit_once(':') {
        if !host.contains(':') {
            return host.trim().to_lowercase();
        }
    }
    raw.trim().to_lowercase()
}

fn extract_ip_from_params(params: &Value) -> Option<String> {
    if let Some(arr) = params.get("address_list").and_then(|v| v.as_array()) {
        for item in arr.iter().filter_map(|v| v.as_str()) {
            let ip = strip_ip_port(item);
            if !ip.is_empty() {
                return Some(ip);
            }
        }
    }
    for key in ["address", "endpoint", "remote_address"] {
        if let Some(raw) = params.get(key).and_then(|v| v.as_str()) {
            let ip = strip_ip_port(raw);
            if !ip.is_empty() {
                return Some(ip);
            }
        }
    }
    None
}

fn strip_ip_port(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(stripped) = trimmed.strip_prefix('[') {
        if let Some(end) = stripped.find(']') {
            return stripped[..end].to_string();
        }
    }
    if let Some((ip, _)) = trimmed.rsplit_once(':') {
        if ip.parse::<std::net::IpAddr>().is_ok() {
            return ip.to_string();
        }
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return trimmed.to_string();
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_netlog_captures_doh_prefetch_redirect_and_extension_sw() {
        // 使用良性测试域名（ip138.com / example.org / neverssl.com）构造真实 Chromium NetLog 结构
        let sample = serde_json::json!({
            "constants": {
                "timeTickOffset": "1734160000000",
                "logEventTypes": {
                    "REQUEST_ALIVE": 1,
                    "URL_REQUEST_START_JOB": 2,
                    "HTTP_TRANSACTION_HTTP2_SEND_REQUEST_HEADERS": 3,
                    "URL_REQUEST_REDIRECTED": 4,
                    "HOST_RESOLVER_MANAGER_REQUEST": 5,
                    "HOST_RESOLVER_DNS_TASK": 6
                },
                "logSourceType": {
                    "URL_REQUEST": 1,
                    "HOST_RESOLVER_IMPL_JOB": 2
                }
            },
            "events": [
                // 1. 网页投机 dns-prefetch + DoH 查询 ip138.com（来源顶层站点 example.org）
                {
                    "phase": 1,
                    "source": { "id": 100, "type": 2 },
                    "time": "1000",
                    "type": 5,
                    "params": {
                        "host": "ip138.com:443",
                        "is_speculative": true,
                        "secure": true,
                        "network_anonymization_key": "https://example.org https://example.org"
                    }
                },
                {
                    "phase": 2,
                    "source": { "id": 100, "type": 2 },
                    "time": "1050",
                    "type": 5,
                    "params": {
                        "address_list": ["112.124.202.181:443"]
                    }
                },
                // 2. PUA 扩展 Service Worker 后台静默请求 neverssl.com（webRequest 不可见，NetLog 完整可见！）
                {
                    "phase": 1,
                    "source": { "id": 200, "type": 1 },
                    "time": "2000",
                    "type": 1,
                    "params": {
                        "url": "https://neverssl.com/ping",
                        "method": "GET",
                        "initiator": "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
                        "network_isolation_key": "chrome-extension://abcdefghijklmnopabcdefghijklmnop chrome-extension://abcdefghijklmnopabcdefghijklmnop"
                    }
                },
                // 3. 页面 302 重定向到 httpbin.org
                {
                    "phase": 1,
                    "source": { "id": 300, "type": 1 },
                    "time": "3000",
                    "type": 1,
                    "params": {
                        "url": "https://example.org/redir",
                        "method": "GET"
                    }
                },
                {
                    "phase": 0,
                    "source": { "id": 300, "type": 1 },
                    "time": "3010",
                    "type": 3,
                    "params": {
                        "headers": [":method: GET", "referer: https://example.org/post/1"]
                    }
                },
                {
                    "phase": 0,
                    "source": { "id": 300, "type": 1 },
                    "time": "3050",
                    "type": 4,
                    "params": {
                        "location": "https://httpbin.org/get"
                    }
                }
            ]
        });

        let mut ext_names = HashMap::new();
        ext_names.insert(
            "abcdefghijklmnopabcdefghijklmnop".to_string(),
            "Mock PUA Helper".to_string(),
        );

        let res = parse_netlog_str(&sample.to_string(), &[], &ext_names).expect("should parse NetLog");
        assert_eq!(res.total_raw_events, 6);
        assert_eq!(res.doh_count, 1);
        assert_eq!(res.prefetch_count, 1);
        assert_eq!(res.extension_count, 1);

        // 验证 dns-prefetch + DoH 条目
        let dns = res.entries.iter().find(|e| e.hostname == "ip138.com").unwrap();
        assert_eq!(dns.entry_kind, "dns_prefetch");
        assert!(dns.is_doh);
        assert!(dns.is_speculative);
        assert_eq!(dns.top_site.as_deref(), Some("https://example.org"));
        assert_eq!(dns.server_ip.as_deref(), Some("112.124.202.181"));

        // 验证扩展 SW 请求准确归因到 Mock PUA Helper
        let ext_req = res.entries.iter().find(|e| e.hostname == "neverssl.com").unwrap();
        assert_eq!(ext_req.level, AttributionLevel::Confirmed);
        assert_eq!(
            ext_req.extension_id.as_deref(),
            Some("abcdefghijklmnopabcdefghijklmnop")
        );
        assert_eq!(ext_req.extension_name.as_deref(), Some("Mock PUA Helper"));

        // 验证 302 重定向链
        let redir = res.entries.iter().find(|e| e.hostname == "httpbin.org").unwrap();
        assert_eq!(redir.redirect_from.as_deref(), Some("https://example.org/redir"));
        assert_eq!(redir.top_site.as_deref(), Some("https://example.org/post/1"));
    }

    #[test]
    fn parse_netlog_domain_filter_works() {
        let sample = serde_json::json!({
            "constants": {
                "timeTickOffset": "1734160000000",
                "logEventTypes": { "REQUEST_ALIVE": 1 },
                "logSourceType": { "URL_REQUEST": 1 }
            },
            "events": [
                { "phase": 1, "source": { "id": 1, "type": 1 }, "time": "10", "type": 1, "params": { "url": "https://ip138.com/" } },
                { "phase": 1, "source": { "id": 2, "type": 1 }, "time": "20", "type": 1, "params": { "url": "https://example.org/" } }
            ]
        });

        let res = parse_netlog_str(&sample.to_string(), &["ip138.com".to_string()], &HashMap::new()).unwrap();
        assert_eq!(res.entries.len(), 1);
        assert_eq!(res.entries[0].hostname, "ip138.com");
    }
}
