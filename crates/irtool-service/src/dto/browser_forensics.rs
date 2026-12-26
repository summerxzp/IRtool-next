use serde::{Deserialize, Serialize};
use specta::Type;

use irtool_browser_forensics::{AttributionLevel, BrowserKind};

// ── Native Messaging 事件 DTO ─────────────────────────────────

/// Native Messaging 队列中的原始消息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeQueueMessage {
    #[serde(rename = "type")]
    pub msg_type: String,
    #[serde(flatten)]
    pub payload: serde_json::Value,
}

/// 从扩展上报的网络请求归因事件
///
/// JS 端（service_worker.js）使用 camelCase 上报：
/// `requestId` / `tabId` / `tabUrl` / `tabTitle` / `frameId` / `documentUrl` /
/// `redirectFrom` / `serverIp` / `attribution.extensionId` / `attribution.extensionName`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttributedWebRequest {
    pub timestamp: u64,
    pub request_id: String,
    pub url: String,
    pub method: String,
    /// 资源类型（webRequest: main_frame/sub_frame/image/xmlhttprequest/...；CDP: Document/XHR/Fetch/...）
    #[serde(default)]
    pub resource_type: Option<String>,
    pub initiator: Option<String>,
    /// 发起请求的标签页 ID（webRequest `details.tabId`，-1 表示非标签页上下文如扩展/站点 SW）
    #[serde(default)]
    pub tab_id: Option<i64>,
    /// 发起请求的标签页顶层 URL（通过 `chrome.tabs.get(tabId)` 解析）
    #[serde(default)]
    pub tab_url: Option<String>,
    /// 发起请求的标签页标题
    #[serde(default)]
    pub tab_title: Option<String>,
    /// 发起请求的 Frame ID（0 为顶层主框架，>0 为 iframe）
    #[serde(default)]
    pub frame_id: Option<i64>,
    /// 发起请求的直接文档 URL（`documentUrl` / CDP `documentURL`）
    #[serde(default)]
    pub document_url: Option<String>,
    /// 若由 301/302/307/308 重定向触发，记录上一跳 URL
    #[serde(default)]
    pub redirect_from: Option<String>,
    /// 服务端解析出的真实 IP（`onResponseStarted.ip`，DoH 下关联系统 IP 告警的关键字段）
    #[serde(default)]
    pub server_ip: Option<String>,
    /// HTTP 响应状态码（如 200 / 302 / 404）
    #[serde(default)]
    pub status_code: Option<u16>,
    /// 网络层失败错误文本（如 `net::ERR_NAME_NOT_RESOLVED`）
    #[serde(default)]
    pub error_text: Option<String>,
    /// 是否为针对已上报 `request_id` 的异步响应/错误增量回填
    #[serde(default)]
    pub is_update: bool,
    pub attribution: AttributionInfo,
    /// 请求来源 target 信息（page 或 service_worker）。
    #[serde(default)]
    pub source_target: Option<SourceTarget>,
}

/// 归因信息
///
/// JS 端上报字段为 camelCase：`extensionId` / `extensionName`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttributionInfo {
    pub status: String,
    pub extension_id: Option<String>,
    pub extension_name: Option<String>,
}

/// 请求来源 target 信息（debugger API 抓包时填充）
///
/// JS 端上报字段为 camelCase：`targetId` / `extensionId`
/// 注意 `type` 字段用 serde rename 保留关键字
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceTarget {
    #[serde(rename = "type")]
    pub target_type: String,
    pub target_id: String,
    #[serde(default)]
    pub extension_id: Option<String>,
}

/// 扩展清单条目
///
/// JS 端（chrome.management.ExtensionInfo）使用 camelCase：
/// `installType` / `hostPermissions`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionListEntry {
    pub id: String,
    pub name: Option<String>,
    pub enabled: bool,
    pub install_type: String,
    pub version: Option<String>,
    pub host_permissions: Option<Vec<String>>,
}

/// 浏览器恶意连接事件负载
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct BrowserMaliciousConnectionPayload {
    pub domain: String,
    pub ip: String,
    pub process_name: String,
    pub pid: u32,
    pub cmdline: Option<String>,
    pub alert_id: String,
}

/// Helper Extension / CDP 上报的归因网络请求事件（发布到 EventBus）
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct ExtensionAttributionPayload {
    pub timestamp: u64,
    pub request_id: String,
    pub url: String,
    pub method: String,
    /// 资源类型（webRequest 或 CDP type）
    #[serde(default)]
    pub resource_type: Option<String>,
    pub initiator: Option<String>,
    pub attribution_status: String,
    pub extension_id: Option<String>,
    pub extension_name: Option<String>,
    /// 归因置信度（high-confidence/matched → Confirmed）
    pub level: AttributionLevel,
    /// CDP 路径独有：发起请求的 target 类型（page/service_worker/background_page/iframe/worker）。
    #[serde(default)]
    pub target_type: Option<String>,
    /// 来源标签页或 target 标题
    #[serde(default)]
    pub target_title: Option<String>,
    /// CDP initiator 类型（parser/script/redirect/preload/preflight/other）。
    #[serde(default)]
    pub initiator_type: Option<String>,
    /// 来源标签页 ID（Helper Extension `details.tabId`）
    #[serde(default)]
    pub tab_id: Option<i64>,
    /// 来源标签页 URL（Helper Extension `tab.url` 或 CDP page target URL）
    #[serde(default)]
    pub tab_url: Option<String>,
    /// 来源 Frame ID（0 为顶层页，>0 为 iframe）
    #[serde(default)]
    pub frame_id: Option<i64>,
    /// 直接发起文档 URL（iframe URL 或页面 URL）
    #[serde(default)]
    pub document_url: Option<String>,
    /// 若经 30x 重定向到达，记录上一跳 URL
    #[serde(default)]
    pub redirect_from: Option<String>,
    /// 服务端真实 IP（Helper Extension `onResponseStarted.ip` 或 NetLog 解析）
    #[serde(default)]
    pub server_ip: Option<String>,
    /// CDP JS 调用栈摘要（前 3 帧 `fn @ url:line`）或 NetLog 标记（DoH / Prefetch）
    #[serde(default)]
    pub call_stack: Option<String>,
    /// HTTP 响应状态码（200 / 302 / 404 等）
    #[serde(default)]
    pub status_code: Option<u16>,
    /// 请求错误原因（如 `net::ERR_NAME_NOT_RESOLVED`）
    #[serde(default)]
    pub error_text: Option<String>,
    /// 是否为针对既有 `request_id` 的状态码/远端 IP 增量回填事件
    #[serde(default)]
    pub is_update: bool,
}

/// 扫描请求参数
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct BrowserForensicsScanRequest {
    pub browser: BrowserKind,
    pub profile_name: Option<String>,
}

/// History 关联请求参数
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct HistoryAttributionRequest {
    pub browser: BrowserKind,
    pub profile_name: String,
    pub target_time: String, // RFC3339 格式
}

/// Browser Context Attribution 请求参数
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct ContextAttributionRequest {
    pub domain: String,
    pub ip: Option<String>,
    pub process_name: String,
    pub pid: u32,
    pub timestamp: String, // RFC3339 格式
    pub cmdline: Option<String>,
}
