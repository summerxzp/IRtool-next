//! 浏览器取证页（Browser Forensics）—— P6-9 范式页迁移。
//!
//! 严格遵循 `design::tokens` / `design::fonts` / `design::widgets` / `design::table` / `rust_i18n::t!()`：
//! - 补齐与 React 版的全部核心差距：**CDP 远程调试抓包控制**（探测/启动调试浏览器/启停抓包）、
//!   **Helper Extension 连接状态与 6 步安装/清理向导弹窗**、**上下文归因主视图**（Watch Targets 下发、
//!   域名/进程归因查询、实时扩展归因事件流 `TableShell`、接通 `AppEvent::ExtensionAttribution` 与
//!   `AppEvent::BrowserMaliciousConnection`）、**时间锚点历史归因（Immediate/Nearby/Recent）**；
//! - 5 张表格全部升级 `TableShell`（列宽/排序/密度持久化、零分配预格式化行闭包、右键复制菜单）；
//! - 详情面板支持 `DetailDock::Right / Bottom` 切换，零硬编码色值、零裸字号、零裸 Unicode 符号。

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::time::{Duration, Instant};

use eframe::egui;
use irtool_browser_forensics::{
    browser_kind_from_process_name, domain_matches_url, AttributionLevel, BrowserKind, BrowserProfile, DangerType,
    DomainAttribution, DownloadAttribution, DownloadInfo, EvidenceObject, ExtensionInfo, ExtensionInventory,
    ExtensionMatchKind, HistoryAttribution, HistoryEntry as RawHistoryEntry, HistoryList, NetLogAnalysisResult,
    RecoveredTab, SessionRecoveryResult, TimeTier,
};
use irtool_service::context::AppContext;
use irtool_service::dto::browser_forensics::{BrowserMaliciousConnectionPayload, ExtensionAttributionPayload};
use irtool_service::dto::network::{NetworkEnrichmentPayload, NetworkSnapshotPayload};
use irtool_service::services::browser_forensics::{
    get_native_watch_config, get_self_cleanup_timeout, send_watch_config, set_self_cleanup_timeout,
    BrowserForensicsService, CdpCaptureStatus, ExtensionReconnectOutcome,
};
use irtool_service::services::extension_connection::ExtensionConnectionStatus;
use irtool_service::types::{ConnState, NetConn, PcapEvent, PcapEventKind, Proto, SysmonEvent, SysmonEventType};
use rust_i18n::t;

use crate::design::icon::Icon;
use crate::design::table::{self, TableColumn, TableDensity, TableShell};
use crate::design::tokens::{metrics, Palette, RoleColors};
use crate::design::{fonts, theme as dtheme, widgets};
use crate::pages::network::DetailDock;
use crate::theme;

const MAX_EXT_EVENTS: usize = 500;
const NOTICE_SUCCESS_TTL_SECS: f32 = 4.5;
const NOTICE_WARN_TTL_SECS: f32 = 7.0;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NoticeKind {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Clone, Debug)]
pub struct TimedNotice {
    pub text: String,
    pub kind: NoticeKind,
    pub created_at: Instant,
    pub ttl_secs: f32,
}

// ── 子页签 ─────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SubTab {
    ContextAttribution,
    LiveConnections,
    Extensions,
    History,
    Downloads,
    Tabs,
}

impl SubTab {
    fn all() -> &'static [SubTab] {
        &[
            SubTab::ContextAttribution,
            SubTab::LiveConnections,
            SubTab::Extensions,
            SubTab::History,
            SubTab::Downloads,
            SubTab::Tabs,
        ]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReqSourceFilter {
    All,
    Extension,
    Subframe,
    Redirect,
    Page,
    Error,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReqTypeFilter {
    All,
    DocFrame,
    XhrFetch,
    Script,
    Media,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExtStatusFilter {
    All,
    Enabled,
    Disabled,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HistoryRange {
    All,
    OneHour,
    OneDay,
    SevenDays,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CdpUiState {
    Idle,
    NoPort,
    Ready { port: u16, browser: String },
    Starting,
    Running { port: u16, browser: String },
    Stopping,
    LaunchingBrowser,
    Error(String),
}

// ── 异步消息通道载荷 ────────────────────────────────────────

pub enum BrowserForensicsMsg {
    Profiles(Vec<BrowserProfile>),
    Extensions(ExtensionInventory),
    HistoryList(HistoryList),
    HistoryAttribution(HistoryAttribution),
    Downloads(DownloadAttribution),
    Tabs(SessionRecoveryResult),
    ContextEvidence(Box<EvidenceObject>),
    DomainAttribution(Vec<DomainAttribution>),
    NetLogImported(NetLogAnalysisResult),
    CdpState(CdpUiState),
    ReconnectDone {
        browser: BrowserKind,
        outcome: ExtensionReconnectOutcome,
    },
    NmhStatus {
        browser: BrowserKind,
        registered: bool,
    },
    Feedback(String),
    Error(String),
}

// ── 实时远端 IP ↔ 浏览器请求/SNI/DNS 关联缓存 ─────────────

#[derive(Clone, Debug)]
struct IpRequestHit {
    request_id: String,
    method: String,
    url: String,
    owner_label: String,
    status_code: Option<u16>,
}

#[derive(Clone, Debug, Default)]
struct IpCorrelation {
    domain: Option<String>,
    domain_source: &'static str,
    latest_owner: Option<String>,
    is_extension: bool,
    recent_hits: VecDeque<IpRequestHit>,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct LiveConnKey {
    pub proto: Proto,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub pid: u32,
}

impl LiveConnKey {
    fn of(c: &NetConn) -> Self {
        Self {
            proto: c.proto,
            local_addr: c.local.addr.clone(),
            local_port: c.local.port,
            remote_addr: c.remote.addr.clone(),
            remote_port: c.remote.port,
            pid: c.pid,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ReqBadgeKind {
    Extension,
    Subframe,
    Redirect,
    Page,
    Browser,
    Error,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ConnOwnerKind {
    Extension,
    TabOrPage,
    DohTunnel,
    Unmatched,
    None,
}

// ── 零分配预格式化表格行 ───────────────────────────────────

struct ExtEventRow {
    seq: u64,
    d_time: String,
    method: String,
    rtype_short: String,
    result_text: String,
    has_error: bool,
    is_watch_hit: bool,
    badge_kind: ReqBadgeKind,
    level: AttributionLevel,
    status_text: String,
    ext_label: String,
    url: String,
    initiator: String,
    copy_source: Option<String>,
}

struct LiveConnRow {
    key: LiveConnKey,
    d_proc: String,
    d_proto: String,
    d_remote: String,
    remote_ip: String,
    state: ConnState,
    is_current: bool,
    d_state: String,
    d_domain: String,
    owner_kind: ConnOwnerKind,
    d_owner: String,
    hover_tip: String,
}

struct ExtRow {
    id: String,
    enabled: bool,
    name: String,
    version: String,
    risk_count: usize,
    d_risk: String,
    has_high_risk: bool,
    perm_count: usize,
    d_perms: String,
    install_source: String,
    install_time: String,
}

struct HistoryRow {
    raw_visit_time: String,
    visit_time: String,
    url: String,
    title: String,
}

struct DownloadRow {
    source_idx: usize,
    start_time: String,
    filename: String,
    danger: DangerType,
    d_danger: String,
    total_bytes: i64,
    d_size: String,
}

struct TabRow {
    index_val: u32,
    d_index: String,
    active: bool,
    title: String,
    url: String,
}

// ── 5 张 TableShell 列定义 ──────────────────────────────────

fn ext_events_cols() -> Vec<TableColumn> {
    vec![
        TableColumn {
            id: "time",
            title_key: "browser-forensics.context.event-timestamp",
            width: 140.0,
            min_width: 108.0,
            max_width: 210.0,
        },
        TableColumn {
            id: "method",
            title_key: "browser-forensics.context.event-method",
            width: 60.0,
            min_width: 48.0,
            max_width: 96.0,
        },
        TableColumn {
            id: "rtype",
            title_key: "browser-forensics.live.col-type",
            width: 78.0,
            min_width: 58.0,
            max_width: 130.0,
        },
        TableColumn {
            id: "result",
            title_key: "browser-forensics.live.col-result",
            width: 154.0,
            min_width: 100.0,
            max_width: 240.0,
        },
        TableColumn {
            id: "status",
            title_key: "browser-forensics.context.event-status",
            width: 96.0,
            min_width: 78.0,
            max_width: 150.0,
        },
        TableColumn {
            id: "ext",
            title_key: "browser-forensics.live.col-source",
            width: 196.0,
            min_width: 110.0,
            max_width: 340.0,
        },
        TableColumn {
            id: "url",
            title_key: "browser-forensics.col.url",
            width: 340.0,
            min_width: 160.0,
            max_width: 780.0,
        },
    ]
}

fn live_conns_cols() -> Vec<TableColumn> {
    vec![
        TableColumn {
            id: "proc",
            title_key: "browser-forensics.live.conn-col-proc",
            width: 148.0,
            min_width: 110.0,
            max_width: 220.0,
        },
        TableColumn {
            id: "proto",
            title_key: "browser-forensics.live.conn-col-proto",
            width: 86.0,
            min_width: 60.0,
            max_width: 130.0,
        },
        TableColumn {
            id: "remote",
            title_key: "browser-forensics.live.conn-col-remote",
            width: 176.0,
            min_width: 120.0,
            max_width: 260.0,
        },
        TableColumn {
            id: "state",
            title_key: "browser-forensics.live.conn-col-state",
            width: 128.0,
            min_width: 112.0,
            max_width: 200.0,
        },
        TableColumn {
            id: "domain",
            title_key: "browser-forensics.live.conn-col-domain",
            width: 196.0,
            min_width: 120.0,
            max_width: 360.0,
        },
        TableColumn {
            id: "owner",
            title_key: "browser-forensics.live.conn-col-owner",
            width: 270.0,
            min_width: 150.0,
            max_width: 480.0,
        },
    ]
}

fn extensions_cols() -> Vec<TableColumn> {
    vec![
        TableColumn {
            id: "status",
            title_key: "browser-forensics.col.status",
            width: 76.0,
            min_width: 60.0,
            max_width: 110.0,
        },
        TableColumn {
            id: "name",
            title_key: "browser-forensics.col.name",
            width: 200.0,
            min_width: 120.0,
            max_width: 380.0,
        },
        TableColumn {
            id: "version",
            title_key: "browser-forensics.col.version",
            width: 88.0,
            min_width: 64.0,
            max_width: 140.0,
        },
        TableColumn {
            id: "risk",
            title_key: "browser-forensics.col.risk",
            width: 140.0,
            min_width: 90.0,
            max_width: 260.0,
        },
        TableColumn {
            id: "perms",
            title_key: "browser-forensics.col.permissions",
            width: 72.0,
            min_width: 56.0,
            max_width: 120.0,
        },
        TableColumn {
            id: "source",
            title_key: "browser-forensics.col.install-source",
            width: 120.0,
            min_width: 80.0,
            max_width: 220.0,
        },
        TableColumn {
            id: "time",
            title_key: "browser-forensics.col.install-time",
            width: 144.0,
            min_width: 110.0,
            max_width: 220.0,
        },
    ]
}

fn history_cols() -> Vec<TableColumn> {
    vec![
        TableColumn {
            id: "time",
            title_key: "browser-forensics.col.visit-time",
            width: 152.0,
            min_width: 110.0,
            max_width: 240.0,
        },
        TableColumn {
            id: "title",
            title_key: "browser-forensics.col.title",
            width: 260.0,
            min_width: 140.0,
            max_width: 520.0,
        },
        TableColumn {
            id: "url",
            title_key: "browser-forensics.col.url",
            width: 420.0,
            min_width: 180.0,
            max_width: 820.0,
        },
    ]
}

fn downloads_cols() -> Vec<TableColumn> {
    vec![
        TableColumn {
            id: "time",
            title_key: "browser-forensics.col.start-time",
            width: 152.0,
            min_width: 110.0,
            max_width: 240.0,
        },
        TableColumn {
            id: "filename",
            title_key: "browser-forensics.col.filename",
            width: 280.0,
            min_width: 140.0,
            max_width: 540.0,
        },
        TableColumn {
            id: "danger",
            title_key: "browser-forensics.col.danger-type",
            width: 124.0,
            min_width: 90.0,
            max_width: 220.0,
        },
        TableColumn {
            id: "size",
            title_key: "browser-forensics.col.size",
            width: 96.0,
            min_width: 72.0,
            max_width: 160.0,
        },
    ]
}

fn tabs_cols() -> Vec<TableColumn> {
    vec![
        TableColumn {
            id: "idx",
            title_key: "browser-forensics.col.tab-index",
            width: 64.0,
            min_width: 48.0,
            max_width: 100.0,
        },
        TableColumn {
            id: "active",
            title_key: "browser-forensics.col.active",
            width: 72.0,
            min_width: 56.0,
            max_width: 110.0,
        },
        TableColumn {
            id: "title",
            title_key: "browser-forensics.col.title",
            width: 260.0,
            min_width: 140.0,
            max_width: 520.0,
        },
        TableColumn {
            id: "url",
            title_key: "browser-forensics.col.url",
            width: 420.0,
            min_width: 180.0,
            max_width: 820.0,
        },
    ]
}

// ── BrowserForensicsPageState ──────────────────────────────

pub struct BrowserForensicsPageState {
    // 浏览器与 Profile
    pub selected_browser: BrowserKind,
    pub selected_profile: Option<String>,
    pub profiles: Vec<BrowserProfile>,
    profiles_requested: bool,

    // 当前子页签
    pub active_tab: SubTab,

    // 原始数据
    pub extensions: Vec<ExtensionInfo>,
    pub history: Vec<RawHistoryEntry>,
    pub history_attribution: Option<HistoryAttribution>,
    pub downloads: Vec<DownloadInfo>,
    pub tabs: Vec<RecoveredTab>,

    // 上下文归因 & 实时请求流
    pub watch_input: String,
    pub watch_targets: Vec<String>,
    pub watch_only_mode: bool,
    pub stream_paused: bool,
    paused_events: VecDeque<ExtensionAttributionPayload>,
    pub req_source_filter: ReqSourceFilter,
    pub req_type_filter: ReqTypeFilter,
    pub query_panel_open: bool,
    pub ctx_domain_input: String,
    pub ctx_process_input: String,
    pub ctx_pid_input: String,
    pub context_evidence: Option<EvidenceObject>,
    pub domain_attributions: Vec<DomainAttribution>,
    show_disabled_matched_exts: bool,
    show_broad_matched_exts: bool,
    pub extension_events: VecDeque<ExtensionAttributionPayload>,
    extension_event_seqs: VecDeque<u64>,
    next_event_seq: u64,
    pub ext_events_search: String,

    // 实时浏览器网络连接（系统层 TCP/UDP/QUIC ↔ 浏览器请求远端 IP / TLS SNI / DoH 自动关联）
    browser_conns: Vec<NetConn>,
    ip_correlations: HashMap<String, IpCorrelation>,
    pub active_browser_conn_count: usize,
    pub conn_all_browsers: bool,
    pub conn_include_history: bool,
    pub conn_paused: bool,
    pub conn_search: String,

    // 历史时间锚点归因
    pub history_range: HistoryRange,
    pub anchor_time_input: String,

    // CDP 抓包与 Helper Extension 状态
    pub cdp_state: CdpUiState,
    pub ext_conn_status: ExtensionConnectionStatus,
    pub ext_reconnecting: bool,
    last_infra_poll: Option<Instant>,

    // 安装向导弹窗状态
    pub install_dialog_open: bool,
    install_browser: BrowserKind,
    install_ext_id_override: String,
    install_show_advanced: bool,
    cleanup_timeout_input: String,
    install_nmh_registered: Option<(BrowserKind, bool)>,
    install_nmh_checked_for: Option<BrowserKind>,

    // 过滤与下拉展开状态
    pub search: String,
    pub ext_status_filter: ExtStatusFilter,
    pub ext_risk_filter: HashSet<String>,
    open_menu: Option<u8>,

    // 6 张零分配表格视图 + TableShell
    ext_event_rows: Vec<ExtEventRow>,
    live_conn_rows: Vec<LiveConnRow>,
    ext_rows: Vec<ExtRow>,
    history_rows: Vec<HistoryRow>,
    download_rows: Vec<DownloadRow>,
    tab_rows: Vec<TabRow>,
    ext_events_dirty: bool,
    live_conns_dirty: bool,
    ext_dirty: bool,
    history_dirty: bool,
    download_dirty: bool,
    tab_dirty: bool,

    ext_events_shell: TableShell,
    live_conns_shell: TableShell,
    ext_shell: TableShell,
    history_shell: TableShell,
    download_shell: TableShell,
    tab_shell: TableShell,

    // 选中与详情
    pub selected_event_seq: Option<u64>,
    pub selected_conn_key: Option<LiveConnKey>,
    pub selected_ext_id: Option<String>,
    pub selected_download_idx: Option<usize>,
    pub detail_visible: bool,
    pub detail_dock: DetailDock,
    pending_pivot_query: Option<String>,

    // 运行态与自动消失横幅（主界面与弹窗独立承载，避免弹窗遮罩挡住反馈）
    pub loading: bool,
    pub last_error: Option<String>,
    pub last_feedback: Option<String>,
    active_notice: Option<TimedNotice>,
    modal_notice: Option<TimedNotice>,
    synced_feedback_snapshot: Option<String>,
    synced_error_snapshot: Option<String>,

    // 内部异步通道
    msg_rx: std::sync::mpsc::Receiver<BrowserForensicsMsg>,
    msg_tx: std::sync::mpsc::Sender<BrowserForensicsMsg>,
}

impl Default for BrowserForensicsPageState {
    fn default() -> Self {
        let (msg_tx, msg_rx) = std::sync::mpsc::channel();
        let (watch_targets, watch_only_mode) = get_native_watch_config();
        let cleanup_min = get_self_cleanup_timeout().unwrap_or(60);
        Self {
            selected_browser: BrowserKind::Chrome,
            selected_profile: None,
            profiles: Vec::new(),
            profiles_requested: false,
            active_tab: SubTab::ContextAttribution,
            extensions: Vec::new(),
            history: Vec::new(),
            history_attribution: None,
            downloads: Vec::new(),
            tabs: Vec::new(),
            watch_input: String::new(),
            watch_targets,
            watch_only_mode,
            stream_paused: false,
            paused_events: VecDeque::new(),
            req_source_filter: ReqSourceFilter::All,
            req_type_filter: ReqTypeFilter::All,
            query_panel_open: false,
            ctx_domain_input: String::new(),
            ctx_process_input: "chrome.exe".to_string(),
            ctx_pid_input: String::new(),
            context_evidence: None,
            domain_attributions: Vec::new(),
            show_disabled_matched_exts: false,
            show_broad_matched_exts: false,
            extension_events: VecDeque::new(),
            extension_event_seqs: VecDeque::new(),
            next_event_seq: 1,
            ext_events_search: String::new(),
            browser_conns: Vec::new(),
            ip_correlations: HashMap::new(),
            active_browser_conn_count: 0,
            conn_all_browsers: true,
            conn_include_history: false,
            conn_paused: false,
            conn_search: String::new(),
            history_range: HistoryRange::All,
            anchor_time_input: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            cdp_state: CdpUiState::Idle,
            ext_conn_status: ExtensionConnectionStatus {
                connected: false,
                last_heartbeat_ms: 0,
                last_event_ms: 0,
            },
            ext_reconnecting: false,
            last_infra_poll: None,
            install_dialog_open: false,
            install_browser: BrowserKind::Chrome,
            install_ext_id_override: String::new(),
            install_show_advanced: false,
            cleanup_timeout_input: cleanup_min.to_string(),
            install_nmh_registered: None,
            install_nmh_checked_for: None,
            search: String::new(),
            ext_status_filter: ExtStatusFilter::All,
            ext_risk_filter: HashSet::new(),
            open_menu: None,
            ext_event_rows: Vec::new(),
            live_conn_rows: Vec::new(),
            ext_rows: Vec::new(),
            history_rows: Vec::new(),
            download_rows: Vec::new(),
            tab_rows: Vec::new(),
            ext_events_dirty: true,
            live_conns_dirty: true,
            ext_dirty: true,
            history_dirty: true,
            download_dirty: true,
            tab_dirty: true,
            ext_events_shell: TableShell::new("bf-live-requests", ext_events_cols()),
            live_conns_shell: TableShell::new_with_schema("bf-live-conns", 2, live_conns_cols()),
            ext_shell: TableShell::new("bf-extensions", extensions_cols()),
            history_shell: TableShell::new("bf-history", history_cols()),
            download_shell: TableShell::new("bf-downloads", downloads_cols()),
            tab_shell: TableShell::new("bf-tabs", tabs_cols()),
            selected_event_seq: None,
            selected_conn_key: None,
            selected_ext_id: None,
            selected_download_idx: None,
            detail_visible: false,
            detail_dock: DetailDock::Right,
            pending_pivot_query: None,
            loading: false,
            last_error: None,
            last_feedback: None,
            active_notice: None,
            modal_notice: None,
            synced_feedback_snapshot: None,
            synced_error_snapshot: None,
            msg_rx,
            msg_tx,
        }
    }
}

impl BrowserForensicsPageState {
    // ── 持久化与外部事件接入 ───────────────────────────────

    pub fn load_table_state(&mut self, config_dir: &Path) {
        self.ext_events_shell.load_table_state(config_dir);
        self.live_conns_shell.load_table_state(config_dir);
        self.ext_shell.load_table_state(config_dir);
        self.history_shell.load_table_state(config_dir);
        self.download_shell.load_table_state(config_dir);
        self.tab_shell.load_table_state(config_dir);
    }

    pub fn save_table_state(&self, config_dir: &Path) {
        self.ext_events_shell.save_table_state(config_dir);
        self.live_conns_shell.save_table_state(config_dir);
        self.ext_shell.save_table_state(config_dir);
        self.history_shell.save_table_state(config_dir);
        self.download_shell.save_table_state(config_dir);
        self.tab_shell.save_table_state(config_dir);
    }

    fn record_ip_from_event(&mut self, evt: &ExtensionAttributionPayload) {
        let Some(raw_ip) = evt.server_ip.as_deref() else {
            return;
        };
        let ip = raw_ip.trim().trim_matches(['[', ']']);
        if ip.is_empty() {
            return;
        }
        let host = extract_host_from_url(&evt.url).unwrap_or_default();
        let (owner_label, is_ext) = format_event_owner_summary(evt);
        let entry = self.ip_correlations.entry(ip.to_string()).or_default();
        if !host.is_empty() {
            entry.domain = Some(host.clone());
            entry.domain_source = "HTTP";
        }
        if owner_label != "-" {
            entry.latest_owner = Some(owner_label.clone());
            entry.is_extension = is_ext;
        }
        if !evt.url.is_empty() {
            if let Some(existing) = entry
                .recent_hits
                .iter_mut()
                .find(|h| !evt.request_id.is_empty() && h.request_id == evt.request_id)
            {
                if evt.status_code.is_some() {
                    existing.status_code = evt.status_code;
                }
            } else {
                entry.recent_hits.push_front(IpRequestHit {
                    request_id: evt.request_id.clone(),
                    method: if evt.method.is_empty() {
                        "GET".to_string()
                    } else {
                        evt.method.clone()
                    },
                    url: evt.url.clone(),
                    owner_label,
                    status_code: evt.status_code,
                });
                while entry.recent_hits.len() > 8 {
                    entry.recent_hits.pop_back();
                }
            }
        }
        self.live_conns_dirty = true;
    }

    /// 供 `app.rs` 在收到 `AppEvent::ExtensionAttribution`（Helper Extension 或 CDP 抓包）时调用。
    pub fn push_extension_event(&mut self, evt: ExtensionAttributionPayload) {
        if evt.is_update {
            // 增量回填已有请求的 server_ip / status_code / error_text，避免产生重复行
            let mut updated_full: Option<ExtensionAttributionPayload> = None;
            for item in self.extension_events.iter_mut().chain(self.paused_events.iter_mut()) {
                if item.request_id == evt.request_id {
                    if evt.server_ip.is_some() {
                        item.server_ip = evt.server_ip.clone();
                    }
                    if evt.status_code.is_some() {
                        item.status_code = evt.status_code;
                    }
                    if evt.error_text.is_some() {
                        item.error_text = evt.error_text.clone();
                    }
                    updated_full = Some(item.clone());
                    break;
                }
            }
            if let Some(ref full) = updated_full {
                self.record_ip_from_event(full);
            } else {
                self.record_ip_from_event(&evt);
            }
            self.ext_events_dirty = true;
            return;
        }

        self.record_ip_from_event(&evt);

        if self.stream_paused {
            self.paused_events.push_front(evt);
            while self.paused_events.len() > MAX_EXT_EVENTS {
                self.paused_events.pop_back();
            }
            return;
        }

        self.insert_live_event(evt);
    }

    fn insert_live_event(&mut self, evt: ExtensionAttributionPayload) {
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.wrapping_add(1);
        self.extension_events.push_front(evt);
        self.extension_event_seqs.push_front(seq);
        while self.extension_events.len() > MAX_EXT_EVENTS {
            self.extension_events.pop_back();
            if let Some(evicted_seq) = self.extension_event_seqs.pop_back() {
                if self.selected_event_seq == Some(evicted_seq) {
                    self.selected_event_seq = None;
                }
            }
        }
        self.ext_events_dirty = true;
    }

    pub fn set_stream_paused(&mut self, paused: bool) {
        self.stream_paused = paused;
        if !paused && !self.paused_events.is_empty() {
            let buffered: Vec<_> = self.paused_events.drain(..).rev().collect();
            for e in buffered {
                self.insert_live_event(e);
            }
        }
    }

    /// 清空当前捕获的请求归因事件流。
    pub fn clear_extension_events(&mut self) {
        self.extension_events.clear();
        self.extension_event_seqs.clear();
        self.paused_events.clear();
        self.selected_event_seq = None;
        if self.active_tab == SubTab::ContextAttribution {
            self.detail_visible = false;
        }
        self.ext_events_dirty = true;
    }

    /// 供 `app.rs` 在收到 `AppEvent::NetworkSnapshot` 时实时更新浏览器 TCP/UDP/QUIC 网络连接。
    pub fn handle_network_snapshot(&mut self, payload: &NetworkSnapshotPayload) {
        let filtered: Vec<NetConn> = payload
            .items
            .iter()
            .filter(|c| {
                let Some(ref pname) = c.process_name else {
                    return false;
                };
                if browser_kind_from_process_name(pname).is_none() {
                    return false;
                }
                if c.state == ConnState::Listen || c.remote.port == 0 {
                    return false;
                }
                let raddr = c.remote.addr.as_str();
                !matches!(raddr, "" | "0.0.0.0" | "::" | "*")
            })
            .cloned()
            .collect();

        self.active_browser_conn_count = filtered
            .iter()
            .filter(|c| {
                c.is_current
                    && (c.proto == Proto::Udp
                        || matches!(
                            c.state,
                            ConnState::Established | ConnState::SynSent | ConnState::SynRcvd
                        ))
            })
            .count();

        if !self.conn_paused {
            self.browser_conns = filtered;
            self.live_conns_dirty = true;
        }
    }

    /// 供 `app.rs` 在收到进程命令行异步补全时同步更新浏览器连接命令行。
    pub fn handle_network_enrichment(&mut self, enrichment: &NetworkEnrichmentPayload) {
        let mut changed = false;
        for c in &mut self.browser_conns {
            if c.pid == enrichment.pid {
                c.cmdline_status = enrichment.cmdline_status;
                c.process_cmdline = enrichment.process_cmdline.clone();
                changed = true;
            }
        }
        if changed {
            self.live_conns_dirty = true;
        }
    }

    /// 供 `app.rs` 注入 PCAP TLS SNI / DNS 事件，实时补充连接表中的 DoH 后真实目标域名。
    pub fn handle_pcap_event(&mut self, ev: &PcapEvent) {
        if ev.event_kind == PcapEventKind::TlsSni && !ev.dst_ip.is_empty() && !ev.domain.is_empty() {
            let ip = ev.dst_ip.trim().trim_matches(['[', ']']);
            let entry = self.ip_correlations.entry(ip.to_string()).or_default();
            if entry.domain_source != "HTTP" {
                entry.domain = Some(ev.domain.clone());
                entry.domain_source = "SNI";
                self.live_conns_dirty = true;
            }
        }
    }

    /// 供 `app.rs` 注入 Sysmon DNS 事件，补充系统 DNS 解析出的 IP→域名映射。
    pub fn handle_sysmon_event(&mut self, ev: &SysmonEvent) {
        if matches!(ev.event_type, SysmonEventType::Dns | SysmonEventType::DnsClient)
            && !ev.query_name.is_empty()
            && !ev.query_results.is_empty()
        {
            let dom = ev.query_name.trim().trim_end_matches('.').to_string();
            if dom.is_empty() {
                return;
            }
            for tok in ev.query_results.split([';', ',', ' ', '\t']) {
                let candidate = tok.trim().trim_matches(['[', ']']);
                if candidate.parse::<std::net::IpAddr>().is_ok() {
                    let entry = self.ip_correlations.entry(candidate.to_string()).or_default();
                    if entry.domain.is_none() {
                        entry.domain = Some(dom.clone());
                        entry.domain_source = "DNS";
                        self.live_conns_dirty = true;
                    }
                }
            }
        }
    }

    /// 推送带自动消失定时器的反馈/诊断通知；若安装向导弹窗打开，则就近显示在弹窗内而非被遮罩挡住。
    pub fn push_notice(&mut self, kind: NoticeKind, text: impl Into<String>) {
        let text = text.into();
        let ttl_secs = match kind {
            NoticeKind::Info | NoticeKind::Success => NOTICE_SUCCESS_TTL_SECS,
            NoticeKind::Warning | NoticeKind::Error => NOTICE_WARN_TTL_SECS,
        };
        let notice = TimedNotice {
            text: text.clone(),
            kind,
            created_at: Instant::now(),
            ttl_secs,
        };
        match kind {
            NoticeKind::Info | NoticeKind::Success => {
                self.last_feedback = Some(text.clone());
                self.last_error = None;
                self.synced_feedback_snapshot = Some(text);
                self.synced_error_snapshot = None;
            }
            NoticeKind::Warning | NoticeKind::Error => {
                self.last_error = Some(text.clone());
                self.last_feedback = None;
                self.synced_error_snapshot = Some(text);
                self.synced_feedback_snapshot = None;
            }
        }
        if self.install_dialog_open {
            self.modal_notice = Some(notice);
            self.active_notice = None;
        } else {
            self.active_notice = Some(notice);
        }
    }

    pub fn dismiss_active_notice(&mut self) {
        self.active_notice = None;
        self.last_feedback = None;
        self.last_error = None;
        self.synced_feedback_snapshot = None;
        self.synced_error_snapshot = None;
    }

    pub fn dismiss_modal_notice(&mut self) {
        self.modal_notice = None;
        self.last_feedback = None;
        self.last_error = None;
        self.synced_feedback_snapshot = None;
        self.synced_error_snapshot = None;
    }

    /// 检查并自动过期到时的通知横幅（测试或帧渲染均可调用）。
    pub fn expire_notices_at(&mut self, now: Instant) -> Option<Duration> {
        // 兼容外部直接给 last_feedback / last_error 赋值的情况，自动纳管生命周期
        if self.last_feedback != self.synced_feedback_snapshot {
            self.synced_feedback_snapshot = self.last_feedback.clone();
            if let Some(ref fb) = self.last_feedback {
                let notice = TimedNotice {
                    text: fb.clone(),
                    kind: NoticeKind::Success,
                    created_at: now,
                    ttl_secs: NOTICE_SUCCESS_TTL_SECS,
                };
                if self.install_dialog_open {
                    self.modal_notice = Some(notice);
                } else {
                    self.active_notice = Some(notice);
                }
            }
        }
        if self.last_error != self.synced_error_snapshot {
            self.synced_error_snapshot = self.last_error.clone();
            if let Some(ref err) = self.last_error {
                let notice = TimedNotice {
                    text: err.clone(),
                    kind: NoticeKind::Error,
                    created_at: now,
                    ttl_secs: NOTICE_WARN_TTL_SECS,
                };
                if self.install_dialog_open {
                    self.modal_notice = Some(notice);
                } else {
                    self.active_notice = Some(notice);
                }
            }
        }

        let mut next_wakeup: Option<Duration> = None;

        if let Some(ref n) = self.active_notice {
            let elapsed = now.saturating_duration_since(n.created_at).as_secs_f32();
            if elapsed >= n.ttl_secs {
                self.dismiss_active_notice();
            } else {
                let rem = Duration::from_secs_f32((n.ttl_secs - elapsed).max(0.05));
                next_wakeup = Some(next_wakeup.map_or(rem, |cur| cur.min(rem)));
            }
        }

        if let Some(ref n) = self.modal_notice {
            let elapsed = now.saturating_duration_since(n.created_at).as_secs_f32();
            if elapsed >= n.ttl_secs {
                self.dismiss_modal_notice();
            } else {
                let rem = Duration::from_secs_f32((n.ttl_secs - elapsed).max(0.05));
                next_wakeup = Some(next_wakeup.map_or(rem, |cur| cur.min(rem)));
            }
        }

        next_wakeup
    }

    pub fn active_notice(&self) -> Option<&TimedNotice> {
        self.active_notice.as_ref()
    }

    pub fn modal_notice(&self) -> Option<&TimedNotice> {
        self.modal_notice.as_ref()
    }

    /// 供 `app.rs` 在收到 `AppEvent::BrowserMaliciousConnection` 时自动发起上下文归因。
    pub fn on_malicious_connection(
        &mut self,
        payload: BrowserMaliciousConnectionPayload,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
    ) {
        // 若为纯 IP 告警（domain 为空、ip 非空），以 ip 作为归因目标避免被静默丢弃
        let target = if payload.domain.trim().is_empty() {
            payload.ip.clone()
        } else {
            payload.domain.clone()
        };
        if target.trim().is_empty() {
            return;
        }
        self.query_panel_open = true;
        self.ctx_domain_input = target.clone();
        self.ctx_process_input = payload.process_name.clone();
        self.ctx_pid_input = payload.pid.to_string();
        let browser = if payload.process_name.to_lowercase().contains("edge") {
            BrowserKind::Edge
        } else {
            BrowserKind::Chrome
        };
        self.trigger_context_attribution(
            ctx,
            rt,
            target,
            if payload.ip.is_empty() { None } else { Some(payload.ip) },
            payload.process_name,
            payload.pid,
            payload.cmdline,
            browser,
        );
    }

    /// 供测试或外部直接注入消息载荷。
    pub fn apply_msg(&mut self, msg: BrowserForensicsMsg) {
        match msg {
            BrowserForensicsMsg::Profiles(profiles) => {
                self.profiles = profiles;
                if self.selected_profile.is_none() {
                    self.selected_profile = self
                        .profiles
                        .iter()
                        .find(|p| p.browser == self.selected_browser)
                        .map(|p| p.name.clone());
                }
                self.loading = false;
            }
            BrowserForensicsMsg::Extensions(inv) => {
                self.extensions = inv.extensions;
                self.ext_dirty = true;
                self.loading = false;
            }
            BrowserForensicsMsg::HistoryList(list) => {
                self.history = list.entries;
                self.history_dirty = true;
                self.loading = false;
            }
            BrowserForensicsMsg::HistoryAttribution(attr) => {
                self.history_attribution = Some(attr);
                self.loading = false;
            }
            BrowserForensicsMsg::Downloads(attr) => {
                self.downloads = attr.downloads;
                self.download_dirty = true;
                self.loading = false;
            }
            BrowserForensicsMsg::Tabs(res) => {
                self.tabs = res.tabs;
                self.tab_dirty = true;
                self.loading = false;
            }
            BrowserForensicsMsg::ContextEvidence(ev) => {
                self.context_evidence = Some(*ev);
                self.loading = false;
            }
            BrowserForensicsMsg::DomainAttribution(list) => {
                self.domain_attributions = list;
                self.loading = false;
            }
            BrowserForensicsMsg::NetLogImported(res) => {
                let imported = res.entries.len();
                for entry in res.entries.into_iter().rev() {
                    let mut tags = Vec::new();
                    if entry.is_doh {
                        tags.push("DoH");
                    }
                    if entry.is_speculative {
                        tags.push("dns-prefetch");
                    }
                    let tag_note = if tags.is_empty() {
                        Some("NetLog".to_string())
                    } else {
                        Some(format!("NetLog [{}]", tags.join(" + ")))
                    };
                    self.push_extension_event(ExtensionAttributionPayload {
                        timestamp: entry.timestamp_ms,
                        request_id: format!("netlog-{}", entry.source_id),
                        url: entry.url,
                        method: entry.method,
                        resource_type: Some(entry.entry_kind),
                        initiator: entry.initiator,
                        attribution_status: entry.attribution_status,
                        extension_id: entry.extension_id,
                        extension_name: entry.extension_name,
                        level: entry.level,
                        target_type: Some("netlog".to_string()),
                        target_title: entry.top_site.clone(),
                        initiator_type: None,
                        tab_id: None,
                        tab_url: entry.top_site,
                        frame_id: None,
                        document_url: None,
                        redirect_from: entry.redirect_from,
                        server_ip: entry.server_ip,
                        call_stack: tag_note,
                        status_code: None,
                        error_text: None,
                        is_update: false,
                    });
                }
                self.active_tab = SubTab::ContextAttribution;
                self.push_notice(
                    NoticeKind::Success,
                    t!(
                        "browser-forensics.netlog.imported",
                        count = imported,
                        doh = res.doh_count,
                        prefetch = res.prefetch_count,
                        ext = res.extension_count
                    )
                    .to_string(),
                );
                self.loading = false;
            }
            BrowserForensicsMsg::CdpState(state) => {
                self.cdp_state = state;
            }
            BrowserForensicsMsg::ReconnectDone { browser, outcome } => {
                self.ext_reconnecting = false;
                self.ext_conn_status = outcome.status;
                self.install_nmh_registered = Some((browser, outcome.nmh_registered));
                if outcome.connected {
                    if outcome.killed_processes > 0 {
                        self.push_notice(
                            NoticeKind::Success,
                            t!(
                                "browser-forensics.connection.reconnect-ok-cleaned",
                                count = outcome.killed_processes
                            )
                            .to_string(),
                        );
                    } else {
                        self.push_notice(
                            NoticeKind::Success,
                            t!("browser-forensics.connection.reconnect-ok").to_string(),
                        );
                    }
                } else if !outcome.nmh_registered {
                    self.push_notice(
                        NoticeKind::Warning,
                        t!(
                            "browser-forensics.connection.reconnect-fail-no-nmh",
                            browser = browser.display_name()
                        )
                        .to_string(),
                    );
                } else {
                    self.push_notice(
                        NoticeKind::Warning,
                        t!(
                            "browser-forensics.connection.reconnect-fail-offline",
                            count = outcome.killed_processes,
                            browser = browser.display_name()
                        )
                        .to_string(),
                    );
                }
            }
            BrowserForensicsMsg::NmhStatus { browser, registered } => {
                self.install_nmh_registered = Some((browser, registered));
            }
            BrowserForensicsMsg::Feedback(fb) => {
                self.push_notice(NoticeKind::Success, fb);
                self.loading = false;
            }
            BrowserForensicsMsg::Error(err) => {
                self.push_notice(NoticeKind::Error, err);
                self.loading = false;
            }
        }
    }

    fn poll_messages(&mut self) {
        while let Ok(msg) = self.msg_rx.try_recv() {
            self.apply_msg(msg);
        }
    }

    // ── 异步服务调用 ────────────────────────────────────────

    fn trigger_scan_all(&mut self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let Some(profile_name) = self.selected_profile.clone() else {
            return;
        };
        let browser = self.selected_browser;
        let since = history_range_webkit_since(self.history_range);
        self.loading = true;
        self.last_error = None;

        let tx = self.msg_tx.clone();
        let ctx_c = ctx.clone();
        rt.spawn(async move {
            let svc = BrowserForensicsService { ctx: &ctx_c };
            let (ext, hist, dl, tabs) = tokio::join!(
                svc.scan_extensions(browser, &profile_name),
                svc.scan_history(browser, &profile_name, since),
                svc.scan_downloads(browser, &profile_name),
                svc.recover_tabs(browser, &profile_name),
            );
            match ext {
                Ok(v) => {
                    let _ = tx.send(BrowserForensicsMsg::Extensions(v));
                }
                Err(e) => {
                    let _ = tx.send(BrowserForensicsMsg::Error(e.to_string()));
                }
            }
            if let Ok(v) = hist {
                let _ = tx.send(BrowserForensicsMsg::HistoryList(v));
            }
            if let Ok(v) = dl {
                let _ = tx.send(BrowserForensicsMsg::Downloads(v));
            }
            if let Ok(v) = tabs {
                let _ = tx.send(BrowserForensicsMsg::Tabs(v));
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn trigger_context_attribution(
        &mut self,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        domain: String,
        ip: Option<String>,
        process_name: String,
        pid: u32,
        cmdline: Option<String>,
        browser: BrowserKind,
    ) {
        if domain.trim().is_empty() {
            return;
        }
        self.loading = true;
        let tx = self.msg_tx.clone();
        let ctx_c = ctx.clone();
        let domain_c = domain.clone();
        rt.spawn(async move {
            let svc = BrowserForensicsService { ctx: &ctx_c };
            let req = irtool_service::dto::browser_forensics::ContextAttributionRequest {
                domain: domain_c.clone(),
                ip,
                process_name,
                pid,
                timestamp: chrono::Utc::now().to_rfc3339(),
                cmdline,
            };
            match svc.attribute_browser_context(req).await {
                Ok(ev) => {
                    let _ = tx.send(BrowserForensicsMsg::ContextEvidence(Box::new(ev)));
                }
                Err(e) => {
                    let _ = tx.send(BrowserForensicsMsg::Error(e.to_string()));
                }
            }
            if let Ok(dom_attr) = svc.attribute_by_domain(domain_c, browser).await {
                let _ = tx.send(BrowserForensicsMsg::DomainAttribution(dom_attr));
            }
        });
    }

    fn trigger_cdp_refresh(&self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let tx = self.msg_tx.clone();
        let ctx_c = ctx.clone();
        rt.spawn(async move {
            let svc = BrowserForensicsService { ctx: &ctx_c };
            match svc.cdp_capture_status().await {
                Ok(st) if st.running => {
                    let _ = tx.send(BrowserForensicsMsg::CdpState(CdpUiState::Running {
                        port: st.port.unwrap_or(9222),
                        browser: st.browser_kind.unwrap_or_else(|| "chrome".to_string()),
                    }));
                }
                Ok(_) => match BrowserForensicsService::cdp_probe().await {
                    Ok(Some(CdpCaptureStatus { port, browser_kind, .. })) => {
                        let _ = tx.send(BrowserForensicsMsg::CdpState(CdpUiState::Ready {
                            port: port.unwrap_or(9222),
                            browser: browser_kind.unwrap_or_else(|| "chrome".to_string()),
                        }));
                    }
                    Ok(None) => {
                        let _ = tx.send(BrowserForensicsMsg::CdpState(CdpUiState::NoPort));
                    }
                    Err(e) => {
                        let _ = tx.send(BrowserForensicsMsg::CdpState(CdpUiState::Error(e.to_string())));
                    }
                },
                Err(e) => {
                    let _ = tx.send(BrowserForensicsMsg::CdpState(CdpUiState::Error(e.to_string())));
                }
            }
        });
    }

    fn trigger_cdp_start(&mut self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        self.cdp_state = CdpUiState::Starting;
        let tx = self.msg_tx.clone();
        let ctx_c = ctx.clone();
        rt.spawn(async move {
            let svc = BrowserForensicsService { ctx: &ctx_c };
            match svc.cdp_capture_start().await {
                Ok(st) => {
                    let _ = tx.send(BrowserForensicsMsg::CdpState(CdpUiState::Running {
                        port: st.port.unwrap_or(9222),
                        browser: st.browser_kind.unwrap_or_else(|| "chrome".to_string()),
                    }));
                }
                Err(e) => {
                    let _ = tx.send(BrowserForensicsMsg::CdpState(CdpUiState::Error(e.to_string())));
                }
            }
        });
    }

    fn trigger_cdp_stop(&mut self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        self.cdp_state = CdpUiState::Stopping;
        let tx = self.msg_tx.clone();
        let ctx_c = ctx.clone();
        rt.spawn(async move {
            let svc = BrowserForensicsService { ctx: &ctx_c };
            match svc.cdp_capture_stop().await {
                Ok(()) => match BrowserForensicsService::cdp_probe().await {
                    Ok(Some(st)) => {
                        let _ = tx.send(BrowserForensicsMsg::CdpState(CdpUiState::Ready {
                            port: st.port.unwrap_or(9222),
                            browser: st.browser_kind.unwrap_or_else(|| "chrome".to_string()),
                        }));
                    }
                    _ => {
                        let _ = tx.send(BrowserForensicsMsg::CdpState(CdpUiState::NoPort));
                    }
                },
                Err(e) => {
                    let _ = tx.send(BrowserForensicsMsg::CdpState(CdpUiState::Error(e.to_string())));
                }
            }
        });
    }

    fn trigger_import_netlog(&mut self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let tx = self.msg_tx.clone();
        let ctx_c = ctx.clone();
        let browser = self.selected_browser;
        let profile = self.selected_profile.clone();
        let filters = self.watch_targets.clone();
        let default_dir = ctx.app_dirs.root().to_path_buf();
        rt.spawn(async move {
            let picked = tokio::task::spawn_blocking(move || crate::file_dialog::pick_open_json(&default_dir))
                .await
                .ok()
                .flatten();
            let Some(path) = picked else {
                return;
            };
            let svc = BrowserForensicsService { ctx: &ctx_c };
            match svc.analyze_netlog(path, browser, profile, filters).await {
                Ok(res) => {
                    let _ = tx.send(BrowserForensicsMsg::NetLogImported(res));
                }
                Err(e) => {
                    let _ = tx.send(BrowserForensicsMsg::Error(e.to_string()));
                }
            }
        });
    }

    fn trigger_launch_debug_browser(&mut self, rt: &tokio::runtime::Handle) {
        self.cdp_state = CdpUiState::LaunchingBrowser;
        let tx = self.msg_tx.clone();
        let browser = self.selected_browser;
        rt.spawn(async move {
            match BrowserForensicsService::launch_browser_with_debug_port(browser).await {
                Ok(()) => match BrowserForensicsService::cdp_probe().await {
                    Ok(Some(st)) => {
                        let _ = tx.send(BrowserForensicsMsg::CdpState(CdpUiState::Ready {
                            port: st.port.unwrap_or(9222),
                            browser: st.browser_kind.unwrap_or_else(|| "chrome".to_string()),
                        }));
                    }
                    _ => {
                        let _ = tx.send(BrowserForensicsMsg::CdpState(CdpUiState::NoPort));
                    }
                },
                Err(e) => {
                    let _ = tx.send(BrowserForensicsMsg::CdpState(CdpUiState::Error(e.to_string())));
                }
            }
        });
    }

    fn trigger_scan_history_only(&mut self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let Some(profile_name) = self.selected_profile.clone() else {
            return;
        };
        let browser = self.selected_browser;
        let since = history_range_webkit_since(self.history_range);
        self.loading = true;
        let tx = self.msg_tx.clone();
        let ctx_c = ctx.clone();
        rt.spawn(async move {
            let svc = BrowserForensicsService { ctx: &ctx_c };
            match svc.scan_history(browser, &profile_name, since).await {
                Ok(v) => {
                    let _ = tx.send(BrowserForensicsMsg::HistoryList(v));
                }
                Err(e) => {
                    let _ = tx.send(BrowserForensicsMsg::Error(e.to_string()));
                }
            }
        });
    }

    fn trigger_reconnect_extension(&mut self, ctx: &AppContext, rt: &tokio::runtime::Handle, browser: BrowserKind) {
        if self.ext_reconnecting {
            return;
        }
        self.ext_reconnecting = true;
        self.push_notice(
            NoticeKind::Info,
            t!("browser-forensics.connection.probing-msg").to_string(),
        );
        let ctx_c = ctx.clone();
        let tx = self.msg_tx.clone();
        rt.spawn(async move {
            let svc = BrowserForensicsService { ctx: &ctx_c };
            match svc.reconnect_extension(browser).await {
                Ok(outcome) => {
                    let _ = tx.send(BrowserForensicsMsg::ReconnectDone { browser, outcome });
                }
                Err(e) => {
                    let _ = tx.send(BrowserForensicsMsg::Error(e.to_string()));
                }
            }
        });
    }

    fn trigger_check_nmh(&mut self, rt: &tokio::runtime::Handle, browser: BrowserKind) {
        self.install_nmh_checked_for = Some(browser);
        let tx = self.msg_tx.clone();
        rt.spawn(async move {
            let registered = tokio::task::spawn_blocking(move || BrowserForensicsService::is_nmh_installed(browser))
                .await
                .unwrap_or(false);
            let _ = tx.send(BrowserForensicsMsg::NmhStatus { browser, registered });
        });
    }

    fn add_watch_target(&mut self, raw_domain: &str) {
        let mut next = self.watch_targets.clone();
        let mut added = false;
        for part in raw_domain.split([',', ';', ' ']) {
            let d = part.trim();
            if !d.is_empty() && !next.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                next.push(d.to_string());
                added = true;
            }
        }
        if !added {
            return;
        }
        match send_watch_config(&next, self.watch_only_mode) {
            Ok(()) => {
                self.watch_targets = next;
                self.ext_events_dirty = true;
                self.push_notice(
                    NoticeKind::Success,
                    t!("browser-forensics.watch.send-success").to_string(),
                );
            }
            Err(e) => self.push_notice(NoticeKind::Error, e),
        }
    }

    // ── 预格式化行缓存重建 ──────────────────────────────────

    fn rebuild_ext_event_rows(&mut self) {
        let q = self.ext_events_search.trim().to_lowercase();
        let lbl_badge_ext = t!("browser-forensics.live.badge-ext").to_string();
        let lbl_badge_iframe = t!("browser-forensics.live.badge-iframe").to_string();
        let lbl_badge_redir = t!("browser-forensics.live.badge-redirect").to_string();
        let lbl_badge_page = t!("browser-forensics.live.badge-page").to_string();
        let lbl_badge_browser = t!("browser-forensics.live.badge-browser").to_string();
        let lbl_badge_watch = t!("browser-forensics.live.badge-watch").to_string();

        let mut rows: Vec<ExtEventRow> = self
            .extension_events
            .iter()
            .zip(self.extension_event_seqs.iter().copied())
            .filter(|(e, _)| {
                let is_ext =
                    e.level == AttributionLevel::Confirmed || e.extension_id.is_some() || e.extension_name.is_some();
                let is_subframe = e.frame_id.is_some_and(|fid| fid > 0)
                    || e.resource_type
                        .as_deref()
                        .is_some_and(|rt| rt.eq_ignore_ascii_case("sub_frame"));
                let is_redir = e.redirect_from.is_some() || e.status_code.is_some_and(|c| (300..400).contains(&c));
                let has_err = e.error_text.is_some() || e.status_code.is_some_and(|c| c >= 400);

                let src_ok = match self.req_source_filter {
                    ReqSourceFilter::All => true,
                    ReqSourceFilter::Extension => is_ext,
                    ReqSourceFilter::Subframe => is_subframe,
                    ReqSourceFilter::Redirect => is_redir,
                    ReqSourceFilter::Page => !is_ext && e.attribution_status != "browser-owned",
                    ReqSourceFilter::Error => has_err,
                };
                if !src_ok {
                    return false;
                }

                if self.watch_only_mode
                    && !self.watch_targets.is_empty()
                    && !self.watch_targets.iter().any(|d| domain_matches_url(d, &e.url))
                {
                    return false;
                }

                let type_ok = match self.req_type_filter {
                    ReqTypeFilter::All => true,
                    other => classify_req_type(e.resource_type.as_deref()) == other,
                };
                if !type_ok {
                    return false;
                }

                if q.is_empty() {
                    return true;
                }
                e.url.to_lowercase().contains(&q)
                    || e.extension_name
                        .as_deref()
                        .is_some_and(|n| n.to_lowercase().contains(&q))
                    || e.extension_id
                        .as_deref()
                        .is_some_and(|id| id.to_lowercase().contains(&q))
                    || e.tab_url.as_deref().is_some_and(|u| u.to_lowercase().contains(&q))
                    || e.target_title.as_deref().is_some_and(|t| t.to_lowercase().contains(&q))
                    || e.initiator.as_deref().is_some_and(|i| i.to_lowercase().contains(&q))
                    || e.server_ip.as_deref().is_some_and(|ip| ip.to_lowercase().contains(&q))
                    || e.redirect_from
                        .as_deref()
                        .is_some_and(|r| r.to_lowercase().contains(&q))
                    || e.error_text.as_deref().is_some_and(|er| er.to_lowercase().contains(&q))
                    || e.method.to_lowercase().contains(&q)
            })
            .map(|(e, seq)| {
                let (ext_label, _) = format_event_owner_summary(e);
                let rtype_short = short_resource_type_label(e.resource_type.as_deref()).to_string();

                let is_watch_hit =
                    !self.watch_targets.is_empty() && self.watch_targets.iter().any(|d| domain_matches_url(d, &e.url));

                let (badge_kind, base_badge) = if e.error_text.is_some() {
                    (ReqBadgeKind::Error, "ERR")
                } else if e.level == AttributionLevel::Confirmed
                    || e.extension_id.is_some()
                    || e.extension_name.is_some()
                {
                    (ReqBadgeKind::Extension, lbl_badge_ext.as_str())
                } else if e.frame_id.is_some_and(|fid| fid > 0)
                    || e.resource_type
                        .as_deref()
                        .is_some_and(|rt| rt.eq_ignore_ascii_case("sub_frame"))
                {
                    (ReqBadgeKind::Subframe, lbl_badge_iframe.as_str())
                } else if e.redirect_from.is_some() {
                    (ReqBadgeKind::Redirect, lbl_badge_redir.as_str())
                } else if e.attribution_status == "browser-owned" {
                    (ReqBadgeKind::Browser, lbl_badge_browser.as_str())
                } else {
                    (ReqBadgeKind::Page, lbl_badge_page.as_str())
                };

                let status_text = if is_watch_hit && !self.watch_only_mode {
                    format!("{} · {}", lbl_badge_watch, base_badge)
                } else {
                    base_badge.to_string()
                };

                let has_error = e.error_text.is_some() || e.status_code.is_some_and(|c| c >= 400);
                let result_text = if let Some(ref err) = e.error_text {
                    err.strip_prefix("net::").unwrap_or(err).to_string()
                } else {
                    match (e.status_code, e.server_ip.as_deref()) {
                        (Some(code), Some(ip)) if !ip.is_empty() => format!("{} · {}", code, ip),
                        (Some(code), _) => code.to_string(),
                        (None, Some(ip)) if !ip.is_empty() => ip.to_string(),
                        _ => "-".to_string(),
                    }
                };

                // 悬停详情：汇总标签页 URL、Frame、Initiator、重定向来源、服务端 IP、资源类型
                let mut tip_parts: Vec<String> = Vec::new();
                if let Some(ref tu) = e.tab_url {
                    if let Some(tid) = e.tab_id.filter(|&id| id >= 0) {
                        tip_parts.push(format!("Tab #{}: {}", tid, tu));
                    } else {
                        tip_parts.push(format!("Tab: {}", tu));
                    }
                }
                if let Some(fid) = e.frame_id.filter(|&id| id > 0) {
                    if let Some(ref du) = e.document_url {
                        tip_parts.push(format!("iframe #{}: {}", fid, du));
                    } else {
                        tip_parts.push(format!("iframe #{}", fid));
                    }
                }
                if let Some(ref init) = e.initiator {
                    tip_parts.push(format!("Initiator: {}", init));
                }
                if let Some(ref redir) = e.redirect_from {
                    tip_parts.push(format!("Redirect from: {}", redir));
                }
                if let Some(code) = e.status_code {
                    tip_parts.push(format!("HTTP: {}", code));
                }
                if let Some(ref err) = e.error_text {
                    tip_parts.push(format!("Error: {}", err));
                }
                if let Some(ref ip) = e.server_ip {
                    tip_parts.push(format!("Server IP: {}", ip));
                }
                if let Some(ref rt) = e.resource_type {
                    tip_parts.push(format!("Type: {}", rt));
                }
                if let Some(ref stack) = e.call_stack {
                    tip_parts.push(format!("Stack/Note: {}", stack));
                }

                let copy_source = e
                    .tab_url
                    .as_ref()
                    .filter(|s| !s.is_empty())
                    .cloned()
                    .or_else(|| e.document_url.as_ref().filter(|s| !s.is_empty()).cloned())
                    .or_else(|| e.initiator.as_ref().filter(|s| !s.is_empty()).cloned());

                ExtEventRow {
                    seq,
                    d_time: theme::fmt_time_millis(e.timestamp as i64),
                    method: e.method.clone(),
                    rtype_short,
                    result_text,
                    has_error,
                    is_watch_hit,
                    badge_kind,
                    level: e.level,
                    status_text,
                    ext_label,
                    url: e.url.clone(),
                    initiator: tip_parts.join("\n"),
                    copy_source,
                }
            })
            .collect();

        if let Some((col, asc)) = self.ext_events_shell.sort {
            rows.sort_by(|a, b| {
                let ord = match col {
                    "time" => a.d_time.cmp(&b.d_time),
                    "method" => a.method.cmp(&b.method),
                    "rtype" => a.rtype_short.cmp(&b.rtype_short),
                    "result" => a.result_text.cmp(&b.result_text),
                    "status" => a.status_text.cmp(&b.status_text),
                    "ext" => a.ext_label.to_lowercase().cmp(&b.ext_label.to_lowercase()),
                    "url" => a.url.to_lowercase().cmp(&b.url.to_lowercase()),
                    _ => std::cmp::Ordering::Equal,
                };
                if asc {
                    ord
                } else {
                    ord.reverse()
                }
            });
        }

        self.ext_event_rows = rows;
        self.ext_events_dirty = false;
    }

    fn rebuild_live_conn_rows(&mut self) {
        let q = self.conn_search.trim().to_lowercase();
        let lbl_doh = t!("browser-forensics.live.conn-doh").to_string();
        let lbl_unmatched = t!("browser-forensics.live.conn-unmatched").to_string();
        let ext_online = self.ext_conn_status.connected || matches!(self.cdp_state, CdpUiState::Running { .. });

        let mut rows: Vec<LiveConnRow> = self
            .browser_conns
            .iter()
            .filter(|c| {
                if !self.conn_include_history {
                    if !c.is_current {
                        return false;
                    }
                    if c.proto == Proto::Tcp
                        && !matches!(
                            c.state,
                            ConnState::Established | ConnState::SynSent | ConnState::SynRcvd | ConnState::CloseWait
                        )
                    {
                        return false;
                    }
                }
                if !self.conn_all_browsers {
                    let matches_sel = c.process_name.as_deref().and_then(browser_kind_from_process_name)
                        == Some(self.selected_browser);
                    if !matches_sel {
                        return false;
                    }
                }
                true
            })
            .filter_map(|c| {
                let pname = c.process_name.as_deref().unwrap_or("browser.exe");
                let d_proc = format!("{} · {}", pname, c.pid);
                let d_proto = match (c.proto, c.remote.port) {
                    (Proto::Udp, 443) => "UDP (QUIC)".to_string(),
                    (Proto::Udp, _) => "UDP".to_string(),
                    (Proto::Tcp, _) => "TCP".to_string(),
                };
                let remote_ip = c.remote.addr.trim_matches(['[', ']']).to_string();
                let d_remote = format!("{}:{}", c.remote.addr, c.remote.port);
                let d_state = if !c.is_current {
                    "HISTORY".to_string()
                } else if c.proto == Proto::Udp {
                    "ACTIVE".to_string()
                } else {
                    conn_state_str(c.state).to_string()
                };

                let corr = self.ip_correlations.get(&remote_ip);
                let doh_provider = known_doh_provider(&remote_ip, c.remote.port);

                let d_domain = if let Some(dom) = corr.and_then(|x| x.domain.as_ref()) {
                    if corr.is_some_and(|x| !x.domain_source.is_empty() && x.domain_source != "HTTP") {
                        format!("{} ({})", dom, corr.map(|x| x.domain_source).unwrap_or(""))
                    } else {
                        dom.clone()
                    }
                } else if let Some(prov) = doh_provider {
                    format!("DoH · {}", prov)
                } else {
                    "-".to_string()
                };

                let is_loopback = remote_ip == "127.0.0.1" || remote_ip == "::1";
                let (owner_kind, d_owner) = if doh_provider.is_some() && matches!(c.remote.port, 443 | 853) {
                    (ConnOwnerKind::DohTunnel, lbl_doh.clone())
                } else if let Some(owner) = corr.and_then(|x| x.latest_owner.as_ref()) {
                    let kind = if corr.is_some_and(|x| x.is_extension) {
                        ConnOwnerKind::Extension
                    } else {
                        ConnOwnerKind::TabOrPage
                    };
                    (kind, owner.clone())
                } else if ext_online && !is_loopback && c.is_current && matches!(c.remote.port, 80 | 443 | 8080 | 8443)
                {
                    (ConnOwnerKind::Unmatched, lbl_unmatched.clone())
                } else {
                    (ConnOwnerKind::None, "-".to_string())
                };

                if !q.is_empty() {
                    let blob_hit = d_proc.to_lowercase().contains(&q)
                        || d_remote.to_lowercase().contains(&q)
                        || d_domain.to_lowercase().contains(&q)
                        || d_owner.to_lowercase().contains(&q)
                        || d_proto.to_lowercase().contains(&q);
                    if !blob_hit {
                        return None;
                    }
                }

                let mut tip = format!("Local: {}:{}\nRemote: {}", c.local.addr, c.local.port, d_remote);
                if let Some(ref cmd) = c.process_cmdline {
                    if !cmd.is_empty() {
                        tip.push_str("\nCmd: ");
                        tip.push_str(cmd);
                    }
                }
                if let Some(cr) = corr {
                    for hit in cr.recent_hits.iter().take(4) {
                        tip.push_str(&format!("\n→ {} {}", hit.method, hit.url));
                    }
                }

                Some(LiveConnRow {
                    key: LiveConnKey::of(c),
                    d_proc,
                    d_proto,
                    d_remote,
                    remote_ip,
                    state: c.state,
                    is_current: c.is_current,
                    d_state,
                    d_domain,
                    owner_kind,
                    d_owner,
                    hover_tip: tip,
                })
            })
            .collect();

        if let Some((col, asc)) = self.live_conns_shell.sort {
            rows.sort_by(|a, b| {
                let ord = match col {
                    "proc" => a.d_proc.cmp(&b.d_proc),
                    "proto" => a.d_proto.cmp(&b.d_proto),
                    "remote" => a.d_remote.cmp(&b.d_remote),
                    "state" => a.d_state.cmp(&b.d_state),
                    "domain" => a.d_domain.to_lowercase().cmp(&b.d_domain.to_lowercase()),
                    "owner" => a.d_owner.to_lowercase().cmp(&b.d_owner.to_lowercase()),
                    _ => std::cmp::Ordering::Equal,
                };
                if asc {
                    ord
                } else {
                    ord.reverse()
                }
            });
        } else {
            // 默认排序：已关联扩展 > 未关联活跃外连/DoH > 已关联标签页 > 其它
            rows.sort_by_key(|r| {
                let prio = match r.owner_kind {
                    ConnOwnerKind::Extension => 0u8,
                    ConnOwnerKind::TabOrPage => 1,
                    ConnOwnerKind::Unmatched => 2,
                    ConnOwnerKind::DohTunnel => 3,
                    ConnOwnerKind::None => 4,
                };
                (u8::from(!r.is_current), prio, r.d_remote.clone())
            });
        }

        self.live_conn_rows = rows;
        self.live_conns_dirty = false;
    }

    fn rebuild_ext_rows(&mut self) {
        let q = self.search.trim().to_lowercase();
        let mut rows: Vec<ExtRow> = self
            .extensions
            .iter()
            .filter(|e| match self.ext_status_filter {
                ExtStatusFilter::All => true,
                ExtStatusFilter::Enabled => e.enabled,
                ExtStatusFilter::Disabled => !e.enabled,
            })
            .filter(|e| {
                self.ext_risk_filter.is_empty() || e.risk_flags.iter().any(|f| self.ext_risk_filter.contains(f))
            })
            .filter(|e| {
                q.is_empty()
                    || e.name.to_lowercase().contains(&q)
                    || e.id.to_lowercase().contains(&q)
                    || e.description.as_deref().is_some_and(|d| d.to_lowercase().contains(&q))
            })
            .map(|e| {
                let d_risk = if e.risk_flags.is_empty() {
                    "-".to_string()
                } else {
                    e.risk_flags
                        .iter()
                        .map(|f| risk_flag_label(f))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let has_high_risk = e.risk_flags.iter().any(|f| {
                    matches!(
                        f.as_str(),
                        "high_privilege_combo" | "preferences_tampered" | "side_loaded"
                    )
                });
                let perm_count = e.permissions.len() + e.host_permissions.len();
                ExtRow {
                    id: e.id.clone(),
                    enabled: e.enabled,
                    name: e.name.clone(),
                    version: e.version.clone(),
                    risk_count: e.risk_flags.len(),
                    d_risk,
                    has_high_risk,
                    perm_count,
                    d_perms: perm_count.to_string(),
                    install_source: e.install_source.clone().unwrap_or_else(|| "-".to_string()),
                    install_time: e
                        .install_time
                        .as_deref()
                        .map(format_rfc3339)
                        .unwrap_or_else(|| "-".to_string()),
                }
            })
            .collect();

        if let Some((col, asc)) = self.ext_shell.sort {
            rows.sort_by(|a, b| {
                let ord = match col {
                    "status" => a.enabled.cmp(&b.enabled),
                    "name" => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                    "version" => a.version.cmp(&b.version),
                    "risk" => a.risk_count.cmp(&b.risk_count),
                    "perms" => a.perm_count.cmp(&b.perm_count),
                    "source" => a.install_source.cmp(&b.install_source),
                    "time" => a.install_time.cmp(&b.install_time),
                    _ => std::cmp::Ordering::Equal,
                };
                if asc {
                    ord
                } else {
                    ord.reverse()
                }
            });
        } else {
            // 默认风险高优先
            rows.sort_by(|a, b| {
                b.risk_count
                    .cmp(&a.risk_count)
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            });
        }

        self.ext_rows = rows;
        self.ext_dirty = false;
    }

    fn rebuild_history_rows(&mut self) {
        let q = self.search.trim().to_lowercase();
        let mut rows: Vec<HistoryRow> = self
            .history
            .iter()
            .filter(|h| q.is_empty() || h.url.to_lowercase().contains(&q) || h.title.to_lowercase().contains(&q))
            .map(|h| HistoryRow {
                raw_visit_time: h.visit_time.clone(),
                visit_time: format_rfc3339(&h.visit_time),
                url: h.url.clone(),
                title: h.title.clone(),
            })
            .collect();

        if let Some((col, asc)) = self.history_shell.sort {
            rows.sort_by(|a, b| {
                let ord = match col {
                    "time" => a.visit_time.cmp(&b.visit_time),
                    "title" => a.title.to_lowercase().cmp(&b.title.to_lowercase()),
                    "url" => a.url.to_lowercase().cmp(&b.url.to_lowercase()),
                    _ => std::cmp::Ordering::Equal,
                };
                if asc {
                    ord
                } else {
                    ord.reverse()
                }
            });
        }

        self.history_rows = rows;
        self.history_dirty = false;
    }

    fn rebuild_download_rows(&mut self) {
        let q = self.search.trim().to_lowercase();
        let mut rows: Vec<DownloadRow> = self
            .downloads
            .iter()
            .enumerate()
            .filter(|(_, d)| {
                q.is_empty()
                    || d.filename.to_lowercase().contains(&q)
                    || d.download_url.to_lowercase().contains(&q)
                    || d.local_path.to_lowercase().contains(&q)
            })
            .map(|(idx, d)| {
                let bytes = d.total_bytes.unwrap_or(0);
                DownloadRow {
                    source_idx: idx,
                    start_time: d
                        .start_time
                        .as_deref()
                        .map(format_rfc3339)
                        .unwrap_or_else(|| "-".to_string()),
                    filename: d.filename.clone(),
                    danger: d.danger_type,
                    d_danger: danger_label(&d.danger_type).to_string(),
                    total_bytes: bytes,
                    d_size: if bytes > 0 {
                        theme::fmt_bytes(bytes as u64)
                    } else {
                        "-".to_string()
                    },
                }
            })
            .collect();

        if let Some((col, asc)) = self.download_shell.sort {
            rows.sort_by(|a, b| {
                let ord = match col {
                    "time" => a.start_time.cmp(&b.start_time),
                    "filename" => a.filename.to_lowercase().cmp(&b.filename.to_lowercase()),
                    "danger" => a.d_danger.cmp(&b.d_danger),
                    "size" => a.total_bytes.cmp(&b.total_bytes),
                    _ => std::cmp::Ordering::Equal,
                };
                if asc {
                    ord
                } else {
                    ord.reverse()
                }
            });
        }

        self.download_rows = rows;
        self.download_dirty = false;
    }

    fn rebuild_tab_rows(&mut self) {
        let q = self.search.trim().to_lowercase();
        let mut rows: Vec<TabRow> = self
            .tabs
            .iter()
            .enumerate()
            .filter(|(_, tb)| {
                q.is_empty() || tb.url.to_lowercase().contains(&q) || tb.title.to_lowercase().contains(&q)
            })
            .map(|(i, tb)| {
                let idx_val = tb.tab_index.unwrap_or(i as u32);
                TabRow {
                    index_val: idx_val,
                    d_index: idx_val.to_string(),
                    active: tb.active,
                    title: tb.title.clone(),
                    url: tb.url.clone(),
                }
            })
            .collect();

        if let Some((col, asc)) = self.tab_shell.sort {
            rows.sort_by(|a, b| {
                let ord = match col {
                    "idx" => a.index_val.cmp(&b.index_val),
                    "active" => a.active.cmp(&b.active),
                    "title" => a.title.to_lowercase().cmp(&b.title.to_lowercase()),
                    "url" => a.url.to_lowercase().cmp(&b.url.to_lowercase()),
                    _ => std::cmp::Ordering::Equal,
                };
                if asc {
                    ord
                } else {
                    ord.reverse()
                }
            });
        }

        self.tab_rows = rows;
        self.tab_dirty = false;
    }

    // ── 主渲染入口 ──────────────────────────────────────────

    pub fn show(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();

        // 首次异步枚举浏览器 Profile
        if !self.profiles_requested {
            self.profiles_requested = true;
            let tx = self.msg_tx.clone();
            let ctx_c = ctx.clone();
            rt.spawn(async move {
                let svc = BrowserForensicsService { ctx: &ctx_c };
                if let Ok(profiles) = svc.list_profiles().await {
                    let _ = tx.send(BrowserForensicsMsg::Profiles(profiles));
                }
            });
        }

        // 实时无锁同步 Helper Extension 连接态（纳秒级 Atomic 读取，零延迟响应上下线）
        self.ext_conn_status = (BrowserForensicsService { ctx }).extension_status();

        // 每 5 秒刷新 CDP 端口探测（非忙态）
        let should_poll_infra = self.last_infra_poll.is_none_or(|t| t.elapsed().as_secs() >= 5);
        if should_poll_infra {
            self.last_infra_poll = Some(Instant::now());
            if !matches!(
                self.cdp_state,
                CdpUiState::Starting | CdpUiState::Stopping | CdpUiState::LaunchingBrowser
            ) {
                self.trigger_cdp_refresh(ctx, rt);
            }
        }

        self.poll_messages();

        // 消费详情面板发起的域名离线归因下钻请求
        if let Some(pivot_domain) = self.pending_pivot_query.take() {
            self.active_tab = SubTab::ContextAttribution;
            self.query_panel_open = true;
            self.ctx_domain_input = pivot_domain.clone();
            let proc_name = self.ctx_process_input.trim().to_string();
            let pid = self.ctx_pid_input.trim().parse::<u32>().unwrap_or(0);
            let browser = self.selected_browser;
            self.trigger_context_attribution(ctx, rt, pivot_domain, None, proc_name, pid, None, browser);
        }

        // 检查并自动过期提示横幅；若仍在展示期内则预约精确重绘保证鼠标静止时也能准时消失
        if let Some(rem) = self.expire_notices_at(Instant::now()) {
            ui.ctx().request_repaint_after(rem);
        }

        // 统一 TextEdit 边框令牌
        {
            let v = &mut ui.style_mut().visuals;
            v.extreme_bg_color = pal.bg_base;
            v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, pal.border);
            v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, pal.border_strong);
            v.widgets.active.bg_stroke = egui::Stroke::new(1.0, pal.accent);
        }

        ui.spacing_mut().item_spacing.y = 0.0;
        self.render_top_toolbar(ui, ctx, rt, &pal);

        // 主页面提示横幅（弹窗打开时提示直接就近呈现在弹窗内，不在遮罩底层重复闪现）
        if !self.install_dialog_open {
            if let Some(notice) = self.active_notice.clone() {
                if render_notice_bar(ui, &notice, &pal, false) {
                    self.dismiss_active_notice();
                }
            }
        }

        self.render_sub_tabs(ui, ctx, &pal);
        widgets::separator(ui, pal.border);

        match self.active_tab {
            SubTab::ContextAttribution => self.render_context_tab(ui, ctx, rt, &pal),
            SubTab::LiveConnections => self.render_live_connections_tab(ui, ctx, &pal),
            SubTab::Extensions => self.render_extensions_tab(ui, ctx, &pal),
            SubTab::History => self.render_history_tab(ui, ctx, rt, &pal),
            SubTab::Downloads => self.render_downloads_tab(ui, ctx, &pal),
            SubTab::Tabs => self.render_tabs_tab(ui, ctx, &pal),
        }

        if self.install_dialog_open {
            self.render_install_helper_dialog(ui, ctx, rt, &pal);
        }
    }

    // ── 顶部工具栏（浏览器/Profile/扫描 + CDP + 扩展状态与一键重连 + 安装向导） ──

    fn render_top_toolbar(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle, pal: &Palette) {
        let mut switch_browser: Option<BrowserKind> = None;
        let mut do_scan = false;
        let mut cdp_start = false;
        let mut cdp_stop = false;
        let mut cdp_launch = false;
        let mut do_reconnect_ext = false;
        let mut open_install = false;
        let mut import_netlog = false;

        widgets::toolbar_bar(ui, pal, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);

                // Chrome / Edge 分段切换控件（30px 单槽胶囊，取代两个散落按钮）
                let browsers = BrowserKind::all();
                let browser_labels: Vec<&str> = browsers.iter().map(|b| b.display_name()).collect();
                let active_b = browsers.iter().position(|b| *b == self.selected_browser).unwrap_or(0);
                if let Some(next_i) = widgets::segmented_control(ui, &browser_labels, active_b, pal) {
                    if let Some(&kind) = browsers.get(next_i) {
                        switch_browser = Some(kind);
                    }
                }

                // Profile 下拉
                let browser_profiles: Vec<String> = self
                    .profiles
                    .iter()
                    .filter(|p| p.browser == self.selected_browser)
                    .map(|p| p.name.clone())
                    .collect();
                let dd_opts = if browser_profiles.is_empty() {
                    vec![t!("browser-forensics.select-profile").to_string()]
                } else {
                    browser_profiles.clone()
                };
                let cur_idx = self
                    .selected_profile
                    .as_deref()
                    .and_then(|sel| browser_profiles.iter().position(|n| n == sel))
                    .unwrap_or(0);
                if let Some(next_i) = widgets::dropdown(
                    ui,
                    "bf_profile_dd",
                    1,
                    &mut self.open_menu,
                    &dd_opts,
                    cur_idx,
                    126.0,
                    pal,
                ) {
                    if let Some(name) = browser_profiles.get(next_i) {
                        self.selected_profile = Some(name.clone());
                    }
                }

                // 扫描主按钮
                let can_scan = !self.loading && self.selected_profile.is_some();
                let scan_lbl = if self.loading {
                    t!("browser-forensics.scanning")
                } else {
                    t!("browser-forensics.scan")
                };
                if widgets::flat_button(
                    ui,
                    Some(Icon::Search),
                    scan_lbl.as_ref(),
                    pal.accent,
                    pal.accent_hover(),
                    pal.on_accent,
                    None,
                    can_scan,
                )
                .clicked()
                    && can_scan
                {
                    do_scan = true;
                }

                widgets::vsep(ui, pal);

                // ── CDP 动作钮（被动状态徽章收拢至底栏右侧，保持顶栏克制）──
                match &self.cdp_state {
                    CdpUiState::NoPort | CdpUiState::Error(_) => {
                        if widgets::flat_button(
                            ui,
                            Some(Icon::Play),
                            t!("browser-forensics.cdp.launch-browser").as_ref(),
                            pal.bg_elev1,
                            pal.hover,
                            pal.fg_primary,
                            Some(pal.border_ctrl),
                            true,
                        )
                        .clicked()
                        {
                            cdp_launch = true;
                        }
                    }
                    CdpUiState::Ready { .. } => {
                        if widgets::flat_button(
                            ui,
                            Some(Icon::Activity),
                            t!("browser-forensics.cdp.start").as_ref(),
                            pal.accent,
                            pal.accent_hover(),
                            pal.on_accent,
                            None,
                            true,
                        )
                        .clicked()
                        {
                            cdp_start = true;
                        }
                    }
                    CdpUiState::Running { .. }
                        if widgets::flat_button(
                            ui,
                            Some(Icon::Square),
                            t!("browser-forensics.cdp.stop").as_ref(),
                            pal.danger.fg,
                            pal.danger_hover(),
                            pal.on_accent,
                            None,
                            true,
                        )
                        .clicked() =>
                    {
                        cdp_stop = true;
                    }
                    _ => {}
                }

                // ── 导入 NetLog（edge://net-export 离线 JSON，补齐 DoH/Prefetch/扩展 SW）──
                if widgets::flat_button(
                    ui,
                    Some(Icon::FileText),
                    t!("browser-forensics.netlog.import").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border_ctrl),
                    true,
                )
                .clicked()
                {
                    import_netlog = true;
                }

                widgets::vsep(ui, pal);

                // ── 主界面直达连接/重连扩展按钮（无需打开引导弹窗即可随时探测与恢复连接）──
                let (conn_lbl, conn_rest, conn_fg, conn_outline, conn_tip) = if self.ext_reconnecting {
                    (
                        t!("browser-forensics.connection.reconnecting"),
                        pal.bg_subtle,
                        pal.fg_tertiary,
                        Some(pal.border),
                        t!("browser-forensics.connection.probing-msg"),
                    )
                } else if self.ext_conn_status.connected {
                    (
                        t!("browser-forensics.connection.reconnect-online"),
                        pal.success.bg,
                        pal.success.fg,
                        Some(pal.success.border),
                        t!("browser-forensics.connection.btn-tip-online"),
                    )
                } else {
                    (
                        t!("browser-forensics.connection.connect-btn"),
                        pal.bg_elev1,
                        pal.accent,
                        Some(pal.border_ctrl),
                        t!("browser-forensics.connection.btn-tip-offline"),
                    )
                };
                if widgets::flat_button(
                    ui,
                    Some(Icon::Refresh),
                    conn_lbl.as_ref(),
                    conn_rest,
                    pal.hover,
                    conn_fg,
                    conn_outline,
                    !self.ext_reconnecting,
                )
                .on_hover_text(conn_tip.as_ref())
                .clicked()
                    && !self.ext_reconnecting
                {
                    do_reconnect_ext = true;
                }

                // ── 安装 Helper Extension 引导按钮 ──
                if widgets::flat_button(
                    ui,
                    Some(Icon::Settings),
                    t!("browser-forensics.install-helper.button").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border_ctrl),
                    true,
                )
                .clicked()
                {
                    open_install = true;
                }
            });
        });

        if let Some(kind) = switch_browser {
            self.selected_browser = kind;
            if self.ctx_process_input.eq_ignore_ascii_case("chrome.exe")
                || self.ctx_process_input.eq_ignore_ascii_case("msedge.exe")
                || self.ctx_process_input.trim().is_empty()
            {
                self.ctx_process_input = kind.process_name().to_string();
            }
            self.selected_profile = self.profiles.iter().find(|p| p.browser == kind).map(|p| p.name.clone());
            self.extensions.clear();
            self.history.clear();
            self.downloads.clear();
            self.tabs.clear();
            self.ext_dirty = true;
            self.live_conns_dirty = true;
            self.history_dirty = true;
            self.download_dirty = true;
            self.tab_dirty = true;
            if !matches!(self.active_tab, SubTab::ContextAttribution | SubTab::LiveConnections) {
                self.detail_visible = false;
            }
            self.selected_ext_id = None;
            self.selected_download_idx = None;
        }
        if do_scan {
            self.trigger_scan_all(ctx, rt);
        }
        if cdp_start {
            self.trigger_cdp_start(ctx, rt);
        }
        if cdp_stop {
            self.trigger_cdp_stop(ctx, rt);
        }
        if cdp_launch {
            self.trigger_launch_debug_browser(rt);
        }
        if do_reconnect_ext {
            let browser = self.selected_browser;
            self.trigger_reconnect_extension(ctx, rt, browser);
        }
        if open_install {
            self.install_browser = self.selected_browser;
            self.install_dialog_open = true;
            self.modal_notice = None;
            self.trigger_check_nmh(rt, self.install_browser);
        }
        if import_netlog {
            self.trigger_import_netlog(ctx, rt);
        }
    }

    // ── 5 子页签栏（Fluent 下划线轻页签 + 右侧密度/停靠图标钮）──

    fn render_sub_tabs(&mut self, ui: &mut egui::Ui, ctx: &AppContext, pal: &Palette) {
        let mut next_tab = self.active_tab;
        let mut toggle_density = false;
        let mut toggle_dock = false;

        let resp = egui::Frame::new()
            .fill(pal.bg_elev1)
            .inner_margin(egui::Margin::symmetric(12, 0))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    for &tab in SubTab::all() {
                        let (ic, base_lbl, count) = match tab {
                            SubTab::ContextAttribution => (
                                Icon::Shield,
                                t!("browser-forensics.context-attribution").to_string(),
                                self.extension_events.len(),
                            ),
                            SubTab::LiveConnections => (
                                Icon::Activity,
                                t!("browser-forensics.live-connections").to_string(),
                                self.active_browser_conn_count,
                            ),
                            SubTab::Extensions => (
                                Icon::Cpu,
                                t!("browser-forensics.extensions").to_string(),
                                self.extensions.len(),
                            ),
                            SubTab::History => (
                                Icon::FileText,
                                t!("browser-forensics.history").to_string(),
                                self.history.len(),
                            ),
                            SubTab::Downloads => (
                                Icon::Download,
                                t!("browser-forensics.downloads").to_string(),
                                self.downloads.len(),
                            ),
                            SubTab::Tabs => (Icon::Monitor, t!("browser-forensics.tabs").to_string(), self.tabs.len()),
                        };
                        let label = if count > 0 {
                            format!("{} ({})", base_lbl, count)
                        } else {
                            base_lbl
                        };
                        let active = self.active_tab == tab;
                        if widgets::tab_strip_item(ui, Some(ic), &label, active, pal).clicked() {
                            next_tab = tab;
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        let dock_tip = match self.detail_dock {
                            DetailDock::Right => t!("workspace.toolbar.detail-bottom"),
                            DetailDock::Bottom => t!("workspace.toolbar.detail-right"),
                        };
                        let dock_ic = match self.detail_dock {
                            DetailDock::Right => Icon::PanelLeft,
                            DetailDock::Bottom => Icon::PanelLeftOpen,
                        };
                        if widgets::detail_header_icon_btn(ui, dock_ic, dock_tip.as_ref(), pal).clicked() {
                            toggle_dock = true;
                        }
                        if widgets::detail_header_icon_btn(ui, Icon::Sliders, t!("design.table.density").as_ref(), pal)
                            .clicked()
                        {
                            toggle_density = true;
                        }
                    });
                });
            })
            .response;
        let ppp = ui.ctx().pixels_per_point();
        let y = (resp.rect.bottom() * ppp).round() / ppp;
        ui.painter()
            .hline(resp.rect.x_range(), y, egui::Stroke::new(1.0, pal.border));

        if self.active_tab != next_tab {
            self.active_tab = next_tab;
            // 切换子页签时同步详情面板可见性：仅当目标页签已有选中项时保留详情
            self.detail_visible = match next_tab {
                SubTab::ContextAttribution => self.selected_event_seq.is_some(),
                SubTab::LiveConnections => self.selected_conn_key.is_some(),
                SubTab::Extensions => self.selected_ext_id.is_some(),
                SubTab::Downloads => self.selected_download_idx.is_some(),
                SubTab::History | SubTab::Tabs => false,
            };
        }
        if toggle_density {
            let next = match self.ext_shell.density {
                TableDensity::Compact => TableDensity::Standard,
                TableDensity::Standard => TableDensity::Compact,
            };
            self.ext_events_shell.density = next;
            self.live_conns_shell.density = next;
            self.ext_shell.density = next;
            self.history_shell.density = next;
            self.download_shell.density = next;
            self.tab_shell.density = next;
            self.save_table_state(&ctx.app_dirs.config_dir());
        }
        if toggle_dock {
            self.detail_dock = match self.detail_dock {
                DetailDock::Right => DetailDock::Bottom,
                DetailDock::Bottom => DetailDock::Right,
            };
        }
    }

    // ── Tab 1: 实时请求流（全量/关注切换 + 暂停 + 来源/类型筛选 + 可折叠离线归因查询）───────

    fn render_context_tab(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle, pal: &Palette) {
        let mut toggle_watch_mode: Option<bool> = None;
        let mut toggle_pause = false;
        let mut toggle_query_panel = false;
        let mut send_watch = false;
        let mut clear_watch = false;
        let mut remove_watch_idx: Option<usize> = None;
        let mut run_query = false;
        let mut clear_query = false;
        let mut clear_events = false;

        let filter_resp = egui::Frame::new()
            .fill(pal.bg_subtle)
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());

                // 主实时流控条：捕获范围（全量 vs 关注）+ 暂停/继续 + 来源/类型下拉 + 搜索 + 清空 + 离线归因展开钮
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);

                    let mode_all_lbl = t!("browser-forensics.live.mode-all").to_string();
                    let mode_watch_lbl = if self.watch_targets.is_empty() {
                        t!("browser-forensics.live.mode-watch").to_string()
                    } else {
                        format!(
                            "{} ({})",
                            t!("browser-forensics.live.mode-watch"),
                            self.watch_targets.len()
                        )
                    };
                    let mode_items = [mode_all_lbl.as_str(), mode_watch_lbl.as_str()];
                    if let Some(next_mode) =
                        widgets::segmented_control(ui, &mode_items, usize::from(self.watch_only_mode), pal)
                    {
                        toggle_watch_mode = Some(next_mode == 1);
                    }

                    let (pause_ic, pause_lbl, pause_rest, pause_fg, pause_outline) = if self.stream_paused {
                        let lbl = if self.paused_events.is_empty() {
                            t!("browser-forensics.live.resume").to_string()
                        } else {
                            t!(
                                "browser-forensics.live.resume-buffered",
                                count = self.paused_events.len()
                            )
                            .to_string()
                        };
                        (
                            Icon::Play,
                            lbl,
                            pal.warning.bg,
                            pal.warning.fg,
                            Some(pal.warning.border),
                        )
                    } else {
                        (
                            Icon::Pause,
                            t!("browser-forensics.live.pause").to_string(),
                            pal.bg_elev1,
                            pal.fg_primary,
                            Some(pal.border_ctrl),
                        )
                    };
                    if widgets::flat_button(
                        ui,
                        Some(pause_ic),
                        &pause_lbl,
                        pause_rest,
                        pal.hover,
                        pause_fg,
                        pause_outline,
                        true,
                    )
                    .clicked()
                    {
                        toggle_pause = true;
                    }

                    let src_opts = [
                        t!("browser-forensics.live.src-all").to_string(),
                        t!("browser-forensics.live.src-ext").to_string(),
                        t!("browser-forensics.live.src-iframe").to_string(),
                        t!("browser-forensics.live.src-redirect").to_string(),
                        t!("browser-forensics.live.src-page").to_string(),
                        t!("browser-forensics.live.src-error").to_string(),
                    ];
                    let cur_src = match self.req_source_filter {
                        ReqSourceFilter::All => 0,
                        ReqSourceFilter::Extension => 1,
                        ReqSourceFilter::Subframe => 2,
                        ReqSourceFilter::Redirect => 3,
                        ReqSourceFilter::Page => 4,
                        ReqSourceFilter::Error => 5,
                    };
                    if let Some(next_i) = widgets::dropdown(
                        ui,
                        "bf_req_src_dd",
                        10,
                        &mut self.open_menu,
                        &src_opts,
                        cur_src,
                        104.0,
                        pal,
                    ) {
                        self.req_source_filter = match next_i {
                            1 => ReqSourceFilter::Extension,
                            2 => ReqSourceFilter::Subframe,
                            3 => ReqSourceFilter::Redirect,
                            4 => ReqSourceFilter::Page,
                            5 => ReqSourceFilter::Error,
                            _ => ReqSourceFilter::All,
                        };
                        self.ext_events_dirty = true;
                    }

                    let type_opts = [
                        t!("browser-forensics.live.type-all").to_string(),
                        t!("browser-forensics.live.type-doc").to_string(),
                        t!("browser-forensics.live.type-xhr").to_string(),
                        t!("browser-forensics.live.type-script").to_string(),
                        t!("browser-forensics.live.type-media").to_string(),
                        t!("browser-forensics.live.type-other").to_string(),
                    ];
                    let cur_type = match self.req_type_filter {
                        ReqTypeFilter::All => 0,
                        ReqTypeFilter::DocFrame => 1,
                        ReqTypeFilter::XhrFetch => 2,
                        ReqTypeFilter::Script => 3,
                        ReqTypeFilter::Media => 4,
                        ReqTypeFilter::Other => 5,
                    };
                    if let Some(next_i) = widgets::dropdown(
                        ui,
                        "bf_req_type_dd",
                        11,
                        &mut self.open_menu,
                        &type_opts,
                        cur_type,
                        104.0,
                        pal,
                    ) {
                        self.req_type_filter = match next_i {
                            1 => ReqTypeFilter::DocFrame,
                            2 => ReqTypeFilter::XhrFetch,
                            3 => ReqTypeFilter::Script,
                            4 => ReqTypeFilter::Media,
                            5 => ReqTypeFilter::Other,
                            _ => ReqTypeFilter::All,
                        };
                        self.ext_events_dirty = true;
                    }

                    let resp = widgets::search_input(
                        ui,
                        &mut self.ext_events_search,
                        210.0,
                        t!("browser-forensics.events.search").as_ref(),
                        pal,
                    );
                    if resp.changed() {
                        self.ext_events_dirty = true;
                    }

                    if !self.extension_events.is_empty()
                        && widgets::flat_button(
                            ui,
                            Some(Icon::Trash),
                            t!("browser-forensics.events.clear-btn").as_ref(),
                            pal.bg_elev1,
                            pal.hover,
                            pal.fg_secondary,
                            Some(pal.border_ctrl),
                            true,
                        )
                        .clicked()
                    {
                        clear_events = true;
                    }

                    widgets::vsep(ui, pal);

                    let q_open = self.query_panel_open || self.context_evidence.is_some();
                    let (q_rest, q_fg, q_outline) = if q_open {
                        (pal.selected.bg, pal.accent, Some(pal.selected.border))
                    } else {
                        (pal.bg_elev1, pal.fg_secondary, Some(pal.border_ctrl))
                    };
                    if widgets::flat_button(
                        ui,
                        Some(Icon::Shield),
                        t!("browser-forensics.live.query-toggle").as_ref(),
                        q_rest,
                        pal.hover,
                        q_fg,
                        q_outline,
                        true,
                    )
                    .clicked()
                    {
                        toggle_query_panel = true;
                    }
                });

                // 可折叠次级抽屉：离线域名综合归因查询 + 关注目标编辑
                if self.query_panel_open || self.context_evidence.is_some() {
                    ui.add_space(6.0);
                    widgets::separator(ui, pal.border);
                    ui.add_space(6.0);

                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
                        let dom_resp = widgets::text_input(
                            ui,
                            &mut self.ctx_domain_input,
                            196.0,
                            t!("browser-forensics.context.domain-placeholder").as_ref(),
                            true,
                            pal,
                        );
                        let proc_resp = widgets::text_input(
                            ui,
                            &mut self.ctx_process_input,
                            116.0,
                            t!("browser-forensics.context.process-name").as_ref(),
                            true,
                            pal,
                        );
                        let pid_resp = widgets::text_input(
                            ui,
                            &mut self.ctx_pid_input,
                            78.0,
                            t!("browser-forensics.context.pid").as_ref(),
                            true,
                            pal,
                        );
                        let can_q = !self.ctx_domain_input.trim().is_empty() && !self.loading;
                        let enter_pressed = ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if (dom_resp.lost_focus() || proc_resp.lost_focus() || pid_resp.lost_focus())
                            && enter_pressed
                            && can_q
                        {
                            run_query = true;
                        }
                        if widgets::flat_button(
                            ui,
                            Some(Icon::Search),
                            t!("browser-forensics.context.query").as_ref(),
                            pal.accent,
                            pal.accent_hover(),
                            pal.on_accent,
                            None,
                            can_q,
                        )
                        .clicked()
                            && can_q
                        {
                            run_query = true;
                        }
                        if self.context_evidence.is_some()
                            && widgets::flat_button(
                                ui,
                                None,
                                t!("browser-forensics.context.clear").as_ref(),
                                pal.bg_elev1,
                                pal.hover,
                                pal.fg_secondary,
                                Some(pal.border_ctrl),
                                true,
                            )
                            .clicked()
                        {
                            clear_query = true;
                        }
                    });

                    ui.add_space(6.0);

                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
                        ui.label(
                            egui::RichText::new(t!("browser-forensics.watch.label").as_ref())
                                .font(fonts::caption())
                                .color(pal.fg_secondary),
                        );
                        let watch_resp = widgets::text_input(
                            ui,
                            &mut self.watch_input,
                            220.0,
                            t!("browser-forensics.watch.placeholder").as_ref(),
                            true,
                            pal,
                        );
                        let can_send_watch = !self.watch_input.trim().is_empty();
                        if watch_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && can_send_watch {
                            send_watch = true;
                        }
                        if widgets::flat_button(
                            ui,
                            Some(Icon::Check),
                            t!("browser-forensics.watch.send").as_ref(),
                            pal.bg_elev1,
                            pal.hover,
                            pal.accent,
                            Some(pal.border_ctrl),
                            can_send_watch,
                        )
                        .clicked()
                            && can_send_watch
                        {
                            send_watch = true;
                        }
                        if !self.watch_targets.is_empty()
                            && widgets::flat_button(
                                ui,
                                Some(Icon::X),
                                t!("browser-forensics.watch.clear").as_ref(),
                                pal.bg_elev1,
                                pal.hover,
                                pal.fg_secondary,
                                Some(pal.border_ctrl),
                                true,
                            )
                            .clicked()
                        {
                            clear_watch = true;
                        }
                        let rm_tip = t!("browser-forensics.watch.remove-tip");
                        for (idx, dom) in self.watch_targets.iter().enumerate() {
                            let b_resp = widgets::badge(ui, dom, pal.info.fg, pal.info.bg, pal.info.border);
                            let click_resp = ui
                                .interact(b_resp.rect, ui.id().with(("bf_watch_rm", idx)), egui::Sense::click())
                                .on_hover_text(rm_tip.as_ref())
                                .on_hover_cursor(egui::CursorIcon::PointingHand);
                            if click_resp.clicked() {
                                remove_watch_idx = Some(idx);
                            }
                        }
                    });
                }
            })
            .response;
        let ppp = ui.ctx().pixels_per_point();
        let fy = (filter_resp.rect.bottom() * ppp).round() / ppp;
        ui.painter()
            .hline(filter_resp.rect.x_range(), fy, egui::Stroke::new(1.0, pal.border));

        if let Some(watch_only) = toggle_watch_mode {
            self.watch_only_mode = watch_only;
            if watch_only && self.watch_targets.is_empty() {
                self.query_panel_open = true;
            }
            if let Err(e) = send_watch_config(&self.watch_targets, self.watch_only_mode) {
                self.push_notice(NoticeKind::Error, e);
            }
            self.ext_events_dirty = true;
        }
        if toggle_pause {
            let next_paused = !self.stream_paused;
            self.set_stream_paused(next_paused);
        }
        if toggle_query_panel {
            self.query_panel_open = !self.query_panel_open;
        }
        if send_watch {
            let input = std::mem::take(&mut self.watch_input);
            self.add_watch_target(&input);
        }
        if let Some(rm_idx) = remove_watch_idx {
            if rm_idx < self.watch_targets.len() {
                let mut next = self.watch_targets.clone();
                let removed = next.remove(rm_idx);
                match send_watch_config(&next, self.watch_only_mode) {
                    Ok(()) => {
                        self.watch_targets = next;
                        self.ext_events_dirty = true;
                        self.push_notice(
                            NoticeKind::Success,
                            t!("browser-forensics.watch.removed-one", domain = removed).to_string(),
                        );
                    }
                    Err(e) => self.push_notice(NoticeKind::Error, e),
                }
            }
        }
        if clear_watch {
            match send_watch_config(&[], false) {
                Ok(()) => {
                    self.watch_targets.clear();
                    self.watch_only_mode = false;
                    self.ext_events_dirty = true;
                    self.push_notice(
                        NoticeKind::Success,
                        t!("browser-forensics.watch.clear-success").to_string(),
                    );
                }
                Err(e) => self.push_notice(NoticeKind::Error, e),
            }
        }
        if clear_events {
            self.clear_extension_events();
            self.push_notice(NoticeKind::Info, t!("browser-forensics.events.cleared-msg").to_string());
        }
        if run_query {
            let domain = self.ctx_domain_input.trim().to_string();
            let proc_name = self.ctx_process_input.trim().to_string();
            let pid = self.ctx_pid_input.trim().parse::<u32>().unwrap_or(0);
            let browser = self.selected_browser;
            self.show_disabled_matched_exts = false;
            self.show_broad_matched_exts = false;
            self.trigger_context_attribution(ctx, rt, domain, None, proc_name, pid, None, browser);
        }
        if clear_query {
            self.context_evidence = None;
            self.domain_attributions.clear();
            self.show_disabled_matched_exts = false;
            self.show_broad_matched_exts = false;
        }

        // 上下文归因证据摘要卡片（展示标签页、分层匹配扩展、导航跳转链、历史与下载命中明细）
        let mut jump_to_ext: Option<(String, String)> = None;
        let mut watch_evidence_domain: Option<String> = None;
        let mut toggle_disabled_exts = false;
        let mut toggle_broad_exts = false;
        if let Some(ref ev) = self.context_evidence {
            // 预聚合各离线证据维度（跨 Profile 合并去重，避免顶部置信度/评分与下方明细割裂）
            let mut matched_tabs: Vec<(&str, &str, &str)> = Vec::new();
            for da in &self.domain_attributions {
                for tb in &da.related_tabs {
                    matched_tabs.push((&da.profile, &tb.title, &tb.url));
                }
            }

            let mut matched_hist: Vec<(&str, &str, &str)> = Vec::new();
            for da in &self.domain_attributions {
                for h in &da.related_history {
                    matched_hist.push((&da.profile, &h.visit_time, &h.url));
                }
            }

            let mut seen_dl = HashSet::new();
            let mut matched_dls: Vec<(&str, &str, &str)> = Vec::new();
            for d in &ev.downloads {
                if seen_dl.insert(d.download_url.clone()) {
                    matched_dls.push(("", &d.filename, &d.download_url));
                }
            }
            for da in &self.domain_attributions {
                for d in &da.related_downloads {
                    if seen_dl.insert(d.download_url.clone()) {
                        matched_dls.push((&da.profile, &d.filename, &d.download_url));
                    }
                }
            }

            struct MergedMatchedExt {
                id: String,
                name: String,
                version: String,
                enabled: bool,
                profiles: Vec<String>,
                disable_reasons: Vec<String>,
                match_kind: ExtensionMatchKind,
                risk_flags: Vec<String>,
                matched_patterns: Vec<String>,
            }

            let mut ext_order: Vec<String> = Vec::new();
            let mut ext_map: HashMap<String, MergedMatchedExt> = HashMap::new();
            for da in &self.domain_attributions {
                for m in &da.matching_extensions {
                    let prof = if m.profile.is_empty() {
                        da.profile.as_str()
                    } else {
                        m.profile.as_str()
                    };
                    if let Some(existing) = ext_map.get_mut(&m.id) {
                        // 跨 Profile 合并：任一 Profile 启用即视作活跃；保留最强匹配层级与所有 Profile 线索
                        existing.enabled = existing.enabled || m.enabled;
                        if m.match_kind < existing.match_kind {
                            existing.match_kind = m.match_kind;
                        }
                        if !prof.is_empty() && !existing.profiles.iter().any(|p| p == prof) {
                            existing.profiles.push(prof.to_string());
                        }
                        for r in &m.disable_reasons {
                            if !existing.disable_reasons.contains(r) {
                                existing.disable_reasons.push(r.clone());
                            }
                        }
                        for f in &m.risk_flags {
                            if !existing.risk_flags.contains(f) {
                                existing.risk_flags.push(f.clone());
                            }
                        }
                        for p in &m.matched_patterns {
                            if !existing.matched_patterns.contains(p) {
                                existing.matched_patterns.push(p.clone());
                            }
                        }
                    } else {
                        ext_order.push(m.id.clone());
                        ext_map.insert(
                            m.id.clone(),
                            MergedMatchedExt {
                                id: m.id.clone(),
                                name: m.name.clone(),
                                version: m.version.clone(),
                                enabled: m.enabled,
                                profiles: if prof.is_empty() {
                                    vec![]
                                } else {
                                    vec![prof.to_string()]
                                },
                                disable_reasons: m.disable_reasons.clone(),
                                match_kind: m.match_kind,
                                risk_flags: m.risk_flags.clone(),
                                matched_patterns: m.matched_patterns.clone(),
                            },
                        );
                    }
                }
            }

            let is_suspicious = |e: &MergedMatchedExt| -> bool {
                e.risk_flags.iter().any(|f| {
                    matches!(
                        f.as_str(),
                        "update_url_domain_match"
                            | "side_loaded"
                            | "preferences_tampered"
                            | "unknown_update_url"
                            | "high_privilege_combo"
                    )
                })
            };

            let mut merged_exts: Vec<MergedMatchedExt> =
                ext_order.into_iter().filter_map(|id| ext_map.remove(&id)).collect();
            merged_exts.sort_by(|a, b| {
                let tier = |e: &MergedMatchedExt| -> u8 {
                    match (e.enabled, e.match_kind) {
                        (
                            true,
                            ExtensionMatchKind::UpdateUrl
                            | ExtensionMatchKind::ScriptSource
                            | ExtensionMatchKind::ExactHost,
                        ) => 0,
                        (false, ExtensionMatchKind::UpdateUrl) => 1,
                        (true, ExtensionMatchKind::ConfigOrRuleRef) => 2,
                        (false, _) => 3,
                        (true, ExtensionMatchKind::BroadHost) => 4,
                    }
                };
                tier(a)
                    .cmp(&tier(b))
                    .then_with(|| a.match_kind.cmp(&b.match_kind))
                    .then_with(|| is_suspicious(b).cmp(&is_suspicious(a)))
                    .then_with(|| b.risk_flags.len().cmp(&a.risk_flags.len()))
                    .then_with(|| a.name.cmp(&b.name))
            });

            let mut primary_exts: Vec<&MergedMatchedExt> = Vec::new();
            let mut disabled_strong_exts: Vec<&MergedMatchedExt> = Vec::new();
            let mut broad_enabled_exts: Vec<&MergedMatchedExt> = Vec::new();
            for e in &merged_exts {
                if !e.enabled {
                    if e.match_kind == ExtensionMatchKind::UpdateUrl {
                        primary_exts.push(e);
                    } else {
                        disabled_strong_exts.push(e);
                    }
                } else if e.match_kind == ExtensionMatchKind::BroadHost {
                    broad_enabled_exts.push(e);
                } else {
                    primary_exts.push(e);
                }
            }

            let strong_active_ext_count = primary_exts
                .iter()
                .filter(|e| {
                    matches!(
                        e.match_kind,
                        ExtensionMatchKind::UpdateUrl
                            | ExtensionMatchKind::ScriptSource
                            | ExtensionMatchKind::ExactHost
                    )
                })
                .count();

            let any_offline_hit = !ev.navigation_chain.is_empty()
                || !matched_dls.is_empty()
                || !matched_tabs.is_empty()
                || !matched_hist.is_empty()
                || strong_active_ext_count > 0
                || !disabled_strong_exts.is_empty();

            egui::Frame::new()
                .fill(pal.bg_base)
                .inner_margin(egui::Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    widgets::panel_frame(pal, egui::Margin::same(12)).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = egui::vec2(8.0, 4.0);
                            ui.label(
                                egui::RichText::new(&ev.domain)
                                    .font(fonts::mono_table())
                                    .strong()
                                    .color(pal.fg_primary),
                            );

                            if ev.overall_score > 0 {
                                let (conf_lbl, conf_role) = attribution_level_badge(ev.overall_confidence, pal);
                                widgets::badge(ui, conf_lbl.as_ref(), conf_role.fg, conf_role.bg, conf_role.border);
                                ui.label(
                                    egui::RichText::new(format!(
                                        "{}: {}",
                                        t!("browser-forensics.context.overall-score"),
                                        ev.overall_score
                                    ))
                                    .font(fonts::caption())
                                    .color(pal.fg_secondary),
                                );
                            } else {
                                let offline_level = if !matched_tabs.is_empty()
                                    || primary_exts.iter().any(|e| {
                                        e.match_kind == ExtensionMatchKind::UpdateUrl
                                            || (e.enabled
                                                && matches!(
                                                    e.match_kind,
                                                    ExtensionMatchKind::ScriptSource | ExtensionMatchKind::ExactHost
                                                )
                                                && is_suspicious(e))
                                    }) {
                                    AttributionLevel::Probable
                                } else {
                                    AttributionLevel::Possible
                                };
                                let (conf_lbl, conf_role) = attribution_level_badge(offline_level, pal);
                                widgets::badge(ui, conf_lbl.as_ref(), conf_role.fg, conf_role.bg, conf_role.border);

                                let mut summary_parts: Vec<String> = Vec::new();
                                if !matched_tabs.is_empty() {
                                    summary_parts.push(format!(
                                        "{} {}",
                                        t!("browser-forensics.tabs"),
                                        matched_tabs.len()
                                    ));
                                }
                                if !matched_hist.is_empty() {
                                    summary_parts.push(format!(
                                        "{} {}",
                                        t!("browser-forensics.history"),
                                        matched_hist.len()
                                    ));
                                }
                                if strong_active_ext_count > 0 {
                                    summary_parts.push(format!(
                                        "{} {}",
                                        t!("browser-forensics.context.matching-extensions"),
                                        strong_active_ext_count
                                    ));
                                }
                                let summary_text = if summary_parts.is_empty() {
                                    t!("browser-forensics.events.offline-summary-none").to_string()
                                } else {
                                    t!(
                                        "browser-forensics.events.offline-summary",
                                        summary = summary_parts.join(" · ")
                                    )
                                    .to_string()
                                };
                                ui.label(
                                    egui::RichText::new(summary_text)
                                        .font(fonts::caption())
                                        .color(pal.fg_secondary),
                                );
                            }

                            if !ev.process.is_empty() {
                                let proc_text = if ev.pid > 0 {
                                    format!(
                                        "{}: {} (PID {})",
                                        t!("browser-forensics.context.process-name"),
                                        ev.process,
                                        ev.pid
                                    )
                                } else {
                                    format!("{}: {}", t!("browser-forensics.context.process-name"), ev.process)
                                };
                                ui.label(
                                    egui::RichText::new(proc_text)
                                        .font(fonts::caption())
                                        .color(pal.fg_tertiary),
                                );
                            }
                            if !matched_dls.is_empty() {
                                widgets::badge(
                                    ui,
                                    &format!("{} {}", t!("browser-forensics.downloads"), matched_dls.len()),
                                    pal.warning.fg,
                                    pal.warning.bg,
                                    pal.warning.border,
                                );
                            }
                            if !ev.navigation_chain.is_empty() {
                                widgets::badge(
                                    ui,
                                    &format!(
                                        "{} {}",
                                        t!("browser-forensics.context.navigation-chain"),
                                        ev.navigation_chain.len()
                                    ),
                                    pal.info.fg,
                                    pal.info.bg,
                                    pal.info.border,
                                );
                            }
                            if !self
                                .watch_targets
                                .iter()
                                .any(|w| w.eq_ignore_ascii_case(ev.domain.trim()))
                                && widgets::ghost_action_button(
                                    ui,
                                    t!("browser-forensics.events.pivot-watch").as_ref(),
                                    pal.accent,
                                    pal,
                                )
                                .clicked()
                            {
                                watch_evidence_domain = Some(ev.domain.clone());
                            }
                        });

                        let copy_hint = t!("common.click-copy");

                        // 1) 当前打开标签页命中
                        if !matched_tabs.is_empty() {
                            ui.add_space(6.0);
                            for (prof, title, url) in matched_tabs.iter().take(4) {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    widgets::badge(
                                        ui,
                                        &format!("{} · {}", t!("browser-forensics.tabs"), prof),
                                        pal.success.fg,
                                        pal.success.bg,
                                        pal.success.border,
                                    );
                                    if !title.is_empty() {
                                        ui.label(
                                            egui::RichText::new(*title)
                                                .font(fonts::caption())
                                                .color(pal.fg_secondary),
                                        );
                                    }
                                    let r = ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(*url)
                                                .font(fonts::mono_caption())
                                                .color(pal.fg_primary),
                                        )
                                        .truncate()
                                        .sense(egui::Sense::click()),
                                    );
                                    if r.clicked() {
                                        ui.ctx().copy_text((*url).to_string());
                                    }
                                    r.on_hover_text(copy_hint.as_ref())
                                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                                });
                            }
                        }

                        // 2) 分层匹配扩展（主展示：已启用强命中 / 已禁用 update_url / 已启用配置提及；
                        //    已禁用强相关扩展与已启用宽泛权限扩展独立折叠并可点击展开）
                        let render_ext_chip =
                            |ui: &mut egui::Ui,
                             e: &MergedMatchedExt,
                             salt: &str,
                             jump_out: &mut Option<(String, String)>| {
                                let pat_summary = e
                                    .matched_patterns
                                    .iter()
                                    .find(|p| p.starts_with("update_url:"))
                                    .or_else(|| e.matched_patterns.iter().find(|p| p.starts_with("source:")))
                                    .or_else(|| {
                                        e.matched_patterns.iter().find(|p| {
                                            !matches!(
                                                p.as_str(),
                                                "<all_urls>" | "*://*/*" | "http://*/*" | "https://*/*"
                                            ) && !p.starts_with("ref:")
                                        })
                                    })
                                    .or_else(|| e.matched_patterns.iter().find(|p| p.starts_with("ref:")))
                                    .or_else(|| e.matched_patterns.first())
                                    .map(|s| s.as_str())
                                    .unwrap_or("");
                                let disabled_suffix = if e.enabled {
                                    String::new()
                                } else {
                                    format!(" [{}]", t!("browser-forensics.events.ext-disabled-tag"))
                                };
                                let chip_lbl = if pat_summary.is_empty() {
                                    format!("{}{}", e.name, disabled_suffix)
                                } else {
                                    format!("{}{} ({})", e.name, disabled_suffix, pat_summary)
                                };
                                let role = match e.match_kind {
                                    ExtensionMatchKind::UpdateUrl => {
                                        if e.enabled {
                                            pal.danger
                                        } else {
                                            pal.warning
                                        }
                                    }
                                    ExtensionMatchKind::ScriptSource | ExtensionMatchKind::ExactHost => {
                                        if !e.enabled {
                                            pal.neutral
                                        } else if is_suspicious(e) {
                                            pal.danger
                                        } else {
                                            pal.warning
                                        }
                                    }
                                    ExtensionMatchKind::ConfigOrRuleRef | ExtensionMatchKind::BroadHost => pal.neutral,
                                };
                                let kind_desc = match e.match_kind {
                                    ExtensionMatchKind::UpdateUrl => {
                                        t!("browser-forensics.events.ext-match-update-url")
                                    }
                                    ExtensionMatchKind::ScriptSource => t!("browser-forensics.events.ext-match-script"),
                                    ExtensionMatchKind::ExactHost => {
                                        t!("browser-forensics.events.ext-match-exact-host")
                                    }
                                    ExtensionMatchKind::ConfigOrRuleRef => {
                                        t!("browser-forensics.events.ext-match-config-ref")
                                    }
                                    ExtensionMatchKind::BroadHost => {
                                        t!("browser-forensics.events.ext-match-broad-host")
                                    }
                                };
                                let status_text = if e.enabled {
                                    t!("browser-forensics.enabled").to_string()
                                } else if e.disable_reasons.is_empty() {
                                    t!("browser-forensics.disabled").to_string()
                                } else {
                                    format!(
                                        "{} ({})",
                                        t!("browser-forensics.disabled"),
                                        e.disable_reasons.join(", ")
                                    )
                                };
                                let mut tip = format!("{} v{}\n{} · {}", e.name, e.version, status_text, kind_desc);
                                if !e.profiles.is_empty() {
                                    tip.push_str(&format!("\nProfile: {}", e.profiles.join(", ")));
                                }
                                tip.push_str(&format!("\n{}", t!("browser-forensics.events.pivot-ext")));

                                let b_resp = widgets::badge(ui, &chip_lbl, role.fg, role.bg, role.border);
                                let c_resp = ui
                                    .interact(b_resp.rect, ui.id().with((salt, e.id.as_str())), egui::Sense::click())
                                    .on_hover_text(tip)
                                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                                if c_resp.clicked() {
                                    *jump_out = Some((e.id.clone(), e.name.clone()));
                                }
                            };

                        if !primary_exts.is_empty()
                            || !disabled_strong_exts.is_empty()
                            || !broad_enabled_exts.is_empty()
                        {
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                                ui.label(
                                    egui::RichText::new(format!(
                                        "{}:",
                                        t!("browser-forensics.context.matching-extensions")
                                    ))
                                    .font(fonts::caption())
                                    .color(pal.fg_secondary),
                                );
                                let cap = 6usize;
                                for e in primary_exts.iter().take(cap) {
                                    render_ext_chip(ui, e, "bf_ev_ext_primary", &mut jump_to_ext);
                                }
                                let overflow_primary = primary_exts.len().saturating_sub(cap);
                                let total_broad = broad_enabled_exts.len() + overflow_primary;

                                if !disabled_strong_exts.is_empty() {
                                    let lbl = if self.show_disabled_matched_exts {
                                        format!(
                                            "{} ({})",
                                            t!("browser-forensics.events.ext-collapse"),
                                            disabled_strong_exts.len()
                                        )
                                    } else {
                                        t!(
                                            "browser-forensics.events.ext-disabled-overflow",
                                            count = disabled_strong_exts.len()
                                        )
                                        .to_string()
                                    };
                                    if widgets::ghost_action_button(ui, &lbl, pal.fg_secondary, pal).clicked() {
                                        toggle_disabled_exts = true;
                                    }
                                }

                                if total_broad > 0 {
                                    let lbl = if self.show_broad_matched_exts {
                                        format!("{} ({})", t!("browser-forensics.events.ext-collapse"), total_broad)
                                    } else {
                                        t!("browser-forensics.events.ext-overflow", count = total_broad).to_string()
                                    };
                                    if widgets::ghost_action_button(ui, &lbl, pal.fg_tertiary, pal).clicked() {
                                        toggle_broad_exts = true;
                                    }
                                }
                            });

                            // 展开已禁用强相关扩展（事后排查保留，弱化中性展示）
                            if self.show_disabled_matched_exts && !disabled_strong_exts.is_empty() {
                                ui.add_space(4.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "{}:",
                                            t!("browser-forensics.events.ext-disabled-label")
                                        ))
                                        .font(fonts::caption())
                                        .color(pal.fg_tertiary),
                                    );
                                    for e in &disabled_strong_exts {
                                        render_ext_chip(ui, e, "bf_ev_ext_disabled", &mut jump_to_ext);
                                    }
                                });
                            }

                            // 展开其余已启用宽泛权限/溢出扩展
                            if self.show_broad_matched_exts
                                && (!broad_enabled_exts.is_empty() || primary_exts.len() > 6)
                            {
                                ui.add_space(4.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                                    for e in primary_exts.iter().skip(6) {
                                        render_ext_chip(ui, e, "bf_ev_ext_overflow", &mut jump_to_ext);
                                    }
                                    for e in &broad_enabled_exts {
                                        render_ext_chip(ui, e, "bf_ev_ext_broad", &mut jump_to_ext);
                                    }
                                });
                            }
                        }

                        // 3) 导航跳转链明细
                        if !ev.navigation_chain.is_empty() {
                            ui.add_space(6.0);
                            for node in ev.navigation_chain.iter().take(4) {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    let tag = if !node.qualifiers.is_empty() {
                                        node.qualifiers.join("+")
                                    } else {
                                        node.transition.clone().unwrap_or_else(|| "NAV".to_string())
                                    };
                                    widgets::badge(ui, &tag, pal.info.fg, pal.info.bg, pal.info.border);
                                    let r = ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(&node.url)
                                                .font(fonts::mono_caption())
                                                .color(pal.fg_primary),
                                        )
                                        .truncate()
                                        .sense(egui::Sense::click()),
                                    );
                                    if r.clicked() {
                                        ui.ctx().copy_text(node.url.clone());
                                    }
                                    r.on_hover_text(copy_hint.as_ref())
                                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                                });
                            }
                        }

                        // 4) 关联浏览历史明细
                        if !matched_hist.is_empty() {
                            ui.add_space(6.0);
                            for (prof, vt, url) in matched_hist.iter().take(3) {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    widgets::badge(
                                        ui,
                                        &format!("{} · {}", t!("browser-forensics.history"), prof),
                                        pal.neutral.fg,
                                        pal.neutral.bg,
                                        pal.neutral.border,
                                    );
                                    ui.label(
                                        egui::RichText::new(format_rfc3339(vt))
                                            .font(fonts::mono_caption())
                                            .color(pal.fg_tertiary),
                                    );
                                    let r = ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(*url)
                                                .font(fonts::mono_caption())
                                                .color(pal.fg_primary),
                                        )
                                        .truncate()
                                        .sense(egui::Sense::click()),
                                    );
                                    if r.clicked() {
                                        ui.ctx().copy_text((*url).to_string());
                                    }
                                    r.on_hover_text(copy_hint.as_ref())
                                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                                });
                            }
                        }

                        // 5) 关联下载明细
                        if !matched_dls.is_empty() {
                            ui.add_space(6.0);
                            for (prof, filename, url) in matched_dls.iter().take(3) {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    let dl_badge = if prof.is_empty() {
                                        t!("browser-forensics.downloads").to_string()
                                    } else {
                                        format!("{} · {}", t!("browser-forensics.downloads"), prof)
                                    };
                                    widgets::badge(ui, &dl_badge, pal.warning.fg, pal.warning.bg, pal.warning.border);
                                    if !filename.is_empty() {
                                        ui.label(
                                            egui::RichText::new(*filename)
                                                .font(fonts::caption())
                                                .color(pal.fg_secondary),
                                        );
                                    }
                                    let r = ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(*url)
                                                .font(fonts::mono_caption())
                                                .color(pal.fg_primary),
                                        )
                                        .truncate()
                                        .sense(egui::Sense::click()),
                                    );
                                    if r.clicked() {
                                        ui.ctx().copy_text((*url).to_string());
                                    }
                                    r.on_hover_text(copy_hint.as_ref())
                                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                                });
                            }
                        }

                        if !any_offline_hit {
                            ui.add_space(6.0);
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(t!("browser-forensics.events.offline-no-hit").as_ref())
                                        .font(fonts::caption())
                                        .color(pal.fg_tertiary),
                                )
                                .wrap(),
                            );
                        }
                    });
                });
        }

        if toggle_disabled_exts {
            self.show_disabled_matched_exts = !self.show_disabled_matched_exts;
        }
        if toggle_broad_exts {
            self.show_broad_matched_exts = !self.show_broad_matched_exts;
        }

        if let Some(dom) = watch_evidence_domain {
            self.add_watch_target(&dom);
        }
        if let Some((ext_id, ext_name)) = jump_to_ext {
            self.active_tab = SubTab::Extensions;
            if self.extensions.iter().any(|e| e.id == ext_id) {
                self.selected_ext_id = Some(ext_id);
                self.detail_visible = true;
            } else {
                self.search = ext_name;
                self.ext_dirty = true;
            }
        }

        widgets::separator(ui, pal.border);

        // 实时扩展归因事件流 TableShell
        if self.ext_events_dirty {
            self.rebuild_ext_event_rows();
        }
        if self.ext_event_rows.is_empty() {
            let live_ready = self.ext_conn_status.connected || matches!(self.cdp_state, CdpUiState::Running { .. });
            let (title, hint) = if !self.extension_events.is_empty() {
                (
                    t!("browser-forensics.events.no-match"),
                    t!("browser-forensics.events.no-match-hint"),
                )
            } else if live_ready {
                let t_key = if !self.watch_only_mode || self.watch_targets.is_empty() {
                    t!("browser-forensics.events.empty-online")
                } else {
                    t!("browser-forensics.events.empty-online-filtered")
                };
                (t_key, t!("browser-forensics.events.empty-online-hint"))
            } else {
                (
                    t!("browser-forensics.events.empty-offline"),
                    t!("browser-forensics.events.empty-offline-hint"),
                )
            };
            render_empty_state(ui, title.as_ref(), hint.as_ref(), pal);
            return;
        }

        self.ext_events_shell.selected = self
            .selected_event_seq
            .and_then(|seq| self.ext_event_rows.iter().position(|r| r.seq == seq));

        let rows = &self.ext_event_rows;
        let mut copy_text: Option<String> = None;
        let mut ctx_pivot_domain: Option<String> = None;
        let mut ctx_watch_domain: Option<String> = None;
        let lbl_copy = t!("common.copy").to_string();
        let lbl_copy_src = t!("browser-forensics.events.copy-source").to_string();
        let lbl_pivot_q = t!("browser-forensics.events.pivot-query").to_string();
        let lbl_pivot_w = t!("browser-forensics.events.pivot-watch").to_string();

        let out = self.ext_events_shell.show(
            ui,
            rows.len(),
            |row, rctx| {
                let r = &rows[rctx.index];
                let row_bg = if rctx.selected {
                    Some(pal.selected.bg)
                } else if r.level == AttributionLevel::Confirmed {
                    Some(pal.danger.bg)
                } else if r.is_watch_hit {
                    Some(pal.warning.bg)
                } else {
                    None
                };

                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.d_time, pal.fg_secondary);
                });
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.method, pal.fg_tertiary);
                });
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_label(ui, &r.rtype_short, pal.fg_secondary);
                });
                let (_, res_resp) = row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    let col = if r.has_error {
                        pal.danger.fg
                    } else if r.result_text == "-" {
                        pal.fg_tertiary
                    } else {
                        pal.fg_secondary
                    };
                    table::cell_mono_label(ui, &r.result_text, col);
                });
                let _ = table::row_hover(res_resp, &r.result_text);
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    let role = match r.badge_kind {
                        ReqBadgeKind::Extension | ReqBadgeKind::Error => pal.danger,
                        ReqBadgeKind::Subframe => pal.warning,
                        ReqBadgeKind::Redirect => pal.info,
                        ReqBadgeKind::Page | ReqBadgeKind::Browser => {
                            if r.is_watch_hit {
                                pal.warning
                            } else {
                                pal.neutral
                            }
                        }
                    };
                    widgets::badge(ui, &r.status_text, role.fg, role.bg, role.border);
                });
                let (_, ext_resp) = row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_label(ui, &r.ext_label, pal.fg_primary);
                });
                let _ = table::row_hover(ext_resp, &r.initiator);
                let (_, url_resp) = row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.url, pal.fg_primary);
                });
                let _ = table::row_hover(url_resp, &r.url);
            },
            |ui, idx| {
                if ui.button(&lbl_copy).clicked() {
                    copy_text = Some(rows[idx].url.clone());
                    ui.close();
                }
                if let Some(ref src) = rows[idx].copy_source {
                    if ui.button(&lbl_copy_src).clicked() {
                        copy_text = Some(src.clone());
                        ui.close();
                    }
                }
                if let Some(host) = extract_host_from_url(&rows[idx].url) {
                    ui.separator();
                    if ui.button(&lbl_pivot_q).clicked() {
                        ctx_pivot_domain = Some(host.clone());
                        ui.close();
                    }
                    if ui.button(&lbl_pivot_w).clicked() {
                        ctx_watch_domain = Some(host);
                        ui.close();
                    }
                }
            },
        );

        if out.sort_changed {
            self.ext_events_dirty = true;
        }
        if out.persist_dirty || out.sort_changed {
            self.ext_events_shell.save_table_state(&ctx.app_dirs.config_dir());
        }
        if let Some(idx) = out.clicked.or(out.activated) {
            let seq = self.ext_event_rows[idx].seq;
            if out.clicked.is_some() && self.selected_event_seq == Some(seq) && self.detail_visible {
                self.selected_event_seq = None;
                self.detail_visible = false;
            } else {
                self.selected_event_seq = Some(seq);
                self.detail_visible = true;
            }
        }
        if let Some(idx) = out.secondary_clicked {
            self.selected_event_seq = Some(self.ext_event_rows[idx].seq);
            self.detail_visible = true;
        }
        if let Some(txt) = copy_text {
            ui.ctx().copy_text(txt);
        }
        if let Some(host) = ctx_watch_domain {
            self.add_watch_target(&host);
        }
        if let Some(host) = ctx_pivot_domain {
            self.query_panel_open = true;
            self.ctx_domain_input = host.clone();
            let proc_name = self.ctx_process_input.trim().to_string();
            let pid = self.ctx_pid_input.trim().parse::<u32>().unwrap_or(0);
            let browser = self.selected_browser;
            self.trigger_context_attribution(ctx, rt, host, None, proc_name, pid, None, browser);
        }
    }

    // ── Tab 2: 实时连接（系统层浏览器 TCP/UDP/QUIC ↔ 请求远端 IP / SNI / DoH 关联）──

    fn render_live_connections_tab(&mut self, ui: &mut egui::Ui, ctx: &AppContext, pal: &Palette) {
        let mut toggle_browser_scope: Option<bool> = None;
        let mut toggle_hist_scope: Option<bool> = None;
        let mut toggle_pause = false;

        egui::Frame::new()
            .fill(pal.bg_subtle)
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);

                    let all_b_lbl = t!("browser-forensics.live.conn-all-browsers").to_string();
                    let cur_b_lbl = format!(
                        "{} ({})",
                        t!("browser-forensics.live.conn-cur-browser"),
                        self.selected_browser.display_name()
                    );
                    let b_opts = [all_b_lbl.as_str(), cur_b_lbl.as_str()];
                    let b_idx = usize::from(!self.conn_all_browsers);
                    if let Some(next_i) = widgets::segmented_control(ui, &b_opts, b_idx, pal) {
                        toggle_browser_scope = Some(next_i == 0);
                    }

                    let act_lbl = t!("browser-forensics.live.conn-active-only").to_string();
                    let hist_lbl = t!("browser-forensics.live.conn-with-history").to_string();
                    let h_opts = [act_lbl.as_str(), hist_lbl.as_str()];
                    if let Some(next_i) =
                        widgets::segmented_control(ui, &h_opts, usize::from(self.conn_include_history), pal)
                    {
                        toggle_hist_scope = Some(next_i == 1);
                    }

                    let (p_ic, p_lbl, p_rest, p_fg, p_outline) = if self.conn_paused {
                        (
                            Icon::Play,
                            t!("browser-forensics.live.resume").to_string(),
                            pal.warning.bg,
                            pal.warning.fg,
                            Some(pal.warning.border),
                        )
                    } else {
                        (
                            Icon::Pause,
                            t!("browser-forensics.live.pause").to_string(),
                            pal.bg_elev1,
                            pal.fg_primary,
                            Some(pal.border_ctrl),
                        )
                    };
                    if widgets::flat_button(ui, Some(p_ic), &p_lbl, p_rest, pal.hover, p_fg, p_outline, true).clicked()
                    {
                        toggle_pause = true;
                    }

                    let resp = widgets::search_input(
                        ui,
                        &mut self.conn_search,
                        250.0,
                        t!("browser-forensics.live.conn-search").as_ref(),
                        pal,
                    );
                    if resp.changed() {
                        self.live_conns_dirty = true;
                    }
                });
            });
        widgets::separator(ui, pal.border);

        if let Some(all_b) = toggle_browser_scope {
            self.conn_all_browsers = all_b;
            self.live_conns_dirty = true;
        }
        if let Some(inc_h) = toggle_hist_scope {
            self.conn_include_history = inc_h;
            self.live_conns_dirty = true;
        }
        if toggle_pause {
            self.conn_paused = !self.conn_paused;
        }

        if self.live_conns_dirty {
            self.rebuild_live_conn_rows();
        }
        if self.live_conn_rows.is_empty() {
            let (title, hint) = if self.browser_conns.is_empty() {
                (
                    t!("browser-forensics.live.conn-empty"),
                    t!("browser-forensics.live.conn-empty-hint"),
                )
            } else {
                (
                    t!("browser-forensics.empty.no-match"),
                    t!("browser-forensics.events.no-match-hint"),
                )
            };
            render_empty_state(ui, title.as_ref(), hint.as_ref(), pal);
            return;
        }

        self.live_conns_shell.selected = self
            .selected_conn_key
            .as_ref()
            .and_then(|k| self.live_conn_rows.iter().position(|r| &r.key == k));

        let rows = &self.live_conn_rows;
        let lbl_copy = t!("common.copy").to_string();
        let lbl_pivot_q = t!("browser-forensics.events.pivot-query").to_string();
        let lbl_pivot_w = t!("browser-forensics.events.pivot-watch").to_string();
        let mut copy_text: Option<String> = None;
        let mut pivot_target: Option<String> = None;
        let mut watch_target: Option<String> = None;

        let out = self.live_conns_shell.show(
            ui,
            rows.len(),
            |row, rctx| {
                let r = &rows[rctx.index];
                let row_bg = if rctx.selected {
                    Some(pal.selected.bg)
                } else if r.owner_kind == ConnOwnerKind::Extension {
                    Some(pal.danger.bg)
                } else if r.owner_kind == ConnOwnerKind::Unmatched {
                    Some(pal.warning.bg)
                } else {
                    None
                };

                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.d_proc, pal.fg_secondary);
                });
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.d_proto, pal.fg_tertiary);
                });
                let (_, rem_resp) = row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.d_remote, pal.fg_primary);
                });
                let _ = table::row_hover(rem_resp, &r.hover_tip);
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    let role = conn_state_role(r.state, r.is_current, pal);
                    widgets::badge(ui, &r.d_state, role.fg, role.bg, role.border);
                });
                let (_, dom_resp) = row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    let col = if r.d_domain == "-" {
                        pal.fg_tertiary
                    } else {
                        pal.fg_primary
                    };
                    table::cell_mono_label(ui, &r.d_domain, col);
                });
                let _ = table::row_hover(dom_resp, &r.d_domain);
                let (_, own_resp) = row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    match r.owner_kind {
                        ConnOwnerKind::Extension => {
                            widgets::badge(ui, &r.d_owner, pal.danger.fg, pal.danger.bg, pal.danger.border);
                        }
                        ConnOwnerKind::DohTunnel => {
                            widgets::badge(ui, &r.d_owner, pal.info.fg, pal.info.bg, pal.info.border);
                        }
                        ConnOwnerKind::Unmatched => {
                            table::cell_label(ui, &r.d_owner, pal.warning.fg);
                        }
                        ConnOwnerKind::TabOrPage => {
                            table::cell_label(ui, &r.d_owner, pal.fg_primary);
                        }
                        ConnOwnerKind::None => {
                            table::cell_label(ui, &r.d_owner, pal.fg_tertiary);
                        }
                    }
                });
                let _ = table::row_hover(own_resp, &r.hover_tip);
            },
            |ui, idx| {
                let r = &rows[idx];
                if ui.button(&lbl_copy).clicked() {
                    copy_text = Some(r.d_remote.clone());
                    ui.close();
                }
                let target = if r.d_domain != "-" && !r.d_domain.starts_with("DoH ") {
                    r.d_domain.split_whitespace().next().unwrap_or(&r.remote_ip).to_string()
                } else {
                    r.remote_ip.clone()
                };
                if !target.is_empty() {
                    ui.separator();
                    if ui.button(&lbl_pivot_q).clicked() {
                        pivot_target = Some(target.clone());
                        ui.close();
                    }
                    if ui.button(&lbl_pivot_w).clicked() {
                        watch_target = Some(target);
                        ui.close();
                    }
                }
            },
        );

        if out.sort_changed {
            self.live_conns_dirty = true;
        }
        if out.persist_dirty || out.sort_changed {
            self.live_conns_shell.save_table_state(&ctx.app_dirs.config_dir());
        }
        if let Some(idx) = out.clicked.or(out.activated) {
            let key = self.live_conn_rows[idx].key.clone();
            if out.clicked.is_some() && self.selected_conn_key.as_ref() == Some(&key) && self.detail_visible {
                self.selected_conn_key = None;
                self.detail_visible = false;
            } else {
                self.selected_conn_key = Some(key);
                self.detail_visible = true;
            }
        }
        if let Some(idx) = out.secondary_clicked {
            self.selected_conn_key = Some(self.live_conn_rows[idx].key.clone());
            self.detail_visible = true;
        }
        if let Some(t_copy) = copy_text {
            ui.ctx().copy_text(t_copy);
        }
        if let Some(w_dom) = watch_target {
            self.add_watch_target(&w_dom);
        }
        if let Some(p_dom) = pivot_target {
            self.pending_pivot_query = Some(p_dom);
        }
    }

    // ── Tab 3: 扩展清单 ─────────────────────────────────────

    fn render_extensions_tab(&mut self, ui: &mut egui::Ui, ctx: &AppContext, pal: &Palette) {
        // 筛选工具条（bg_subtle + 统一 30px 搜索框与筛选胶囊）
        egui::Frame::new()
            .fill(pal.bg_subtle)
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
                    let status_opts = [
                        t!("browser-forensics.all").to_string(),
                        t!("browser-forensics.enabled").to_string(),
                        t!("browser-forensics.disabled").to_string(),
                    ];
                    let cur = match self.ext_status_filter {
                        ExtStatusFilter::All => 0,
                        ExtStatusFilter::Enabled => 1,
                        ExtStatusFilter::Disabled => 2,
                    };
                    if let Some(next_i) = widgets::dropdown(
                        ui,
                        "bf_ext_status_dd",
                        2,
                        &mut self.open_menu,
                        &status_opts,
                        cur,
                        92.0,
                        pal,
                    ) {
                        self.ext_status_filter = match next_i {
                            1 => ExtStatusFilter::Enabled,
                            2 => ExtStatusFilter::Disabled,
                            _ => ExtStatusFilter::All,
                        };
                        self.ext_dirty = true;
                    }

                    let resp = widgets::search_input(
                        ui,
                        &mut self.search,
                        240.0,
                        t!("browser-forensics.search").as_ref(),
                        pal,
                    );
                    if resp.changed() {
                        self.ext_dirty = true;
                        self.history_dirty = true;
                        self.download_dirty = true;
                        self.tab_dirty = true;
                    }

                    // 风险筛选胶囊
                    let flags = self.collect_risk_flags();
                    for f in flags {
                        let active = self.ext_risk_filter.contains(&f);
                        let lbl = risk_flag_label(&f);
                        let (rest, fg, outline) = if active {
                            (pal.warning.bg, pal.warning.fg, Some(pal.warning.border))
                        } else {
                            (pal.bg_elev1, pal.fg_secondary, Some(pal.border_ctrl))
                        };
                        if widgets::flat_button(ui, None, &lbl, rest, pal.hover, fg, outline, true).clicked() {
                            if active {
                                self.ext_risk_filter.remove(&f);
                            } else {
                                self.ext_risk_filter.insert(f);
                            }
                            self.ext_dirty = true;
                        }
                    }
                });
            });
        widgets::separator(ui, pal.border);

        if self.ext_dirty {
            self.rebuild_ext_rows();
        }
        if self.ext_rows.is_empty() {
            let title = if self.extensions.is_empty() {
                t!("browser-forensics.empty.extensions")
            } else {
                t!("browser-forensics.empty.no-match")
            };
            render_empty_state(ui, title.as_ref(), t!("browser-forensics.empty.hint").as_ref(), pal);
            return;
        }

        self.ext_shell.selected = self
            .selected_ext_id
            .as_deref()
            .and_then(|id| self.ext_rows.iter().position(|r| r.id == id));

        let rows = &self.ext_rows;
        let lbl_enabled = t!("browser-forensics.enabled").to_string();
        let lbl_disabled = t!("browser-forensics.disabled").to_string();
        let lbl_copy = t!("common.copy").to_string();
        let mut copy_id: Option<String> = None;

        let out = self.ext_shell.show(
            ui,
            rows.len(),
            |row, rctx| {
                let r = &rows[rctx.index];
                let row_bg = if rctx.selected {
                    Some(pal.selected.bg)
                } else if r.has_high_risk {
                    Some(pal.danger.bg)
                } else if r.risk_count > 0 {
                    Some(pal.warning.bg)
                } else {
                    None
                };

                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    if r.enabled {
                        widgets::badge(ui, &lbl_enabled, pal.success.fg, pal.success.bg, pal.success.border);
                    } else {
                        widgets::badge(ui, &lbl_disabled, pal.neutral.fg, pal.neutral.bg, pal.neutral.border);
                    }
                });
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_label(ui, &r.name, pal.fg_primary);
                });
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.version, pal.fg_secondary);
                });
                let (_, risk_resp) = row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    if r.risk_count > 0 {
                        let role = if r.has_high_risk { pal.danger } else { pal.warning };
                        widgets::badge(ui, &r.d_risk, role.fg, role.bg, role.border);
                    } else {
                        table::cell_label(ui, &r.d_risk, pal.fg_tertiary);
                    }
                });
                let _ = table::row_hover(risk_resp, &r.d_risk);
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.d_perms, pal.fg_secondary);
                });
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_label(ui, &r.install_source, pal.fg_secondary);
                });
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.install_time, pal.fg_tertiary);
                });
            },
            |ui, idx| {
                if ui.button(&lbl_copy).clicked() {
                    copy_id = Some(rows[idx].id.clone());
                    ui.close();
                }
            },
        );

        if out.sort_changed {
            self.ext_dirty = true;
        }
        if out.persist_dirty || out.sort_changed {
            self.ext_shell.save_table_state(&ctx.app_dirs.config_dir());
        }
        if let Some(idx) = out.clicked.or(out.activated) {
            let id = self.ext_rows[idx].id.clone();
            if out.clicked.is_some() && self.selected_ext_id.as_deref() == Some(id.as_str()) && self.detail_visible {
                self.selected_ext_id = None;
                self.detail_visible = false;
            } else {
                self.selected_ext_id = Some(id);
                self.detail_visible = true;
            }
        }
        if let Some(idx) = out.secondary_clicked {
            self.selected_ext_id = Some(self.ext_rows[idx].id.clone());
            self.detail_visible = true;
        }
        if let Some(id) = copy_id {
            ui.ctx().copy_text(id);
        }
    }

    // ── Tab 3: 历史记录 + 时间锚点归因 ──────────────────────

    fn render_history_tab(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle, pal: &Palette) {
        let mut run_attr = false;
        let mut range_changed = false;
        let mut clear_attr = false;
        egui::Frame::new()
            .fill(pal.bg_subtle)
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
                    let range_opts = [
                        t!("browser-forensics.history-range-all").to_string(),
                        t!("browser-forensics.history-range-1h").to_string(),
                        t!("browser-forensics.history-range-24h").to_string(),
                        t!("browser-forensics.history-range-7d").to_string(),
                    ];
                    let cur = match self.history_range {
                        HistoryRange::All => 0,
                        HistoryRange::OneHour => 1,
                        HistoryRange::OneDay => 2,
                        HistoryRange::SevenDays => 3,
                    };
                    if let Some(next_i) = widgets::dropdown(
                        ui,
                        "bf_hist_range_dd",
                        3,
                        &mut self.open_menu,
                        &range_opts,
                        cur,
                        108.0,
                        pal,
                    ) {
                        let next_range = match next_i {
                            1 => HistoryRange::OneHour,
                            2 => HistoryRange::OneDay,
                            3 => HistoryRange::SevenDays,
                            _ => HistoryRange::All,
                        };
                        if next_range != self.history_range {
                            self.history_range = next_range;
                            range_changed = true;
                        }
                    }

                    let resp = widgets::search_input(
                        ui,
                        &mut self.search,
                        200.0,
                        t!("browser-forensics.search").as_ref(),
                        pal,
                    );
                    if resp.changed() {
                        self.history_dirty = true;
                        self.ext_dirty = true;
                        self.download_dirty = true;
                        self.tab_dirty = true;
                    }

                    widgets::vsep(ui, pal);

                    ui.label(
                        egui::RichText::new(t!("browser-forensics.attribution-anchor-time").as_ref())
                            .font(fonts::caption())
                            .color(pal.fg_secondary),
                    );
                    let anchor_resp = widgets::text_input(ui, &mut self.anchor_time_input, 196.0, "RFC3339", true, pal);
                    let can_attr = !self.loading && self.selected_profile.is_some();
                    if anchor_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && can_attr {
                        run_attr = true;
                    }
                    if widgets::flat_button(
                        ui,
                        None,
                        t!("browser-forensics.attribution-now").as_ref(),
                        pal.bg_elev1,
                        pal.hover,
                        pal.fg_secondary,
                        Some(pal.border_ctrl),
                        true,
                    )
                    .clicked()
                    {
                        self.anchor_time_input = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                    }
                    if widgets::flat_button(
                        ui,
                        Some(Icon::Shield),
                        t!("browser-forensics.attribution-analyze").as_ref(),
                        pal.accent,
                        pal.accent_hover(),
                        pal.on_accent,
                        None,
                        can_attr,
                    )
                    .clicked()
                        && can_attr
                    {
                        run_attr = true;
                    }
                    if self.history_attribution.is_some()
                        && widgets::flat_button(
                            ui,
                            None,
                            t!("browser-forensics.context.clear").as_ref(),
                            pal.bg_elev1,
                            pal.hover,
                            pal.fg_secondary,
                            Some(pal.border_ctrl),
                            true,
                        )
                        .clicked()
                    {
                        clear_attr = true;
                    }
                });
            });

        if range_changed && !self.history.is_empty() {
            self.trigger_scan_history_only(ctx, rt);
        }
        if clear_attr {
            self.history_attribution = None;
        }

        // 时间锚点归因结果卡（Immediate / Nearby / Recent + 导航链）
        if let Some(ref attr) = self.history_attribution {
            if !attr.recent_browser_activity.is_empty() || !attr.navigation_chain.is_empty() {
                egui::Frame::new()
                    .fill(pal.bg_base)
                    .inner_margin(egui::Margin::symmetric(12, 6))
                    .show(ui, |ui| {
                        widgets::panel_frame(pal, egui::Margin::same(10)).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            egui::ScrollArea::vertical()
                                .id_salt("bf_hist_attr_scroll")
                                .max_height(136.0)
                                .show(ui, |ui| {
                                    for a in attr.recent_browser_activity.iter().take(20) {
                                        ui.horizontal(|ui| {
                                            let (lbl, role) = match a.tier {
                                                TimeTier::Immediate => {
                                                    (t!("browser-forensics.tier-immediate"), pal.danger)
                                                }
                                                TimeTier::Nearby => (t!("browser-forensics.tier-nearby"), pal.warning),
                                                TimeTier::Recent => (t!("browser-forensics.tier-recent"), pal.info),
                                            };
                                            widgets::badge(ui, lbl.as_ref(), role.fg, role.bg, role.border);
                                            ui.label(
                                                egui::RichText::new(format_rfc3339(&a.visit_time))
                                                    .font(fonts::mono_caption())
                                                    .color(pal.fg_tertiary),
                                            );
                                            ui.add(
                                                egui::Label::new(
                                                    egui::RichText::new(&a.url)
                                                        .font(fonts::mono_table())
                                                        .color(pal.fg_primary),
                                                )
                                                .truncate(),
                                            );
                                        });
                                    }
                                    if !attr.navigation_chain.is_empty() {
                                        ui.add_space(4.0);
                                        for node in attr.navigation_chain.iter().take(8) {
                                            ui.horizontal(|ui| {
                                                let tag = if !node.qualifiers.is_empty() {
                                                    node.qualifiers.join("+")
                                                } else {
                                                    node.transition.clone().unwrap_or_else(|| "NAV".to_string())
                                                };
                                                widgets::badge(ui, &tag, pal.info.fg, pal.info.bg, pal.info.border);
                                                ui.add(
                                                    egui::Label::new(
                                                        egui::RichText::new(&node.url)
                                                            .font(fonts::mono_table())
                                                            .color(pal.fg_primary),
                                                    )
                                                    .truncate(),
                                                );
                                            });
                                        }
                                    }
                                });
                        });
                    });
            }
        }

        widgets::separator(ui, pal.border);

        if self.history_dirty {
            self.rebuild_history_rows();
        }
        if self.history_rows.is_empty() {
            let title = if self.history.is_empty() {
                t!("browser-forensics.empty.history")
            } else {
                t!("browser-forensics.empty.no-match")
            };
            render_empty_state(ui, title.as_ref(), t!("browser-forensics.empty.hint").as_ref(), pal);
            return;
        }

        let rows = &self.history_rows;
        let lbl_copy = t!("common.copy").to_string();
        let lbl_anchor = t!("browser-forensics.detail.anchor-this-time").to_string();
        let lbl_pivot_q = t!("browser-forensics.events.pivot-query").to_string();
        let mut copy_url: Option<String> = None;
        let mut anchor_override: Option<String> = None;
        let mut pivot_domain: Option<String> = None;

        let out = self.history_shell.show(
            ui,
            rows.len(),
            |row, rctx| {
                let r = &rows[rctx.index];
                let row_bg = if rctx.selected { Some(pal.selected.bg) } else { None };
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.visit_time, pal.fg_secondary);
                });
                let (_, t_resp) = row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_label(ui, &r.title, pal.fg_primary);
                });
                let _ = table::row_hover(t_resp, &r.title);
                let (_, u_resp) = row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.url, pal.fg_tertiary);
                });
                let _ = table::row_hover(u_resp, &r.url);
            },
            |ui, idx| {
                if ui.button(&lbl_copy).clicked() {
                    copy_url = Some(rows[idx].url.clone());
                    ui.close();
                }
                if !rows[idx].raw_visit_time.is_empty() && ui.button(&lbl_anchor).clicked() {
                    anchor_override = Some(rows[idx].raw_visit_time.clone());
                    ui.close();
                }
                if let Some(host) = extract_host_from_url(&rows[idx].url) {
                    if ui.button(&lbl_pivot_q).clicked() {
                        pivot_domain = Some(host);
                        ui.close();
                    }
                }
            },
        );

        if out.sort_changed {
            self.history_dirty = true;
        }
        if out.persist_dirty || out.sort_changed {
            self.history_shell.save_table_state(&ctx.app_dirs.config_dir());
        }
        if let Some(idx) = out.activated {
            if !self.history_rows[idx].raw_visit_time.is_empty() {
                anchor_override = Some(self.history_rows[idx].raw_visit_time.clone());
            }
        }
        if let Some(ts) = anchor_override {
            self.anchor_time_input = ts;
            run_attr = true;
        }
        if run_attr {
            if let Some(profile_name) = self.selected_profile.clone() {
                match chrono::DateTime::parse_from_rfc3339(self.anchor_time_input.trim()) {
                    Ok(dt) => {
                        self.loading = true;
                        let tx = self.msg_tx.clone();
                        let ctx_c = ctx.clone();
                        let browser = self.selected_browser;
                        let target = dt.to_utc();
                        rt.spawn(async move {
                            let svc = BrowserForensicsService { ctx: &ctx_c };
                            match svc.attribute_history(browser, &profile_name, target).await {
                                Ok(attr) => {
                                    let _ = tx.send(BrowserForensicsMsg::HistoryAttribution(attr));
                                }
                                Err(e) => {
                                    let _ = tx.send(BrowserForensicsMsg::Error(e.to_string()));
                                }
                            }
                        });
                    }
                    Err(e) => self.push_notice(NoticeKind::Error, e.to_string()),
                }
            }
        }
        if let Some(u) = copy_url {
            ui.ctx().copy_text(u);
        }
        if let Some(host) = pivot_domain {
            self.pending_pivot_query = Some(host);
        }
    }

    // ── Tab 4: 下载记录 ─────────────────────────────────────

    fn render_downloads_tab(&mut self, ui: &mut egui::Ui, ctx: &AppContext, pal: &Palette) {
        egui::Frame::new()
            .fill(pal.bg_subtle)
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let resp = widgets::search_input(
                        ui,
                        &mut self.search,
                        260.0,
                        t!("browser-forensics.search").as_ref(),
                        pal,
                    );
                    if resp.changed() {
                        self.download_dirty = true;
                        self.ext_dirty = true;
                        self.history_dirty = true;
                        self.tab_dirty = true;
                    }
                });
            });
        widgets::separator(ui, pal.border);

        if self.download_dirty {
            self.rebuild_download_rows();
        }
        if self.download_rows.is_empty() {
            let title = if self.downloads.is_empty() {
                t!("browser-forensics.empty.downloads")
            } else {
                t!("browser-forensics.empty.no-match")
            };
            render_empty_state(ui, title.as_ref(), t!("browser-forensics.empty.hint").as_ref(), pal);
            return;
        }

        self.download_shell.selected = self
            .selected_download_idx
            .and_then(|src| self.download_rows.iter().position(|r| r.source_idx == src));

        let rows = &self.download_rows;
        let lbl_copy = t!("common.copy").to_string();
        let mut copy_name: Option<String> = None;

        let out = self.download_shell.show(
            ui,
            rows.len(),
            |row, rctx| {
                let r = &rows[rctx.index];
                let d_role = danger_role(&r.danger, pal);
                let row_bg = if rctx.selected {
                    Some(pal.selected.bg)
                } else if is_danger_high(&r.danger) {
                    Some(pal.danger.bg)
                } else {
                    None
                };

                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.start_time, pal.fg_secondary);
                });
                let (_, fn_resp) = row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_label(ui, &r.filename, pal.fg_primary);
                });
                let _ = table::row_hover(fn_resp, &r.filename);
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    widgets::badge(ui, &r.d_danger, d_role.fg, d_role.bg, d_role.border);
                });
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.d_size, pal.fg_secondary);
                });
            },
            |ui, idx| {
                if ui.button(&lbl_copy).clicked() {
                    copy_name = Some(rows[idx].filename.clone());
                    ui.close();
                }
            },
        );

        if out.sort_changed {
            self.download_dirty = true;
        }
        if out.persist_dirty || out.sort_changed {
            self.download_shell.save_table_state(&ctx.app_dirs.config_dir());
        }
        if let Some(idx) = out.clicked.or(out.activated) {
            let src = self.download_rows[idx].source_idx;
            if out.clicked.is_some() && self.selected_download_idx == Some(src) && self.detail_visible {
                self.selected_download_idx = None;
                self.detail_visible = false;
            } else {
                self.selected_download_idx = Some(src);
                self.detail_visible = true;
            }
        }
        if let Some(idx) = out.secondary_clicked {
            self.selected_download_idx = Some(self.download_rows[idx].source_idx);
            self.detail_visible = true;
        }
        if let Some(n) = copy_name {
            ui.ctx().copy_text(n);
        }
    }

    // ── Tab 5: 当前标签页 ───────────────────────────────────

    fn render_tabs_tab(&mut self, ui: &mut egui::Ui, ctx: &AppContext, pal: &Palette) {
        egui::Frame::new()
            .fill(pal.bg_subtle)
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let resp = widgets::search_input(
                        ui,
                        &mut self.search,
                        260.0,
                        t!("browser-forensics.search").as_ref(),
                        pal,
                    );
                    if resp.changed() {
                        self.tab_dirty = true;
                        self.ext_dirty = true;
                        self.history_dirty = true;
                        self.download_dirty = true;
                    }
                });
            });
        widgets::separator(ui, pal.border);

        if self.tab_dirty {
            self.rebuild_tab_rows();
        }
        if self.tab_rows.is_empty() {
            let title = if self.tabs.is_empty() {
                t!("browser-forensics.empty.tabs")
            } else {
                t!("browser-forensics.empty.no-match")
            };
            render_empty_state(ui, title.as_ref(), t!("browser-forensics.empty.hint").as_ref(), pal);
            return;
        }

        let rows = &self.tab_rows;
        let lbl_active = t!("browser-forensics.col.active").to_string();
        let lbl_copy = t!("common.copy").to_string();
        let lbl_pivot_q = t!("browser-forensics.events.pivot-query").to_string();
        let lbl_pivot_w = t!("browser-forensics.events.pivot-watch").to_string();
        let mut copy_url: Option<String> = None;
        let mut pivot_domain: Option<String> = None;
        let mut watch_domain: Option<String> = None;

        let out = self.tab_shell.show(
            ui,
            rows.len(),
            |row, rctx| {
                let r = &rows[rctx.index];
                let row_bg = if rctx.selected { Some(pal.selected.bg) } else { None };
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.d_index, pal.fg_tertiary);
                });
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    if r.active {
                        widgets::badge(ui, &lbl_active, pal.success.fg, pal.success.bg, pal.success.border);
                    }
                });
                let (_, t_resp) = row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_label(ui, &r.title, pal.fg_primary);
                });
                let _ = table::row_hover(t_resp, &r.title);
                let (_, u_resp) = row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.url, pal.fg_tertiary);
                });
                let _ = table::row_hover(u_resp, &r.url);
            },
            |ui, idx| {
                if ui.button(&lbl_copy).clicked() {
                    copy_url = Some(rows[idx].url.clone());
                    ui.close();
                }
                if let Some(host) = extract_host_from_url(&rows[idx].url) {
                    ui.separator();
                    if ui.button(&lbl_pivot_q).clicked() {
                        pivot_domain = Some(host.clone());
                        ui.close();
                    }
                    if ui.button(&lbl_pivot_w).clicked() {
                        watch_domain = Some(host);
                        ui.close();
                    }
                }
            },
        );

        if out.sort_changed {
            self.tab_dirty = true;
        }
        if out.persist_dirty || out.sort_changed {
            self.tab_shell.save_table_state(&ctx.app_dirs.config_dir());
        }
        if let Some(u) = copy_url {
            ui.ctx().copy_text(u);
        }
        if let Some(host) = watch_domain {
            self.add_watch_target(&host);
        }
        if let Some(host) = pivot_domain {
            self.pending_pivot_query = Some(host);
        }
    }

    // ── 详情面板（右/底停靠） ───────────────────────────────

    pub fn render_detail_panel(&mut self, ui: &mut egui::Ui) {
        let pal = dtheme::palette();
        match self.active_tab {
            SubTab::ContextAttribution => self.render_event_detail(ui, &pal),
            SubTab::LiveConnections => self.render_live_conn_detail(ui, &pal),
            SubTab::Extensions => self.render_extension_detail(ui, &pal),
            SubTab::Downloads => self.render_download_detail(ui, &pal),
            _ => {
                self.detail_visible = false;
            }
        }
    }

    fn render_live_conn_detail(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        let Some(conn) = self
            .selected_conn_key
            .as_ref()
            .and_then(|k| self.browser_conns.iter().find(|c| LiveConnKey::of(c) == *k))
            .cloned()
        else {
            self.detail_visible = false;
            return;
        };

        let is_bottom = self.detail_dock == DetailDock::Bottom;
        let (dock_icon, dock_tip_key) = match self.detail_dock {
            DetailDock::Right => (Icon::PanelLeft, "network.toolbar.detail-bottom"),
            DetailDock::Bottom => (Icon::PanelLeftOpen, "network.toolbar.detail-right"),
        };
        let dock_tip = t!(dock_tip_key);
        let mut close = false;
        let mut toggle_dock = false;

        let hdr_title = t!("browser-forensics.live.conn-detail-title");
        let state_lbl = if !conn.is_current {
            "HISTORY"
        } else if conn.proto == Proto::Udp {
            "ACTIVE"
        } else {
            conn_state_str(conn.state)
        };
        let state_role = conn_state_role(conn.state, conn.is_current, pal);
        let proto_lbl = match (conn.proto, conn.remote.port) {
            (Proto::Udp, 443) => "UDP (QUIC)",
            (Proto::Udp, _) => "UDP",
            (Proto::Tcp, _) => "TCP",
        };

        widgets::detail_header_bar(ui, pal, is_bottom, |ui| {
            if is_bottom {
                ui.label(
                    egui::RichText::new(hdr_title.as_ref())
                        .font(fonts::section())
                        .strong()
                        .color(pal.fg_primary),
                );
                widgets::badge(ui, proto_lbl, pal.neutral.fg, pal.neutral.bg, pal.neutral.border);
                widgets::badge(ui, state_lbl, state_role.fg, state_role.bg, state_role.border);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), pal).clicked() {
                        close = true;
                    }
                    if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), pal).clicked() {
                        toggle_dock = true;
                    }
                });
            } else {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    ui.horizontal(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), pal).clicked()
                            {
                                close = true;
                            }
                            if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), pal).clicked() {
                                toggle_dock = true;
                            }
                            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                ui.label(
                                    egui::RichText::new(hdr_title.as_ref())
                                        .font(fonts::section())
                                        .strong()
                                        .color(pal.fg_primary),
                                );
                            });
                        });
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                        widgets::badge(ui, proto_lbl, pal.neutral.fg, pal.neutral.bg, pal.neutral.border);
                        widgets::badge(ui, state_lbl, state_role.fg, state_role.bg, state_role.border);
                    });
                });
            }
        });

        if close {
            self.detail_visible = false;
            self.selected_conn_key = None;
            return;
        }
        if toggle_dock {
            self.detail_dock = match self.detail_dock {
                DetailDock::Right => DetailDock::Bottom,
                DetailDock::Bottom => DetailDock::Right,
            };
        }

        let remote_ip = conn.remote.addr.trim_matches(['[', ']']).to_string();
        let corr = self.ip_correlations.get(&remote_ip).cloned();
        let doh_prov = known_doh_provider(&remote_ip, conn.remote.port);
        let pivot_target = corr
            .as_ref()
            .and_then(|c| c.domain.clone())
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| remote_ip.clone());

        let mut do_pivot_q = false;
        let mut do_pivot_w = false;
        if !pivot_target.is_empty() && doh_prov.is_none() {
            widgets::detail_footer_bar(ui, "bf_conn_detail_footer", pal, |ui| {
                if widgets::flat_button(
                    ui,
                    Some(Icon::Search),
                    t!("browser-forensics.events.pivot-query").as_ref(),
                    pal.accent,
                    pal.accent_hover(),
                    pal.on_accent,
                    None,
                    true,
                )
                .clicked()
                {
                    do_pivot_q = true;
                }
                if widgets::flat_button(
                    ui,
                    Some(Icon::Check),
                    t!("browser-forensics.events.pivot-watch").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border_ctrl),
                    true,
                )
                .clicked()
                {
                    do_pivot_w = true;
                }
            });
        }

        let local_ep = format!("{}:{}", conn.local.addr, conn.local.port);
        let remote_ep = format!("{}:{}", conn.remote.addr, conn.remote.port);
        let proc_str = format!(
            "{} (PID {})",
            conn.process_name.as_deref().unwrap_or("browser.exe"),
            conn.pid
        );
        let dom_str = if let Some(dom) = corr.as_ref().and_then(|c| c.domain.as_deref()) {
            Some(dom.to_string())
        } else {
            doh_prov.map(|p| format!("DoH · {}", p))
        };

        egui::ScrollArea::vertical()
            .id_salt("bf_conn_detail_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 0.0;

                        detail_kv(
                            ui,
                            t!("browser-forensics.live.conn-remote").as_ref(),
                            Some(&remote_ep),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.live.conn-local").as_ref(),
                            Some(&local_ep),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.live.conn-col-domain").as_ref(),
                            dom_str.as_deref(),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.live.conn-col-owner").as_ref(),
                            corr.as_ref().and_then(|c| c.latest_owner.as_deref()),
                            false,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.context.process-name").as_ref(),
                            Some(&proc_str),
                            true,
                            pal,
                        );

                        if let Some(ref cmd) = conn.process_cmdline {
                            if !cmd.is_empty() {
                                ui.add_space(10.0);
                                widgets::detail_code_card(
                                    ui,
                                    t!("browser-forensics.live.conn-cmdline").as_ref(),
                                    Some(cmd.as_str()),
                                    t!("common.click-copy").as_ref(),
                                    pal,
                                    |_| {},
                                );
                            }
                        }

                        if let Some(ref cr) = corr {
                            if !cr.recent_hits.is_empty() {
                                ui.add_space(10.0);
                                let req_lines = cr
                                    .recent_hits
                                    .iter()
                                    .map(|h| {
                                        let st = h.status_code.map(|c| format!("[{}] ", c)).unwrap_or_default();
                                        format!("{}{} {}  ({})", st, h.method, h.url, h.owner_label)
                                    })
                                    .collect::<Vec<_>>()
                                    .join("\n");
                                widgets::detail_code_card(
                                    ui,
                                    t!("browser-forensics.live.conn-related-reqs").as_ref(),
                                    Some(req_lines.as_str()),
                                    t!("common.click-copy").as_ref(),
                                    pal,
                                    |_| {},
                                );
                            }
                        }
                    });
            });

        if do_pivot_w {
            self.add_watch_target(&pivot_target);
        }
        if do_pivot_q {
            self.ctx_process_input = conn
                .process_name
                .unwrap_or_else(|| self.selected_browser.process_name().to_string());
            self.ctx_pid_input = conn.pid.to_string();
            self.pending_pivot_query = Some(pivot_target);
        }
    }

    fn render_event_detail(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        let Some(evt) = self.selected_event_seq.and_then(|seq| {
            self.extension_events
                .iter()
                .zip(self.extension_event_seqs.iter().copied())
                .find(|(_, s)| *s == seq)
                .map(|(e, _)| e.clone())
        }) else {
            self.detail_visible = false;
            return;
        };

        let is_bottom = self.detail_dock == DetailDock::Bottom;
        let (dock_icon, dock_tip_key) = match self.detail_dock {
            DetailDock::Right => (Icon::PanelLeft, "network.toolbar.detail-bottom"),
            DetailDock::Bottom => (Icon::PanelLeftOpen, "network.toolbar.detail-right"),
        };
        let dock_tip = t!(dock_tip_key);
        let mut close = false;
        let mut toggle_dock = false;

        let hdr_title = t!("browser-forensics.events.detail-title");
        let role = if evt.level == AttributionLevel::Confirmed {
            pal.danger
        } else {
            pal.info
        };

        // 1. 固定 Header
        widgets::detail_header_bar(ui, pal, is_bottom, |ui| {
            if is_bottom {
                ui.label(
                    egui::RichText::new(hdr_title.as_ref())
                        .font(fonts::section())
                        .strong()
                        .color(pal.fg_primary),
                );
                widgets::badge(ui, &evt.method, pal.neutral.fg, pal.neutral.bg, pal.neutral.border);
                widgets::badge(ui, &evt.attribution_status, role.fg, role.bg, role.border);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), pal).clicked() {
                        close = true;
                    }
                    if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), pal).clicked() {
                        toggle_dock = true;
                    }
                });
            } else {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    ui.horizontal(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), pal).clicked()
                            {
                                close = true;
                            }
                            if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), pal).clicked() {
                                toggle_dock = true;
                            }
                            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                ui.label(
                                    egui::RichText::new(hdr_title.as_ref())
                                        .font(fonts::section())
                                        .strong()
                                        .color(pal.fg_primary),
                                );
                            });
                        });
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                        widgets::badge(ui, &evt.method, pal.neutral.fg, pal.neutral.bg, pal.neutral.border);
                        widgets::badge(ui, &evt.attribution_status, role.fg, role.bg, role.border);
                    });
                });
            }
        });

        if close {
            self.detail_visible = false;
            self.selected_event_seq = None;
            return;
        }
        if toggle_dock {
            self.detail_dock = match self.detail_dock {
                DetailDock::Right => DetailDock::Bottom,
                DetailDock::Bottom => DetailDock::Right,
            };
        }

        // 2. 钉底快捷下钻操作栏（先于 ScrollArea 添加，占稳底部）
        let host = extract_host_from_url(&evt.url);
        let mut do_pivot_query = false;
        let mut do_pivot_watch = false;
        let mut do_view_ext: Option<String> = None;
        let matched_scanned_ext = evt
            .extension_id
            .as_ref()
            .filter(|id| self.extensions.iter().any(|e| &e.id == *id))
            .cloned();

        if host.is_some() || matched_scanned_ext.is_some() {
            widgets::detail_footer_bar(ui, "bf_event_detail_footer", pal, |ui| {
                if host.is_some() {
                    if widgets::flat_button(
                        ui,
                        Some(Icon::Search),
                        t!("browser-forensics.events.pivot-query").as_ref(),
                        pal.accent,
                        pal.accent_hover(),
                        pal.on_accent,
                        None,
                        true,
                    )
                    .clicked()
                    {
                        do_pivot_query = true;
                    }
                    if widgets::flat_button(
                        ui,
                        Some(Icon::Check),
                        t!("browser-forensics.events.pivot-watch").as_ref(),
                        pal.bg_elev1,
                        pal.hover,
                        pal.fg_primary,
                        Some(pal.border_ctrl),
                        true,
                    )
                    .clicked()
                    {
                        do_pivot_watch = true;
                    }
                }
                if let Some(ref eid) = matched_scanned_ext {
                    if widgets::flat_button(
                        ui,
                        Some(Icon::Cpu),
                        t!("browser-forensics.events.pivot-ext").as_ref(),
                        pal.bg_elev1,
                        pal.hover,
                        pal.fg_primary,
                        Some(pal.border_ctrl),
                        true,
                    )
                    .clicked()
                    {
                        do_view_ext = Some(eid.clone());
                    }
                }
            });
        }

        // 3. 滚动属性明细
        let capture_src = match evt.target_type.as_deref() {
            Some("netlog") => "NetLog (chrome://net-export)",
            Some(tt) if evt.request_id.contains('.') || evt.call_stack.is_some() => tt,
            Some(tt) => tt,
            None => "Helper Extension (webRequest)",
        };
        let time_str = theme::fmt_time_millis(evt.timestamp as i64);
        let ext_display = match (&evt.extension_name, &evt.extension_id) {
            (Some(name), Some(id)) => Some(format!("{} ({})", name, id)),
            (Some(name), None) => Some(name.clone()),
            (None, Some(id)) => Some(id.clone()),
            (None, None) => None,
        };
        let tab_title_display = match (evt.tab_id.filter(|&id| id >= 0), evt.target_title.as_deref()) {
            (Some(tid), Some(title)) if !title.is_empty() => Some(format!("Tab #{} · {}", tid, title)),
            (Some(tid), _) => Some(format!("Tab #{}", tid)),
            (None, Some(title)) if !title.is_empty() => Some(title.to_string()),
            _ => None,
        };
        let frame_display = match (evt.frame_id, evt.document_url.as_deref()) {
            (Some(fid), Some(doc)) if fid > 0 => Some(format!("Frame #{} · {}", fid, doc)),
            (Some(fid), None) if fid > 0 => Some(format!("Frame #{}", fid)),
            (_, Some(doc)) if evt.tab_url.as_deref() != Some(doc) => Some(doc.to_string()),
            _ => None,
        };
        let initiator_display = match (&evt.initiator, &evt.initiator_type) {
            (Some(init), Some(kind)) => Some(format!("{} ({})", init, kind)),
            (Some(init), None) => Some(init.clone()),
            (None, Some(kind)) => Some(kind.clone()),
            (None, None) => None,
        };

        egui::ScrollArea::vertical()
            .id_salt("bf_event_detail_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 0.0;

                        detail_kv(ui, t!("browser-forensics.col.url").as_ref(), Some(&evt.url), true, pal);
                        detail_kv(
                            ui,
                            t!("browser-forensics.context.event-timestamp").as_ref(),
                            Some(&time_str),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.events.capture-source").as_ref(),
                            Some(capture_src),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.events.source-extension").as_ref(),
                            ext_display.as_deref(),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.events.source-tab-title").as_ref(),
                            tab_title_display.as_deref(),
                            false,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.events.source-tab-url").as_ref(),
                            evt.tab_url.as_deref(),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.events.source-frame").as_ref(),
                            frame_display.as_deref(),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.context.event-initiator").as_ref(),
                            initiator_display.as_deref(),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.events.redirect-from").as_ref(),
                            evt.redirect_from.as_deref(),
                            true,
                            pal,
                        );
                        let status_code_str = evt.status_code.map(|c| c.to_string());
                        detail_kv(
                            ui,
                            t!("browser-forensics.live.status-code").as_ref(),
                            status_code_str.as_deref(),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.live.error-reason").as_ref(),
                            evt.error_text.as_deref(),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.events.server-ip").as_ref(),
                            evt.server_ip.as_deref(),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.events.resource-type").as_ref(),
                            evt.resource_type.as_deref(),
                            true,
                            pal,
                        );

                        if let Some(ref stack) = evt.call_stack {
                            if !stack.is_empty() {
                                ui.add_space(10.0);
                                widgets::detail_code_card(
                                    ui,
                                    t!("browser-forensics.events.call-stack").as_ref(),
                                    Some(stack.as_str()),
                                    t!("common.click-copy").as_ref(),
                                    pal,
                                    |_| {},
                                );
                            }
                        }
                    });
            });

        if do_pivot_watch {
            if let Some(ref h) = host {
                self.add_watch_target(h);
            }
        }
        if do_pivot_query {
            if let Some(h) = host {
                self.pending_pivot_query = Some(h);
            }
        }
        if let Some(eid) = do_view_ext {
            self.active_tab = SubTab::Extensions;
            self.selected_ext_id = Some(eid);
            self.detail_visible = true;
        }
    }

    fn render_extension_detail(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        let Some(ext) = self
            .selected_ext_id
            .as_deref()
            .and_then(|id| self.extensions.iter().find(|e| e.id == id))
            .cloned()
        else {
            self.detail_visible = false;
            return;
        };

        let is_bottom = self.detail_dock == DetailDock::Bottom;
        let (dock_icon, dock_tip_key) = match self.detail_dock {
            DetailDock::Right => (Icon::PanelLeft, "network.toolbar.detail-bottom"),
            DetailDock::Bottom => (Icon::PanelLeftOpen, "network.toolbar.detail-right"),
        };
        let dock_tip = t!(dock_tip_key);
        let mut close = false;
        let mut toggle_dock = false;
        let yes = t!("browser-forensics.detail.yes");
        let no = t!("browser-forensics.detail.no");

        // 1. 固定 Header
        widgets::detail_header_bar(ui, pal, is_bottom, |ui| {
            if is_bottom {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(&ext.name)
                            .font(fonts::section())
                            .strong()
                            .color(pal.fg_primary),
                    )
                    .truncate(),
                );
                if ext.enabled {
                    widgets::badge(
                        ui,
                        t!("browser-forensics.enabled").as_ref(),
                        pal.success.fg,
                        pal.success.bg,
                        pal.success.border,
                    );
                } else {
                    widgets::badge(
                        ui,
                        t!("browser-forensics.disabled").as_ref(),
                        pal.neutral.fg,
                        pal.neutral.bg,
                        pal.neutral.border,
                    );
                }
                for f in &ext.risk_flags {
                    let lbl = risk_flag_label(f);
                    widgets::badge(ui, &lbl, pal.warning.fg, pal.warning.bg, pal.warning.border);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), pal).clicked() {
                        close = true;
                    }
                    if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), pal).clicked() {
                        toggle_dock = true;
                    }
                });
            } else {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    ui.horizontal(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), pal).clicked()
                            {
                                close = true;
                            }
                            if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), pal).clicked() {
                                toggle_dock = true;
                            }
                            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(&ext.name)
                                            .font(fonts::section())
                                            .strong()
                                            .color(pal.fg_primary),
                                    )
                                    .truncate(),
                                );
                            });
                        });
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                        if ext.enabled {
                            widgets::badge(
                                ui,
                                t!("browser-forensics.enabled").as_ref(),
                                pal.success.fg,
                                pal.success.bg,
                                pal.success.border,
                            );
                        } else {
                            widgets::badge(
                                ui,
                                t!("browser-forensics.disabled").as_ref(),
                                pal.neutral.fg,
                                pal.neutral.bg,
                                pal.neutral.border,
                            );
                        }
                        for f in &ext.risk_flags {
                            let lbl = risk_flag_label(f);
                            widgets::badge(ui, &lbl, pal.warning.fg, pal.warning.bg, pal.warning.border);
                        }
                    });
                });
            }
        });

        if close {
            self.detail_visible = false;
            self.selected_ext_id = None;
            return;
        }
        if toggle_dock {
            self.detail_dock = match self.detail_dock {
                DetailDock::Right => DetailDock::Bottom,
                DetailDock::Bottom => DetailDock::Right,
            };
        }

        // 钉底操作栏：一键打开扩展目录 + 复制扩展 ID
        let ext_path_buf = ext.path.clone();
        let ext_id_copy = ext.id.clone();
        widgets::detail_footer_bar(ui, "bf_ext_detail_footer", pal, |ui| {
            if ext_path_buf.exists()
                && widgets::flat_button(
                    ui,
                    Some(Icon::AppWindow),
                    t!("browser-forensics.detail.open-folder").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border_ctrl),
                    true,
                )
                .clicked()
            {
                open_folder_in_explorer(&ext_path_buf);
            }
            if widgets::flat_button(
                ui,
                Some(Icon::Copy),
                t!("browser-forensics.detail.copy-ext-id").as_ref(),
                pal.bg_elev1,
                pal.hover,
                pal.fg_primary,
                Some(pal.border_ctrl),
                true,
            )
            .clicked()
            {
                ui.ctx().copy_text(ext_id_copy.clone());
            }
        });

        // 2. 对称滚动正文
        egui::ScrollArea::vertical()
            .id_salt("bf_ext_detail_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 0.0;

                        detail_kv(ui, "ID", Some(&ext.id), true, pal);
                        detail_kv(
                            ui,
                            t!("browser-forensics.col.version").as_ref(),
                            Some(&ext.version),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.detail.description").as_ref(),
                            ext.description.as_deref(),
                            false,
                            pal,
                        );
                        let path_str = ext.path.display().to_string();
                        detail_kv(
                            ui,
                            t!("browser-forensics.detail.path").as_ref(),
                            Some(&path_str),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.detail.install-source").as_ref(),
                            ext.install_source.as_deref(),
                            false,
                            pal,
                        );
                        let inst_time = ext.install_time.as_deref().map(format_rfc3339);
                        detail_kv(
                            ui,
                            t!("browser-forensics.detail.install-time").as_ref(),
                            inst_time.as_deref(),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.detail.update-url").as_ref(),
                            ext.update_url.as_deref(),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.detail.has-content-scripts").as_ref(),
                            Some(if ext.has_content_scripts {
                                yes.as_ref()
                            } else {
                                no.as_ref()
                            }),
                            false,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.detail.has-background").as_ref(),
                            Some(if ext.has_background { yes.as_ref() } else { no.as_ref() }),
                            false,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.detail.preferences-tampered").as_ref(),
                            Some(if ext.preferences_tampered {
                                yes.as_ref()
                            } else {
                                no.as_ref()
                            }),
                            false,
                            pal,
                        );

                        if !ext.permissions.is_empty() {
                            ui.add_space(10.0);
                            ui.label(
                                egui::RichText::new(t!("browser-forensics.detail.permissions").as_ref())
                                    .font(fonts::caption())
                                    .strong()
                                    .color(pal.fg_secondary),
                            );
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = egui::vec2(4.0, 4.0);
                                for perm in &ext.permissions {
                                    widgets::badge(ui, perm, pal.neutral.fg, pal.neutral.bg, pal.neutral.border);
                                }
                            });
                        }

                        if !ext.host_permissions.is_empty() {
                            ui.add_space(10.0);
                            ui.label(
                                egui::RichText::new(t!("browser-forensics.detail.host-permissions").as_ref())
                                    .font(fonts::caption())
                                    .strong()
                                    .color(pal.fg_secondary),
                            );
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = egui::vec2(4.0, 4.0);
                                for perm in &ext.host_permissions {
                                    widgets::badge(ui, perm, pal.warning.fg, pal.warning.bg, pal.warning.border);
                                }
                            });
                        }

                        if !ext.ioc_matches.is_empty() {
                            ui.add_space(10.0);
                            ui.label(
                                egui::RichText::new(t!("browser-forensics.detail.ioc-matches").as_ref())
                                    .font(fonts::caption())
                                    .strong()
                                    .color(pal.danger.fg),
                            );
                            ui.add_space(4.0);
                            for m in &ext.ioc_matches {
                                ui.horizontal(|ui| {
                                    widgets::badge(ui, &m.ioc_type, pal.danger.fg, pal.danger.bg, pal.danger.border);
                                    ui.label(
                                        egui::RichText::new(&m.value)
                                            .font(fonts::mono_caption())
                                            .color(pal.fg_primary),
                                    );
                                });
                            }
                        }
                    });
            });
    }

    fn render_download_detail(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        let Some(dl) = self
            .selected_download_idx
            .and_then(|idx| self.downloads.get(idx))
            .cloned()
        else {
            self.detail_visible = false;
            return;
        };

        let is_bottom = self.detail_dock == DetailDock::Bottom;
        let (dock_icon, dock_tip_key) = match self.detail_dock {
            DetailDock::Right => (Icon::PanelLeft, "network.toolbar.detail-bottom"),
            DetailDock::Bottom => (Icon::PanelLeftOpen, "network.toolbar.detail-right"),
        };
        let dock_tip = t!(dock_tip_key);
        let mut close = false;
        let mut toggle_dock = false;
        let yes = t!("browser-forensics.detail.yes");
        let no = t!("browser-forensics.detail.no");

        // 1. 固定 Header
        widgets::detail_header_bar(ui, pal, is_bottom, |ui| {
            let role = danger_role(&dl.danger_type, pal);
            if is_bottom {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(&dl.filename)
                            .font(fonts::section())
                            .strong()
                            .color(pal.fg_primary),
                    )
                    .truncate(),
                );
                widgets::badge(ui, danger_label(&dl.danger_type), role.fg, role.bg, role.border);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), pal).clicked() {
                        close = true;
                    }
                    if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), pal).clicked() {
                        toggle_dock = true;
                    }
                });
            } else {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    ui.horizontal(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), pal).clicked()
                            {
                                close = true;
                            }
                            if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), pal).clicked() {
                                toggle_dock = true;
                            }
                            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(&dl.filename)
                                            .font(fonts::section())
                                            .strong()
                                            .color(pal.fg_primary),
                                    )
                                    .truncate(),
                                );
                            });
                        });
                    });
                    widgets::badge(ui, danger_label(&dl.danger_type), role.fg, role.bg, role.border);
                });
            }
        });

        if close {
            self.detail_visible = false;
            self.selected_download_idx = None;
            return;
        }
        if toggle_dock {
            self.detail_dock = match self.detail_dock {
                DetailDock::Right => DetailDock::Bottom,
                DetailDock::Bottom => DetailDock::Right,
            };
        }

        let dl_host = extract_host_from_url(&dl.download_url);
        let mut dl_pivot_query = false;
        if dl_host.is_some() {
            widgets::detail_footer_bar(ui, "bf_dl_detail_footer", pal, |ui| {
                if widgets::flat_button(
                    ui,
                    Some(Icon::Search),
                    t!("browser-forensics.events.pivot-query").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border_ctrl),
                    true,
                )
                .clicked()
                {
                    dl_pivot_query = true;
                }
            });
        }
        if dl_pivot_query {
            if let Some(h) = dl_host {
                self.pending_pivot_query = Some(h);
            }
        }

        // 2. 对称滚动正文
        egui::ScrollArea::vertical()
            .id_salt("bf_dl_detail_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 0.0;

                        detail_kv(
                            ui,
                            t!("browser-forensics.detail.target-path").as_ref(),
                            Some(&dl.local_path),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.detail.url").as_ref(),
                            Some(&dl.download_url),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.col.referrer").as_ref(),
                            dl.referrer.as_deref(),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.detail.tab-url").as_ref(),
                            dl.tab_url.as_deref(),
                            true,
                            pal,
                        );
                        let end_ts = dl.end_time.as_deref().map(format_rfc3339);
                        detail_kv(
                            ui,
                            t!("browser-forensics.detail.end-time").as_ref(),
                            end_ts.as_deref(),
                            true,
                            pal,
                        );
                        let sz = dl.total_bytes.filter(|&b| b > 0).map(|b| theme::fmt_bytes(b as u64));
                        detail_kv(ui, t!("browser-forensics.col.size").as_ref(), sz.as_deref(), true, pal);
                        detail_kv(
                            ui,
                            t!("browser-forensics.col.opened").as_ref(),
                            Some(if dl.opened { yes.as_ref() } else { no.as_ref() }),
                            false,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("browser-forensics.detail.interrupt-reason").as_ref(),
                            dl.interrupt_reason.as_deref(),
                            false,
                            pal,
                        );
                        if dl.url_chain.len() > 1 {
                            ui.add_space(10.0);
                            let chain_str = dl
                                .url_chain
                                .iter()
                                .enumerate()
                                .map(|(i, u)| format!("{}. {}", i + 1, u))
                                .collect::<Vec<_>>()
                                .join("\n");
                            widgets::detail_code_card(
                                ui,
                                t!("browser-forensics.detail.url-chain").as_ref(),
                                Some(chain_str.as_str()),
                                t!("common.click-copy").as_ref(),
                                pal,
                                |_| {},
                            );
                        }
                    });
            });
    }

    // ── 安装 Helper Extension 引导弹窗 ──────────────────────

    fn render_install_helper_dialog(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        pal: &Palette,
    ) {
        let mut open = self.install_dialog_open;
        let mut switch_install_browser: Option<BrowserKind> = None;
        let mut do_install_nmh = false;
        let mut do_copy_path = false;
        let mut do_open_ext_page = false;
        let mut do_reconnect = false;
        let mut do_save_cleanup = false;
        let mut do_manual_uninstall = false;
        let mut dismiss_modal_notice = false;

        if self.install_nmh_checked_for != Some(self.install_browser) {
            self.trigger_check_nmh(rt, self.install_browser);
        }

        let helper_path = (BrowserForensicsService { ctx }).helper_extension_path();
        let nmh_reg = self
            .install_nmh_registered
            .filter(|(b, _)| *b == self.install_browser)
            .map(|(_, ok)| ok);
        let modal_notice_snap = self.modal_notice.clone();

        let mut close_clicked = false;

        let ih_title = t!("browser-forensics.install-helper.title");
        widgets::show_modal(
            ui.ctx(),
            pal,
            widgets::ModalConfig {
                id: "bf_install_helper_dlg",
                title: ih_title.as_ref(),
                icon: Some(Icon::Download),
                icon_color: Some(pal.accent),
                width: 560.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                // ── 顶部固定实时连接状态条（不用滚动即可一眼确认扩展与 NMH 状态）──
                egui::Frame::new()
                    .fill(pal.bg_subtle)
                    .stroke(egui::Stroke::new(1.0, pal.border))
                    .corner_radius(egui::CornerRadius::same(metrics::RADIUS_CTRL))
                    .inner_margin(egui::Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            ui.label(
                                egui::RichText::new(t!("browser-forensics.connection.status-label").as_ref())
                                    .font(fonts::caption())
                                    .strong()
                                    .color(pal.fg_secondary),
                            );
                            if self.ext_conn_status.connected {
                                widgets::badge(
                                    ui,
                                    t!("browser-forensics.connection.connected").as_ref(),
                                    pal.success.fg,
                                    pal.success.bg,
                                    pal.success.border,
                                );
                            } else {
                                widgets::badge(
                                    ui,
                                    t!("browser-forensics.connection.disconnected").as_ref(),
                                    pal.warning.fg,
                                    pal.warning.bg,
                                    pal.warning.border,
                                );
                            }
                            if let Some(registered) = nmh_reg {
                                let (nmh_txt, nmh_role) = if registered {
                                    (t!("browser-forensics.connection.nmh-registered"), pal.success)
                                } else {
                                    (t!("browser-forensics.connection.nmh-unregistered"), pal.neutral)
                                };
                                widgets::badge(ui, nmh_txt.as_ref(), nmh_role.fg, nmh_role.bg, nmh_role.border);
                            }

                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let btn_lbl = if self.ext_reconnecting {
                                    t!("browser-forensics.connection.reconnecting")
                                } else {
                                    t!("browser-forensics.install-helper.step-reconnect-btn")
                                };
                                if widgets::flat_button(
                                    ui,
                                    Some(Icon::Refresh),
                                    btn_lbl.as_ref(),
                                    pal.bg_elev1,
                                    pal.hover,
                                    pal.accent,
                                    Some(pal.border_ctrl),
                                    !self.ext_reconnecting,
                                )
                                .clicked()
                                    && !self.ext_reconnecting
                                {
                                    do_reconnect = true;
                                }
                            });
                        });
                    });

                // ── 弹窗内就近提示条（彻底消除提示显示在遮罩后方导致误以为点击无效的问题）──
                if let Some(ref notice) = modal_notice_snap {
                    if render_notice_bar(ui, notice, pal, true) {
                        dismiss_modal_notice = true;
                    }
                }

                egui::ScrollArea::vertical()
                    .id_salt("bf_install_helper_scroll")
                    .max_height(410.0)
                    .show(ui, |ui| {
                        // Step 1: 选择目标浏览器
                        ui.label(
                            egui::RichText::new(t!("browser-forensics.install-helper.step-browser").as_ref())
                                .font(fonts::table())
                                .strong()
                                .color(pal.fg_primary),
                        );
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            let browsers = BrowserKind::all();
                            let labels: Vec<&str> = browsers.iter().map(|b| b.display_name()).collect();
                            let active_idx = browsers.iter().position(|b| *b == self.install_browser).unwrap_or(0);
                            if let Some(next_i) = widgets::segmented_control(ui, &labels, active_idx, pal) {
                                if let Some(&kind) = browsers.get(next_i) {
                                    switch_install_browser = Some(kind);
                                }
                            }
                        });

                        ui.add_space(8.0);

                        // Step 2: 注册 Native Messaging Host
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(t!("browser-forensics.install-helper.step-nmh").as_ref())
                                    .font(fonts::table())
                                    .strong()
                                    .color(pal.fg_primary),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if widgets::flat_button(
                                    ui,
                                    Some(Icon::Check),
                                    t!("browser-forensics.install-helper.step-nmh-btn").as_ref(),
                                    pal.accent,
                                    pal.accent_hover(),
                                    pal.on_accent,
                                    None,
                                    true,
                                )
                                .clicked()
                                {
                                    do_install_nmh = true;
                                }
                            });
                        });

                        // 高级选项：自定义扩展 ID
                        if widgets::ghost_action_button(
                            ui,
                            t!("browser-forensics.install-helper.advanced-toggle").as_ref(),
                            pal.fg_secondary,
                            pal,
                        )
                        .clicked()
                        {
                            self.install_show_advanced = !self.install_show_advanced;
                        }
                        if self.install_show_advanced {
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(
                                    t!("browser-forensics.install-helper.advanced-extid-desc").as_ref(),
                                )
                                .font(fonts::caption())
                                .color(pal.fg_tertiary),
                            );
                            widgets::text_input(
                                ui,
                                &mut self.install_ext_id_override,
                                360.0,
                                "32 chars a-p",
                                true,
                                pal,
                            );
                        }

                        ui.add_space(8.0);

                        // Step 3: 复制扩展目录路径
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(t!("browser-forensics.install-helper.step-path").as_ref())
                                    .font(fonts::table())
                                    .strong()
                                    .color(pal.fg_primary),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if widgets::flat_button(
                                    ui,
                                    Some(Icon::Copy),
                                    t!("browser-forensics.install-helper.step-path-btn").as_ref(),
                                    pal.bg_elev1,
                                    pal.hover,
                                    pal.fg_primary,
                                    Some(pal.border_ctrl),
                                    true,
                                )
                                .clicked()
                                {
                                    do_copy_path = true;
                                }
                            });
                        });
                        ui.label(
                            egui::RichText::new(&helper_path)
                                .font(fonts::mono_caption())
                                .color(pal.fg_tertiary),
                        );

                        ui.add_space(8.0);

                        // Step 4: 打开浏览器扩展页并加载解压扩展
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(t!("browser-forensics.install-helper.step-open").as_ref())
                                    .font(fonts::table())
                                    .strong()
                                    .color(pal.fg_primary),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if widgets::flat_button(
                                    ui,
                                    None,
                                    t!("browser-forensics.install-helper.step-open-btn").as_ref(),
                                    pal.bg_elev1,
                                    pal.hover,
                                    pal.fg_primary,
                                    Some(pal.border_ctrl),
                                    true,
                                )
                                .clicked()
                                {
                                    do_open_ext_page = true;
                                }
                            });
                        });
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(t!("browser-forensics.install-helper.step-load-desc").as_ref())
                                    .font(fonts::caption())
                                    .color(pal.fg_tertiary),
                            )
                            .wrap(),
                        );

                        ui.add_space(8.0);

                        // Step 5: 验证扩展连接状态
                        ui.label(
                            egui::RichText::new(t!("browser-forensics.install-helper.step-reconnect").as_ref())
                                .font(fonts::table())
                                .strong()
                                .color(pal.fg_primary),
                        );
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(
                                    t!("browser-forensics.install-helper.step-reconnect-desc").as_ref(),
                                )
                                .font(fonts::caption())
                                .color(pal.fg_tertiary),
                            )
                            .wrap(),
                        );

                        ui.add_space(10.0);
                        widgets::separator(ui, pal.border);
                        ui.add_space(8.0);

                        // 自动清理超时 + 手动卸载
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            ui.label(
                                egui::RichText::new(t!("browser-forensics.install-helper.cleanup-title").as_ref())
                                    .font(fonts::table())
                                    .color(pal.fg_primary),
                            );
                            widgets::text_input(ui, &mut self.cleanup_timeout_input, 68.0, "60", true, pal);
                            ui.label(
                                egui::RichText::new(t!("browser-forensics.install-helper.cleanup-unit").as_ref())
                                    .font(fonts::caption())
                                    .color(pal.fg_tertiary),
                            );
                            if widgets::flat_button(
                                ui,
                                Some(Icon::Check),
                                t!("common.confirm").as_ref(),
                                pal.bg_elev1,
                                pal.hover,
                                pal.fg_primary,
                                Some(pal.border_ctrl),
                                true,
                            )
                            .clicked()
                            {
                                do_save_cleanup = true;
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if widgets::flat_button(
                                    ui,
                                    Some(Icon::Trash),
                                    t!("browser-forensics.install-helper.manual-cleanup-btn").as_ref(),
                                    pal.danger.bg,
                                    pal.hover,
                                    pal.danger.fg,
                                    Some(pal.danger.border),
                                    true,
                                )
                                .clicked()
                                {
                                    do_manual_uninstall = true;
                                }
                            });
                        });
                    });
            },
            |ui| {
                if widgets::flat_button(
                    ui,
                    None,
                    t!("common.close").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border_ctrl),
                    true,
                )
                .clicked()
                {
                    close_clicked = true;
                }
            },
        );
        if close_clicked {
            open = false;
        }
        if dismiss_modal_notice {
            self.dismiss_modal_notice();
        }
        if let Some(next_b) = switch_install_browser {
            self.install_browser = next_b;
            self.trigger_check_nmh(rt, next_b);
        }

        if do_install_nmh {
            let ext_override = self.install_ext_id_override.trim();
            let valid_override = ext_override.is_empty()
                || (ext_override.len() == 32 && ext_override.chars().all(|c| ('a'..='p').contains(&c)));
            if !valid_override {
                self.push_notice(
                    NoticeKind::Error,
                    t!("browser-forensics.install-helper.step-nmh-id-invalid").to_string(),
                );
            } else {
                let ov = if ext_override.is_empty() {
                    None
                } else {
                    Some(ext_override.to_string())
                };
                let browser = self.install_browser;
                let tx = self.msg_tx.clone();
                rt.spawn(async move {
                    match BrowserForensicsService::install_native_messaging_host(browser, ov).await {
                        Ok(_) => {
                            let _ = tx.send(BrowserForensicsMsg::NmhStatus {
                                browser,
                                registered: true,
                            });
                            let _ = tx.send(BrowserForensicsMsg::Feedback(
                                t!("browser-forensics.install-helper.step-nmh-success").to_string(),
                            ));
                        }
                        Err(e) => {
                            let _ = tx.send(BrowserForensicsMsg::Error(e.to_string()));
                        }
                    }
                });
            }
        }
        if do_copy_path {
            ui.ctx().copy_text(helper_path);
            self.push_notice(
                NoticeKind::Success,
                t!("browser-forensics.install-helper.step-path-success").to_string(),
            );
        }
        if do_open_ext_page {
            let browser = self.install_browser;
            let tx = self.msg_tx.clone();
            rt.spawn(async move {
                match BrowserForensicsService::open_extensions_page(browser).await {
                    Ok(()) => {
                        let _ = tx.send(BrowserForensicsMsg::Feedback(
                            t!("browser-forensics.install-helper.step-open-success").to_string(),
                        ));
                    }
                    Err(e) => {
                        let _ = tx.send(BrowserForensicsMsg::Error(e.to_string()));
                    }
                }
            });
        }
        if do_reconnect {
            let browser = self.install_browser;
            self.trigger_reconnect_extension(ctx, rt, browser);
        }
        if do_save_cleanup {
            if let Ok(mins) = self.cleanup_timeout_input.trim().parse::<u32>() {
                set_self_cleanup_timeout(mins);
                self.push_notice(
                    NoticeKind::Success,
                    format!(
                        "{}: {} {}",
                        t!("browser-forensics.install-helper.cleanup-title"),
                        mins,
                        t!("browser-forensics.install-helper.cleanup-unit")
                    ),
                );
            }
        }
        if do_manual_uninstall {
            let ctx_c = ctx.clone();
            let tx = self.msg_tx.clone();
            let current_browser = self.install_browser;
            rt.spawn(async move {
                let svc = BrowserForensicsService { ctx: &ctx_c };
                let outcome = svc.cleanup_browser_helper().await;
                let _ = tx.send(BrowserForensicsMsg::NmhStatus {
                    browser: current_browser,
                    registered: false,
                });
                let detail = if !outcome.nmh_removed_browsers.is_empty() {
                    format!(
                        "{} ({})",
                        t!("browser-forensics.install-helper.manual-cleanup-success"),
                        outcome.nmh_removed_browsers.join(", ")
                    )
                } else {
                    t!("browser-forensics.install-helper.manual-cleanup-success").to_string()
                };
                let _ = tx.send(BrowserForensicsMsg::Feedback(detail));
            });
        }

        if !open && self.install_dialog_open {
            self.modal_notice = None;
        }
        self.install_dialog_open = open;
    }

    // ── 底部统计栏 ─────────────────────────────────────────

    pub fn render_stats_bar(&self, ui: &mut egui::Ui) {
        let pal = dtheme::palette();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            ui.label(
                egui::RichText::new(format!(
                    "{}: {}",
                    t!("browser-forensics.extensions"),
                    self.extensions.len()
                ))
                .font(fonts::caption())
                .color(pal.fg_secondary),
            );
            widgets::vsep(ui, &pal);
            ui.label(
                egui::RichText::new(format!("{}: {}", t!("browser-forensics.history"), self.history.len()))
                    .font(fonts::caption())
                    .color(pal.fg_secondary),
            );
            widgets::vsep(ui, &pal);
            ui.label(
                egui::RichText::new(format!(
                    "{}: {}",
                    t!("browser-forensics.downloads"),
                    self.downloads.len()
                ))
                .font(fonts::caption())
                .color(pal.fg_secondary),
            );
            widgets::vsep(ui, &pal);
            ui.label(
                egui::RichText::new(format!("{}: {}", t!("browser-forensics.tabs"), self.tabs.len()))
                    .font(fonts::caption())
                    .color(pal.fg_secondary),
            );
            widgets::vsep(ui, &pal);
            ui.label(
                egui::RichText::new(
                    t!(
                        "browser-forensics.live.stats-conns",
                        count = self.active_browser_conn_count
                    )
                    .as_ref(),
                )
                .font(fonts::caption())
                .color(pal.fg_secondary),
            );
            widgets::vsep(ui, &pal);
            ui.label(
                egui::RichText::new(
                    t!(
                        "browser-forensics.context.extension-events-count",
                        count = self.extension_events.len()
                    )
                    .as_ref(),
                )
                .font(fonts::caption())
                .color(pal.fg_secondary),
            );

            // 右侧：CDP 抓包状态 + Helper Extension 连接状态（从顶栏收拢至此，保持工具栏整洁）
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;

                if self.ext_conn_status.connected {
                    widgets::badge(
                        ui,
                        t!("browser-forensics.connection.connected").as_ref(),
                        pal.success.fg,
                        pal.success.bg,
                        pal.success.border,
                    );
                } else {
                    widgets::badge(
                        ui,
                        t!("browser-forensics.connection.disconnected").as_ref(),
                        pal.neutral.fg,
                        pal.neutral.bg,
                        pal.neutral.border,
                    );
                }

                widgets::vsep(ui, &pal);

                let (cdp_text, cdp_role) = match &self.cdp_state {
                    CdpUiState::Idle => (t!("browser-forensics.cdp.status-idle").to_string(), pal.neutral),
                    CdpUiState::NoPort => (t!("browser-forensics.cdp.status-no-port").to_string(), pal.neutral),
                    CdpUiState::Ready { port, .. } => (
                        format!("{} :{}", t!("browser-forensics.cdp.status-ready"), port),
                        pal.info,
                    ),
                    CdpUiState::Starting => (t!("browser-forensics.cdp.status-starting").to_string(), pal.info),
                    CdpUiState::Running { port, .. } => (
                        format!("{} :{}", t!("browser-forensics.cdp.status-running"), port),
                        pal.success,
                    ),
                    CdpUiState::Stopping => (t!("browser-forensics.cdp.status-stopping").to_string(), pal.warning),
                    CdpUiState::LaunchingBrowser => (t!("browser-forensics.cdp.launching").to_string(), pal.info),
                    CdpUiState::Error(_) => (t!("browser-forensics.cdp.status-error").to_string(), pal.danger),
                };
                widgets::badge(ui, &cdp_text, cdp_role.fg, cdp_role.bg, cdp_role.border);
            });
        });
    }

    fn collect_risk_flags(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for ext in &self.extensions {
            for f in &ext.risk_flags {
                if seen.insert(f.clone()) {
                    out.push(f.clone());
                }
            }
        }
        out
    }
}

// ── 辅助函数 ───────────────────────────────────────────────

fn format_event_owner_summary(e: &ExtensionAttributionPayload) -> (String, bool) {
    if let Some(ref name) = e.extension_name {
        return (name.clone(), true);
    }
    if let Some(ref id) = e.extension_id {
        return (id.clone(), true);
    }
    if let Some(tid) = e.tab_id.filter(|&id| id >= 0) {
        let tab_desc = e
            .target_title
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(e.tab_url.as_deref().filter(|s| !s.is_empty()))
            .or(e.initiator.as_deref())
            .unwrap_or("-");
        return (format!("Tab #{} · {}", tid, tab_desc), false);
    }
    if let Some(ref title) = e.target_title {
        if !title.is_empty() {
            return (title.clone(), false);
        }
    }
    if let Some(ref tab_url) = e.tab_url {
        if !tab_url.is_empty() {
            return (tab_url.clone(), false);
        }
    }
    if let Some(ref init) = e.initiator {
        if !init.is_empty() {
            return (init.clone(), init.starts_with("chrome-extension://"));
        }
    }
    ("-".to_string(), false)
}

fn classify_req_type(rt: Option<&str>) -> ReqTypeFilter {
    let Some(s) = rt else {
        return ReqTypeFilter::Other;
    };
    let lower = s.to_ascii_lowercase();
    match lower.as_str() {
        "main_frame" | "sub_frame" | "document" => ReqTypeFilter::DocFrame,
        "xmlhttprequest" | "xhr" | "fetch" | "ping" | "csp_report" => ReqTypeFilter::XhrFetch,
        "script" => ReqTypeFilter::Script,
        "image" | "media" | "font" | "stylesheet" => ReqTypeFilter::Media,
        _ => ReqTypeFilter::Other,
    }
}

fn short_resource_type_label(rt: Option<&str>) -> &'static str {
    let Some(s) = rt else {
        return "-";
    };
    match s.to_ascii_lowercase().as_str() {
        "main_frame" | "document" => "Doc",
        "sub_frame" => "iframe",
        "xmlhttprequest" | "xhr" => "XHR",
        "fetch" => "Fetch",
        "script" => "JS",
        "stylesheet" => "CSS",
        "image" => "Img",
        "font" => "Font",
        "media" => "Media",
        "websocket" => "WS",
        "ping" => "Ping",
        "dns_resolve" => "DNS",
        "url_request" => "HTTP",
        _ => "Other",
    }
}

fn conn_state_str(state: ConnState) -> &'static str {
    let s = state.as_str();
    if s.is_empty() {
        "-"
    } else {
        s
    }
}

fn conn_state_role(state: ConnState, is_current: bool, pal: &Palette) -> RoleColors {
    if !is_current {
        return pal.neutral;
    }
    match state {
        ConnState::Established => pal.success,
        ConnState::SynSent | ConnState::SynRcvd => pal.info,
        ConnState::CloseWait => pal.warning,
        _ => pal.neutral,
    }
}

fn known_doh_provider(ip: &str, port: u16) -> Option<&'static str> {
    if !matches!(port, 53 | 443 | 853) {
        return None;
    }
    match ip {
        "223.5.5.5" | "223.6.6.6" | "2400:3200::1" | "2400:3200:baba::1" => Some("AliDNS"),
        "119.29.29.29" | "1.12.12.12" | "120.53.53.53" => Some("DNSPod"),
        "1.1.1.1" | "1.0.0.1" | "2606:4700:4700::1111" | "2606:4700:4700::1001" => Some("Cloudflare"),
        "8.8.8.8" | "8.8.4.4" | "2001:4860:4860::8888" | "2001:4860:4860::8844" => Some("Google"),
        "9.9.9.9" | "149.112.112.112" => Some("Quad9"),
        "208.67.222.222" | "208.67.220.220" => Some("OpenDNS"),
        "180.76.76.76" => Some("BaiduDNS"),
        _ => None,
    }
}

fn render_notice_bar(ui: &mut egui::Ui, notice: &TimedNotice, pal: &Palette, rounded: bool) -> bool {
    let (role, ic) = match notice.kind {
        NoticeKind::Info => (pal.info, Icon::Activity),
        NoticeKind::Success => (pal.success, Icon::Check),
        NoticeKind::Warning => (pal.warning, Icon::Bell),
        NoticeKind::Error => (pal.danger, Icon::Bell),
    };
    let mut dismiss = false;
    let rad = if rounded {
        egui::CornerRadius::same(metrics::RADIUS_CTRL)
    } else {
        egui::CornerRadius::ZERO
    };
    egui::Frame::new()
        .fill(role.bg)
        .stroke(egui::Stroke::new(1.0, role.border))
        .corner_radius(rad)
        .inner_margin(egui::Margin::symmetric(12, 6))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let (ir, _) = ui.allocate_exact_size(egui::Vec2::splat(14.0), egui::Sense::hover());
                crate::design::icon::draw(ui, ic, ir.center(), 13.5, role.fg);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), pal).clicked() {
                        dismiss = true;
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(
                            egui::Label::new(egui::RichText::new(&notice.text).font(fonts::table()).color(role.fg))
                                .wrap(),
                        );
                    });
                });
            });
        });
    dismiss
}

fn extract_host_from_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    for skip in [
        "chrome-extension://",
        "chrome://",
        "edge://",
        "about:",
        "data:",
        "blob:",
        "file:",
    ] {
        if lower.starts_with(skip) {
            return None;
        }
    }
    let after_scheme = if let Some(idx) = trimmed.find("://") {
        &trimmed[idx + 3..]
    } else {
        trimmed
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if host_port.starts_with('[') {
        host_port.split(']').next().map(|s| s.trim_start_matches('['))?
    } else {
        host_port.split(':').next()?
    };
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn open_folder_in_explorer(path: &Path) {
    let _ = std::process::Command::new("explorer").arg(path).spawn();
}

fn render_empty_state(ui: &mut egui::Ui, title: &str, hint: &str, pal: &Palette) {
    widgets::empty_state(ui, pal, Icon::Search, title, hint);
}

fn detail_kv(ui: &mut egui::Ui, label: &str, val: Option<&str>, mono: bool, pal: &Palette) {
    widgets::detail_kv_row(ui, label, val, mono, t!("common.click-copy").as_ref(), pal);
}

fn format_rfc3339(ts: &str) -> String {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(ts) {
        dt.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string()
    } else {
        ts.to_string()
    }
}

fn history_range_webkit_since(range: HistoryRange) -> Option<i64> {
    let secs = match range {
        HistoryRange::All => return None,
        HistoryRange::OneHour => 3_600,
        HistoryRange::OneDay => 86_400,
        HistoryRange::SevenDays => 7 * 86_400,
    };
    let unix_ms = chrono::Utc::now().timestamp_millis() - secs * 1000;
    Some((unix_ms + 11_644_473_600_000) * 1000)
}

fn risk_flag_label(flag: &str) -> String {
    match flag {
        "high_privilege_combo" => t!("browser-forensics.risk.high-privilege-combo").to_string(),
        "broad_host_access" => t!("browser-forensics.risk.broad-host-access").to_string(),
        "content_script_inject" => t!("browser-forensics.risk.content-script-inject").to_string(),
        "side_loaded" => t!("browser-forensics.risk.side-loaded").to_string(),
        "unknown_update_url" => t!("browser-forensics.risk.unknown-update-url").to_string(),
        "preferences_tampered" => t!("browser-forensics.risk.preferences-tampered").to_string(),
        "recently_installed" => t!("browser-forensics.risk.recently-installed").to_string(),
        "source_domain_match" => t!("browser-forensics.risk.source-domain-match").to_string(),
        "update_url_domain_match" => t!("browser-forensics.risk.update-url-domain-match").to_string(),
        other => other.to_string(),
    }
}

fn attribution_level_badge(level: AttributionLevel, pal: &Palette) -> (std::borrow::Cow<'static, str>, RoleColors) {
    match level {
        AttributionLevel::Confirmed => (t!("browser-forensics.context.confidence.confirmed"), pal.danger),
        AttributionLevel::Probable => (t!("browser-forensics.context.confidence.probable"), pal.warning),
        AttributionLevel::Possible => (t!("browser-forensics.context.confidence.possible"), pal.info),
    }
}

fn danger_label(d: &DangerType) -> &'static str {
    match d {
        DangerType::NotDangerous => "Safe",
        DangerType::DangerousUrl => "DangerousUrl",
        DangerType::DangerousContent => "DangerousContent",
        DangerType::DangerousHost => "DangerousHost",
        DangerType::UncommonUrl => "UncommonUrl",
        DangerType::PotentiallyUnwanted => "PUA",
        DangerType::AllowlistedByPolicy => "Allowlisted",
        DangerType::Unknown => "Unknown",
    }
}

fn is_danger_high(d: &DangerType) -> bool {
    matches!(
        d,
        DangerType::DangerousUrl | DangerType::DangerousContent | DangerType::DangerousHost
    )
}

fn danger_role(d: &DangerType, pal: &Palette) -> RoleColors {
    match d {
        DangerType::NotDangerous | DangerType::AllowlistedByPolicy => pal.success,
        DangerType::UncommonUrl | DangerType::PotentiallyUnwanted | DangerType::Unknown => pal.warning,
        DangerType::DangerousUrl | DangerType::DangerousContent | DangerType::DangerousHost => pal.danger,
    }
}
