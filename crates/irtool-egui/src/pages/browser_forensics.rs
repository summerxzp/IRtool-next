//! 浏览器取证页（Browser Forensics）—— P6-9 范式页迁移。
//!
//! 严格遵循 `design::tokens` / `design::fonts` / `design::widgets` / `design::table` / `rust_i18n::t!()`：
//! - 补齐与 React 版的全部核心差距：**CDP 远程调试抓包控制**（探测/启动调试浏览器/启停抓包）、
//!   **Helper Extension 连接状态与 6 步安装/清理向导弹窗**、**上下文归因主视图**（Watch Targets 下发、
//!   域名/进程归因查询、实时扩展归因事件流 `TableShell`、接通 `AppEvent::ExtensionAttribution` 与
//!   `AppEvent::BrowserMaliciousConnection`）、**时间锚点历史归因（Immediate/Nearby/Recent）**；
//! - 5 张表格全部升级 `TableShell`（列宽/排序/密度持久化、零分配预格式化行闭包、右键复制菜单）；
//! - 详情面板支持 `DetailDock::Right / Bottom` 切换，零硬编码色值、零裸字号、零裸 Unicode 符号。

use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::time::Instant;

use eframe::egui;
use irtool_browser_forensics::{
    AttributionLevel, BrowserKind, BrowserProfile, DangerType, DomainAttribution, DownloadAttribution, DownloadInfo,
    EvidenceObject, ExtensionInfo, ExtensionInventory, HistoryAttribution, HistoryEntry as RawHistoryEntry,
    HistoryList, RecoveredTab, SessionRecoveryResult, TimeTier,
};
use irtool_service::context::AppContext;
use irtool_service::dto::browser_forensics::{BrowserMaliciousConnectionPayload, ExtensionAttributionPayload};
use irtool_service::services::browser_forensics::{
    get_native_config_filter_domains, get_self_cleanup_timeout, send_config, send_self_uninstall_signal,
    set_self_cleanup_timeout, BrowserForensicsService, CdpCaptureStatus,
};
use irtool_service::services::extension_connection::ExtensionConnectionStatus;
use rust_i18n::t;

use crate::design::icon::Icon;
use crate::design::table::{self, TableColumn, TableDensity, TableShell};
use crate::design::tokens::{Palette, RoleColors};
use crate::design::{fonts, theme as dtheme, widgets};
use crate::pages::network::DetailDock;
use crate::theme;
use crate::widgets::banner;

const MAX_EXT_EVENTS: usize = 500;

// ── 子页签 ─────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SubTab {
    ContextAttribution,
    Extensions,
    History,
    Downloads,
    Tabs,
}

impl SubTab {
    fn all() -> &'static [SubTab] {
        &[
            SubTab::ContextAttribution,
            SubTab::Extensions,
            SubTab::History,
            SubTab::Downloads,
            SubTab::Tabs,
        ]
    }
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
    CdpState(CdpUiState),
    Feedback(String),
    Error(String),
}

// ── 零分配预格式化表格行 ───────────────────────────────────

struct ExtEventRow {
    d_time: String,
    method: String,
    level: AttributionLevel,
    status_text: String,
    ext_label: String,
    url: String,
    initiator: String,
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
        TableColumn { id: "time", title_key: "browser-forensics.context.event-timestamp", width: 144.0, min_width: 110.0, max_width: 220.0 },
        TableColumn { id: "method", title_key: "browser-forensics.context.event-method", width: 68.0, min_width: 54.0, max_width: 110.0 },
        TableColumn { id: "status", title_key: "browser-forensics.context.event-status", width: 136.0, min_width: 96.0, max_width: 190.0 },
        TableColumn { id: "ext", title_key: "browser-forensics.context.event-extension", width: 180.0, min_width: 110.0, max_width: 340.0 },
        TableColumn { id: "url", title_key: "browser-forensics.col.url", width: 360.0, min_width: 160.0, max_width: 780.0 },
    ]
}

fn extensions_cols() -> Vec<TableColumn> {
    vec![
        TableColumn { id: "status", title_key: "browser-forensics.col.status", width: 76.0, min_width: 60.0, max_width: 110.0 },
        TableColumn { id: "name", title_key: "browser-forensics.col.name", width: 200.0, min_width: 120.0, max_width: 380.0 },
        TableColumn { id: "version", title_key: "browser-forensics.col.version", width: 88.0, min_width: 64.0, max_width: 140.0 },
        TableColumn { id: "risk", title_key: "browser-forensics.col.risk", width: 140.0, min_width: 90.0, max_width: 260.0 },
        TableColumn { id: "perms", title_key: "browser-forensics.col.permissions", width: 72.0, min_width: 56.0, max_width: 120.0 },
        TableColumn { id: "source", title_key: "browser-forensics.col.install-source", width: 120.0, min_width: 80.0, max_width: 220.0 },
        TableColumn { id: "time", title_key: "browser-forensics.col.install-time", width: 144.0, min_width: 110.0, max_width: 220.0 },
    ]
}

fn history_cols() -> Vec<TableColumn> {
    vec![
        TableColumn { id: "time", title_key: "browser-forensics.col.visit-time", width: 152.0, min_width: 110.0, max_width: 240.0 },
        TableColumn { id: "title", title_key: "browser-forensics.col.title", width: 260.0, min_width: 140.0, max_width: 520.0 },
        TableColumn { id: "url", title_key: "browser-forensics.col.url", width: 420.0, min_width: 180.0, max_width: 820.0 },
    ]
}

fn downloads_cols() -> Vec<TableColumn> {
    vec![
        TableColumn { id: "time", title_key: "browser-forensics.col.start-time", width: 152.0, min_width: 110.0, max_width: 240.0 },
        TableColumn { id: "filename", title_key: "browser-forensics.col.filename", width: 280.0, min_width: 140.0, max_width: 540.0 },
        TableColumn { id: "danger", title_key: "browser-forensics.col.danger-type", width: 124.0, min_width: 90.0, max_width: 220.0 },
        TableColumn { id: "size", title_key: "browser-forensics.col.size", width: 96.0, min_width: 72.0, max_width: 160.0 },
    ]
}

fn tabs_cols() -> Vec<TableColumn> {
    vec![
        TableColumn { id: "idx", title_key: "browser-forensics.col.tab-index", width: 64.0, min_width: 48.0, max_width: 100.0 },
        TableColumn { id: "active", title_key: "browser-forensics.col.active", width: 72.0, min_width: 56.0, max_width: 110.0 },
        TableColumn { id: "title", title_key: "browser-forensics.col.title", width: 260.0, min_width: 140.0, max_width: 520.0 },
        TableColumn { id: "url", title_key: "browser-forensics.col.url", width: 420.0, min_width: 180.0, max_width: 820.0 },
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

    // 上下文归因 & 实时扩展归因事件流
    pub watch_input: String,
    pub watch_targets: Vec<String>,
    pub ctx_domain_input: String,
    pub ctx_process_input: String,
    pub ctx_pid_input: String,
    pub context_evidence: Option<EvidenceObject>,
    pub domain_attributions: Vec<DomainAttribution>,
    pub extension_events: VecDeque<ExtensionAttributionPayload>,
    pub ext_events_search: String,

    // 历史时间锚点归因
    pub history_range: HistoryRange,
    pub anchor_time_input: String,

    // CDP 抓包与 Helper Extension 状态
    pub cdp_state: CdpUiState,
    pub ext_conn_status: ExtensionConnectionStatus,
    last_infra_poll: Option<Instant>,

    // 安装向导弹窗状态
    pub install_dialog_open: bool,
    install_browser: BrowserKind,
    install_ext_id_override: String,
    install_show_advanced: bool,
    cleanup_timeout_input: String,

    // 过滤与下拉展开状态
    pub search: String,
    pub ext_status_filter: ExtStatusFilter,
    pub ext_risk_filter: HashSet<String>,
    open_menu: Option<u8>,

    // 5 张零分配表格视图 + TableShell
    ext_event_rows: Vec<ExtEventRow>,
    ext_rows: Vec<ExtRow>,
    history_rows: Vec<HistoryRow>,
    download_rows: Vec<DownloadRow>,
    tab_rows: Vec<TabRow>,
    ext_events_dirty: bool,
    ext_dirty: bool,
    history_dirty: bool,
    download_dirty: bool,
    tab_dirty: bool,

    ext_events_shell: TableShell,
    ext_shell: TableShell,
    history_shell: TableShell,
    download_shell: TableShell,
    tab_shell: TableShell,

    // 选中与详情
    pub selected_ext_id: Option<String>,
    pub selected_download_idx: Option<usize>,
    pub detail_visible: bool,
    pub detail_dock: DetailDock,

    // 运行态与横幅
    pub loading: bool,
    pub last_error: Option<String>,
    pub last_feedback: Option<String>,

    // 内部异步通道
    msg_rx: std::sync::mpsc::Receiver<BrowserForensicsMsg>,
    msg_tx: std::sync::mpsc::Sender<BrowserForensicsMsg>,
}

impl Default for BrowserForensicsPageState {
    fn default() -> Self {
        let (msg_tx, msg_rx) = std::sync::mpsc::channel();
        let watch_targets = get_native_config_filter_domains();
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
            ctx_domain_input: String::new(),
            ctx_process_input: "chrome.exe".to_string(),
            ctx_pid_input: String::new(),
            context_evidence: None,
            domain_attributions: Vec::new(),
            extension_events: VecDeque::new(),
            ext_events_search: String::new(),
            history_range: HistoryRange::All,
            anchor_time_input: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            cdp_state: CdpUiState::Idle,
            ext_conn_status: ExtensionConnectionStatus {
                connected: false,
                last_heartbeat_ms: 0,
                last_event_ms: 0,
            },
            last_infra_poll: None,
            install_dialog_open: false,
            install_browser: BrowserKind::Chrome,
            install_ext_id_override: String::new(),
            install_show_advanced: false,
            cleanup_timeout_input: cleanup_min.to_string(),
            search: String::new(),
            ext_status_filter: ExtStatusFilter::All,
            ext_risk_filter: HashSet::new(),
            open_menu: None,
            ext_event_rows: Vec::new(),
            ext_rows: Vec::new(),
            history_rows: Vec::new(),
            download_rows: Vec::new(),
            tab_rows: Vec::new(),
            ext_events_dirty: true,
            ext_dirty: true,
            history_dirty: true,
            download_dirty: true,
            tab_dirty: true,
            ext_events_shell: TableShell::new("bf-ext-events", ext_events_cols()),
            ext_shell: TableShell::new("bf-extensions", extensions_cols()),
            history_shell: TableShell::new("bf-history", history_cols()),
            download_shell: TableShell::new("bf-downloads", downloads_cols()),
            tab_shell: TableShell::new("bf-tabs", tabs_cols()),
            selected_ext_id: None,
            selected_download_idx: None,
            detail_visible: false,
            detail_dock: DetailDock::Right,
            loading: false,
            last_error: None,
            last_feedback: None,
            msg_rx,
            msg_tx,
        }
    }
}

impl BrowserForensicsPageState {
    // ── 持久化与外部事件接入 ───────────────────────────────

    pub fn load_table_state(&mut self, config_dir: &Path) {
        self.ext_events_shell.load_table_state(config_dir);
        self.ext_shell.load_table_state(config_dir);
        self.history_shell.load_table_state(config_dir);
        self.download_shell.load_table_state(config_dir);
        self.tab_shell.load_table_state(config_dir);
    }

    pub fn save_table_state(&self, config_dir: &Path) {
        self.ext_events_shell.save_table_state(config_dir);
        self.ext_shell.save_table_state(config_dir);
        self.history_shell.save_table_state(config_dir);
        self.download_shell.save_table_state(config_dir);
        self.tab_shell.save_table_state(config_dir);
    }

    /// 供 `app.rs` 在收到 `AppEvent::ExtensionAttribution`（Helper Extension 或 CDP 抓包）时调用。
    pub fn push_extension_event(&mut self, evt: ExtensionAttributionPayload) {
        self.extension_events.push_front(evt);
        while self.extension_events.len() > MAX_EXT_EVENTS {
            self.extension_events.pop_back();
        }
        self.ext_events_dirty = true;
    }

    /// 供 `app.rs` 在收到 `AppEvent::BrowserMaliciousConnection` 时自动发起上下文归因。
    pub fn on_malicious_connection(
        &mut self,
        payload: BrowserMaliciousConnectionPayload,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
    ) {
        self.ctx_domain_input = payload.domain.clone();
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
            payload.domain,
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
            BrowserForensicsMsg::CdpState(state) => {
                self.cdp_state = state;
            }
            BrowserForensicsMsg::Feedback(fb) => {
                self.last_error = None;
                self.last_feedback = Some(fb);
                self.loading = false;
            }
            BrowserForensicsMsg::Error(err) => {
                self.last_error = Some(err);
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
        let Some(profile_name) = self.selected_profile.clone() else { return };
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

    // ── 预格式化行缓存重建 ──────────────────────────────────

    fn rebuild_ext_event_rows(&mut self) {
        let q = self.ext_events_search.trim().to_lowercase();
        let mut rows: Vec<ExtEventRow> = self
            .extension_events
            .iter()
            .filter(|e| {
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
                    || e.method.to_lowercase().contains(&q)
            })
            .map(|e| {
                let ext_label = e
                    .extension_name
                    .clone()
                    .or_else(|| e.extension_id.clone())
                    .or_else(|| e.target_title.clone())
                    .unwrap_or_else(|| "-".to_string());
                ExtEventRow {
                    d_time: theme::fmt_time_millis(e.timestamp as i64),
                    method: e.method.clone(),
                    level: e.level,
                    status_text: e.attribution_status.clone(),
                    ext_label,
                    url: e.url.clone(),
                    initiator: e.initiator.clone().unwrap_or_default(),
                }
            })
            .collect();

        if let Some((col, asc)) = self.ext_events_shell.sort {
            rows.sort_by(|a, b| {
                let ord = match col {
                    "time" => a.d_time.cmp(&b.d_time),
                    "method" => a.method.cmp(&b.method),
                    "status" => a.status_text.cmp(&b.status_text),
                    "ext" => a.ext_label.to_lowercase().cmp(&b.ext_label.to_lowercase()),
                    "url" => a.url.to_lowercase().cmp(&b.url.to_lowercase()),
                    _ => std::cmp::Ordering::Equal,
                };
                if asc { ord } else { ord.reverse() }
            });
        }

        self.ext_event_rows = rows;
        self.ext_events_dirty = false;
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
                self.ext_risk_filter.is_empty()
                    || e.risk_flags.iter().any(|f| self.ext_risk_filter.contains(f))
            })
            .filter(|e| {
                q.is_empty()
                    || e.name.to_lowercase().contains(&q)
                    || e.id.to_lowercase().contains(&q)
                    || e.description
                        .as_deref()
                        .is_some_and(|d| d.to_lowercase().contains(&q))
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
                if asc { ord } else { ord.reverse() }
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
            .filter(|h| {
                q.is_empty() || h.url.to_lowercase().contains(&q) || h.title.to_lowercase().contains(&q)
            })
            .map(|h| HistoryRow {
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
                if asc { ord } else { ord.reverse() }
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
                if asc { ord } else { ord.reverse() }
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
                if asc { ord } else { ord.reverse() }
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

        // 每 5 秒刷新 Helper Extension 心跳 + CDP 端口探测（非忙态）
        let should_poll_infra = self.last_infra_poll.is_none_or(|t| t.elapsed().as_secs() >= 5);
        if should_poll_infra {
            self.last_infra_poll = Some(Instant::now());
            self.ext_conn_status = (BrowserForensicsService { ctx }).extension_status();
            if !matches!(
                self.cdp_state,
                CdpUiState::Starting | CdpUiState::Stopping | CdpUiState::LaunchingBrowser
            ) {
                self.trigger_cdp_refresh(ctx, rt);
            }
        }

        self.poll_messages();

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

        // 成功/错误横幅
        if let Some(fb) = self.last_feedback.clone() {
            let mut dismiss = false;
            egui::Frame::new()
                .fill(pal.success.bg)
                .stroke(egui::Stroke::new(1.0, pal.success.border))
                .inner_margin(egui::Margin::symmetric(12, 6))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new(&fb).font(fonts::table()).color(pal.success.fg));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if widgets::icon_button(ui, Icon::X, t!("common.close").as_ref(), false, &pal).clicked() {
                                dismiss = true;
                            }
                        });
                    });
                });
            if dismiss {
                self.last_feedback = None;
            }
        }
        if let Some(err) = self.last_error.clone() {
            if banner::error_banner(ui, &err) {
                self.last_error = None;
            }
        }

        self.render_sub_tabs(ui, ctx, &pal);
        widgets::separator(ui, pal.border);

        match self.active_tab {
            SubTab::ContextAttribution => self.render_context_tab(ui, ctx, rt, &pal),
            SubTab::Extensions => self.render_extensions_tab(ui, ctx, &pal),
            SubTab::History => self.render_history_tab(ui, ctx, rt, &pal),
            SubTab::Downloads => self.render_downloads_tab(ui, ctx, &pal),
            SubTab::Tabs => self.render_tabs_tab(ui, ctx, &pal),
        }

        if self.install_dialog_open {
            self.render_install_helper_dialog(ui, ctx, rt, &pal);
        }
    }

    // ── 顶部工具栏（浏览器/Profile/扫描 + CDP + 扩展状态 + 安装向导） ──

    fn render_top_toolbar(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        pal: &Palette,
    ) {
        let mut switch_browser: Option<BrowserKind> = None;
        let mut do_scan = false;
        let mut cdp_start = false;
        let mut cdp_stop = false;
        let mut cdp_launch = false;
        let mut open_install = false;

        widgets::toolbar_bar(ui, pal, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);

                    // Chrome / Edge 切换胶囊
                    for kind in BrowserKind::all() {
                        let active = self.selected_browser == *kind;
                        let (rest, fg, outline) = if active {
                            (pal.accent, pal.on_accent, None)
                        } else {
                            (pal.bg_base, pal.fg_primary, Some(pal.border))
                        };
                        if widgets::flat_button(
                            ui,
                            None,
                            kind.display_name(),
                            rest,
                            if active { pal.accent_hover() } else { pal.hover },
                            fg,
                            outline,
                            true,
                        )
                        .clicked()
                            && !active
                        {
                            switch_browser = Some(*kind);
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
                        132.0,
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

                    // ── CDP 远程调试抓包控制 ──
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
                        CdpUiState::LaunchingBrowser => {
                            (t!("browser-forensics.cdp.launching").to_string(), pal.info)
                        }
                        CdpUiState::Error(_) => (t!("browser-forensics.cdp.status-error").to_string(), pal.danger),
                    };
                    widgets::badge(ui, &cdp_text, cdp_role.fg, cdp_role.bg, cdp_role.border);

                    match &self.cdp_state {
                        CdpUiState::NoPort | CdpUiState::Error(_) => {
                            if widgets::flat_button(
                                ui,
                                Some(Icon::Play),
                                t!("browser-forensics.cdp.launch-browser").as_ref(),
                                pal.bg_base,
                                pal.hover,
                                pal.fg_primary,
                                Some(pal.border),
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

                    widgets::vsep(ui, pal);

                    // ── Helper Extension 连接状态徽章 ──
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

                    // ── 安装 Helper Extension 引导按钮 ──
                    if widgets::flat_button(
                        ui,
                        Some(Icon::Settings),
                        t!("browser-forensics.install-helper.button").as_ref(),
                        pal.bg_base,
                        pal.hover,
                        pal.fg_primary,
                        Some(pal.border),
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
            self.selected_profile = self
                .profiles
                .iter()
                .find(|p| p.browser == kind)
                .map(|p| p.name.clone());
            self.extensions.clear();
            self.history.clear();
            self.downloads.clear();
            self.tabs.clear();
            self.ext_dirty = true;
            self.history_dirty = true;
            self.download_dirty = true;
            self.tab_dirty = true;
            self.detail_visible = false;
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
        if open_install {
            self.install_browser = self.selected_browser;
            self.install_dialog_open = true;
        }
    }

    // ── 5 子页签栏 + 右侧密度/停靠按钮 ─────────────────────

    fn render_sub_tabs(&mut self, ui: &mut egui::Ui, ctx: &AppContext, pal: &Palette) {
        let mut next_tab = self.active_tab;
        let mut toggle_density = false;
        let mut toggle_dock = false;

        egui::Frame::new()
            .fill(pal.bg_elev1)
            .inner_margin(egui::Margin::symmetric(12, 6))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                    for &tab in SubTab::all() {
                        let (ic, base_lbl, count) = match tab {
                            SubTab::ContextAttribution => (
                                Icon::Shield,
                                t!("browser-forensics.context-attribution").to_string(),
                                self.extension_events.len(),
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
                            SubTab::Tabs => (
                                Icon::Monitor,
                                t!("browser-forensics.tabs").to_string(),
                                self.tabs.len(),
                            ),
                        };
                        let label = if count > 0 {
                            format!("{} ({})", base_lbl, count)
                        } else {
                            base_lbl
                        };
                        let active = self.active_tab == tab;
                        let (rest, fg, outline) = if active {
                            (pal.selected.bg, pal.accent, Some(pal.selected.border))
                        } else {
                            (pal.bg_base, pal.fg_secondary, Some(pal.border))
                        };
                        if widgets::flat_button(ui, Some(ic), &label, rest, pal.hover, fg, outline, true).clicked() {
                            next_tab = tab;
                        }
                    }

                    widgets::vsep(ui, pal);
                    if widgets::icon_button(
                        ui,
                        Icon::Sliders,
                        t!("design.table.density").as_ref(),
                        self.ext_shell.density == TableDensity::Compact,
                        pal,
                    )
                    .clicked()
                    {
                        toggle_density = true;
                    }
                    let dock_tip = match self.detail_dock {
                        DetailDock::Right => t!("workspace.toolbar.detail-bottom"),
                        DetailDock::Bottom => t!("workspace.toolbar.detail-right"),
                    };
                    let dock_ic = match self.detail_dock {
                        DetailDock::Right => Icon::PanelLeft,
                        DetailDock::Bottom => Icon::PanelLeftOpen,
                    };
                    if widgets::icon_button(ui, dock_ic, dock_tip.as_ref(), false, pal).clicked() {
                        toggle_dock = true;
                    }
                });
            });

        self.active_tab = next_tab;
        if toggle_density {
            let next = match self.ext_shell.density {
                TableDensity::Compact => TableDensity::Standard,
                TableDensity::Standard => TableDensity::Compact,
            };
            self.ext_events_shell.density = next;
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

    // ── Tab 1: 上下文归因 + 关注目标 + 实时扩展事件流 ───────

    fn render_context_tab(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        pal: &Palette,
    ) {
        let mut send_watch = false;
        let mut clear_watch = false;
        let mut run_query = false;
        let mut clear_query = false;

        // 顶部两行控制条（Watch Targets + Context Query）
        egui::Frame::new()
            .fill(pal.bg_elev1)
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());

                // Row 1: Watch Targets（下发到 Helper Extension）
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                    ui.label(
                        egui::RichText::new(t!("browser-forensics.watch.label").as_ref())
                            .font(fonts::caption())
                            .strong()
                            .color(pal.fg_secondary),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.watch_input)
                            .desired_width(200.0)
                            .font(fonts::mono_table())
                            .hint_text(t!("browser-forensics.watch.placeholder").as_ref()),
                    );
                    if widgets::flat_button(
                        ui,
                        Some(Icon::Check),
                        t!("browser-forensics.watch.send").as_ref(),
                        pal.bg_base,
                        pal.hover,
                        pal.accent,
                        Some(pal.border),
                        !self.watch_input.trim().is_empty(),
                    )
                    .clicked()
                        && !self.watch_input.trim().is_empty()
                    {
                        send_watch = true;
                    }
                    if !self.watch_targets.is_empty()
                        && widgets::flat_button(
                            ui,
                            Some(Icon::X),
                            t!("browser-forensics.watch.clear").as_ref(),
                            pal.bg_base,
                            pal.hover,
                            pal.fg_secondary,
                            Some(pal.border),
                            true,
                        )
                        .clicked()
                    {
                        clear_watch = true;
                    }
                    for dom in &self.watch_targets {
                        widgets::badge(ui, dom, pal.info.fg, pal.info.bg, pal.info.border);
                    }
                });

                ui.add_space(6.0);

                // Row 2: 上下文归因查询
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.ctx_domain_input)
                            .desired_width(200.0)
                            .font(fonts::mono_table())
                            .hint_text(t!("browser-forensics.context.domain-placeholder").as_ref()),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.ctx_process_input)
                            .desired_width(110.0)
                            .font(fonts::mono_table())
                            .hint_text(t!("browser-forensics.context.process-name").as_ref()),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.ctx_pid_input)
                            .desired_width(72.0)
                            .font(fonts::mono_table())
                            .hint_text(t!("browser-forensics.context.pid").as_ref()),
                    );
                    let can_q = !self.ctx_domain_input.trim().is_empty() && !self.loading;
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
                            pal.bg_base,
                            pal.hover,
                            pal.fg_secondary,
                            Some(pal.border),
                            true,
                        )
                        .clicked()
                    {
                        clear_query = true;
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut self.ext_events_search)
                                .desired_width(180.0)
                                .font(fonts::table())
                                .hint_text(t!("browser-forensics.events.search").as_ref()),
                        );
                        if resp.changed() {
                            self.ext_events_dirty = true;
                        }
                    });
                });
            });

        if send_watch {
            let mut next = self.watch_targets.clone();
            for part in self.watch_input.split([',', ';', ' ']) {
                let d = part.trim();
                if !d.is_empty() && !next.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                    next.push(d.to_string());
                }
            }
            match send_config(&next) {
                Ok(()) => {
                    self.watch_targets = next;
                    self.watch_input.clear();
                    self.last_feedback = Some(t!("browser-forensics.watch.send-success").to_string());
                }
                Err(e) => self.last_error = Some(e),
            }
        }
        if clear_watch {
            match send_config(&[]) {
                Ok(()) => {
                    self.watch_targets.clear();
                    self.last_feedback = Some(t!("browser-forensics.watch.clear-success").to_string());
                }
                Err(e) => self.last_error = Some(e),
            }
        }
        if run_query {
            let domain = self.ctx_domain_input.trim().to_string();
            let proc_name = self.ctx_process_input.trim().to_string();
            let pid = self.ctx_pid_input.trim().parse::<u32>().unwrap_or(0);
            let browser = self.selected_browser;
            self.trigger_context_attribution(ctx, rt, domain, None, proc_name, pid, None, browser);
        }
        if clear_query {
            self.context_evidence = None;
            self.domain_attributions.clear();
        }

        // 上下文归因证据摘要卡片（有查询/恶意连接结果时显示）
        if let Some(ref ev) = self.context_evidence {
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
                            ui.label(
                                egui::RichText::new(format!(
                                    "{}: {} (PID {})",
                                    t!("browser-forensics.context.process-name"),
                                    ev.process,
                                    ev.pid
                                ))
                                .font(fonts::caption())
                                .color(pal.fg_tertiary),
                            );
                            if !ev.downloads.is_empty() {
                                widgets::badge(
                                    ui,
                                    &format!("{} {}", t!("browser-forensics.downloads"), ev.downloads.len()),
                                    pal.warning.fg,
                                    pal.warning.bg,
                                    pal.warning.border,
                                );
                            }
                            if !ev.navigation_chain.is_empty() {
                                widgets::badge(
                                    ui,
                                    &format!("{} {}", t!("browser-forensics.context.navigation-chain"), ev.navigation_chain.len()),
                                    pal.info.fg,
                                    pal.info.bg,
                                    pal.info.border,
                                );
                            }
                        });

                        if !self.domain_attributions.is_empty() {
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                for da in &self.domain_attributions {
                                    for m in &da.matching_extensions {
                                        widgets::badge(
                                            ui,
                                            &m.name,
                                            pal.danger.fg,
                                            pal.danger.bg,
                                            pal.danger.border,
                                        );
                                    }
                                }
                            });
                        }
                    });
                });
        }

        widgets::separator(ui, pal.border);

        // 实时扩展归因事件流 TableShell
        if self.ext_events_dirty {
            self.rebuild_ext_event_rows();
        }
        if self.ext_event_rows.is_empty() {
            let title = if self.extension_events.is_empty() {
                t!("browser-forensics.events.empty")
            } else {
                t!("browser-forensics.events.no-match")
            };
            render_empty_state(ui, title.as_ref(), t!("browser-forensics.empty.hint").as_ref(), pal);
            return;
        }

        let rows = &self.ext_event_rows;
        let mut copy_url: Option<String> = None;
        let lbl_copy = t!("common.copy").to_string();

        let out = self.ext_events_shell.show(
            ui,
            rows.len(),
            |row, rctx| {
                let r = &rows[rctx.index];
                let row_bg = if rctx.selected {
                    Some(pal.selected.bg)
                } else if r.level == AttributionLevel::Confirmed {
                    Some(pal.danger.bg)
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
                    let role = if r.level == AttributionLevel::Confirmed {
                        pal.danger
                    } else {
                        pal.neutral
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
                    copy_url = Some(rows[idx].url.clone());
                    ui.close();
                }
            },
        );

        if out.sort_changed {
            self.ext_events_dirty = true;
        }
        if out.persist_dirty || out.sort_changed {
            self.ext_events_shell.save_table_state(&ctx.app_dirs.config_dir());
        }
        if let Some(u) = copy_url {
            ui.ctx().copy_text(u);
        }
    }

    // ── Tab 2: 扩展清单 ─────────────────────────────────────

    fn render_extensions_tab(&mut self, ui: &mut egui::Ui, ctx: &AppContext, pal: &Palette) {
        // 筛选工具条
        egui::Frame::new()
            .fill(pal.bg_elev1)
            .inner_margin(egui::Margin::symmetric(12, 6))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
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

                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .desired_width(220.0)
                            .font(fonts::table())
                            .hint_text(t!("browser-forensics.search").as_ref()),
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
                            (pal.bg_base, pal.fg_secondary, Some(pal.border))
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

    fn render_history_tab(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        pal: &Palette,
    ) {
        let mut run_attr = false;
        egui::Frame::new()
            .fill(pal.bg_elev1)
            .inner_margin(egui::Margin::symmetric(12, 6))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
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
                        self.history_range = match next_i {
                            1 => HistoryRange::OneHour,
                            2 => HistoryRange::OneDay,
                            3 => HistoryRange::SevenDays,
                            _ => HistoryRange::All,
                        };
                    }

                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .desired_width(180.0)
                            .font(fonts::table())
                            .hint_text(t!("browser-forensics.search").as_ref()),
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
                    ui.add(
                        egui::TextEdit::singleline(&mut self.anchor_time_input)
                            .desired_width(176.0)
                            .font(fonts::mono_caption()),
                    );
                    if widgets::flat_button(
                        ui,
                        None,
                        t!("browser-forensics.attribution-now").as_ref(),
                        pal.bg_base,
                        pal.hover,
                        pal.fg_secondary,
                        Some(pal.border),
                        true,
                    )
                    .clicked()
                    {
                        self.anchor_time_input = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                    }
                    let can_attr = !self.loading && self.selected_profile.is_some();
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
                });
            });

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
                    Err(e) => self.last_error = Some(e.to_string()),
                }
            }
        }

        // 时间锚点归因结果卡（Immediate / Nearby / Recent）
        if let Some(ref attr) = self.history_attribution {
            if !attr.recent_browser_activity.is_empty() {
                egui::Frame::new()
                    .fill(pal.bg_base)
                    .inner_margin(egui::Margin::symmetric(12, 6))
                    .show(ui, |ui| {
                        widgets::panel_frame(pal, egui::Margin::same(10)).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            egui::ScrollArea::vertical()
                                .id_salt("bf_hist_attr_scroll")
                                .max_height(120.0)
                                .show(ui, |ui| {
                                    for a in attr.recent_browser_activity.iter().take(20) {
                                        ui.horizontal(|ui| {
                                            let (lbl, role) = match a.tier {
                                                TimeTier::Immediate => (t!("browser-forensics.tier-immediate"), pal.danger),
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
        let mut copy_url: Option<String> = None;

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
            },
        );

        if out.sort_changed {
            self.history_dirty = true;
        }
        if out.persist_dirty || out.sort_changed {
            self.history_shell.save_table_state(&ctx.app_dirs.config_dir());
        }
        if let Some(u) = copy_url {
            ui.ctx().copy_text(u);
        }
    }

    // ── Tab 4: 下载记录 ─────────────────────────────────────

    fn render_downloads_tab(&mut self, ui: &mut egui::Ui, ctx: &AppContext, pal: &Palette) {
        egui::Frame::new()
            .fill(pal.bg_elev1)
            .inner_margin(egui::Margin::symmetric(12, 6))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .desired_width(240.0)
                            .font(fonts::table())
                            .hint_text(t!("browser-forensics.search").as_ref()),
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
            .fill(pal.bg_elev1)
            .inner_margin(egui::Margin::symmetric(12, 6))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .desired_width(240.0)
                            .font(fonts::table())
                            .hint_text(t!("browser-forensics.search").as_ref()),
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
        let mut copy_url: Option<String> = None;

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
    }

    // ── 详情面板（右/底停靠） ───────────────────────────────

    pub fn render_detail_panel(&mut self, ui: &mut egui::Ui) {
        let pal = dtheme::palette();
        match self.active_tab {
            SubTab::Extensions => self.render_extension_detail(ui, &pal),
            SubTab::Downloads => self.render_download_detail(ui, &pal),
            _ => {
                self.detail_visible = false;
            }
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
                            if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), pal).clicked() {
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
                        detail_kv(ui, t!("browser-forensics.col.version").as_ref(), Some(&ext.version), true, pal);
                        detail_kv(ui, t!("browser-forensics.detail.description").as_ref(), ext.description.as_deref(), false, pal);
                        let path_str = ext.path.display().to_string();
                        detail_kv(ui, t!("browser-forensics.detail.path").as_ref(), Some(&path_str), true, pal);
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
                        detail_kv(ui, t!("browser-forensics.detail.update-url").as_ref(), ext.update_url.as_deref(), true, pal);
                        detail_kv(
                            ui,
                            t!("browser-forensics.detail.has-content-scripts").as_ref(),
                            Some(if ext.has_content_scripts { yes.as_ref() } else { no.as_ref() }),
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
                            Some(if ext.preferences_tampered { yes.as_ref() } else { no.as_ref() }),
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
                            if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), pal).clicked() {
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

                        detail_kv(ui, t!("browser-forensics.detail.target-path").as_ref(), Some(&dl.local_path), true, pal);
                        detail_kv(ui, t!("browser-forensics.detail.url").as_ref(), Some(&dl.download_url), true, pal);
                        detail_kv(ui, t!("browser-forensics.col.referrer").as_ref(), dl.referrer.as_deref(), true, pal);
                        let sz = dl.total_bytes.filter(|&b| b > 0).map(|b| theme::fmt_bytes(b as u64));
                        detail_kv(ui, t!("browser-forensics.col.size").as_ref(), sz.as_deref(), true, pal);
                        detail_kv(
                            ui,
                            t!("browser-forensics.col.opened").as_ref(),
                            Some(if dl.opened { yes.as_ref() } else { no.as_ref() }),
                            false,
                            pal,
                        );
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
        let mut do_install_nmh = false;
        let mut do_copy_path = false;
        let mut do_open_ext_page = false;
        let mut do_reconnect = false;
        let mut do_save_cleanup = false;
        let mut do_manual_uninstall = false;

        let helper_path = (BrowserForensicsService { ctx }).helper_extension_path();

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
                width: 540.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("bf_install_helper_scroll")
                    .max_height(460.0)
                    .show(ui, |ui| {
                        // Step 1: 选择浏览器
                        ui.label(
                            egui::RichText::new(t!("browser-forensics.install-helper.step-browser").as_ref())
                                .font(fonts::table())
                                .strong()
                                .color(pal.fg_primary),
                        );
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            for kind in BrowserKind::all() {
                                let active = self.install_browser == *kind;
                                let (rest, hover, fg, outline) = if active {
                                    (pal.accent, pal.accent_hover(), pal.on_accent, None)
                                } else {
                                    (pal.bg_elev1, pal.hover, pal.fg_primary, Some(pal.border))
                                };
                                if widgets::flat_button(ui, None, kind.display_name(), rest, hover, fg, outline, true)
                                    .clicked()
                                {
                                    self.install_browser = *kind;
                                }
                            }
                        });

                        ui.add_space(10.0);

                        // Step 2: 安装 NMH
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
                                egui::RichText::new(t!("browser-forensics.install-helper.advanced-extid-desc").as_ref())
                                    .font(fonts::caption())
                                    .color(pal.fg_tertiary),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.install_ext_id_override)
                                    .desired_width(340.0)
                                    .font(fonts::mono_table())
                                    .hint_text("32 chars a-p"),
                            );
                        }

                        ui.add_space(10.0);

                        // Step 3: 复制路径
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
                                    Some(pal.border),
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

                        ui.add_space(10.0);

                        // Step 4 & 5: 打开扩展页 + 加载提示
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
                                    Some(pal.border),
                                    true,
                                )
                                .clicked()
                                {
                                    do_open_ext_page = true;
                                }
                            });
                        });
                        ui.label(
                            egui::RichText::new(t!("browser-forensics.install-helper.step-load-desc").as_ref())
                                .font(fonts::caption())
                                .color(pal.fg_tertiary),
                        );

                        ui.add_space(10.0);

                        // Step 6: 重新连接
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(t!("browser-forensics.install-helper.step-reconnect").as_ref())
                                    .font(fonts::table())
                                    .strong()
                                    .color(pal.fg_primary),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if widgets::flat_button(
                                    ui,
                                    Some(Icon::Refresh),
                                    t!("browser-forensics.install-helper.step-reconnect-btn").as_ref(),
                                    pal.bg_elev1,
                                    pal.hover,
                                    pal.fg_primary,
                                    Some(pal.border),
                                    true,
                                )
                                .clicked()
                                {
                                    do_reconnect = true;
                                }
                            });
                        });

                        ui.add_space(10.0);
                        widgets::separator(ui, pal.border);
                        ui.add_space(8.0);

                        // 自动清理超时 + 手动卸载
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(t!("browser-forensics.install-helper.cleanup-title").as_ref())
                                    .font(fonts::table())
                                    .color(pal.fg_primary),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.cleanup_timeout_input)
                                    .desired_width(64.0)
                                    .font(fonts::mono_table()),
                            );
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
                                Some(pal.border),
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
                    Some(pal.border),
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

        if do_install_nmh {
            let ext_override = self.install_ext_id_override.trim();
            let valid_override = ext_override.is_empty()
                || (ext_override.len() == 32 && ext_override.chars().all(|c| ('a'..='p').contains(&c)));
            if !valid_override {
                self.last_error = Some(t!("browser-forensics.install-helper.step-nmh-id-invalid").to_string());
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
            self.last_feedback = Some(t!("browser-forensics.install-helper.step-path-success").to_string());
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
            let ctx_c = ctx.clone();
            let tx = self.msg_tx.clone();
            rt.spawn(async move {
                let svc = BrowserForensicsService { ctx: &ctx_c };
                match svc.reconnect_extension().await {
                    Ok((killed, _)) => {
                        let _ = tx.send(BrowserForensicsMsg::Feedback(
                            t!("browser-forensics.install-helper.diag-killed", count = killed).to_string(),
                        ));
                    }
                    Err(e) => {
                        let _ = tx.send(BrowserForensicsMsg::Error(e.to_string()));
                    }
                }
            });
        }
        if do_save_cleanup {
            if let Ok(mins) = self.cleanup_timeout_input.trim().parse::<u32>() {
                set_self_cleanup_timeout(mins);
                self.last_feedback = Some(format!(
                    "{}: {} {}",
                    t!("browser-forensics.install-helper.cleanup-title"),
                    mins,
                    t!("browser-forensics.install-helper.cleanup-unit")
                ));
            }
        }
        if do_manual_uninstall {
            send_self_uninstall_signal();
            self.last_feedback = Some(t!("browser-forensics.install-helper.manual-cleanup-success").to_string());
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
                egui::RichText::new(format!("{}: {}", t!("browser-forensics.downloads"), self.downloads.len()))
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
                    t!("browser-forensics.context.extension-events-count", count = self.extension_events.len()).as_ref(),
                )
                .font(fonts::caption())
                .color(pal.fg_secondary),
            );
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

fn render_empty_state(ui: &mut egui::Ui, title: &str, hint: &str, pal: &Palette) {
    ui.add_space(64.0);
    ui.vertical_centered(|ui| {
        ui.label(egui::RichText::new(title).font(fonts::section()).color(pal.fg_secondary));
        ui.add_space(4.0);
        ui.label(egui::RichText::new(hint).font(fonts::caption()).color(pal.fg_tertiary));
    });
}

fn detail_kv(ui: &mut egui::Ui, label: &str, val: Option<&str>, mono: bool, pal: &Palette) {
    widgets::detail_kv_row(ui, label, val, mono, t!("common.click-copy").as_ref(), pal);
}

fn format_rfc3339(ts: &str) -> String {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(ts) {
        dt.with_timezone(&chrono::Local)
            .format("%Y-%m-%d %H:%M:%S")
            .to_string()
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
