//! 应急工作台页（Workspace）—— P6-8 范式页迁移。
//!
//! 严格遵循 `design::tokens` / `design::fonts` / `design::widgets` / `design::table` / `rust_i18n::t!()`：
//! - 清零遗留项 **S7**（恶意 IP 硬编码 → `config_dir/malicious-ips.txt` 外置配置 + 规则管理器内置 IOC 编辑）
//!   与 **S8**（规则不持久化 → `config_dir/workspace-rules.json` 自动落盘 + 兼容双格式导入导出）；
//! - 三源数据（持久化 / 网络连接 / Sysmon 事件）统一升级为 `TableShell`（列宽/排序/密度持久化、
//!   键盘导航、右键菜单、零分配预格式化行闭包）；
//! - 详情面板支持 `DetailDock::Right / Bottom` 切换，并补齐跨源关联分析（PID/路径/公网 IP 联动切 Tab）；
//! - 全量 `workspace.*` i18n 接线，零硬编码色值、零裸字号、零裸 Unicode 符号。

use std::collections::{HashMap, HashSet};
use std::path::Path;

use eframe::egui;
use irtool_service::context::AppContext;
use irtool_service::services::autoruns::AutorunsService;
use irtool_service::services::network::NetworkService;
use irtool_service::services::sysmon::SysmonService;
use irtool_service::services::workspace::WorkspaceService;
use irtool_service::types::{AutorunItem, ConnState, NetConn, RiskLevel, SysmonEvent, SysmonEventType};
use rust_i18n::t;

use crate::design::icon::{self, Icon};
use crate::design::table::{self, TableColumn, TableDensity, TableShell};
use crate::design::tokens::{Palette, RoleColors};
use crate::design::{fonts, theme as dtheme, widgets};
use crate::pages::network::DetailDock;
use crate::pages::workspace_rules::{
    self, event_key, fields_for_target, find_associations_for_autorun, find_associations_for_event,
    find_associations_for_network, network_key, scan_autoruns, scan_events, scan_network, search_autoruns,
    search_events, search_network, AssociationSummary,
};
pub use crate::pages::workspace_rules::{Condition, ConditionType, Logic, Rule, RuleTarget, Severity};
use crate::theme;
use crate::widgets::banner;

// ── Tab 枚举 ───────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WorkspaceTab {
    Autoruns,
    Network,
    Events,
}

// ── 异步刷新载荷 ───────────────────────────────────────────

#[derive(Default)]
pub struct WorkspaceRefresh {
    pub autorun_items: Option<Vec<AutorunItem>>,
    pub network_items: Option<Vec<NetConn>>,
    pub event_items: Option<Vec<SysmonEvent>>,
    pub error: Option<String>,
    pub feedback: Option<String>,
}

// ── 零分配预格式化表格行 ───────────────────────────────────

struct WsAutorunRow {
    id: u64,
    entry: String,
    path: String,
    category: String,
    risk: RiskLevel,
    risk_label: &'static str,
    match_sev: Option<Severity>,
}

struct WsNetworkRow {
    key: String,
    pid: u32,
    last_seen: u64,
    d_time: String,
    d_proto: String,
    d_remote: String,
    state: ConnState,
    d_state: &'static str,
    d_pid: String,
    d_process: String,
    match_sev: Option<Severity>,
}

struct WsEventRow {
    key: String,
    timestamp_epoch: f64,
    d_time: String,
    event_type: SysmonEventType,
    d_type: &'static str,
    d_dest: String,
    d_process: String,
    match_sev: Option<Severity>,
}

// ── 列定义 ────────────────────────────────────────────────

fn autoruns_cols() -> Vec<TableColumn> {
    vec![
        TableColumn {
            id: "entry",
            title_key: "workspace.columns.entry",
            width: 210.0,
            min_width: 120.0,
            max_width: 480.0,
        },
        TableColumn {
            id: "path",
            title_key: "workspace.columns.image-path",
            width: 340.0,
            min_width: 140.0,
            max_width: 720.0,
        },
        TableColumn {
            id: "category",
            title_key: "workspace.columns.category",
            width: 120.0,
            min_width: 80.0,
            max_width: 240.0,
        },
        TableColumn {
            id: "risk",
            title_key: "workspace.columns.risk",
            width: 96.0,
            min_width: 72.0,
            max_width: 160.0,
        },
    ]
}

fn network_cols() -> Vec<TableColumn> {
    vec![
        TableColumn {
            id: "time",
            title_key: "workspace.columns.time",
            width: 150.0,
            min_width: 110.0,
            max_width: 240.0,
        },
        TableColumn {
            id: "proto",
            title_key: "workspace.columns.proto",
            width: 64.0,
            min_width: 52.0,
            max_width: 110.0,
        },
        TableColumn {
            id: "remote",
            title_key: "workspace.columns.remote",
            width: 210.0,
            min_width: 120.0,
            max_width: 420.0,
        },
        TableColumn {
            id: "state",
            title_key: "workspace.columns.state",
            width: 128.0,
            min_width: 112.0,
            max_width: 200.0,
        },
        TableColumn {
            id: "pid",
            title_key: "workspace.columns.pid",
            width: 68.0,
            min_width: 52.0,
            max_width: 120.0,
        },
        TableColumn {
            id: "process",
            title_key: "workspace.columns.process",
            width: 150.0,
            min_width: 90.0,
            max_width: 320.0,
        },
    ]
}

fn events_cols() -> Vec<TableColumn> {
    vec![
        TableColumn {
            id: "time",
            title_key: "workspace.columns.time",
            width: 150.0,
            min_width: 110.0,
            max_width: 240.0,
        },
        TableColumn {
            id: "type",
            title_key: "workspace.columns.type",
            width: 132.0,
            min_width: 88.0,
            max_width: 220.0,
        },
        TableColumn {
            id: "dest",
            title_key: "workspace.columns.destination",
            width: 260.0,
            min_width: 120.0,
            max_width: 540.0,
        },
        TableColumn {
            id: "process",
            title_key: "workspace.columns.process",
            width: 150.0,
            min_width: 90.0,
            max_width: 320.0,
        },
    ]
}

// ── WorkspacePageState ────────────────────────────────────

pub struct WorkspacePageState {
    // 原始数据
    pub autorun_items: Vec<AutorunItem>,
    pub network_items: Vec<NetConn>,
    pub event_items: Vec<SysmonEvent>,

    // 过滤状态
    pub search_query: String,
    pub filtered_autorun_ids: Option<HashSet<u64>>,
    pub filtered_network_keys: Option<HashSet<String>>,
    pub filtered_event_keys: Option<HashSet<String>>,

    // 规则命中映射
    pub autorun_matched_rules: HashMap<u64, Vec<Rule>>,
    pub network_matched_rules: HashMap<String, Vec<Rule>>,
    pub event_matched_rules: HashMap<String, Vec<Rule>>,

    // 预格式化视图缓存（零分配渲染）
    autorun_rows: Vec<WsAutorunRow>,
    network_rows: Vec<WsNetworkRow>,
    event_rows: Vec<WsEventRow>,
    autorun_dirty: bool,
    network_dirty: bool,
    event_dirty: bool,

    // 表格壳（独立持久化列宽/排序/密度）
    autorun_shell: TableShell,
    network_shell: TableShell,
    event_shell: TableShell,

    // 选中与详情
    pub selected_autorun_id: Option<u64>,
    pub selected_network_key: Option<String>,
    pub selected_event_key: Option<String>,
    pub detail_visible: bool,
    pub detail_dock: DetailDock,

    // 当前 Tab
    pub active_tab: WorkspaceTab,

    // 规则与 S7 恶意 IP 外置草稿
    pub rules: Vec<Rule>,
    pub malicious_ips_draft: String,
    ioc_editor_open: bool,
    rules_loaded_from_disk: bool,
    next_rule_seq: u64,

    // 运行状态
    pub scanning: bool,
    pub loading: bool,

    // 弹窗状态
    pub rule_manager_open: bool,
    pub rule_edit_open: bool,
    pub editing_rule: Option<Rule>,
    pub rule_search_query: String,
    pub delete_confirm_open: bool,
    pub pending_delete_id: Option<u64>,
    pub kill_confirm_open: bool,
    pub pending_kill_pid: Option<u32>,
    edit_open_menu: Option<u8>,

    // 横幅反馈
    pub last_error: Option<String>,
    pub last_feedback: Option<String>,

    // 异步通道
    pub refresh_tx: Option<std::sync::mpsc::Sender<WorkspaceRefresh>>,
}

impl Default for WorkspacePageState {
    fn default() -> Self {
        Self {
            autorun_items: Vec::new(),
            network_items: Vec::new(),
            event_items: Vec::new(),
            search_query: String::new(),
            filtered_autorun_ids: None,
            filtered_network_keys: None,
            filtered_event_keys: None,
            autorun_matched_rules: HashMap::new(),
            network_matched_rules: HashMap::new(),
            event_matched_rules: HashMap::new(),
            autorun_rows: Vec::new(),
            network_rows: Vec::new(),
            event_rows: Vec::new(),
            autorun_dirty: true,
            network_dirty: true,
            event_dirty: true,
            autorun_shell: TableShell::new("ws-autoruns", autoruns_cols()),
            network_shell: TableShell::new_with_schema("ws-network", 2, network_cols()),
            event_shell: TableShell::new("ws-events", events_cols()),
            selected_autorun_id: None,
            selected_network_key: None,
            selected_event_key: None,
            detail_visible: false,
            detail_dock: DetailDock::Right,
            active_tab: WorkspaceTab::Autoruns,
            rules: workspace_rules::default_rules_with_ips(""),
            malicious_ips_draft: String::new(),
            ioc_editor_open: false,
            rules_loaded_from_disk: false,
            next_rule_seq: 1,
            scanning: false,
            loading: false,
            rule_manager_open: false,
            rule_edit_open: false,
            editing_rule: None,
            rule_search_query: String::new(),
            delete_confirm_open: false,
            pending_delete_id: None,
            kill_confirm_open: false,
            pending_kill_pid: None,
            edit_open_menu: None,
            last_error: None,
            last_feedback: None,
            refresh_tx: None,
        }
    }
}

impl WorkspacePageState {
    // ── 持久化与初始化 ─────────────────────────────────────

    /// 启动时恢复表格状态、S8 规则集与 S7 恶意 IP 清单。
    pub fn load_persisted(&mut self, config_dir: &Path) {
        self.autorun_shell.load_table_state(config_dir);
        self.network_shell.load_table_state(config_dir);
        self.event_shell.load_table_state(config_dir);
        let (rules, iocs) = workspace_rules::load_rules(config_dir);
        self.rules = rules;
        self.malicious_ips_draft = iocs;
        self.rules_loaded_from_disk = true;
    }

    /// 退出时保存三张表格的列宽/密度/排序状态。
    pub fn save_table_state(&self, config_dir: &Path) {
        self.autorun_shell.save_table_state(config_dir);
        self.network_shell.save_table_state(config_dir);
        self.event_shell.save_table_state(config_dir);
    }

    fn persist_rules(&mut self, config_dir: &Path) {
        if let Err(e) = workspace_rules::save_rules(config_dir, &self.rules) {
            self.last_error = Some(e.to_string());
        }
    }

    // ── 数据刷新 / 搜索 / 扫描 ─────────────────────────────

    pub fn apply_refresh(&mut self, r: WorkspaceRefresh) {
        if let Some(items) = r.autorun_items {
            self.autorun_items = items;
            self.autorun_dirty = true;
            self.loading = false;
        }
        if let Some(items) = r.network_items {
            self.network_items = items;
            self.network_dirty = true;
            self.loading = false;
        }
        if let Some(items) = r.event_items {
            self.event_items = items;
            self.event_dirty = true;
            self.loading = false;
        }
        if let Some(fb) = r.feedback {
            self.last_feedback = Some(fb);
        }
        if let Some(err) = r.error {
            self.last_error = Some(err);
            self.loading = false;
        }
        if !self.search_query.trim().is_empty() {
            let q = self.search_query.clone();
            self.do_search(&q);
        }
    }

    pub fn trigger_refresh(&self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let Some(tx) = self.refresh_tx.clone() else { return };

        let ctx1 = ctx.clone();
        let tx1 = tx.clone();
        rt.spawn(async move {
            match (AutorunsService { ctx: &ctx1 }).get_result().await {
                Ok(items) => {
                    let _ = tx1.send(WorkspaceRefresh {
                        autorun_items: Some(items),
                        ..Default::default()
                    });
                }
                Err(e) => {
                    let _ = tx1.send(WorkspaceRefresh {
                        error: Some(e.to_string()),
                        ..Default::default()
                    });
                }
            }
        });

        let ctx2 = ctx.clone();
        let tx2 = tx.clone();
        rt.spawn(async move {
            match (NetworkService { ctx: &ctx2 }).snapshot().await {
                Ok(payload) => {
                    let _ = tx2.send(WorkspaceRefresh {
                        network_items: Some(payload.items),
                        ..Default::default()
                    });
                }
                Err(e) => {
                    let _ = tx2.send(WorkspaceRefresh {
                        error: Some(e.to_string()),
                        ..Default::default()
                    });
                }
            }
        });

        let ctx3 = ctx.clone();
        let tx3 = tx.clone();
        rt.spawn(async move {
            let svc = SysmonService { ctx: &ctx3 };
            match svc.get_existing_events(1000, Vec::new()).await {
                Ok(events) => {
                    let _ = tx3.send(WorkspaceRefresh {
                        event_items: Some(events),
                        ..Default::default()
                    });
                }
                Err(e) => {
                    let _ = tx3.send(WorkspaceRefresh {
                        error: Some(e.to_string()),
                        ..Default::default()
                    });
                }
            }
        });
    }

    pub fn do_search(&mut self, query: &str) {
        if query.trim().is_empty() {
            self.filtered_autorun_ids = None;
            self.filtered_network_keys = None;
            self.filtered_event_keys = None;
        } else {
            self.filtered_autorun_ids = Some(search_autoruns(&self.autorun_items, query));
            self.filtered_network_keys = Some(search_network(&self.network_items, query));
            self.filtered_event_keys = Some(search_events(&self.event_items, query));
        }
        self.autorun_dirty = true;
        self.network_dirty = true;
        self.event_dirty = true;
    }

    pub fn do_rule_scan(&mut self) {
        self.scanning = true;
        self.autorun_matched_rules = scan_autoruns(&self.autorun_items, &self.rules);
        self.network_matched_rules = scan_network(&self.network_items, &self.rules);
        self.event_matched_rules = scan_events(&self.event_items, &self.rules);
        self.autorun_dirty = true;
        self.network_dirty = true;
        self.event_dirty = true;
        self.scanning = false;
    }

    // ── 预格式化行缓存重建 ──────────────────────────────────

    fn rebuild_autorun_rows(&mut self) {
        let mut rows: Vec<WsAutorunRow> = self
            .autorun_items
            .iter()
            .filter(|item| {
                self.filtered_autorun_ids
                    .as_ref()
                    .is_none_or(|ids| ids.contains(&item.id))
            })
            .map(|item| {
                let match_sev = self.autorun_matched_rules.get(&item.id).and_then(|v| max_severity(v));
                WsAutorunRow {
                    id: item.id,
                    entry: item.entry.clone(),
                    path: item.image_path.clone().unwrap_or_default(),
                    category: item.category.clone(),
                    risk: item.risk,
                    risk_label: item.risk.as_str(),
                    match_sev,
                }
            })
            .collect();

        if let Some((col, asc)) = self.autorun_shell.sort {
            rows.sort_by(|a, b| {
                let ord = match col {
                    "entry" => a.entry.to_lowercase().cmp(&b.entry.to_lowercase()),
                    "path" => a.path.to_lowercase().cmp(&b.path.to_lowercase()),
                    "category" => a.category.to_lowercase().cmp(&b.category.to_lowercase()),
                    "risk" => risk_rank(&a.risk).cmp(&risk_rank(&b.risk)),
                    _ => std::cmp::Ordering::Equal,
                };
                if asc {
                    ord
                } else {
                    ord.reverse()
                }
            });
        } else {
            // 默认规则命中置顶
            rows.sort_by_key(|r| std::cmp::Reverse(r.match_sev.map(severity_rank).unwrap_or(0)));
        }

        self.autorun_rows = rows;
        self.autorun_dirty = false;
    }

    fn rebuild_network_rows(&mut self) {
        let mut rows: Vec<WsNetworkRow> = self
            .network_items
            .iter()
            .filter_map(|conn| {
                let key = network_key(conn);
                if self
                    .filtered_network_keys
                    .as_ref()
                    .is_some_and(|keys| !keys.contains(&key))
                {
                    return None;
                }
                let match_sev = self.network_matched_rules.get(&key).and_then(|v| max_severity(v));
                Some(WsNetworkRow {
                    key,
                    pid: conn.pid,
                    last_seen: conn.last_seen,
                    d_time: theme::fmt_time(conn.last_seen),
                    d_proto: format!("{:?}", conn.proto).to_uppercase(),
                    d_remote: format!("{}:{}", conn.remote.addr, conn.remote.port),
                    state: conn.state,
                    d_state: conn.state.as_str(),
                    d_pid: conn.pid.to_string(),
                    d_process: conn.process_name.clone().unwrap_or_default(),
                    match_sev,
                })
            })
            .collect();

        if let Some((col, asc)) = self.network_shell.sort {
            rows.sort_by(|a, b| {
                let ord = match col {
                    "time" => a.last_seen.cmp(&b.last_seen),
                    "proto" => a.d_proto.cmp(&b.d_proto),
                    "remote" => a.d_remote.cmp(&b.d_remote),
                    "state" => a.d_state.cmp(b.d_state),
                    "pid" => a.pid.cmp(&b.pid),
                    "process" => a.d_process.to_lowercase().cmp(&b.d_process.to_lowercase()),
                    _ => std::cmp::Ordering::Equal,
                };
                if asc {
                    ord
                } else {
                    ord.reverse()
                }
            });
        } else {
            rows.sort_by(|a, b| {
                b.match_sev
                    .map(severity_rank)
                    .unwrap_or(0)
                    .cmp(&a.match_sev.map(severity_rank).unwrap_or(0))
                    .then_with(|| b.last_seen.cmp(&a.last_seen))
            });
        }

        self.network_rows = rows;
        self.network_dirty = false;
    }

    fn rebuild_event_rows(&mut self) {
        let mut rows: Vec<WsEventRow> = self
            .event_items
            .iter()
            .filter_map(|ev| {
                let key = event_key(ev);
                if self
                    .filtered_event_keys
                    .as_ref()
                    .is_some_and(|keys| !keys.contains(&key))
                {
                    return None;
                }
                let match_sev = self.event_matched_rules.get(&key).and_then(|v| max_severity(v));
                let d_time = if ev.timestamp_valid && ev.timestamp_epoch > 0.0 {
                    theme::fmt_time(ev.timestamp_epoch as u64)
                } else {
                    ev.timestamp.clone()
                };
                Some(WsEventRow {
                    key,
                    timestamp_epoch: ev.timestamp_epoch,
                    d_time,
                    event_type: ev.event_type.clone(),
                    d_type: ev.event_type.label(),
                    d_dest: event_destination_for(ev),
                    d_process: ev.process_name.clone(),
                    match_sev,
                })
            })
            .collect();

        if let Some((col, asc)) = self.event_shell.sort {
            rows.sort_by(|a, b| {
                let ord = match col {
                    "time" => a
                        .timestamp_epoch
                        .partial_cmp(&b.timestamp_epoch)
                        .unwrap_or(std::cmp::Ordering::Equal),
                    "type" => a.d_type.cmp(b.d_type),
                    "dest" => a.d_dest.to_lowercase().cmp(&b.d_dest.to_lowercase()),
                    "process" => a.d_process.to_lowercase().cmp(&b.d_process.to_lowercase()),
                    _ => std::cmp::Ordering::Equal,
                };
                if asc {
                    ord
                } else {
                    ord.reverse()
                }
            });
        } else {
            rows.sort_by(|a, b| {
                b.match_sev
                    .map(severity_rank)
                    .unwrap_or(0)
                    .cmp(&a.match_sev.map(severity_rank).unwrap_or(0))
                    .then_with(|| {
                        b.timestamp_epoch
                            .partial_cmp(&a.timestamp_epoch)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
            });
        }

        self.event_rows = rows;
        self.event_dirty = false;
    }

    // ── 主渲染入口 ──────────────────────────────────────────

    pub fn render(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();

        if !self.rules_loaded_from_disk {
            self.load_persisted(&ctx.app_dirs.config_dir());
        }
        if !self.loading && self.autorun_items.is_empty() && self.network_items.is_empty() && self.refresh_tx.is_some()
        {
            self.loading = true;
            self.trigger_refresh(ctx, rt);
        }

        ui.spacing_mut().item_spacing.y = 0.0;
        self.render_toolbar(ui, ctx, rt, &pal);

        // 成功反馈横幅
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

        // 错误横幅
        if let Some(err) = self.last_error.clone() {
            if banner::error_banner(ui, &err) {
                self.last_error = None;
            }
        }

        self.render_tabs(ui, ctx, &pal);
        widgets::separator(ui, pal.border);

        match self.active_tab {
            WorkspaceTab::Autoruns => self.render_autoruns_table(ui, ctx, &pal),
            WorkspaceTab::Network => self.render_network_table(ui, ctx, &pal),
            WorkspaceTab::Events => self.render_events_table(ui, ctx, &pal),
        }

        if self.rule_manager_open {
            self.render_rule_manager(ui, ctx, &pal);
        }
        if self.rule_edit_open {
            self.render_rule_edit(ui, ctx, &pal);
        }
        if self.delete_confirm_open {
            self.render_delete_confirm(ui, ctx, rt, &pal);
        }
        if self.kill_confirm_open {
            self.render_kill_confirm(ui, ctx, rt, &pal);
        }
    }

    // ── 工具栏 ─────────────────────────────────────────────

    fn render_toolbar(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle, pal: &Palette) {
        let mut do_search = false;
        let mut do_reset = false;
        let mut do_scan = false;
        let mut do_rules = false;
        let mut do_export = false;
        let mut do_refresh = false;

        widgets::toolbar_bar(ui, pal, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);

                // 弹性搜索框（30px 统一规格，Enter 触发搜索）
                let search_w = (ui.available_width() - 470.0).clamp(150.0, 300.0);
                let resp = widgets::search_input(
                    ui,
                    &mut self.search_query,
                    search_w,
                    t!("workspace.toolbar.search-placeholder").as_ref(),
                    pal,
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    do_search = true;
                }

                if widgets::flat_button(
                    ui,
                    Some(Icon::Search),
                    t!("workspace.toolbar.search").as_ref(),
                    pal.bg_base,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    do_search = true;
                }

                if widgets::flat_button(
                    ui,
                    Some(Icon::X),
                    t!("workspace.toolbar.reset").as_ref(),
                    pal.bg_base,
                    pal.hover,
                    pal.fg_secondary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    do_reset = true;
                }

                widgets::vsep(ui, pal);

                if widgets::flat_button(
                    ui,
                    Some(Icon::Shield),
                    t!("workspace.toolbar.scan").as_ref(),
                    pal.accent,
                    pal.accent_hover(),
                    pal.on_accent,
                    None,
                    !self.scanning,
                )
                .clicked()
                    && !self.scanning
                {
                    do_scan = true;
                }

                if widgets::flat_button(
                    ui,
                    Some(Icon::Settings),
                    t!("workspace.toolbar.rules").as_ref(),
                    pal.bg_base,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    do_rules = true;
                }

                if widgets::flat_button(
                    ui,
                    Some(Icon::Download),
                    t!("workspace.toolbar.export-csv").as_ref(),
                    pal.bg_base,
                    pal.hover,
                    pal.fg_secondary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    do_export = true;
                }

                if widgets::flat_button(
                    ui,
                    Some(Icon::Refresh),
                    t!("workspace.toolbar.refresh").as_ref(),
                    pal.bg_base,
                    pal.hover,
                    pal.fg_secondary,
                    Some(pal.border),
                    !self.loading,
                )
                .clicked()
                    && !self.loading
                {
                    do_refresh = true;
                }
            });
        });

        if do_search {
            let q = self.search_query.clone();
            self.do_search(&q);
        }
        if do_reset {
            self.search_query.clear();
            self.do_search("");
        }
        if do_scan {
            self.do_rule_scan();
        }
        if do_rules {
            self.rule_manager_open = true;
        }
        if do_export {
            self.export_csv(ctx, rt);
        }
        if do_refresh {
            self.loading = true;
            self.trigger_refresh(ctx, rt);
        }
    }

    // ── Tab 栏 ──────────────────────────────────────────────

    fn render_tabs(&mut self, ui: &mut egui::Ui, ctx: &AppContext, pal: &Palette) {
        let mut next_tab = self.active_tab;
        let mut toggle_density = false;
        let mut toggle_dock = false;
        egui::Frame::new()
            .fill(pal.bg_elev1)
            .inner_margin(egui::Margin::symmetric(12, 6))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;

                    let tabs = [
                        (
                            WorkspaceTab::Autoruns,
                            Icon::Shield,
                            t!("workspace.tabs.autoruns").to_string(),
                            self.autorun_items.len(),
                            self.autorun_matched_rules.len(),
                        ),
                        (
                            WorkspaceTab::Network,
                            Icon::Activity,
                            t!("workspace.tabs.network").to_string(),
                            self.network_items.len(),
                            self.network_matched_rules.len(),
                        ),
                        (
                            WorkspaceTab::Events,
                            Icon::FileText,
                            t!("workspace.tabs.events").to_string(),
                            self.event_items.len(),
                            self.event_matched_rules.len(),
                        ),
                    ];

                    for (tab, ic, label, total, matched) in tabs {
                        let active = self.active_tab == tab;
                        let (rest, fg, outline) = if active {
                            (pal.selected.bg, pal.accent, Some(pal.selected.border))
                        } else {
                            (pal.bg_base, pal.fg_secondary, Some(pal.border))
                        };
                        let text = format!("{} ({})", label, total);
                        if widgets::flat_button(ui, Some(ic), &text, rest, pal.hover, fg, outline, true).clicked() {
                            next_tab = tab;
                        }
                        if matched > 0 {
                            widgets::badge(
                                ui,
                                &matched.to_string(),
                                pal.danger.fg,
                                pal.danger.bg,
                                pal.danger.border,
                            );
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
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
                        if widgets::icon_button(
                            ui,
                            Icon::Sliders,
                            t!("design.table.density").as_ref(),
                            self.autorun_shell.density == TableDensity::Compact,
                            pal,
                        )
                        .clicked()
                        {
                            toggle_density = true;
                        }
                    });
                });
            });
        self.active_tab = next_tab;
        if toggle_density {
            let next = match self.autorun_shell.density {
                TableDensity::Compact => TableDensity::Standard,
                TableDensity::Standard => TableDensity::Compact,
            };
            self.autorun_shell.density = next;
            self.network_shell.density = next;
            self.event_shell.density = next;
            self.save_table_state(&ctx.app_dirs.config_dir());
        }
        if toggle_dock {
            self.detail_dock = match self.detail_dock {
                DetailDock::Right => DetailDock::Bottom,
                DetailDock::Bottom => DetailDock::Right,
            };
        }
    }

    // ── Table 1: 持久化项 ──────────────────────────────────

    fn render_autoruns_table(&mut self, ui: &mut egui::Ui, ctx: &AppContext, pal: &Palette) {
        if self.autorun_dirty {
            self.rebuild_autorun_rows();
        }
        if self.autorun_rows.is_empty() {
            let (title, hint) = if self.autorun_items.is_empty() {
                (t!("workspace.empty.autoruns"), t!("workspace.empty.message"))
            } else {
                (t!("workspace.table.no-results"), t!("workspace.table.no-results-hint"))
            };
            render_empty_state(ui, title.as_ref(), hint.as_ref(), pal);
            return;
        }

        self.autorun_shell.selected = self
            .selected_autorun_id
            .and_then(|id| self.autorun_rows.iter().position(|r| r.id == id));

        let rows = &self.autorun_rows;
        let mut ctx_action: Option<(u8, usize)> = None;
        let lbl_copy_entry = t!("workspace.context-menu.copy-entry").to_string();
        let lbl_copy_path = t!("workspace.context-menu.copy-path").to_string();
        let lbl_delete = t!("workspace.context-menu.delete-entry").to_string();

        let out = self.autorun_shell.show(
            ui,
            rows.len(),
            |row, rctx| {
                let r = &rows[rctx.index];
                let row_bg = if rctx.selected {
                    Some(pal.selected.bg)
                } else {
                    r.match_sev.map(|s| severity_role(s, pal).bg)
                };

                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    if let Some(sev) = r.match_sev {
                        let (ic_rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                        icon::draw(ui, Icon::Shield, ic_rect.center(), 12.0, severity_role(sev, pal).fg);
                    }
                    table::cell_label(ui, &r.entry, pal.fg_primary);
                });
                let (_, path_resp) = row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.path, pal.fg_tertiary);
                });
                let _ = table::row_hover(path_resp, &r.path);
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_label(ui, &r.category, pal.fg_secondary);
                });
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    let role = risk_role(&r.risk, pal);
                    widgets::badge(ui, r.risk_label, role.fg, role.bg, role.border);
                });
            },
            |ui, idx| {
                if ui.button(&lbl_copy_entry).clicked() {
                    ctx_action = Some((0, idx));
                    ui.close();
                }
                if ui.button(&lbl_copy_path).clicked() {
                    ctx_action = Some((1, idx));
                    ui.close();
                }
                ui.separator();
                if ui.button(&lbl_delete).clicked() {
                    ctx_action = Some((2, idx));
                    ui.close();
                }
            },
        );

        if out.sort_changed {
            self.autorun_dirty = true;
        }
        if out.persist_dirty || out.sort_changed {
            self.autorun_shell.save_table_state(&ctx.app_dirs.config_dir());
        }
        if let Some(idx) = out.clicked.or(out.activated) {
            let id = self.autorun_rows[idx].id;
            if out.clicked.is_some() && self.selected_autorun_id == Some(id) && self.detail_visible {
                self.selected_autorun_id = None;
                self.detail_visible = false;
            } else {
                self.selected_autorun_id = Some(id);
                self.detail_visible = true;
            }
        }
        if let Some(idx) = out.secondary_clicked {
            self.selected_autorun_id = Some(self.autorun_rows[idx].id);
            self.detail_visible = true;
        }
        if let Some((act, idx)) = ctx_action {
            let r = &self.autorun_rows[idx];
            match act {
                0 => ui.ctx().copy_text(r.entry.clone()),
                1 => ui.ctx().copy_text(r.path.clone()),
                2 => {
                    self.pending_delete_id = Some(r.id);
                    self.delete_confirm_open = true;
                }
                _ => {}
            }
        }
    }

    // ── Table 2: 网络连接 ──────────────────────────────────

    fn render_network_table(&mut self, ui: &mut egui::Ui, ctx: &AppContext, pal: &Palette) {
        if self.network_dirty {
            self.rebuild_network_rows();
        }
        if self.network_rows.is_empty() {
            let (title, hint) = if self.network_items.is_empty() {
                (t!("workspace.empty.network"), t!("workspace.empty.message"))
            } else {
                (t!("workspace.table.no-results"), t!("workspace.table.no-results-hint"))
            };
            render_empty_state(ui, title.as_ref(), hint.as_ref(), pal);
            return;
        }

        self.network_shell.selected = self
            .selected_network_key
            .as_deref()
            .and_then(|k| self.network_rows.iter().position(|r| r.key == k));

        let rows = &self.network_rows;
        let mut ctx_action: Option<(u8, usize)> = None;
        let lbl_copy_remote = t!("workspace.context-menu.copy-remote").to_string();
        let lbl_copy_pid = t!("workspace.context-menu.copy-pid").to_string();
        let lbl_kill = t!("workspace.context-menu.kill-process").to_string();

        let out = self.network_shell.show(
            ui,
            rows.len(),
            |row, rctx| {
                let r = &rows[rctx.index];
                let row_bg = if rctx.selected {
                    Some(pal.selected.bg)
                } else {
                    r.match_sev.map(|s| severity_role(s, pal).bg)
                };

                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    if let Some(sev) = r.match_sev {
                        let (ic_rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                        icon::draw(ui, Icon::Shield, ic_rect.center(), 12.0, severity_role(sev, pal).fg);
                    }
                    table::cell_mono_label(ui, &r.d_time, pal.fg_secondary);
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
                let _ = table::row_hover(rem_resp, &r.d_remote);
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    let role = conn_state_role(&r.state, pal);
                    widgets::badge(ui, r.d_state, role.fg, role.bg, role.border);
                });
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.d_pid, pal.fg_secondary);
                });
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_label(ui, &r.d_process, pal.fg_primary);
                });
            },
            |ui, idx| {
                if ui.button(&lbl_copy_remote).clicked() {
                    ctx_action = Some((0, idx));
                    ui.close();
                }
                if ui.button(&lbl_copy_pid).clicked() {
                    ctx_action = Some((1, idx));
                    ui.close();
                }
                ui.separator();
                if ui.button(&lbl_kill).clicked() {
                    ctx_action = Some((2, idx));
                    ui.close();
                }
            },
        );

        if out.sort_changed {
            self.network_dirty = true;
        }
        if out.persist_dirty || out.sort_changed {
            self.network_shell.save_table_state(&ctx.app_dirs.config_dir());
        }
        if let Some(idx) = out.clicked.or(out.activated) {
            let key = self.network_rows[idx].key.clone();
            if out.clicked.is_some()
                && self.selected_network_key.as_deref() == Some(key.as_str())
                && self.detail_visible
            {
                self.selected_network_key = None;
                self.detail_visible = false;
            } else {
                self.selected_network_key = Some(key);
                self.detail_visible = true;
            }
        }
        if let Some(idx) = out.secondary_clicked {
            self.selected_network_key = Some(self.network_rows[idx].key.clone());
            self.detail_visible = true;
        }
        if let Some((act, idx)) = ctx_action {
            let r = &self.network_rows[idx];
            match act {
                0 => ui.ctx().copy_text(r.d_remote.clone()),
                1 => ui.ctx().copy_text(r.d_pid.clone()),
                2 => {
                    self.pending_kill_pid = Some(r.pid);
                    self.kill_confirm_open = true;
                }
                _ => {}
            }
        }
    }

    // ── Table 3: Sysmon 事件 ───────────────────────────────

    fn render_events_table(&mut self, ui: &mut egui::Ui, ctx: &AppContext, pal: &Palette) {
        if self.event_dirty {
            self.rebuild_event_rows();
        }
        if self.event_rows.is_empty() {
            let (title, hint) = if self.event_items.is_empty() {
                (t!("workspace.empty.events"), t!("workspace.empty.message"))
            } else {
                (t!("workspace.table.no-results"), t!("workspace.table.no-results-hint"))
            };
            render_empty_state(ui, title.as_ref(), hint.as_ref(), pal);
            return;
        }

        self.event_shell.selected = self
            .selected_event_key
            .as_deref()
            .and_then(|k| self.event_rows.iter().position(|r| r.key == k));

        let rows = &self.event_rows;
        let mut ctx_action: Option<(u8, usize)> = None;
        let lbl_copy_dest = t!("workspace.context-menu.copy-dest").to_string();

        let out = self.event_shell.show(
            ui,
            rows.len(),
            |row, rctx| {
                let r = &rows[rctx.index];
                let row_bg = if rctx.selected {
                    Some(pal.selected.bg)
                } else {
                    r.match_sev.map(|s| severity_role(s, pal).bg)
                };

                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    if let Some(sev) = r.match_sev {
                        let (ic_rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                        icon::draw(ui, Icon::Shield, ic_rect.center(), 12.0, severity_role(sev, pal).fg);
                    }
                    table::cell_mono_label(ui, &r.d_time, pal.fg_secondary);
                });
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    let role = event_type_role(&r.event_type, pal);
                    widgets::badge(ui, r.d_type, role.fg, role.bg, role.border);
                });
                let (_, dest_resp) = row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_mono_label(ui, &r.d_dest, pal.fg_primary);
                });
                let _ = table::row_hover(dest_resp, &r.d_dest);
                row.col(|ui| {
                    if let Some(bg) = row_bg {
                        table::paint_row_bg(ui, bg);
                    }
                    table::cell_pad(ui);
                    table::cell_label(ui, &r.d_process, pal.fg_primary);
                });
            },
            |ui, idx| {
                if ui.button(&lbl_copy_dest).clicked() {
                    ctx_action = Some((0, idx));
                    ui.close();
                }
            },
        );

        if out.sort_changed {
            self.event_dirty = true;
        }
        if out.persist_dirty || out.sort_changed {
            self.event_shell.save_table_state(&ctx.app_dirs.config_dir());
        }
        if let Some(idx) = out.clicked.or(out.activated) {
            let key = self.event_rows[idx].key.clone();
            if out.clicked.is_some() && self.selected_event_key.as_deref() == Some(key.as_str()) && self.detail_visible
            {
                self.selected_event_key = None;
                self.detail_visible = false;
            } else {
                self.selected_event_key = Some(key);
                self.detail_visible = true;
            }
        }
        if let Some(idx) = out.secondary_clicked {
            self.selected_event_key = Some(self.event_rows[idx].key.clone());
            self.detail_visible = true;
        }
        if let Some((0, idx)) = ctx_action {
            ui.ctx().copy_text(self.event_rows[idx].d_dest.clone());
        }
    }

    // ── 详情面板（右/底停靠 + 跨源关联） ────────────────────

    pub fn render_detail_panel(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();
        match self.active_tab {
            WorkspaceTab::Autoruns => self.render_autoruns_detail(ui, ctx, rt, &pal),
            WorkspaceTab::Network => self.render_network_detail(ui, &pal),
            WorkspaceTab::Events => self.render_events_detail(ui, &pal),
        }
    }

    fn render_autoruns_detail(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        pal: &Palette,
    ) {
        let Some(item) = self
            .selected_autorun_id
            .and_then(|id| self.autorun_items.iter().find(|i| i.id == id))
            .cloned()
        else {
            self.detail_visible = false;
            return;
        };

        let matched = self.autorun_matched_rules.get(&item.id).cloned().unwrap_or_default();
        let assoc = find_associations_for_autorun(&item, &self.autorun_items, &self.network_items, &self.event_items);

        let is_bottom = self.detail_dock == DetailDock::Bottom;
        let (dock_icon, dock_tip_key) = match self.detail_dock {
            DetailDock::Right => (Icon::PanelLeft, "autoruns.toolbar.detail-bottom"),
            DetailDock::Bottom => (Icon::PanelLeftOpen, "autoruns.toolbar.detail-right"),
        };
        let dock_tip = t!(dock_tip_key);
        let mut close_detail = false;
        let mut toggle_dock = false;
        let mut jump_tab: Option<WorkspaceTab> = None;

        // 1. 固定 Header
        widgets::detail_header_bar(ui, pal, is_bottom, |ui| {
            let role = risk_role(&item.risk, pal);
            if is_bottom {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(&item.entry)
                            .font(fonts::section())
                            .strong()
                            .color(pal.fg_primary),
                    )
                    .truncate(),
                );
                widgets::badge(ui, item.risk.as_str(), role.fg, role.bg, role.border);
                widgets::badge(ui, &item.category, pal.neutral.fg, pal.neutral.bg, pal.neutral.border);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), pal).clicked() {
                        close_detail = true;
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
                                close_detail = true;
                            }
                            if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), pal).clicked() {
                                toggle_dock = true;
                            }
                            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(&item.entry)
                                            .font(fonts::section())
                                            .strong()
                                            .color(pal.fg_primary),
                                    )
                                    .truncate(),
                                );
                            });
                        });
                    });
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        widgets::badge(ui, item.risk.as_str(), role.fg, role.bg, role.border);
                        widgets::badge(ui, &item.category, pal.neutral.fg, pal.neutral.bg, pal.neutral.border);
                    });
                });
            }
        });

        if close_detail {
            self.detail_visible = false;
            self.selected_autorun_id = None;
            return;
        }
        if toggle_dock {
            self.detail_dock = match self.detail_dock {
                DetailDock::Right => DetailDock::Bottom,
                DetailDock::Bottom => DetailDock::Right,
            };
        }

        // 2. 固定底部操作栏
        let mut del_clicked = false;
        let mut reg_clicked = false;
        let mut exp_clicked = false;
        let mut unhide_clicked = false;
        let mut takeown_clicked = false;
        let mut sample_clicked = false;

        widgets::detail_footer_bar(ui, "ws_autoruns_detail_footer", pal, |ui| {
            if widgets::flat_button(
                ui,
                Some(Icon::Trash),
                t!("workspace.detail.delete").as_ref(),
                pal.danger.fg,
                pal.danger_hover(),
                pal.on_accent,
                None,
                true,
            )
            .clicked()
            {
                del_clicked = true;
            }
            if (item.location.contains("HKLM") || item.location.contains("HKCU"))
                && widgets::flat_button(
                    ui,
                    None,
                    t!("workspace.detail.jump-registry").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border),
                    true,
                )
                .clicked()
            {
                reg_clicked = true;
            }
            if item.image_path.is_some()
                && item.file_exists
                && widgets::flat_button(
                    ui,
                    None,
                    t!("workspace.detail.open-explorer").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border),
                    true,
                )
                .clicked()
            {
                exp_clicked = true;
            }
            if item.image_path.is_some() {
                if widgets::flat_button(
                    ui,
                    None,
                    t!("workspace.detail.remove-hidden").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_secondary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    unhide_clicked = true;
                }
                if widgets::flat_button(
                    ui,
                    None,
                    t!("workspace.detail.take-ownership").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_secondary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    takeown_clicked = true;
                }
                if widgets::flat_button(
                    ui,
                    None,
                    t!("workspace.detail.sample").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_secondary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    sample_clicked = true;
                }
            }
        });

        if del_clicked {
            self.pending_delete_id = Some(item.id);
            self.delete_confirm_open = true;
        }
        if reg_clicked {
            if let Err(e) = AutorunsService::open_regedit(item.location.clone()) {
                self.last_error = Some(e.to_string());
            }
        }
        if exp_clicked {
            if let Some(ref path) = item.image_path {
                if let Err(e) = AutorunsService::open_explorer(path.clone()) {
                    self.last_error = Some(e.to_string());
                }
            }
        }
        if let Some(ref path) = item.image_path {
            if unhide_clicked {
                let p = path.clone();
                let tx = self.refresh_tx.clone();
                let cmd_name = t!("workspace.detail.remove-hidden").to_string();
                rt.spawn_blocking(move || match WorkspaceService::unhide_path(p) {
                    Ok(_) => {
                        if let Some(tx) = tx {
                            let _ = tx.send(WorkspaceRefresh {
                                feedback: Some(t!("workspace.detail.command-success", command = cmd_name).to_string()),
                                ..Default::default()
                            });
                        }
                    }
                    Err(e) => {
                        if let Some(tx) = tx {
                            let _ = tx.send(WorkspaceRefresh {
                                error: Some(e.to_string()),
                                ..Default::default()
                            });
                        }
                    }
                });
            }
            if takeown_clicked {
                let p = path.clone();
                let tx = self.refresh_tx.clone();
                let cmd_name = t!("workspace.detail.take-ownership").to_string();
                rt.spawn_blocking(move || match WorkspaceService::take_ownership(p) {
                    Ok(_) => {
                        if let Some(tx) = tx {
                            let _ = tx.send(WorkspaceRefresh {
                                feedback: Some(t!("workspace.detail.command-success", command = cmd_name).to_string()),
                                ..Default::default()
                            });
                        }
                    }
                    Err(e) => {
                        if let Some(tx) = tx {
                            let _ = tx.send(WorkspaceRefresh {
                                error: Some(e.to_string()),
                                ..Default::default()
                            });
                        }
                    }
                });
            }
            if sample_clicked {
                let p = path.clone();
                let output_dir = ctx.app_dirs.root().join("samples").to_string_lossy().to_string();
                let tx = self.refresh_tx.clone();
                rt.spawn_blocking(
                    move || match WorkspaceService::sample_path(p, output_dir, "infected".to_string()) {
                        Ok(_) => {
                            if let Some(tx) = tx {
                                let _ = tx.send(WorkspaceRefresh {
                                    feedback: Some(t!("workspace.detail.sample-success").to_string()),
                                    ..Default::default()
                                });
                            }
                        }
                        Err(e) => {
                            if let Some(tx) = tx {
                                let _ = tx.send(WorkspaceRefresh {
                                    error: Some(e.to_string()),
                                    ..Default::default()
                                });
                            }
                        }
                    },
                );
            }
        }

        // 3. 对称滚动正文
        egui::ScrollArea::vertical()
            .id_salt("ws_autoruns_detail_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 0.0;

                        render_matched_rules_section(ui, &matched, pal);
                        if let Some(t_tab) = render_association_section(ui, &assoc, pal) {
                            jump_tab = Some(t_tab);
                        }
                        if !matched.is_empty()
                            || (!assoc.source_key.is_empty()
                                && (assoc.autoruns_count + assoc.network_count + assoc.events_count) > 0)
                        {
                            ui.add_space(6.0);
                            widgets::separator(ui, pal.border);
                            ui.add_space(4.0);
                        }

                        let enabled_lbl = if item.enabled {
                            t!("workspace.detail.enabled")
                        } else {
                            t!("workspace.detail.disabled")
                        };
                        detail_kv(
                            ui,
                            t!("workspace.detail.enabled-state").as_ref(),
                            Some(enabled_lbl.as_ref()),
                            false,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.image-path").as_ref(),
                            item.image_path.as_deref(),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.launch-string").as_ref(),
                            item.launch_string.as_deref(),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.location").as_ref(),
                            Some(&item.location),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.publisher").as_ref(),
                            Some(&item.publisher),
                            false,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.description").as_ref(),
                            Some(&item.description),
                            false,
                            pal,
                        );
                        detail_kv(ui, "MD5", item.md5.as_deref(), true, pal);
                        detail_kv(ui, "SHA256", item.sha256.as_deref(), true, pal);
                    });
            });

        if let Some(tab) = jump_tab {
            self.active_tab = tab;
        }
    }

    fn render_network_detail(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        let Some(sel_key) = self.selected_network_key.clone() else {
            self.detail_visible = false;
            return;
        };
        let Some(conn) = self.network_items.iter().find(|c| network_key(c) == sel_key).cloned() else {
            self.detail_visible = false;
            return;
        };

        let matched = self.network_matched_rules.get(&sel_key).cloned().unwrap_or_default();
        let assoc = find_associations_for_network(&conn, &self.autorun_items, &self.network_items, &self.event_items);

        let is_bottom = self.detail_dock == DetailDock::Bottom;
        let (dock_icon, dock_tip_key) = match self.detail_dock {
            DetailDock::Right => (Icon::PanelLeft, "network.toolbar.detail-bottom"),
            DetailDock::Bottom => (Icon::PanelLeftOpen, "network.toolbar.detail-right"),
        };
        let dock_tip = t!(dock_tip_key);
        let mut close_detail = false;
        let mut toggle_dock = false;
        let mut jump_tab: Option<WorkspaceTab> = None;

        let proc_name = conn
            .process_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| t!("workspace.detail.unknown-process").to_string());
        let proto_s = format!("{:?}", conn.proto).to_uppercase();

        // 1. 固定 Header
        widgets::detail_header_bar(ui, pal, is_bottom, |ui| {
            let role = conn_state_role(&conn.state, pal);
            if is_bottom {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(&proc_name)
                            .font(fonts::section())
                            .strong()
                            .color(pal.fg_primary),
                    )
                    .truncate(),
                );
                widgets::badge(ui, conn.state.as_str(), role.fg, role.bg, role.border);
                widgets::badge(ui, &proto_s, pal.info.fg, pal.info.bg, pal.info.border);
                ui.label(
                    egui::RichText::new(format!("PID {}", conn.pid))
                        .font(fonts::mono_caption())
                        .color(pal.fg_tertiary),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), pal).clicked() {
                        close_detail = true;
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
                                close_detail = true;
                            }
                            if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), pal).clicked() {
                                toggle_dock = true;
                            }
                            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(&proc_name)
                                            .font(fonts::section())
                                            .strong()
                                            .color(pal.fg_primary),
                                    )
                                    .truncate(),
                                );
                            });
                        });
                    });
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        widgets::badge(ui, conn.state.as_str(), role.fg, role.bg, role.border);
                        widgets::badge(ui, &proto_s, pal.info.fg, pal.info.bg, pal.info.border);
                        ui.label(
                            egui::RichText::new(format!("PID {}", conn.pid))
                                .font(fonts::mono_caption())
                                .color(pal.fg_tertiary),
                        );
                    });
                });
            }
        });

        if close_detail {
            self.detail_visible = false;
            self.selected_network_key = None;
            return;
        }
        if toggle_dock {
            self.detail_dock = match self.detail_dock {
                DetailDock::Right => DetailDock::Bottom,
                DetailDock::Bottom => DetailDock::Right,
            };
        }

        // 2. 固定底部操作栏
        let mut kill_clicked = false;
        let mut exp_clicked = false;
        widgets::detail_footer_bar(ui, "ws_network_detail_footer", pal, |ui| {
            if widgets::flat_button(
                ui,
                Some(Icon::Square),
                t!("workspace.detail.kill").as_ref(),
                pal.danger.fg,
                pal.danger_hover(),
                pal.on_accent,
                None,
                true,
            )
            .clicked()
            {
                kill_clicked = true;
            }
            if conn.process_path.as_deref().is_some_and(|p| !p.is_empty())
                && widgets::flat_button(
                    ui,
                    None,
                    t!("workspace.detail.open-explorer").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border),
                    true,
                )
                .clicked()
            {
                exp_clicked = true;
            }
        });

        if kill_clicked {
            self.pending_kill_pid = Some(conn.pid);
            self.kill_confirm_open = true;
        }
        if exp_clicked {
            if let Some(ref path) = conn.process_path {
                if let Err(e) = AutorunsService::open_explorer(path.clone()) {
                    self.last_error = Some(e.to_string());
                }
            }
        }

        // 3. 对称滚动正文
        egui::ScrollArea::vertical()
            .id_salt("ws_network_detail_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 0.0;

                        detail_kv(
                            ui,
                            t!("workspace.detail.proto").as_ref(),
                            Some(&format!("{:?}", conn.proto)),
                            false,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.local").as_ref(),
                            Some(&format!("{}:{}", conn.local.addr, conn.local.port)),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.remote").as_ref(),
                            Some(&format!("{}:{}", conn.remote.addr, conn.remote.port)),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.state").as_ref(),
                            Some(conn.state.as_str()),
                            false,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.pid").as_ref(),
                            Some(&conn.pid.to_string()),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.process").as_ref(),
                            conn.process_name.as_deref(),
                            false,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.path").as_ref(),
                            conn.process_path.as_deref(),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.cmdline").as_ref(),
                            conn.process_cmdline.as_deref(),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.first-seen").as_ref(),
                            Some(&theme::fmt_time(conn.first_seen)),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.last-seen").as_ref(),
                            Some(&theme::fmt_time(conn.last_seen)),
                            true,
                            pal,
                        );

                        render_matched_rules_section(ui, &matched, pal);
                        if let Some(t_tab) = render_association_section(ui, &assoc, pal) {
                            jump_tab = Some(t_tab);
                        }
                    });
            });

        if let Some(tab) = jump_tab {
            self.active_tab = tab;
        }
    }

    fn render_events_detail(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        let Some(sel_key) = self.selected_event_key.clone() else {
            self.detail_visible = false;
            return;
        };
        let Some(event) = self.event_items.iter().find(|e| event_key(e) == sel_key).cloned() else {
            self.detail_visible = false;
            return;
        };

        let matched = self.event_matched_rules.get(&sel_key).cloned().unwrap_or_default();
        let assoc = find_associations_for_event(&event, &self.autorun_items, &self.network_items, &self.event_items);

        let is_bottom = self.detail_dock == DetailDock::Bottom;
        let (dock_icon, dock_tip_key) = match self.detail_dock {
            DetailDock::Right => (Icon::PanelLeft, "network.toolbar.detail-bottom"),
            DetailDock::Bottom => (Icon::PanelLeftOpen, "network.toolbar.detail-right"),
        };
        let dock_tip = t!(dock_tip_key);
        let mut close_detail = false;
        let mut toggle_dock = false;
        let mut jump_tab: Option<WorkspaceTab> = None;

        let ts = if event.timestamp_valid && event.timestamp_epoch > 0.0 {
            theme::fmt_time(event.timestamp_epoch as u64)
        } else {
            event.timestamp.clone()
        };

        // 1. 固定 Header
        widgets::detail_header_bar(ui, pal, is_bottom, |ui| {
            let role = event_type_role(&event.event_type, pal);
            if is_bottom {
                widgets::badge(ui, event.event_type.label(), role.fg, role.bg, role.border);
                ui.label(
                    egui::RichText::new(format!("EventID {}", event.event_id))
                        .font(fonts::mono_caption())
                        .color(pal.fg_tertiary),
                );
                if event.is_suspicious {
                    widgets::badge(
                        ui,
                        t!("workspace.detail.suspicious").as_ref(),
                        pal.danger.fg,
                        pal.danger.bg,
                        pal.danger.border,
                    );
                }
                ui.label(
                    egui::RichText::new(&ts)
                        .font(fonts::mono_caption())
                        .color(pal.fg_secondary),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), pal).clicked() {
                        close_detail = true;
                    }
                    if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), pal).clicked() {
                        toggle_dock = true;
                    }
                });
            } else {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        widgets::badge(ui, event.event_type.label(), role.fg, role.bg, role.border);
                        ui.label(
                            egui::RichText::new(format!("EventID {}", event.event_id))
                                .font(fonts::mono_caption())
                                .color(pal.fg_tertiary),
                        );
                        if event.is_suspicious {
                            widgets::badge(
                                ui,
                                t!("workspace.detail.suspicious").as_ref(),
                                pal.danger.fg,
                                pal.danger.bg,
                                pal.danger.border,
                            );
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), pal).clicked()
                            {
                                close_detail = true;
                            }
                            if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), pal).clicked() {
                                toggle_dock = true;
                            }
                        });
                    });
                    ui.label(
                        egui::RichText::new(&ts)
                            .font(fonts::mono_caption())
                            .color(pal.fg_secondary),
                    );
                });
            }
        });

        if close_detail {
            self.detail_visible = false;
            self.selected_event_key = None;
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
            .id_salt("ws_events_detail_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 0.0;

                        detail_kv(
                            ui,
                            t!("workspace.detail.type").as_ref(),
                            Some(event.event_type.label()),
                            false,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.time").as_ref(),
                            Some(&event.timestamp),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.process").as_ref(),
                            Some(&event.process_name),
                            false,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.path").as_ref(),
                            Some(&event.process_path),
                            true,
                            pal,
                        );
                        detail_kv(ui, t!("workspace.detail.user").as_ref(), Some(&event.user), false, pal);
                        detail_kv(
                            ui,
                            t!("workspace.detail.domain").as_ref(),
                            Some(&event.query_name),
                            true,
                            pal,
                        );
                        let dst = if event.destination_ip.is_empty() {
                            String::new()
                        } else {
                            format!("{}:{}", event.destination_ip, event.destination_port)
                        };
                        detail_kv(
                            ui,
                            t!("workspace.detail.destination-ip").as_ref(),
                            Some(&dst),
                            true,
                            pal,
                        );
                        detail_kv(
                            ui,
                            t!("workspace.detail.proto").as_ref(),
                            Some(&event.protocol),
                            false,
                            pal,
                        );

                        render_matched_rules_section(ui, &matched, pal);
                        if let Some(t_tab) = render_association_section(ui, &assoc, pal) {
                            jump_tab = Some(t_tab);
                        }
                    });
            });

        if let Some(tab) = jump_tab {
            self.active_tab = tab;
        }
    }

    // ── 底部统计栏 ─────────────────────────────────────────

    pub fn render_stats_bar(&self, ui: &mut egui::Ui) {
        let pal = dtheme::palette();
        let a_filt = self
            .filtered_autorun_ids
            .as_ref()
            .map(|s| s.len())
            .unwrap_or(self.autorun_items.len());
        let n_filt = self
            .filtered_network_keys
            .as_ref()
            .map(|s| s.len())
            .unwrap_or(self.network_items.len());
        let e_filt = self
            .filtered_event_keys
            .as_ref()
            .map(|s| s.len())
            .unwrap_or(self.event_items.len());

        let a_hit = self.autorun_matched_rules.len();
        let n_hit = self.network_matched_rules.len();
        let e_hit = self.event_matched_rules.len();

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;

            ui.label(
                egui::RichText::new(
                    t!(
                        "workspace.stats.autoruns",
                        filtered = a_filt,
                        total = self.autorun_items.len()
                    )
                    .as_ref(),
                )
                .font(fonts::caption())
                .color(pal.fg_secondary),
            );
            if a_hit > 0 {
                widgets::badge(
                    ui,
                    t!("workspace.stats.matched", count = a_hit).as_ref(),
                    pal.danger.fg,
                    pal.danger.bg,
                    pal.danger.border,
                );
            }

            widgets::vsep(ui, &pal);

            ui.label(
                egui::RichText::new(
                    t!(
                        "workspace.stats.network",
                        filtered = n_filt,
                        total = self.network_items.len()
                    )
                    .as_ref(),
                )
                .font(fonts::caption())
                .color(pal.fg_secondary),
            );
            if n_hit > 0 {
                widgets::badge(
                    ui,
                    t!("workspace.stats.matched", count = n_hit).as_ref(),
                    pal.danger.fg,
                    pal.danger.bg,
                    pal.danger.border,
                );
            }

            widgets::vsep(ui, &pal);

            ui.label(
                egui::RichText::new(
                    t!(
                        "workspace.stats.events",
                        filtered = e_filt,
                        total = self.event_items.len()
                    )
                    .as_ref(),
                )
                .font(fonts::caption())
                .color(pal.fg_secondary),
            );
            if e_hit > 0 {
                widgets::badge(
                    ui,
                    t!("workspace.stats.matched", count = e_hit).as_ref(),
                    pal.danger.fg,
                    pal.danger.bg,
                    pal.danger.border,
                );
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if self.scanning {
                    ui.label(
                        egui::RichText::new(t!("workspace.stats.scanning").as_ref())
                            .font(fonts::caption())
                            .color(pal.accent),
                    );
                } else if self.loading {
                    ui.label(
                        egui::RichText::new(t!("workspace.stats.loading").as_ref())
                            .font(fonts::caption())
                            .color(pal.accent),
                    );
                }
            });
        });
    }

    // ── 规则管理弹窗（含 S7 恶意 IP 编辑 + S8 持久化/导入导出） ─

    fn render_rule_manager(&mut self, ui: &mut egui::Ui, ctx: &AppContext, pal: &Palette) {
        let mut open = self.rule_manager_open;
        let mut add_rule = false;
        let mut edit_rule: Option<Rule> = None;
        let mut delete_rule_id: Option<String> = None;
        let mut export_rules = false;
        let mut import_rules = false;
        let mut toggle_changed = false;
        let mut save_iocs = false;

        let mut close_clicked = false;

        let rm_title = t!("workspace.rules.title");
        widgets::show_modal(
            ui.ctx(),
            pal,
            widgets::ModalConfig {
                id: "ws_rule_manager_dlg",
                title: rm_title.as_ref(),
                icon: Some(Icon::Sliders),
                icon_color: Some(pal.accent),
                width: 600.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    widgets::search_input(
                        ui,
                        &mut self.rule_search_query,
                        210.0,
                        t!("workspace.rules.search-placeholder").as_ref(),
                        pal,
                    );
                    if widgets::flat_button(
                        ui,
                        Some(Icon::Sliders),
                        t!("workspace.rules.add").as_ref(),
                        pal.accent,
                        pal.accent_hover(),
                        pal.on_accent,
                        None,
                        true,
                    )
                    .clicked()
                    {
                        add_rule = true;
                    }
                    if widgets::flat_button(
                        ui,
                        Some(Icon::FileText),
                        t!("workspace.rules.import").as_ref(),
                        pal.bg_elev1,
                        pal.hover,
                        pal.fg_primary,
                        Some(pal.border),
                        true,
                    )
                    .clicked()
                    {
                        import_rules = true;
                    }
                    if widgets::flat_button(
                        ui,
                        Some(Icon::Download),
                        t!("workspace.rules.export").as_ref(),
                        pal.bg_elev1,
                        pal.hover,
                        pal.fg_secondary,
                        Some(pal.border),
                        true,
                    )
                    .clicked()
                    {
                        export_rules = true;
                    }
                });

                ui.add_space(8.0);

                // S7: 恶意 IP / IOC 外置清单快捷编辑卡片
                widgets::panel_frame(pal, egui::Margin::same(10)).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let arrow = if self.ioc_editor_open {
                            Icon::ChevronDown
                        } else {
                            Icon::Shield
                        };
                        if widgets::flat_button(
                            ui,
                            Some(arrow),
                            t!("workspace.rules.ioc-title").as_ref(),
                            pal.bg_elev1,
                            pal.hover,
                            pal.fg_primary,
                            Some(pal.border),
                            true,
                        )
                        .clicked()
                        {
                            self.ioc_editor_open = !self.ioc_editor_open;
                        }
                        let ioc_count = self
                            .malicious_ips_draft
                            .lines()
                            .map(str::trim)
                            .filter(|l| !l.is_empty() && !l.starts_with('#'))
                            .count();
                        widgets::badge(ui, &ioc_count.to_string(), pal.info.fg, pal.info.bg, pal.info.border);
                    });
                    if self.ioc_editor_open {
                        ui.add_space(6.0);
                        ui.add(
                            egui::TextEdit::multiline(&mut self.malicious_ips_draft)
                                .desired_width(ui.available_width())
                                .desired_rows(4)
                                .font(fonts::mono_table())
                                .hint_text(t!("workspace.rules.ioc-placeholder").as_ref()),
                        );
                        ui.add_space(6.0);
                        if widgets::flat_button(
                            ui,
                            Some(Icon::Check),
                            t!("workspace.rules.ioc-save").as_ref(),
                            pal.accent,
                            pal.accent_hover(),
                            pal.on_accent,
                            None,
                            true,
                        )
                        .clicked()
                        {
                            save_iocs = true;
                        }
                    }
                });

                ui.add_space(8.0);
                widgets::separator(ui, pal.border);
                ui.add_space(6.0);

                if self.rules.is_empty() {
                    ui.label(
                        egui::RichText::new(t!("workspace.rules.no-rules").as_ref())
                            .font(fonts::table())
                            .color(pal.fg_tertiary),
                    );
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("ws_rule_manager_scroll")
                        .max_height(300.0)
                        .show(ui, |ui| {
                            let q = self.rule_search_query.trim().to_lowercase();
                            for rule in self.rules.iter_mut() {
                                if !q.is_empty()
                                    && !rule.name.to_lowercase().contains(&q)
                                    && !rule.family.to_lowercase().contains(&q)
                                {
                                    continue;
                                }
                                let rid = rule.id.clone();
                                ui.push_id(&rid, |ui| {
                                    ui.horizontal(|ui| {
                                        if ui.checkbox(&mut rule.enabled, "").changed() {
                                            toggle_changed = true;
                                        }
                                        ui.vertical(|ui| {
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    egui::RichText::new(&rule.name)
                                                        .font(fonts::table())
                                                        .strong()
                                                        .color(pal.fg_primary),
                                                );
                                                let role = severity_role(rule.severity, pal);
                                                widgets::badge(
                                                    ui,
                                                    severity_label(rule.severity).as_ref(),
                                                    role.fg,
                                                    role.bg,
                                                    role.border,
                                                );
                                            });
                                            let meta = format!(
                                                "{} · {} · {}",
                                                target_label(rule.target),
                                                rule.family,
                                                t!("workspace.rules.cond-count", count = rule.conditions.len())
                                            );
                                            ui.label(
                                                egui::RichText::new(meta).font(fonts::caption()).color(pal.fg_tertiary),
                                            );
                                        });
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;
                                            if widgets::flat_button(
                                                ui,
                                                Some(Icon::Trash),
                                                t!("workspace.rules.delete").as_ref(),
                                                pal.danger.bg,
                                                pal.hover,
                                                pal.danger.fg,
                                                Some(pal.danger.border),
                                                true,
                                            )
                                            .clicked()
                                            {
                                                delete_rule_id = Some(rule.id.clone());
                                            }
                                            if widgets::flat_button(
                                                ui,
                                                None,
                                                t!("workspace.rules.edit").as_ref(),
                                                pal.bg_elev1,
                                                pal.hover,
                                                pal.fg_primary,
                                                Some(pal.border),
                                                true,
                                            )
                                            .clicked()
                                            {
                                                edit_rule = Some(rule.clone());
                                            }
                                        });
                                    });
                                });
                                ui.add_space(4.0);
                                widgets::separator(ui, pal.border);
                                ui.add_space(4.0);
                            }
                        });
                }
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

        let config_dir = ctx.app_dirs.config_dir();
        if toggle_changed {
            self.persist_rules(&config_dir);
        }
        if save_iocs {
            match workspace_rules::save_malicious_ips(&config_dir, &self.malicious_ips_draft) {
                Ok(cleaned) => {
                    self.malicious_ips_draft = cleaned.clone();
                    workspace_rules::sync_malicious_ips_into_rules(&mut self.rules, &cleaned);
                    self.persist_rules(&config_dir);
                    let cnt = cleaned.lines().filter(|l| !l.is_empty()).count();
                    self.last_feedback = Some(t!("workspace.rules.ioc-saved", count = cnt).to_string());
                }
                Err(e) => self.last_error = Some(e.to_string()),
            }
        }
        if add_rule {
            let seq = self.next_rule_seq;
            self.next_rule_seq = self.next_rule_seq.saturating_add(1);
            self.editing_rule = Some(Rule {
                id: format!("rule-{}-{}", chrono::Utc::now().timestamp_millis(), seq),
                name: String::new(),
                target: RuleTarget::Autorun,
                conditions: vec![Condition {
                    field: "image_path".to_string(),
                    cond_type: ConditionType::Contains,
                    value: String::new(),
                }],
                logic: Logic::And,
                severity: Severity::Medium,
                family: String::new(),
                enabled: true,
                description: None,
            });
            self.rule_edit_open = true;
        }
        if let Some(rule) = edit_rule {
            self.editing_rule = Some(rule);
            self.rule_edit_open = true;
        }
        if let Some(id) = delete_rule_id {
            self.rules.retain(|r| r.id != id);
            self.persist_rules(&config_dir);
        }
        if export_rules {
            self.export_rules_json(ctx);
        }
        if import_rules {
            self.import_rules_json(ctx);
        }

        self.rule_manager_open = open;
    }

    // ── 规则编辑弹窗 ───────────────────────────────────────

    fn render_rule_edit(&mut self, ui: &mut egui::Ui, ctx: &AppContext, pal: &Palette) {
        let mut open = self.rule_edit_open;
        let mut save = false;
        let mut cancel = false;
        let mut add_condition = false;
        let mut remove_condition: Option<usize> = None;

        let Some(mut rule) = self.editing_rule.take() else {
            self.rule_edit_open = false;
            return;
        };

        let is_new = !self.rules.iter().any(|r| r.id == rule.id);
        let title = if is_new {
            t!("workspace.rules.add-rule")
        } else {
            t!("workspace.rules.edit-rule")
        };

        widgets::show_modal(
            ui.ctx(),
            pal,
            widgets::ModalConfig {
                id: "ws_rule_edit_dlg",
                title: title.as_ref(),
                icon: Some(Icon::Sliders),
                icon_color: Some(pal.accent),
                width: 500.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                ui.horizontal(|ui| {
                    form_label(ui, t!("workspace.rules.rule-name").as_ref(), pal);
                    ui.add(
                        egui::TextEdit::singleline(&mut rule.name)
                            .desired_width(280.0)
                            .font(fonts::table())
                            .hint_text(t!("workspace.rules.rule-name").as_ref()),
                    );
                });
                ui.add_space(6.0);

                ui.horizontal(|ui| {
                    form_label(ui, t!("workspace.rules.target").as_ref(), pal);
                    let t_opts = [
                        t!("workspace.rules.target-autorun").to_string(),
                        t!("workspace.rules.target-network").to_string(),
                        t!("workspace.rules.target-event").to_string(),
                    ];
                    let t_cur = match rule.target {
                        RuleTarget::Autorun => 0,
                        RuleTarget::Network => 1,
                        RuleTarget::Event => 2,
                    };
                    if let Some(next_i) = widgets::dropdown(
                        ui,
                        "ws_rule_target_dd",
                        1,
                        &mut self.edit_open_menu,
                        &t_opts,
                        t_cur,
                        116.0,
                        pal,
                    ) {
                        rule.target = match next_i {
                            0 => RuleTarget::Autorun,
                            1 => RuleTarget::Network,
                            _ => RuleTarget::Event,
                        };
                    }

                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new(t!("workspace.rules.severity").as_ref())
                            .font(fonts::table())
                            .color(pal.fg_secondary),
                    );
                    let s_opts = [
                        t!("workspace.rules.sev-critical").to_string(),
                        t!("workspace.rules.sev-high").to_string(),
                        t!("workspace.rules.sev-medium").to_string(),
                        t!("workspace.rules.sev-low").to_string(),
                    ];
                    let s_cur = match rule.severity {
                        Severity::Critical => 0,
                        Severity::High => 1,
                        Severity::Medium => 2,
                        Severity::Low => 3,
                    };
                    if let Some(next_i) = widgets::dropdown(
                        ui,
                        "ws_rule_sev_dd",
                        2,
                        &mut self.edit_open_menu,
                        &s_opts,
                        s_cur,
                        92.0,
                        pal,
                    ) {
                        rule.severity = match next_i {
                            0 => Severity::Critical,
                            1 => Severity::High,
                            2 => Severity::Medium,
                            _ => Severity::Low,
                        };
                    }
                });
                ui.add_space(6.0);

                ui.horizontal(|ui| {
                    form_label(ui, t!("workspace.rules.family").as_ref(), pal);
                    ui.add(
                        egui::TextEdit::singleline(&mut rule.family)
                            .desired_width(140.0)
                            .font(fonts::table())
                            .hint_text(t!("workspace.rules.family").as_ref()),
                    );
                    ui.add_space(8.0);
                    ui.checkbox(&mut rule.enabled, t!("workspace.rules.enabled").as_ref());
                    ui.add_space(8.0);
                    let l_opts = [
                        t!("workspace.rules.logic-and").to_string(),
                        t!("workspace.rules.logic-or").to_string(),
                    ];
                    let l_cur = match rule.logic {
                        Logic::And => 0,
                        Logic::Or => 1,
                    };
                    if let Some(next_i) = widgets::dropdown(
                        ui,
                        "ws_rule_logic_dd",
                        3,
                        &mut self.edit_open_menu,
                        &l_opts,
                        l_cur,
                        136.0,
                        pal,
                    ) {
                        rule.logic = if next_i == 0 { Logic::And } else { Logic::Or };
                    }
                });
                ui.add_space(6.0);

                ui.label(
                    egui::RichText::new(t!("workspace.rules.description").as_ref())
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                );
                let mut desc = rule.description.clone().unwrap_or_default();
                ui.add(
                    egui::TextEdit::multiline(&mut desc)
                        .desired_width(ui.available_width())
                        .desired_rows(2)
                        .font(fonts::table()),
                );
                rule.description = if desc.trim().is_empty() { None } else { Some(desc) };

                ui.add_space(8.0);
                widgets::separator(ui, pal.border);
                ui.add_space(6.0);

                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(t!("workspace.rules.conditions").as_ref())
                            .font(fonts::section())
                            .strong()
                            .color(pal.fg_primary),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if widgets::flat_button(
                            ui,
                            Some(Icon::Sliders),
                            t!("workspace.rules.add-condition").as_ref(),
                            pal.bg_elev1,
                            pal.hover,
                            pal.fg_primary,
                            Some(pal.border),
                            true,
                        )
                        .clicked()
                        {
                            add_condition = true;
                        }
                    });
                });

                let fields = fields_for_target(rule.target);
                let field_opts: Vec<String> = fields.iter().map(|s| (*s).to_string()).collect();
                let type_opts = [
                    t!("workspace.rules.cond-contains").to_string(),
                    t!("workspace.rules.cond-regex").to_string(),
                    t!("workspace.rules.cond-equals").to_string(),
                ];

                egui::ScrollArea::vertical()
                    .id_salt("ws_rule_edit_conds")
                    .max_height(210.0)
                    .show(ui, |ui| {
                        for (i, cond) in rule.conditions.iter_mut().enumerate() {
                            ui.add_space(6.0);
                            ui.push_id(i, |ui| {
                                ui.horizontal(|ui| {
                                    let f_cur = fields.iter().position(|f| *f == cond.field).unwrap_or(0);
                                    let f_menu = (10 + i * 2) as u8;
                                    if let Some(next_i) = widgets::dropdown(
                                        ui,
                                        "ws_cond_field",
                                        f_menu,
                                        &mut self.edit_open_menu,
                                        &field_opts,
                                        f_cur,
                                        140.0,
                                        pal,
                                    ) {
                                        cond.field = fields[next_i].to_string();
                                    } else if cond.field.is_empty() && !fields.is_empty() {
                                        cond.field = fields[0].to_string();
                                    }

                                    let ct_cur = match cond.cond_type {
                                        ConditionType::Contains => 0,
                                        ConditionType::Regex => 1,
                                        ConditionType::Equals => 2,
                                    };
                                    let ct_menu = (11 + i * 2) as u8;
                                    if let Some(next_i) = widgets::dropdown(
                                        ui,
                                        "ws_cond_type",
                                        ct_menu,
                                        &mut self.edit_open_menu,
                                        &type_opts,
                                        ct_cur,
                                        86.0,
                                        pal,
                                    ) {
                                        cond.cond_type = match next_i {
                                            0 => ConditionType::Contains,
                                            1 => ConditionType::Regex,
                                            _ => ConditionType::Equals,
                                        };
                                    }

                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if widgets::flat_button(
                                            ui,
                                            Some(Icon::Trash),
                                            t!("workspace.rules.delete").as_ref(),
                                            pal.danger.bg,
                                            pal.hover,
                                            pal.danger.fg,
                                            Some(pal.danger.border),
                                            true,
                                        )
                                        .clicked()
                                        {
                                            remove_condition = Some(i);
                                        }
                                    });
                                });
                            });
                            ui.add_space(4.0);
                            ui.add(
                                egui::TextEdit::multiline(&mut cond.value)
                                    .desired_width(ui.available_width())
                                    .desired_rows(2)
                                    .font(fonts::mono_table())
                                    .hint_text(t!("workspace.rules.value-placeholder").as_ref()),
                            );
                        }
                    });
            },
            |ui| {
                if widgets::flat_button(
                    ui,
                    Some(Icon::Check),
                    t!("workspace.rules.apply").as_ref(),
                    pal.accent,
                    pal.accent_hover(),
                    pal.on_accent,
                    None,
                    true,
                )
                .clicked()
                {
                    save = true;
                }
                if widgets::flat_button(
                    ui,
                    None,
                    t!("common.cancel").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    cancel = true;
                }
            },
        );

        if add_condition {
            let default_field = fields_for_target(rule.target).first().copied().unwrap_or_default();
            rule.conditions.push(Condition {
                field: default_field.to_string(),
                cond_type: ConditionType::Contains,
                value: String::new(),
            });
        }
        if let Some(idx) = remove_condition {
            if idx < rule.conditions.len() {
                rule.conditions.remove(idx);
            }
        }

        if save {
            if let Some(existing) = self.rules.iter_mut().find(|r| r.id == rule.id) {
                *existing = rule;
            } else {
                self.rules.push(rule);
            }
            self.persist_rules(&ctx.app_dirs.config_dir());
            open = false;
        } else if cancel || !open {
            self.editing_rule = None;
            open = false;
        } else {
            self.editing_rule = Some(rule);
        }
        self.rule_edit_open = open;
    }

    // ── 删除/终止确认框 ────────────────────────────────────

    fn render_delete_confirm(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        pal: &Palette,
    ) {
        let mut open = self.delete_confirm_open;
        let mut confirmed = false;
        let mut cancelled = false;

        let del_title = t!("workspace.confirm.delete-title");
        widgets::show_modal(
            ui.ctx(),
            pal,
            widgets::ModalConfig {
                id: "ws_delete_confirm_dlg",
                title: del_title.as_ref(),
                icon: Some(Icon::Trash),
                icon_color: Some(pal.danger.fg),
                width: 400.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                ui.label(
                    egui::RichText::new(t!("workspace.confirm.delete-desc").as_ref())
                        .font(fonts::body())
                        .color(pal.fg_primary),
                );
            },
            |ui| {
                if widgets::flat_button(
                    ui,
                    Some(Icon::Trash),
                    t!("workspace.confirm.delete-ok").as_ref(),
                    pal.danger.fg,
                    pal.danger_hover(),
                    pal.on_accent,
                    None,
                    true,
                )
                .clicked()
                {
                    confirmed = true;
                }
                if widgets::flat_button(
                    ui,
                    None,
                    t!("common.cancel").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    cancelled = true;
                }
            },
        );

        if confirmed {
            if let Some(entry_id) = self.pending_delete_id {
                let ctx_clone = ctx.clone();
                let tx = self.refresh_tx.clone();
                let was_selected = self.selected_autorun_id == Some(entry_id);
                rt.spawn(async move {
                    match (AutorunsService { ctx: &ctx_clone }).delete_entry(entry_id).await {
                        Ok(result) => {
                            if let Some(tx) = tx {
                                if result.success {
                                    let _ = tx.send(WorkspaceRefresh {
                                        feedback: Some(t!("workspace.detail.deleted").to_string()),
                                        ..Default::default()
                                    });
                                } else {
                                    let _ = tx.send(WorkspaceRefresh {
                                        error: Some(result.message),
                                        ..Default::default()
                                    });
                                }
                            }
                        }
                        Err(e) => {
                            if let Some(tx) = tx {
                                let _ = tx.send(WorkspaceRefresh {
                                    error: Some(e.to_string()),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                });
                if was_selected {
                    self.selected_autorun_id = None;
                    self.detail_visible = false;
                }
            }
            open = false;
        }
        if cancelled {
            open = false;
        }
        self.delete_confirm_open = open;
        if !open {
            self.pending_delete_id = None;
        }
    }

    fn render_kill_confirm(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle, pal: &Palette) {
        let mut open = self.kill_confirm_open;
        let mut confirmed = false;
        let mut cancelled = false;
        let pid_val = self.pending_kill_pid.unwrap_or(0);

        let kill_title = t!("workspace.confirm.kill-title");
        widgets::show_modal(
            ui.ctx(),
            pal,
            widgets::ModalConfig {
                id: "ws_kill_confirm_dlg",
                title: kill_title.as_ref(),
                icon: Some(Icon::Square),
                icon_color: Some(pal.danger.fg),
                width: 400.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                ui.label(
                    egui::RichText::new(t!("workspace.confirm.kill-desc", pid = pid_val).as_ref())
                        .font(fonts::body())
                        .color(pal.fg_primary),
                );
            },
            |ui| {
                if widgets::flat_button(
                    ui,
                    Some(Icon::Square),
                    t!("workspace.confirm.kill-ok").as_ref(),
                    pal.danger.fg,
                    pal.danger_hover(),
                    pal.on_accent,
                    None,
                    true,
                )
                .clicked()
                {
                    confirmed = true;
                }
                if widgets::flat_button(
                    ui,
                    None,
                    t!("common.cancel").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    cancelled = true;
                }
            },
        );

        if confirmed {
            if let Some(pid) = self.pending_kill_pid {
                let ctx_clone = ctx.clone();
                let tx = self.refresh_tx.clone();
                rt.spawn(async move {
                    let svc = NetworkService { ctx: &ctx_clone };
                    match svc.kill_process(pid).await {
                        Ok(()) => {
                            if let Some(tx) = tx {
                                let _ = tx.send(WorkspaceRefresh {
                                    feedback: Some(t!("workspace.detail.killed").to_string()),
                                    ..Default::default()
                                });
                            }
                        }
                        Err(e) => {
                            if let Some(tx) = tx {
                                let _ = tx.send(WorkspaceRefresh {
                                    error: Some(e.to_string()),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                });
            }
            open = false;
        }
        if cancelled {
            open = false;
        }
        self.kill_confirm_open = open;
        if !open {
            self.pending_kill_pid = None;
        }
    }

    // ── CSV / 规则导入导出 ─────────────────────────────────

    fn export_csv(&self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let dir = ctx.app_dirs.root().to_path_buf();
        let timestamp = chrono::Local::now().format("%Y%m%d_%H%M%S").to_string();
        let tx = self.refresh_tx.clone();

        match self.active_tab {
            WorkspaceTab::Autoruns => {
                let items = self.autorun_items.clone();
                let count = items.len();
                let default_name = format!("workspace_autoruns_{}.csv", timestamp);
                rt.spawn_blocking(move || {
                    let Some(path) = crate::file_dialog::pick_save_csv(&dir, &default_name) else {
                        return;
                    };
                    match write_autoruns_csv(&path, &items) {
                        Ok(()) => {
                            if let Some(tx) = tx {
                                let _ = tx.send(WorkspaceRefresh {
                                    feedback: Some(
                                        t!(
                                            "workspace.rules.csv-exported",
                                            count = count,
                                            path = path.display().to_string()
                                        )
                                        .to_string(),
                                    ),
                                    ..Default::default()
                                });
                            }
                        }
                        Err(e) => {
                            if let Some(tx) = tx {
                                let _ = tx.send(WorkspaceRefresh {
                                    error: Some(e.to_string()),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                });
            }
            WorkspaceTab::Network => {
                let items = self.network_items.clone();
                let count = items.len();
                let default_name = format!("workspace_network_{}.csv", timestamp);
                rt.spawn_blocking(move || {
                    let Some(path) = crate::file_dialog::pick_save_csv(&dir, &default_name) else {
                        return;
                    };
                    match write_network_csv(&path, &items) {
                        Ok(()) => {
                            if let Some(tx) = tx {
                                let _ = tx.send(WorkspaceRefresh {
                                    feedback: Some(
                                        t!(
                                            "workspace.rules.csv-exported",
                                            count = count,
                                            path = path.display().to_string()
                                        )
                                        .to_string(),
                                    ),
                                    ..Default::default()
                                });
                            }
                        }
                        Err(e) => {
                            if let Some(tx) = tx {
                                let _ = tx.send(WorkspaceRefresh {
                                    error: Some(e.to_string()),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                });
            }
            WorkspaceTab::Events => {
                let items = self.event_items.clone();
                let count = items.len();
                let default_name = format!("workspace_events_{}.csv", timestamp);
                rt.spawn_blocking(move || {
                    let Some(path) = crate::file_dialog::pick_save_csv(&dir, &default_name) else {
                        return;
                    };
                    match write_events_csv(&path, &items) {
                        Ok(()) => {
                            if let Some(tx) = tx {
                                let _ = tx.send(WorkspaceRefresh {
                                    feedback: Some(
                                        t!(
                                            "workspace.rules.csv-exported",
                                            count = count,
                                            path = path.display().to_string()
                                        )
                                        .to_string(),
                                    ),
                                    ..Default::default()
                                });
                            }
                        }
                        Err(e) => {
                            if let Some(tx) = tx {
                                let _ = tx.send(WorkspaceRefresh {
                                    error: Some(e.to_string()),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                });
            }
        }
    }

    fn export_rules_json(&mut self, ctx: &AppContext) {
        let json = match serde_json::to_string_pretty(&self.rules) {
            Ok(j) => j,
            Err(e) => {
                self.last_error = Some(e.to_string());
                return;
            }
        };
        let default_name = format!(
            "irtool-workspace-rules-{}.json",
            chrono::Local::now().format("%Y%m%d_%H%M%S")
        );
        let Some(path) = crate::file_dialog::pick_save_json(&ctx.app_dirs.config_dir(), &default_name) else {
            return;
        };
        match std::fs::write(&path, json) {
            Ok(()) => {
                self.last_feedback =
                    Some(t!("workspace.rules.exported", path = path.display().to_string()).to_string());
            }
            Err(e) => self.last_error = Some(e.to_string()),
        }
    }

    fn import_rules_json(&mut self, ctx: &AppContext) {
        let dir = ctx.app_dirs.config_dir();
        let Some(path) = crate::file_dialog::pick_open_json(&dir) else {
            return;
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => match workspace_rules::import_rules_from_str(&text) {
                Ok(imported) => {
                    let existing_ids: HashSet<String> = self.rules.iter().map(|r| r.id.clone()).collect();
                    let mut added = 0usize;
                    for r in imported {
                        if !existing_ids.contains(&r.id) {
                            self.rules.push(r);
                            added += 1;
                        }
                    }
                    self.persist_rules(&dir);
                    self.last_feedback = Some(t!("workspace.rules.imported", count = added).to_string());
                }
                Err(e) => {
                    self.last_error = Some(t!("workspace.rules.import-failed", e = e).to_string());
                }
            },
            Err(e) => {
                self.last_error = Some(
                    t!(
                        "workspace.rules.import-failed",
                        e = format!("{} ({})", e, path.display())
                    )
                    .to_string(),
                );
            }
        }
    }
}

// ── 辅助 UI / 语义映射 ─────────────────────────────────────

fn render_empty_state(ui: &mut egui::Ui, title: &str, hint: &str, pal: &Palette) {
    ui.add_space(72.0);
    ui.vertical_centered(|ui| {
        ui.label(
            egui::RichText::new(title)
                .font(fonts::section())
                .color(pal.fg_secondary),
        );
        ui.add_space(4.0);
        ui.label(egui::RichText::new(hint).font(fonts::caption()).color(pal.fg_tertiary));
    });
}

fn detail_kv(ui: &mut egui::Ui, label: &str, val: Option<&str>, mono: bool, pal: &Palette) {
    widgets::detail_kv_row(ui, label, val, mono, t!("common.click-copy").as_ref(), pal);
}

fn render_matched_rules_section(ui: &mut egui::Ui, matched: &[Rule], pal: &Palette) {
    if matched.is_empty() {
        return;
    }
    ui.label(
        egui::RichText::new(t!("workspace.detail.matched-rules").as_ref())
            .font(fonts::caption())
            .strong()
            .color(pal.fg_secondary),
    );
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
        for rule in matched {
            let role = severity_role(rule.severity, pal);
            widgets::badge(ui, &rule.name, role.fg, role.bg, role.border);
        }
    });
    ui.add_space(8.0);
}

fn render_association_section(ui: &mut egui::Ui, assoc: &AssociationSummary, pal: &Palette) -> Option<WorkspaceTab> {
    let mut jump: Option<WorkspaceTab> = None;
    ui.add_space(8.0);
    widgets::separator(ui, pal.border);
    ui.add_space(6.0);
    ui.label(
        egui::RichText::new(t!("workspace.detail.association").as_ref())
            .font(fonts::caption())
            .strong()
            .color(pal.fg_secondary),
    );
    ui.add_space(4.0);

    let total = assoc.autoruns_count + assoc.network_count + assoc.events_count;
    if assoc.source_key.is_empty() || total == 0 {
        ui.label(
            egui::RichText::new(t!("workspace.association.no-results").as_ref())
                .font(fonts::caption())
                .color(pal.fg_tertiary),
        );
        return None;
    }

    ui.label(
        egui::RichText::new(format!("{}: {}", t!("workspace.association.key"), assoc.source_key))
            .font(fonts::mono_caption())
            .color(pal.fg_tertiary),
    );
    ui.add_space(4.0);

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
        if assoc.autoruns_count > 0 {
            let lbl = format!("{} ({})", t!("workspace.tabs.autoruns"), assoc.autoruns_count);
            if widgets::flat_button(
                ui,
                Some(Icon::Shield),
                &lbl,
                pal.info.bg,
                pal.hover,
                pal.info.fg,
                Some(pal.info.border),
                true,
            )
            .clicked()
            {
                jump = Some(WorkspaceTab::Autoruns);
            }
        }
        if assoc.network_count > 0 {
            let lbl = format!("{} ({})", t!("workspace.tabs.network"), assoc.network_count);
            if widgets::flat_button(
                ui,
                Some(Icon::Activity),
                &lbl,
                pal.info.bg,
                pal.hover,
                pal.info.fg,
                Some(pal.info.border),
                true,
            )
            .clicked()
            {
                jump = Some(WorkspaceTab::Network);
            }
        }
        if assoc.events_count > 0 {
            let lbl = format!("{} ({})", t!("workspace.tabs.events"), assoc.events_count);
            if widgets::flat_button(
                ui,
                Some(Icon::FileText),
                &lbl,
                pal.info.bg,
                pal.hover,
                pal.info.fg,
                Some(pal.info.border),
                true,
            )
            .clicked()
            {
                jump = Some(WorkspaceTab::Events);
            }
        }
    });
    jump
}

fn form_label(ui: &mut egui::Ui, text: &str, pal: &Palette) {
    ui.allocate_ui_with_layout(
        egui::vec2(72.0, 22.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.add(
                egui::Label::new(egui::RichText::new(text).font(fonts::table()).color(pal.fg_secondary))
                    .selectable(false),
            );
        },
    );
}

fn max_severity(rules: &[Rule]) -> Option<Severity> {
    rules.iter().map(|r| r.severity).max_by_key(|s| severity_rank(*s))
}

fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Critical => 4,
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
    }
}

fn risk_rank(r: &RiskLevel) -> u8 {
    match r {
        RiskLevel::HighRisk => 3,
        RiskLevel::Suspicious => 2,
        RiskLevel::Safe => 1,
    }
}

fn severity_role(s: Severity, pal: &Palette) -> RoleColors {
    match s {
        Severity::Critical => pal.danger,
        Severity::High => pal.warning,
        Severity::Medium => pal.info,
        Severity::Low => pal.neutral,
    }
}

fn risk_role(risk: &RiskLevel, pal: &Palette) -> RoleColors {
    match risk {
        RiskLevel::Safe => pal.success,
        RiskLevel::Suspicious => pal.warning,
        RiskLevel::HighRisk => pal.danger,
    }
}

fn conn_state_role(state: &ConnState, pal: &Palette) -> RoleColors {
    match state {
        ConnState::Established => pal.success,
        ConnState::Listen => pal.info,
        ConnState::TimeWait | ConnState::CloseWait => pal.warning,
        _ => pal.neutral,
    }
}

fn event_type_role(t: &SysmonEventType, pal: &Palette) -> RoleColors {
    match t {
        SysmonEventType::NetworkConnect => pal.info,
        SysmonEventType::Dns | SysmonEventType::DnsClient => pal.success,
        SysmonEventType::CreateRemoteThread => pal.danger,
        SysmonEventType::FileCreate | SysmonEventType::FileDelete | SysmonEventType::FileDeleteDetected => pal.warning,
        _ => pal.neutral,
    }
}

fn target_label(t: RuleTarget) -> std::borrow::Cow<'static, str> {
    match t {
        RuleTarget::Autorun => t!("workspace.rules.target-autorun"),
        RuleTarget::Network => t!("workspace.rules.target-network"),
        RuleTarget::Event => t!("workspace.rules.target-event"),
    }
}

fn severity_label(s: Severity) -> std::borrow::Cow<'static, str> {
    match s {
        Severity::Critical => t!("workspace.rules.sev-critical"),
        Severity::High => t!("workspace.rules.sev-high"),
        Severity::Medium => t!("workspace.rules.sev-medium"),
        Severity::Low => t!("workspace.rules.sev-low"),
    }
}

fn event_destination_for(e: &SysmonEvent) -> String {
    match e.event_type {
        SysmonEventType::NetworkConnect => {
            if e.destination_ip.is_empty() && e.destination_port == 0 {
                String::new()
            } else {
                format!("{}:{}", e.destination_ip, e.destination_port)
            }
        }
        SysmonEventType::Dns | SysmonEventType::DnsClient => e.query_name.clone(),
        SysmonEventType::FileCreate => e.target_filename.clone(),
        _ => {
            if !e.query_name.is_empty() {
                e.query_name.clone()
            } else {
                e.process_name.clone()
            }
        }
    }
}

// ── UTF-8 BOM CSV 导出 ────────────────────────────────────

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn write_autoruns_csv(path: &Path, items: &[AutorunItem]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::File::create(path)?;
    f.write_all(b"\xEF\xBB\xBF")?;
    writeln!(f, "entry,image_path,category,risk,enabled,publisher,location")?;
    for item in items {
        writeln!(
            f,
            "{},{},{},{},{},{},{}",
            csv_escape(&item.entry),
            csv_escape(item.image_path.as_deref().unwrap_or("")),
            csv_escape(&item.category),
            csv_escape(item.risk.as_str()),
            item.enabled,
            csv_escape(&item.publisher),
            csv_escape(&item.location),
        )?;
    }
    Ok(())
}

fn write_network_csv(path: &Path, items: &[NetConn]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::File::create(path)?;
    f.write_all(b"\xEF\xBB\xBF")?;
    writeln!(f, "last_seen,proto,local,remote,state,pid,process_name,process_path")?;
    for conn in items {
        writeln!(
            f,
            "{},{},{},{},{},{},{},{}",
            theme::fmt_time(conn.last_seen),
            format_args!("{:?}", conn.proto),
            csv_escape(&format!("{}:{}", conn.local.addr, conn.local.port)),
            csv_escape(&format!("{}:{}", conn.remote.addr, conn.remote.port)),
            conn.state.as_str(),
            conn.pid,
            csv_escape(conn.process_name.as_deref().unwrap_or("")),
            csv_escape(conn.process_path.as_deref().unwrap_or("")),
        )?;
    }
    Ok(())
}

fn write_events_csv(path: &Path, items: &[SysmonEvent]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::File::create(path)?;
    f.write_all(b"\xEF\xBB\xBF")?;
    writeln!(f, "timestamp,event_type,event_id,process_name,destination,query_name")?;
    for e in items {
        let dest = event_destination_for(e);
        writeln!(
            f,
            "{},{},{},{},{},{}",
            csv_escape(&e.timestamp),
            csv_escape(e.event_type.label()),
            e.event_id,
            csv_escape(&e.process_name),
            csv_escape(&dest),
            csv_escape(&e.query_name),
        )?;
    }
    Ok(())
}
