//! 日志采集页（Sysmon / DNS Client / PCAP）—— P6-2 范式页迁移。
//!
//! 严格遵循 P5（`network.rs`）定稿范式：
//! - 数据层：`pub events: VecDeque<SysmonEvent>`（供 `process.rs` 关联读取）与
//!   `rows: VecDeque<EventRow>` 1:1 平行维护，上限 `MAX_EVENTS = 10000` 超限弹头；
//!   所有显示串（时间/类型/目的地址/路径/检索串）在入队时预格式化一次。
//! - 视图层：`view: Vec<u32>` 缓存过滤 + 排序后的下标，`view_dirty` 时才重建；
//!   行渲染闭包 `paint_row` 零分配（禁止 `format!`/`clone`/`to_string`）。
//! - 表格：`design::table::TableShell`（列宽/排序/密度持久化到 `ui-state.json`，
//!   schema key = `"log-collector"`，对齐 React `EventTable.tsx`）。
//! - 视觉与交互：全量 `design::tokens` + `design::fonts` + `design::widgets` + `rust_i18n::t!`，
//!   语义角色按 React `types.ts`（`cd6d3ec`：DNS 请求类蓝 / 网络连接类绿 / 高危红 / 篡改极危）。

use std::cell::Cell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

use eframe::egui;
use irtool_service::context::AppContext;
use irtool_service::services::monitor::MonitorService;
use irtool_service::services::pcap::PcapService;
use irtool_service::services::process::ProcessService;
use irtool_service::services::sysmon::SysmonService;
use irtool_service::types::{
    EventConfigEntry, PcapConfig, PcapEvent, PcapEventKind, ProcessChain, SysmonEvent, SysmonEventType, SysmonStatus,
};
use rust_i18n::t;

use crate::design::icon::{self, Icon};
use crate::design::table::{self, RowCtx, TableColumn, TableDensity, TableShell};
use crate::design::tokens::{Palette, RoleColors};
use crate::design::{fonts, theme as dtheme, widgets};
use crate::pages::network::DetailDock;
use crate::theme;
use crate::widgets::banner;

// ── Async → UI refresh payload ────────────────────────────

#[derive(Default)]
pub struct SysmonRefresh {
    pub status: Option<SysmonStatus>,
    pub configs: Option<Vec<EventConfigEntry>>,
    pub log_max_size: Option<u64>,
    pub events: Option<Vec<SysmonEvent>>,
    pub chain: Option<ProcessChain>,
    pub error: Option<String>,
}

const MAX_EVENTS: usize = 10000;
// Synthetic record_id base for pcap-derived events (avoids collision with real sysmon record ids).
const PCAP_ID_BASE: u64 = 1_000_000_000;

// ── 预格式化行缓存（热路径零分配）───────────────────────────

/// 与 `events` 一一对应的轻量派生记录，入队时一次性格式化所有列文本。
struct EventRow {
    record_id: Option<u64>,
    timestamp_epoch: f64,
    event_type: SysmonEventType,
    is_external: bool,
    is_suspicious: bool,

    // 预格式化列串（行闭包只借用 &str）
    d_time: String,
    d_type_label: &'static str,
    d_dest: String,
    d_path: String,
    search_blob: String,
}

impl EventRow {
    fn from_event(e: &SysmonEvent) -> Self {
        let d_time = fmt_event_time(e);
        let d_type_label = e.event_type.label();
        let d_dest = destination_for(e);
        let d_path = path_for(e);
        let search_blob = format!(
            "{} {} {} {} {}:{} {}:{} {} {} {} {}",
            e.process_name,
            e.process_path,
            e.user,
            e.query_name,
            e.destination_ip,
            e.destination_port,
            e.source_ip,
            e.source_port,
            e.target_filename,
            e.source_process_name,
            e.target_process_name,
            d_type_label,
        )
        .to_lowercase();

        Self {
            record_id: e.record_id,
            timestamp_epoch: e.timestamp_epoch,
            event_type: e.event_type.clone(),
            is_external: e.is_external,
            is_suspicious: e.is_suspicious,
            d_time,
            d_type_label,
            d_dest,
            d_path,
            search_blob,
        }
    }
}

/// 选中行身份键（对齐 React `getRowId = ${record_id}-${timestamp}`）。
#[derive(Clone, PartialEq, Eq, Debug)]
struct EventKey {
    record_id: Option<u64>,
    timestamp_ms: i64,
}

impl EventKey {
    fn of_row(r: &EventRow) -> Self {
        Self {
            record_id: r.record_id,
            timestamp_ms: (r.timestamp_epoch * 1000.0).round() as i64,
        }
    }

    fn matches(&self, r: &EventRow) -> bool {
        self.record_id == r.record_id && self.timestamp_ms == (r.timestamp_epoch * 1000.0).round() as i64
    }
}

// ── 表格列定义（对齐 React EventTable.tsx）────────────────────

fn columns_def() -> Vec<TableColumn> {
    vec![
        TableColumn {
            id: "timestamp",
            title_key: "log-collector.table.time",
            width: 150.0,
            min_width: 110.0,
            max_width: 240.0,
        },
        TableColumn {
            id: "event_type",
            title_key: "log-collector.table.type",
            width: 148.0,
            min_width: 96.0,
            max_width: 240.0,
        },
        TableColumn {
            id: "destination",
            title_key: "log-collector.table.destination",
            width: 240.0,
            min_width: 120.0,
            max_width: 520.0,
        },
        TableColumn {
            id: "path",
            title_key: "log-collector.table.path",
            width: 360.0,
            min_width: 120.0,
            max_width: 720.0,
        },
    ]
}

// ── 右键菜单动作（闭包内收集，show 后执行）──────────────────

#[derive(Clone, Copy)]
enum MenuAction {
    None,
    CopyDest,
    CopyRow,
}

// ── SysmonPageState ───────────────────────────────────────

pub struct SysmonPageState {
    /// 原始事件环形缓冲（`pub` 供 `process.rs` 跨页关联读取，与 `rows` 1:1 同步）。
    pub events: VecDeque<SysmonEvent>,
    rows: VecDeque<EventRow>,
    view: Vec<u32>,
    view_dirty: bool,

    // 表格壳与详情停靠
    shell: TableShell,
    pub detail_dock: DetailDock,
    pub detail_visible: bool,
    selected: Option<EventKey>,
    sel_store_idx: Option<u32>,

    // 采集与 Sysmon 状态
    pub collecting: bool,
    pub start_time: Option<Instant>,
    pub sysmon_status: Option<SysmonStatus>,
    pub event_configs: Vec<EventConfigEntry>,
    pub enabled_event_keys: Vec<String>,
    pub log_max_size_mb: u64,
    pub last_error: Option<String>,

    // 过滤状态
    pub search: String,
    pub event_type_filter: HashSet<SysmonEventType>,
    pub external_only: bool,
    /// 工具栏互斥下拉槽（预留给后续多下拉扩展）。
    open_menu: Option<u8>,

    // 详情进程链
    pub process_chain: Option<ProcessChain>,
    chain_pid: Option<u32>,
    selected_chain_node: Option<usize>,

    // 弹窗状态
    config_dialog_open: bool,
    clear_confirm_open: bool,
    uninstall_confirm_open: bool,
    install_confirm_open: bool,
    /// 标记安装确认来自"开始采集"按钮，安装完成后自动开始采集。
    pending_start_collect: bool,
    pcap_seq: u64,
    pub refresh_tx: Option<std::sync::mpsc::Sender<SysmonRefresh>>,
}

impl Default for SysmonPageState {
    fn default() -> Self {
        let mut shell = TableShell::new_with_schema("log-collector", 1, columns_def());
        // 默认按时间降序：最新事件在顶部
        shell.sort = Some(("timestamp", false));
        Self {
            events: VecDeque::new(),
            rows: VecDeque::new(),
            view: Vec::new(),
            view_dirty: true,
            shell,
            detail_dock: DetailDock::Right,
            detail_visible: false,
            selected: None,
            sel_store_idx: None,
            collecting: false,
            start_time: None,
            sysmon_status: None,
            event_configs: Vec::new(),
            enabled_event_keys: Vec::new(),
            log_max_size_mb: 0,
            last_error: None,
            search: String::new(),
            event_type_filter: HashSet::new(),
            external_only: false,
            open_menu: None,
            process_chain: None,
            chain_pid: None,
            selected_chain_node: None,
            config_dialog_open: false,
            clear_confirm_open: false,
            uninstall_confirm_open: false,
            install_confirm_open: false,
            pending_start_collect: false,
            pcap_seq: 0,
            refresh_tx: None,
        }
    }
}

impl SysmonPageState {
    // ── 表格持久化（转发 TableShell，app.rs 启停调用）─────────

    pub fn load_table_state(&mut self, config_dir: &std::path::Path) {
        self.shell.load_table_state(config_dir);
    }

    pub fn save_table_state(&self, config_dir: &std::path::Path) {
        self.shell.save_table_state(config_dir);
    }

    pub fn set_search(&mut self, query: String) {
        self.search = query;
        self.view_dirty = true;
    }

    // ── 数据接入（EventBus → store，只改数据不碰 UI）────────────

    pub fn handle_sysmon_event(&mut self, event: SysmonEvent) {
        let row = EventRow::from_event(&event);
        self.events.push_back(event);
        self.rows.push_back(row);
        self.trim_events();
        self.view_dirty = true;
    }

    pub fn handle_pcap_event(&mut self, event: PcapEvent) {
        let id = PCAP_ID_BASE + self.pcap_seq;
        self.pcap_seq += 1;
        self.handle_sysmon_event(pcap_to_sysmon_event(event, id));
    }

    /// 批量替换事件（如「加载历史」或集成测试喂数）。
    pub fn replace_events(&mut self, mut events: Vec<SysmonEvent>) {
        if events.len() > MAX_EVENTS {
            let drain_n = events.len() - MAX_EVENTS;
            events.drain(..drain_n);
        }
        self.rows = events.iter().map(EventRow::from_event).collect();
        self.events = events.into();
        self.sel_store_idx = None;
        self.view_dirty = true;
    }

    fn trim_events(&mut self) {
        let mut popped = false;
        while self.events.len() > MAX_EVENTS {
            self.events.pop_front();
            self.rows.pop_front();
            popped = true;
        }
        if popped {
            self.sel_store_idx = None;
        }
    }

    /// Apply an async refresh payload (status / configs / log size / events / chain / error).
    pub fn apply_refresh(&mut self, r: SysmonRefresh) {
        if let Some(err) = r.error {
            self.last_error = Some(err);
        }
        if let Some(s) = r.status {
            self.sysmon_status = Some(s);
        }
        if let Some(c) = r.configs {
            if self.enabled_event_keys.is_empty() {
                self.enabled_event_keys = c.iter().filter(|e| e.default_enabled).map(|e| e.key.clone()).collect();
            }
            self.event_configs = c;
        }
        if let Some(s) = r.log_max_size {
            self.log_max_size_mb = s;
        }
        if let Some(e) = r.events {
            self.replace_events(e);
        }
        if let Some(c) = r.chain {
            self.process_chain = Some(c);
            self.selected_chain_node = None;
        }
    }

    /// Kick off async fetches for sysmon status, default event configs, and log max size.
    pub fn refresh_status(&mut self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        self.collecting = SysmonService { ctx }.is_subscribing();

        let Some(tx) = self.refresh_tx.clone() else {
            return;
        };

        let ctx1 = ctx.clone();
        let tx1 = tx.clone();
        rt.spawn(async move {
            let svc = SysmonService { ctx: &ctx1 };
            match svc.status().await {
                Ok(s) => {
                    let _ = tx1.send(SysmonRefresh {
                        status: Some(s),
                        ..Default::default()
                    });
                }
                Err(e) => tracing::error!("sysmon status: {}", e),
            }
        });

        let tx2 = tx.clone();
        rt.spawn(async move {
            match SysmonService::default_event_configs().await {
                Ok(c) => {
                    let _ = tx2.send(SysmonRefresh {
                        configs: Some(c),
                        ..Default::default()
                    });
                }
                Err(e) => tracing::error!("sysmon configs: {}", e),
            }
        });

        let ctx3 = ctx.clone();
        let tx3 = tx;
        rt.spawn(async move {
            let svc = SysmonService { ctx: &ctx3 };
            match svc.get_log_max_size().await {
                Ok(s) => {
                    let _ = tx3.send(SysmonRefresh {
                        log_max_size: Some(s),
                        ..Default::default()
                    });
                }
                Err(e) => tracing::error!("sysmon log max size: {}", e),
            }
        });
    }

    // ── 视图索引缓存（view_dirty 时重建：过滤 + 排序）────────────

    fn rebuild_view(&mut self) {
        if !self.view_dirty {
            return;
        }
        let q = self.search.trim().to_lowercase();
        let ext_only = self.external_only;

        self.view.clear();
        for (i, r) in self.rows.iter().enumerate() {
            if !self.event_type_filter.is_empty() && !self.event_type_filter.contains(&r.event_type) {
                continue;
            }
            if ext_only && !r.is_external {
                continue;
            }
            if !q.is_empty() && !r.search_blob.contains(&q) {
                continue;
            }
            self.view.push(i as u32);
        }

        if let Some((col, asc)) = self.shell.sort {
            let rows = &self.rows;
            self.view.sort_by(|&a, &b| {
                let ra = &rows[a as usize];
                let rb = &rows[b as usize];
                let ord = match col {
                    "timestamp" => ra
                        .timestamp_epoch
                        .partial_cmp(&rb.timestamp_epoch)
                        .unwrap_or(std::cmp::Ordering::Equal),
                    "event_type" => ra.d_type_label.cmp(rb.d_type_label),
                    "destination" => ra.d_dest.cmp(&rb.d_dest),
                    "path" => ra.d_path.cmp(&rb.d_path),
                    _ => std::cmp::Ordering::Equal,
                };
                if asc {
                    ord
                } else {
                    ord.reverse()
                }
            });
        }

        // 同步选中行的 view 下标与 store 缓存下标
        self.sel_store_idx = None;
        self.shell.selected = self.selected.as_ref().and_then(|key| {
            self.view.iter().position(|&si| {
                let matched = key.matches(&self.rows[si as usize]);
                if matched {
                    self.sel_store_idx = Some(si);
                }
                matched
            })
        });
        if self.sel_store_idx.is_none() {
            if let Some(ref key) = self.selected {
                self.sel_store_idx = self.rows.iter().position(|r| key.matches(r)).map(|i| i as u32);
            }
        }

        self.view_dirty = false;
    }

    // ── 渲染入口 ──────────────────────────────────────────────

    pub fn render(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();

        // 若安装 Sysmon 后已就绪且曾挂起自动采集，立刻启动采集
        if self.pending_start_collect && self.sysmon_status.as_ref().is_some_and(|s| s.installed) {
            self.pending_start_collect = false;
            self.start_collecting(ctx, rt);
        }

        ui.spacing_mut().item_spacing.y = 0.0;
        // 1. 顶部 Sysmon 状态横幅（对齐 React SysmonStatusBanner.tsx）
        self.render_status_banner(ui, &pal);

        // 2. 工具栏（Design v2 对称上下 8px 内边距 + 1px 底线）
        widgets::toolbar_bar(ui, &pal, |ui| {
            self.render_toolbar(ui, ctx, rt, &pal);
        });

        // 3. 错误横幅
        if let Some(err) = self.last_error.clone() {
            if banner::error_banner(ui, &err) {
                self.last_error = None;
            }
        }

        // 4. 视图索引更新 + 表格 / 空态
        self.rebuild_view();
        if self.events.is_empty() {
            let title = t!("log-collector.table.no-events");
            let hint = format!(
                "{} / {}",
                t!("log-collector.toolbar.start"),
                t!("log-collector.toolbar.load-history")
            );
            widgets::empty_state(ui, &pal, Icon::FileText, title.as_ref(), &hint);
        } else if self.view.is_empty() {
            let title = t!("log-collector.table.no-events");
            let hint = t!("log-collector.toolbar.search-placeholder");
            widgets::empty_state(ui, &pal, Icon::Search, title.as_ref(), hint.as_ref());
        } else {
            self.render_table(ui, ctx);
        }

        // 5. 弹窗
        if self.config_dialog_open {
            self.render_config_dialog(ui, ctx, rt);
        }
        if self.clear_confirm_open {
            self.render_clear_confirm(ui);
        }
        if self.uninstall_confirm_open {
            self.render_uninstall_confirm(ui, ctx, rt);
        }
        if self.install_confirm_open {
            self.render_install_confirm(ui, ctx, rt);
        }
    }

    // ── Sysmon 未安装引导横幅（已安装/运行中状态收拢至底栏，保持顶栏清爽）──

    fn render_status_banner(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        let Some(status) = self.sysmon_status.clone() else {
            return;
        };
        if status.installed {
            return;
        }
        let role = pal.danger;
        let title = t!("log-collector.banner.not-installed");
        let desc = t!("log-collector.banner.not-installed-desc");

        egui::Frame::new()
            .fill(role.bg)
            .inner_margin(egui::Margin::symmetric(14, 6))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let (icon_rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                    icon::draw(ui, Icon::Shield, icon_rect.center(), 14.0, role.fg);

                    ui.label(
                        egui::RichText::new(title.as_ref())
                            .font(fonts::table())
                            .strong()
                            .color(role.fg),
                    );
                    ui.label(
                        egui::RichText::new(desc.as_ref())
                            .font(fonts::caption())
                            .color(pal.fg_secondary),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let lbl = t!("log-collector.banner.install");
                        if widgets::flat_button(
                            ui,
                            None,
                            lbl.as_ref(),
                            pal.bg_elev1,
                            pal.hover,
                            pal.danger.fg,
                            Some(pal.danger.border),
                            true,
                        )
                        .clicked()
                        {
                            self.install_confirm_open = true;
                            self.pending_start_collect = false;
                        }
                    });
                });
            });
        widgets::separator(ui, role.border);
    }

    // ── 工具栏 ─────────────────────────────────────────────────

    fn render_toolbar(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle, pal: &Palette) {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);

            // 1. 启动/停止采集（主色胶囊：停止=绿底，采集中=红底）
            if self.collecting {
                let stop_lbl = t!("log-collector.toolbar.stop");
                if widgets::flat_button(
                    ui,
                    Some(Icon::Square),
                    stop_lbl.as_ref(),
                    pal.danger.fg,
                    pal.danger_hover(),
                    pal.on_accent,
                    None,
                    true,
                )
                .clicked()
                {
                    self.stop_collecting(ctx, rt);
                }
            } else {
                let start_lbl = t!("log-collector.toolbar.start");
                if widgets::flat_button(
                    ui,
                    Some(Icon::Play),
                    start_lbl.as_ref(),
                    pal.success.fg,
                    pal.success.fg.gamma_multiply(0.88),
                    pal.on_accent,
                    None,
                    true,
                )
                .clicked()
                {
                    let installed = self.sysmon_status.as_ref().is_some_and(|s| s.installed);
                    if !installed {
                        self.install_confirm_open = true;
                        self.pending_start_collect = true;
                    } else {
                        self.start_collecting(ctx, rt);
                    }
                }
            }

            // 2. 加载历史
            let hist_lbl = t!("log-collector.toolbar.load-history");
            if widgets::flat_button(
                ui,
                Some(Icon::Refresh),
                hist_lbl.as_ref(),
                pal.bg_elev1,
                pal.hover,
                pal.fg_primary,
                Some(pal.border),
                true,
            )
            .clicked()
            {
                self.load_history(ctx, rt);
            }

            // 3. 事件类型多选下拉（自绘 30px 胶囊 + 互斥 open_menu 槽 0）
            self.render_type_dropdown(ui, pal);

            // 4. 仅外连 toggle 胶囊
            {
                let ext_lbl = t!("log-collector.toolbar.external-only");
                let (rest, fg) = if self.external_only {
                    (pal.selected.bg, pal.accent)
                } else {
                    (pal.bg_elev1, pal.fg_primary)
                };
                if widgets::flat_button(ui, None, ext_lbl.as_ref(), rest, pal.hover, fg, Some(pal.border), true)
                    .clicked()
                {
                    self.external_only = !self.external_only;
                    self.view_dirty = true;
                }
            }

            // 5. 弹性搜索框（30px 统一规格 + 内置 Search 图标与清空钮）
            let placeholder = t!("log-collector.toolbar.search-placeholder");
            let installed = self.sysmon_status.as_ref().is_some_and(|s| s.installed);
            let right_reserve = if installed { 410.0 } else { 330.0 };
            let search_w = (ui.available_width() - right_reserve).clamp(150.0, 260.0);
            if widgets::search_input(ui, &mut self.search, search_w, placeholder.as_ref(), pal).changed() {
                self.view_dirty = true;
            }

            widgets::vsep(ui, pal);

            // 6. 配置
            let cfg_lbl = t!("log-collector.toolbar.config");
            if widgets::flat_button(
                ui,
                Some(Icon::Settings),
                cfg_lbl.as_ref(),
                pal.bg_elev1,
                pal.hover,
                pal.fg_primary,
                Some(pal.border),
                true,
            )
            .clicked()
            {
                self.config_dialog_open = true;
            }

            // 7. 卸载（已安装时显示，对齐 React LogCollectorToolbar.tsx）
            let installed = self.sysmon_status.as_ref().is_some_and(|s| s.installed);
            if installed {
                let uninst_lbl = t!("log-collector.toolbar.uninstall");
                if widgets::flat_button(
                    ui,
                    Some(Icon::X),
                    uninst_lbl.as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.danger.fg,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    self.uninstall_confirm_open = true;
                }
            }

            // 8. 导出 CSV
            let exp_lbl = t!("log-collector.toolbar.export");
            if widgets::flat_button(
                ui,
                Some(Icon::Download),
                exp_lbl.as_ref(),
                pal.bg_elev1,
                pal.hover,
                pal.fg_primary,
                Some(pal.border),
                !self.events.is_empty(),
            )
            .clicked()
            {
                self.export_csv(ctx, rt);
            }

            // 9. 清空
            let clr_lbl = t!("log-collector.toolbar.clear");
            if widgets::flat_button(
                ui,
                Some(Icon::Trash),
                clr_lbl.as_ref(),
                pal.bg_elev1,
                pal.hover,
                pal.fg_primary,
                Some(pal.border),
                !self.events.is_empty(),
            )
            .clicked()
            {
                self.clear_confirm_open = true;
            }

            widgets::vsep(ui, pal);

            // 10. 密度切换（紧凑/标准，与 network.rs 一致并持久化）
            let density_label = t!(self.shell.density.title_key());
            let density_tip = t!("design.table.density");
            let density_resp = widgets::flat_button(
                ui,
                None,
                density_label.as_ref(),
                pal.bg_elev1,
                pal.hover,
                pal.fg_primary,
                Some(pal.border),
                true,
            );
            if density_resp.clicked() {
                self.shell.density = match self.shell.density {
                    TableDensity::Compact => TableDensity::Standard,
                    TableDensity::Standard => TableDensity::Compact,
                };
                self.shell.save_table_state(&ctx.app_dirs.config_dir());
            }
            density_resp.on_hover_text(density_tip.as_ref());
        });
    }

    fn render_type_dropdown(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        const SLOT: u8 = 0;
        let types = self.collect_event_types();
        let label = if self.event_type_filter.is_empty() {
            t!("log-collector.toolbar.all-events").to_string()
        } else {
            format!(
                "{} ({})",
                t!("log-collector.toolbar.event-type-label"),
                self.event_type_filter.len()
            )
        };

        let is_open = self.open_menu == Some(SLOT);
        let galley = ui
            .painter()
            .layout_no_wrap(label.clone(), fonts::table(), pal.fg_primary);
        let width = (galley.size().x + 36.0).max(104.0);
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, 30.0), egui::Sense::click());

        let p = ui.painter();
        p.rect_filled(rect, egui::CornerRadius::same(6), pal.bg_elev1);
        let bc = if resp.hovered() || is_open {
            pal.border_strong
        } else {
            pal.border
        };
        p.rect_stroke(
            rect,
            egui::CornerRadius::same(6),
            egui::Stroke::new(1.0, bc),
            egui::StrokeKind::Inside,
        );
        p.galley(
            egui::Pos2::new(rect.left() + 10.0, rect.center().y - galley.size().y / 2.0),
            galley,
            pal.fg_primary,
        );
        icon::draw(
            ui,
            Icon::ChevronDown,
            egui::Pos2::new(rect.right() - 16.5, rect.center().y),
            13.0,
            if resp.hovered() {
                pal.fg_primary
            } else {
                pal.fg_tertiary
            },
        );
        // 稳定无障碍 label（不随计数拼接漂移，kittest 可按固定 label 寻址）
        resp.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::WidgetType::Button,
                true,
                t!("log-collector.toolbar.event-type-label").as_ref(),
            )
        });
        let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);

        let clicked = resp.clicked();
        if clicked {
            self.open_menu = if is_open { None } else { Some(SLOT) };
        }

        if self.open_menu == Some(SLOT) {
            let popup_id = egui::Id::new("sysmon_type_popup");
            let popup_pos = egui::pos2(rect.left(), rect.bottom() + 6.0);
            let menu_w = width.max(204.0);
            let popup = egui::Area::new(popup_id)
                .order(egui::Order::Foreground)
                .fixed_pos(popup_pos)
                .constrain(true)
                .show(ui.ctx(), |ui| {
                    widgets::popover_frame(pal, 6).show(ui, |ui| {
                        ui.set_width(menu_w);
                        ui.set_max_height(300.0);
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            if widgets::ghost_action_button(
                                ui,
                                t!("log-collector.config-dialog.select-all").as_ref(),
                                pal.accent,
                                pal,
                            )
                            .clicked()
                            {
                                for ty in &types {
                                    self.event_type_filter.insert(ty.clone());
                                }
                                self.view_dirty = true;
                            }
                            if widgets::ghost_action_button(
                                ui,
                                t!("log-collector.config-dialog.deselect-all").as_ref(),
                                pal.fg_secondary,
                                pal,
                            )
                            .clicked()
                            {
                                self.event_type_filter.clear();
                                self.view_dirty = true;
                            }
                        });
                        ui.add_space(2.0);
                        widgets::separator(ui, pal.border);
                        ui.add_space(2.0);

                        egui::ScrollArea::vertical()
                            .id_salt("sysmon_type_popup_scroll")
                            .max_height(248.0)
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                if types.is_empty() {
                                    ui.label(
                                        egui::RichText::new(t!("log-collector.table.no-events").as_ref())
                                            .font(fonts::caption())
                                            .color(pal.fg_tertiary),
                                    );
                                } else {
                                    for ty in &types {
                                        let checked = self.event_type_filter.contains(ty);
                                        if widgets::multi_select_item(ui, ty.label(), checked, menu_w, pal) {
                                            if checked {
                                                self.event_type_filter.remove(ty);
                                            } else {
                                                self.event_type_filter.insert(ty.clone());
                                            }
                                            self.view_dirty = true;
                                        }
                                    }
                                }
                            });
                    });
                });

            let clicked_outside = !clicked
                && ui.input(|i| i.pointer.any_click())
                && ui
                    .input(|i| i.pointer.interact_pos())
                    .is_some_and(|pos| !popup.response.rect.contains(pos) && !rect.contains(pos));
            if clicked_outside {
                self.open_menu = None;
            }
        }
    }

    // ── 表格（TableShell 零分配热路径）────────────────────────

    fn render_table(&mut self, ui: &mut egui::Ui, ctx: &AppContext) {
        let pal = dtheme::palette();
        let config_dir = ctx.app_dirs.config_dir();
        let ext_badge_text = t!("log-collector.table.external");

        let SysmonPageState {
            rows,
            view,
            shell,
            selected,
            sel_store_idx,
            detail_visible,
            view_dirty,
            process_chain,
            chain_pid,
            selected_chain_node,
            ..
        } = self;

        let menu_action = Cell::new(MenuAction::None);

        let out = shell.show(
            ui,
            view.len(),
            |row, rctx| {
                paint_row(row, rctx, rows, view, selected.as_ref(), ext_badge_text.as_ref(), &pal);
            },
            |menu_ui, vidx| build_context_menu(menu_ui, rows, view, vidx, &menu_action),
        );

        // 双击行复制目的地址（对齐 React EventTable.tsx handleDoubleClick）
        if let Some(vi) = out.double_clicked {
            let item = &rows[view[vi] as usize];
            if !item.d_dest.is_empty() && item.d_dest != "-" {
                ui.ctx().copy_text(item.d_dest.clone());
            }
        }

        // 单击 / 键盘 Enter：选中或取消选中
        if let Some(vi) = out.clicked.or(out.activated) {
            let si = view[vi];
            let item = &rows[si as usize];
            let already = selected.as_ref().is_some_and(|k| k.matches(item));
            if already {
                *selected = None;
                *sel_store_idx = None;
                *detail_visible = false;
                shell.selected = None;
                *process_chain = None;
                *chain_pid = None;
                *selected_chain_node = None;
            } else {
                *selected = Some(EventKey::of_row(item));
                *sel_store_idx = Some(si);
                *detail_visible = true;
                *process_chain = None;
                *chain_pid = None;
                *selected_chain_node = None;
            }
        }

        // 右键未选行时先选中并打开详情
        if let Some(vi) = out.secondary_clicked {
            let si = view[vi];
            let item = &rows[si as usize];
            if !selected.as_ref().is_some_and(|k| k.matches(item)) {
                *selected = Some(EventKey::of_row(item));
                *sel_store_idx = Some(si);
                *detail_visible = true;
                *process_chain = None;
                *chain_pid = None;
                *selected_chain_node = None;
            }
        }

        if out.sort_changed {
            *view_dirty = true;
        }
        if out.persist_dirty || out.sort_changed {
            shell.save_table_state(&config_dir);
        }

        // 右键菜单动作执行
        match menu_action.get() {
            MenuAction::None => {}
            MenuAction::CopyDest => {
                if let Some(si) = *sel_store_idx {
                    if let Some(item) = rows.get(si as usize) {
                        if !item.d_dest.is_empty() && item.d_dest != "-" {
                            ui.ctx().copy_text(item.d_dest.clone());
                        }
                    }
                }
            }
            MenuAction::CopyRow => {
                if let Some(si) = *sel_store_idx {
                    if let Some(item) = rows.get(si as usize) {
                        let text = format!(
                            "{} [{}] {} {}",
                            item.d_time, item.d_type_label, item.d_dest, item.d_path
                        );
                        ui.ctx().copy_text(text);
                    }
                }
            }
        }
    }

    // ── 详情面板（支持右/底 DetailDock 切换，对齐 React EventDetail.tsx）──

    pub fn render_detail_panel(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();
        let Some(store_idx) = self.resolve_selected_idx() else {
            self.close_detail();
            return;
        };
        let event = self.events[store_idx as usize].clone();
        let d_time = self.rows[store_idx as usize].d_time.clone();

        // 选中 PID 变更时异步拉取进程链
        let pid = event.process_id;
        if pid > 0 && self.chain_pid != Some(pid) {
            self.chain_pid = Some(pid);
            self.process_chain = None;
            self.selected_chain_node = None;
            if let Some(tx) = self.refresh_tx.clone() {
                let ctx_clone = ctx.clone();
                rt.spawn(async move {
                    let svc = ProcessService { ctx: &ctx_clone };
                    match svc.chain(pid).await {
                        Ok(c) => {
                            let _ = tx.send(SysmonRefresh {
                                chain: Some(c),
                                ..Default::default()
                            });
                        }
                        Err(e) => tracing::error!("process chain: {}", e),
                    }
                });
            }
        }

        let is_bottom = self.detail_dock == DetailDock::Bottom;
        let dock_icon = match self.detail_dock {
            DetailDock::Right => Icon::PanelLeft,
            DetailDock::Bottom => Icon::PanelLeftOpen,
        };
        let mut close_clicked = false;
        let mut toggle_dock = false;

        // 1. 固定 Header（bg_subtle + 底 1px 分隔线）
        widgets::detail_header_bar(ui, &pal, is_bottom, |ui| {
            let role = event_role(&event.event_type, &pal);
            if is_bottom {
                widgets::badge(ui, event.event_type.label(), role.fg, role.bg, role.border);
                ui.label(
                    egui::RichText::new(format!("EventID {}", event.event_id))
                        .font(fonts::mono_caption())
                        .color(pal.fg_tertiary),
                );
                if event.is_external {
                    let ext = t!("log-collector.table.external");
                    widgets::badge(ui, ext.as_ref(), pal.info.fg, pal.info.bg, pal.info.border);
                }
                if event.is_suspicious {
                    let susp = t!("log-collector.detail.suspicious");
                    widgets::badge_solid(ui, susp.as_ref(), pal.danger.fg, pal.on_accent);
                }
                ui.label(
                    egui::RichText::new(&d_time)
                        .font(fonts::mono_caption())
                        .color(pal.fg_secondary),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if widgets::detail_header_icon_btn(ui, Icon::X, "关闭详情", &pal).clicked() {
                        close_clicked = true;
                    }
                    if widgets::detail_header_icon_btn(ui, dock_icon, "切换详情位置", &pal).clicked() {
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
                        if event.is_external {
                            let ext = t!("log-collector.table.external");
                            widgets::badge(ui, ext.as_ref(), pal.info.fg, pal.info.bg, pal.info.border);
                        }
                        if event.is_suspicious {
                            let susp = t!("log-collector.detail.suspicious");
                            widgets::badge_solid(ui, susp.as_ref(), pal.danger.fg, pal.on_accent);
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            if widgets::detail_header_icon_btn(ui, Icon::X, "关闭详情", &pal).clicked() {
                                close_clicked = true;
                            }
                            if widgets::detail_header_icon_btn(ui, dock_icon, "切换详情位置", &pal).clicked() {
                                toggle_dock = true;
                            }
                        });
                    });
                    ui.label(
                        egui::RichText::new(&d_time)
                            .font(fonts::mono_caption())
                            .color(pal.fg_secondary),
                    );
                });
            }
        });

        if close_clicked {
            self.close_detail();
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
            .id_salt("sysmon_detail_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 0.0;
                        let hint = t!("network.detail.click-to-copy");

                        // 公共字段
                        detail_row(ui, t!("log-collector.detail.time").as_ref(), Some(&d_time), true, &hint);
                        let proc_val = if !event.process_name.is_empty() && event.process_name != "<unknown process>" {
                            if event.process_id > 0 {
                                Some(format!("{} ({})", event.process_name, event.process_id))
                            } else {
                                Some(event.process_name.clone())
                            }
                        } else if event.process_id > 0 {
                            Some(format!("PID: {}", event.process_id))
                        } else {
                            None
                        };
                        detail_row(
                            ui,
                            t!("log-collector.detail.process").as_ref(),
                            proc_val.as_deref(),
                            false,
                            &hint,
                        );
                        if event.process_path != "<unknown process>" {
                            detail_row(
                                ui,
                                t!("log-collector.detail.path").as_ref(),
                                nonempty(&event.process_path),
                                true,
                                &hint,
                            );
                        }
                        detail_row(
                            ui,
                            t!("log-collector.detail.user").as_ref(),
                            nonempty(&event.user),
                            false,
                            &hint,
                        );

                        // 按事件类型渲染专属区块（对齐 React EventDetail.tsx）
                        match event.event_type {
                            SysmonEventType::Dns | SysmonEventType::DnsClient => {
                                ui.add_space(4.0);
                                widgets::separator(ui, pal.border);
                                ui.add_space(4.0);
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.domain").as_ref(),
                                    nonempty(&event.query_name),
                                    true,
                                    &hint,
                                );
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.results").as_ref(),
                                    nonempty(&event.query_results),
                                    true,
                                    &hint,
                                );
                                let st = if event.query_status == 0 {
                                    "0 (Success)".to_string()
                                } else {
                                    event.query_status.to_string()
                                };
                                detail_row(ui, t!("log-collector.detail.status").as_ref(), Some(&st), true, &hint);
                            }
                            SysmonEventType::TlsSni | SysmonEventType::DnsPcap => {
                                ui.add_space(4.0);
                                widgets::separator(ui, pal.border);
                                ui.add_space(4.0);
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.domain").as_ref(),
                                    nonempty(&event.query_name),
                                    true,
                                    &hint,
                                );
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.results").as_ref(),
                                    nonempty(&event.query_results),
                                    true,
                                    &hint,
                                );
                                let src = format!("{}:{}", event.source_ip, event.source_port);
                                let dst = format!("{}:{}", event.destination_ip, event.destination_port);
                                detail_row(ui, t!("log-collector.detail.source").as_ref(), Some(&src), true, &hint);
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.destination").as_ref(),
                                    Some(&dst),
                                    true,
                                    &hint,
                                );
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.protocol").as_ref(),
                                    nonempty(&event.protocol),
                                    false,
                                    &hint,
                                );
                            }
                            SysmonEventType::NetworkConnect => {
                                ui.add_space(4.0);
                                widgets::separator(ui, pal.border);
                                ui.add_space(4.0);
                                let src = format!("{}:{}", event.source_ip, event.source_port);
                                let dst = format!("{}:{}", event.destination_ip, event.destination_port);
                                detail_row(ui, t!("log-collector.detail.source").as_ref(), Some(&src), true, &hint);
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.destination").as_ref(),
                                    Some(&dst),
                                    true,
                                    &hint,
                                );
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.protocol").as_ref(),
                                    nonempty(&event.protocol),
                                    false,
                                    &hint,
                                );
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.initiated").as_ref(),
                                    Some(if event.initiated { "Yes" } else { "No" }),
                                    false,
                                    &hint,
                                );
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.external").as_ref(),
                                    Some(if event.is_external { "Yes" } else { "No" }),
                                    false,
                                    &hint,
                                );
                            }
                            SysmonEventType::CreateRemoteThread => {
                                ui.add_space(4.0);
                                widgets::separator(ui, pal.border);
                                ui.add_space(4.0);
                                let src_p = format!("{} ({})", event.source_process_name, event.source_process_id);
                                let dst_p = format!("{} ({})", event.target_process_name, event.target_process_id);
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.source-process").as_ref(),
                                    Some(&src_p),
                                    false,
                                    &hint,
                                );
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.source-path").as_ref(),
                                    nonempty(&event.source_process_path),
                                    true,
                                    &hint,
                                );
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.target-process").as_ref(),
                                    Some(&dst_p),
                                    false,
                                    &hint,
                                );
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.target-path").as_ref(),
                                    nonempty(&event.target_process_path),
                                    true,
                                    &hint,
                                );
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.start-address").as_ref(),
                                    nonempty(&event.start_address),
                                    true,
                                    &hint,
                                );
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.start-module").as_ref(),
                                    nonempty(&event.start_module),
                                    true,
                                    &hint,
                                );
                            }
                            SysmonEventType::FileCreate => {
                                ui.add_space(4.0);
                                widgets::separator(ui, pal.border);
                                ui.add_space(4.0);
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.filename").as_ref(),
                                    nonempty(&event.target_filename),
                                    true,
                                    &hint,
                                );
                                detail_row(
                                    ui,
                                    t!("log-collector.detail.creation-time").as_ref(),
                                    nonempty(&event.creation_utc_time),
                                    true,
                                    &hint,
                                );
                            }
                            _ => {}
                        }

                        // 进程链（可点击展开单个节点详情，对齐 React ProcessChain）
                        if pid > 0 {
                            ui.add_space(10.0);
                            ui.label(
                                egui::RichText::new(t!("log-collector.detail.process-chain").as_ref())
                                    .font(fonts::caption())
                                    .strong()
                                    .color(pal.fg_secondary),
                            );
                            ui.add_space(6.0);
                            self.render_process_chain(ui, &event, &pal, &hint);
                        }
                    });
            });
    }

    fn render_process_chain(&mut self, ui: &mut egui::Ui, event: &SysmonEvent, pal: &Palette, copy_hint: &str) {
        let Some(ref chain) = self.process_chain else {
            ui.label(
                egui::RichText::new(t!("log-collector.load-history-dialog.loading").as_ref())
                    .font(fonts::caption())
                    .color(pal.fg_tertiary),
            );
            return;
        };

        if chain.is_empty() {
            if let Some(chain_str) = event.raw_data.get("process_chain").filter(|s| !s.is_empty()) {
                for (i, part) in chain_str.split("->").enumerate() {
                    let prefix = if i == 0 { "" } else { "└─ " };
                    ui.label(
                        egui::RichText::new(format!("{}{}", prefix, part.trim()))
                            .font(fonts::mono_caption())
                            .color(pal.fg_primary),
                    );
                }
            } else {
                ui.label(
                    egui::RichText::new(t!("process.chain.empty").as_ref())
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                );
            }
            return;
        }

        let len = chain.nodes.len();
        let mut clicked_node: Option<usize> = None;
        for (depth, orig_idx) in (0..len).rev().enumerate() {
            let node = &chain.nodes[orig_idx];
            let is_sel = self.selected_chain_node == Some(orig_idx);
            let indent = (depth as f32) * 10.0;
            ui.horizontal(|ui| {
                ui.add_space(indent);
                let label = format!("└─ {} ({})", node.name, node.pid);
                let fg = if node.is_suspicious {
                    pal.warning.fg
                } else if node.is_target {
                    pal.fg_primary
                } else {
                    pal.fg_secondary
                };
                let mut rt = egui::RichText::new(label).font(fonts::mono_caption()).color(fg);
                if node.is_target || is_sel {
                    rt = rt.strong();
                }
                let resp = ui.add(egui::Label::new(rt).sense(egui::Sense::click()));
                if resp.clicked() {
                    clicked_node = Some(orig_idx);
                }
                if node.is_suspicious {
                    if let Some(ref reason) = node.suspicious_reason {
                        widgets::badge(ui, reason, pal.warning.fg, pal.warning.bg, pal.warning.border);
                    }
                }
            });
        }
        if let Some(idx) = clicked_node {
            self.selected_chain_node = if self.selected_chain_node == Some(idx) {
                None
            } else {
                Some(idx)
            };
        }

        if let Some(idx) = self.selected_chain_node {
            if let Some(node) = chain.nodes.get(idx) {
                ui.add_space(4.0);
                widgets::panel_frame(pal, egui::Margin::same(8)).show(ui, |ui| {
                    let proc_str = format!("{} ({})", node.name, node.pid);
                    detail_row(
                        ui,
                        t!("log-collector.detail.process").as_ref(),
                        Some(&proc_str),
                        false,
                        copy_hint,
                    );
                    detail_row(
                        ui,
                        t!("log-collector.detail.path").as_ref(),
                        node.exe.as_deref(),
                        true,
                        copy_hint,
                    );
                    detail_row(
                        ui,
                        t!("log-collector.detail.command-line").as_ref(),
                        node.cmdline.as_deref(),
                        true,
                        copy_hint,
                    );
                    detail_row(
                        ui,
                        t!("log-collector.detail.create-time").as_ref(),
                        node.create_time.as_deref(),
                        true,
                        copy_hint,
                    );
                    if node.is_suspicious {
                        detail_row(
                            ui,
                            t!("log-collector.detail.suspicious").as_ref(),
                            node.suspicious_reason.as_deref(),
                            false,
                            copy_hint,
                        );
                    }
                });
            }
        }
    }

    // ── 底部统计栏（对齐 React LogCollectorStatsBar.tsx）───────

    pub fn render_stats_bar(&self, ui: &mut egui::Ui) {
        let pal = dtheme::palette();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;

            if self.collecting {
                let lbl = t!("log-collector.stats.collecting");
                widgets::badge(ui, lbl.as_ref(), pal.success.fg, pal.success.bg, pal.success.border);
            } else {
                let lbl = t!("log-collector.stats.stopped");
                widgets::badge(ui, lbl.as_ref(), pal.neutral.fg, pal.neutral.bg, pal.neutral.border);
            }

            widgets::vsep(ui, &pal);

            ui.label(
                egui::RichText::new(format!("{}: {}", t!("log-collector.stats.events"), self.events.len()))
                    .font(fonts::caption())
                    .color(pal.fg_secondary),
            );

            for (ty, cnt) in self.event_type_counts().iter().take(5) {
                ui.label(
                    egui::RichText::new(format!("{}: {}", ty.label(), cnt))
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                );
            }

            if self.collecting {
                if let Some(t0) = self.start_time {
                    widgets::vsep(ui, &pal);
                    ui.label(
                        egui::RichText::new(format!(
                            "{}: {}",
                            t!("log-collector.stats.duration"),
                            format_hms(t0.elapsed().as_secs())
                        ))
                        .font(fonts::mono_caption())
                        .color(pal.accent),
                    );
                }
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if self.log_max_size_mb > 0 {
                    ui.label(
                        egui::RichText::new(format!(
                            "{}: {} {}",
                            t!("log-collector.config-dialog.log-size"),
                            self.log_max_size_mb,
                            t!("log-collector.config-dialog.log-size-unit")
                        ))
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                    );
                    widgets::vsep(ui, &pal);
                }

                // 右侧：Sysmon 服务状态（与左侧“采集状态”明确区分：未安装 / 已安装未运行 / 运行中）+ 服务名 + 日志上限
                match &self.sysmon_status {
                    Some(st) if st.running => {
                        let mut meta = Vec::new();
                        if let Some(svc) = st.service_name.as_deref().filter(|s| !s.is_empty()) {
                            meta.push(svc.to_string());
                        }
                        if st.started_by_irtool {
                            meta.push(t!("log-collector.banner.managed-by-irtool").to_string());
                        }
                        if !meta.is_empty() {
                            ui.label(
                                egui::RichText::new(meta.join(" · "))
                                    .font(fonts::caption())
                                    .color(pal.fg_tertiary),
                            );
                        }
                        widgets::badge(
                            ui,
                            t!("log-collector.stats.running").as_ref(),
                            pal.success.fg,
                            pal.success.bg,
                            pal.success.border,
                        );
                    }
                    Some(st) if st.installed => {
                        if let Some(svc) = st.service_name.as_deref().filter(|s| !s.is_empty()) {
                            ui.label(egui::RichText::new(svc).font(fonts::caption()).color(pal.fg_tertiary));
                        }
                        widgets::badge(
                            ui,
                            t!("log-collector.stats.not-running").as_ref(),
                            pal.warning.fg,
                            pal.warning.bg,
                            pal.warning.border,
                        );
                    }
                    Some(_) => {
                        widgets::badge(
                            ui,
                            t!("log-collector.stats.not-installed").as_ref(),
                            pal.danger.fg,
                            pal.danger.bg,
                            pal.danger.border,
                        );
                    }
                    None => {
                        widgets::badge(
                            ui,
                            t!("log-collector.stats.checking").as_ref(),
                            pal.neutral.fg,
                            pal.neutral.bg,
                            pal.neutral.border,
                        );
                    }
                }
            });
        });
    }

    // ── 业务动作：采集 / 历史 / 配置 / 清空 / 卸载 / 安装 ──────

    fn start_collecting(&mut self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let ids = self.enabled_event_ids();
        let ctx_clone = ctx.clone();
        let tx = self.refresh_tx.clone();
        self.collecting = true;
        self.start_time = Some(Instant::now());
        self.last_error = None;
        rt.spawn(async move {
            if let Err(e) = (SysmonService { ctx: &ctx_clone })
                .start_subscription(ids, Some(500))
                .await
            {
                tracing::error!("start subscription: {}", e);
                if let Some(tx) = tx {
                    let _ = tx.send(SysmonRefresh {
                        error: Some(format!("{}: {}", t!("log-collector.start-failed"), e)),
                        ..Default::default()
                    });
                }
            }
            // 按 monitor 配置联动启动 pcap（SNI / DNS Raw Socket）
            let monitor_svc = MonitorService { ctx: &ctx_clone };
            if let Ok(config) = monitor_svc.get_config().await {
                if config.enable_sni || config.enable_dns_pcap {
                    let pcap_svc = PcapService { ctx: &ctx_clone };
                    let pcap_config = PcapConfig {
                        enable_sni: config.enable_sni,
                        enable_dns_pcap: config.enable_dns_pcap,
                        adapter_ip: config.adapter_ip.clone(),
                        max_duration_secs: config.max_duration_secs,
                    };
                    if let Err(e) = pcap_svc.start(pcap_config).await {
                        tracing::warn!("pcap start failed: {}", e);
                    }
                }
            }
        });
    }

    fn stop_collecting(&mut self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        self.collecting = false;
        self.start_time = None;
        let ctx_clone = ctx.clone();
        rt.spawn(async move {
            if let Err(e) = (SysmonService { ctx: &ctx_clone }).stop_subscription().await {
                tracing::error!("stop subscription: {}", e);
            }
            let pcap_svc = PcapService { ctx: &ctx_clone };
            if let Err(e) = pcap_svc.stop().await {
                tracing::warn!("pcap stop failed: {}", e);
            }
        });
    }

    fn load_history(&self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let ids = self.enabled_event_ids();
        let ctx_clone = ctx.clone();
        let tx = self.refresh_tx.clone();
        rt.spawn(async move {
            let svc = SysmonService { ctx: &ctx_clone };
            match svc.get_existing_events(1000, ids).await {
                Ok(events) => {
                    if let Some(tx) = tx {
                        let _ = tx.send(SysmonRefresh {
                            events: Some(events),
                            ..Default::default()
                        });
                    }
                }
                Err(e) => {
                    tracing::error!("get existing events: {}", e);
                    if let Some(tx) = tx {
                        let _ = tx.send(SysmonRefresh {
                            error: Some(format!("{}: {}", t!("log-collector.load-history-failed"), e)),
                            ..Default::default()
                        });
                    }
                }
            }
        });
    }

    // ── 配置弹窗 ───────────────────────────────────────────────

    fn render_config_dialog(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();
        let mut open = self.config_dialog_open;
        let mut apply = false;
        let mut cancelled = false;
        let mut save_log_size = false;

        let title = t!("log-collector.config-dialog.title");
        widgets::show_modal(
            ui.ctx(),
            &pal,
            widgets::ModalConfig {
                id: "sysmon_config_dlg",
                title: title.as_ref(),
                icon: Some(Icon::Settings),
                icon_color: Some(pal.accent),
                width: 440.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                ui.label(
                    egui::RichText::new(t!("log-collector.config-dialog.description").as_ref())
                        .font(fonts::caption())
                        .color(pal.fg_secondary),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if widgets::ghost_action_button(
                        ui,
                        t!("log-collector.config-dialog.select-all").as_ref(),
                        pal.accent,
                        &pal,
                    )
                    .clicked()
                    {
                        self.enabled_event_keys = self.event_configs.iter().map(|c| c.key.clone()).collect();
                    }
                    if widgets::ghost_action_button(
                        ui,
                        t!("log-collector.config-dialog.deselect-all").as_ref(),
                        pal.fg_secondary,
                        &pal,
                    )
                    .clicked()
                    {
                        self.enabled_event_keys.clear();
                    }
                });
                ui.add_space(6.0);
                egui::Frame::new()
                    .fill(pal.bg_subtle)
                    .stroke(egui::Stroke::new(1.0, pal.border))
                    .corner_radius(egui::CornerRadius::same(crate::design::tokens::metrics::RADIUS_CTRL))
                    .inner_margin(egui::Margin::symmetric(6, 6))
                    .show(ui, |ui| {
                        let w = ui.available_width();
                        egui::ScrollArea::vertical()
                            .id_salt("sysmon_cfg_events_scroll")
                            .max_height(220.0)
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                for c in &self.event_configs {
                                    let checked = self.enabled_event_keys.contains(&c.key);
                                    let lbl = format!("{} (ID {})", c.name, c.event_id);
                                    if widgets::multi_select_item(ui, &lbl, checked, w, &pal) {
                                        if checked {
                                            self.enabled_event_keys.retain(|k| k != &c.key);
                                        } else {
                                            self.enabled_event_keys.push(c.key.clone());
                                        }
                                    }
                                }
                            });
                    });
                ui.add_space(10.0);
                widgets::separator(ui, pal.border);
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.label(
                        egui::RichText::new(format!(
                            "{} ({}):",
                            t!("log-collector.config-dialog.log-size"),
                            t!("log-collector.config-dialog.log-size-unit")
                        ))
                        .font(fonts::table())
                        .color(pal.fg_secondary),
                    );
                    let mut size_str = self.log_max_size_mb.to_string();
                    if ui
                        .add(egui::TextEdit::singleline(&mut size_str).desired_width(80.0))
                        .changed()
                    {
                        if let Ok(v) = size_str.parse::<u64>() {
                            self.log_max_size_mb = v;
                        }
                    }
                    if widgets::flat_button(
                        ui,
                        None,
                        t!("log-collector.monitor.save").as_ref(),
                        pal.bg_elev1,
                        pal.hover,
                        pal.fg_primary,
                        Some(pal.border),
                        true,
                    )
                    .clicked()
                    {
                        save_log_size = true;
                    }
                });
            },
            |ui| {
                if widgets::flat_button(
                    ui,
                    Some(Icon::Check),
                    t!("log-collector.config-dialog.apply").as_ref(),
                    pal.accent,
                    pal.accent_hover(),
                    pal.on_accent,
                    None,
                    true,
                )
                .clicked()
                {
                    apply = true;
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

        if cancelled {
            open = false;
        }
        self.config_dialog_open = open;

        if apply {
            let keys = self.enabled_event_keys.clone();
            let ctx_clone = ctx.clone();
            let tx = self.refresh_tx.clone();
            rt.spawn(async move {
                let svc = SysmonService { ctx: &ctx_clone };
                match svc.generate_config(keys).await {
                    Ok(_config) => match svc.update_config().await {
                        Ok((ok, msg)) => {
                            tracing::info!("update config: ok={} msg={}", ok, msg);
                            if let Ok(s) = svc.status().await {
                                if let Some(tx) = tx {
                                    let _ = tx.send(SysmonRefresh {
                                        status: Some(s),
                                        ..Default::default()
                                    });
                                }
                            }
                        }
                        Err(e) => tracing::error!("update config: {}", e),
                    },
                    Err(e) => tracing::error!("generate config: {}", e),
                }
            });
            self.config_dialog_open = false;
        }

        if save_log_size {
            let size = self.log_max_size_mb;
            let ctx_clone = ctx.clone();
            rt.spawn(async move {
                if let Err(e) = (SysmonService { ctx: &ctx_clone }).set_log_max_size(size).await {
                    tracing::error!("set log max size: {}", e);
                }
            });
        }
    }

    // ── 清空确认弹窗 ───────────────────────────────────────────

    fn render_clear_confirm(&mut self, ui: &mut egui::Ui) {
        let pal = dtheme::palette();
        let mut open = self.clear_confirm_open;
        let mut confirmed = false;
        let mut cancelled = false;

        let title = t!("log-collector.clear-confirm.title");
        widgets::show_modal(
            ui.ctx(),
            &pal,
            widgets::ModalConfig {
                id: "sysmon_clear_confirm_dlg",
                title: title.as_ref(),
                icon: Some(Icon::Trash),
                icon_color: Some(pal.danger.fg),
                width: 400.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                ui.label(
                    egui::RichText::new(t!("log-collector.clear-confirm.message").as_ref())
                        .font(fonts::body())
                        .color(pal.fg_primary),
                );
            },
            |ui| {
                if widgets::flat_button(
                    ui,
                    Some(Icon::Trash),
                    t!("log-collector.clear-confirm.confirm").as_ref(),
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
            self.events.clear();
            self.rows.clear();
            self.view.clear();
            self.close_detail();
            self.view_dirty = true;
            open = false;
        }
        if cancelled {
            open = false;
        }

        self.clear_confirm_open = open;
    }

    // ── 卸载确认弹窗 ───────────────────────────────────────────

    fn render_uninstall_confirm(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();
        let mut open = self.uninstall_confirm_open;
        let mut confirmed = false;
        let mut cancelled = false;

        let title = t!("log-collector.uninstall-confirm.title");
        widgets::show_modal(
            ui.ctx(),
            &pal,
            widgets::ModalConfig {
                id: "sysmon_uninstall_confirm_dlg",
                title: title.as_ref(),
                icon: Some(Icon::Trash),
                icon_color: Some(pal.danger.fg),
                width: 400.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                ui.label(
                    egui::RichText::new(t!("log-collector.uninstall-confirm.message").as_ref())
                        .font(fonts::body())
                        .color(pal.fg_primary),
                );
            },
            |ui| {
                if widgets::flat_button(
                    ui,
                    Some(Icon::Trash),
                    t!("log-collector.uninstall-confirm.confirm").as_ref(),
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
            let ctx_clone = ctx.clone();
            let tx = self.refresh_tx.clone();
            rt.spawn(async move {
                match (SysmonService { ctx: &ctx_clone }).uninstall().await {
                    Ok((ok, msg)) => {
                        tracing::info!("uninstall: ok={} msg={}", ok, msg);
                        let svc = SysmonService { ctx: &ctx_clone };
                        if let Ok(s) = svc.status().await {
                            if let Some(tx) = tx {
                                let _ = tx.send(SysmonRefresh {
                                    status: Some(s),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                    Err(e) => tracing::error!("uninstall: {}", e),
                }
            });
            open = false;
        }
        if cancelled {
            open = false;
        }

        self.uninstall_confirm_open = open;
    }

    // ── 安装 Sysmon 确认弹窗 ──────────────────────────────────

    fn render_install_confirm(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();
        let mut open = self.install_confirm_open;
        let mut confirmed = false;
        let mut cancelled = false;

        let title = t!("log-collector.install.title");
        widgets::show_modal(
            ui.ctx(),
            &pal,
            widgets::ModalConfig {
                id: "sysmon_install_confirm_dlg",
                title: title.as_ref(),
                icon: Some(Icon::Download),
                icon_color: Some(pal.accent),
                width: 440.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                ui.label(
                    egui::RichText::new(t!("log-collector.install.description").as_ref())
                        .font(fonts::body())
                        .color(pal.fg_primary),
                );
                ui.add_space(10.0);
                egui::Frame::new()
                    .fill(pal.bg_subtle)
                    .stroke(egui::Stroke::new(1.0, pal.border))
                    .corner_radius(egui::CornerRadius::same(crate::design::tokens::metrics::RADIUS_CTRL))
                    .inner_margin(egui::Margin::symmetric(10, 8))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(
                            egui::RichText::new(format!(
                                "• {}\n• {}",
                                t!("log-collector.install.warning-admin"),
                                t!("log-collector.install.warning-driver")
                            ))
                            .font(fonts::caption())
                            .color(pal.fg_secondary),
                        );
                    });
            },
            |ui| {
                if widgets::flat_button(
                    ui,
                    None,
                    t!("log-collector.install.accept-and-install").as_ref(),
                    pal.accent,
                    pal.accent_hover(),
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
            let ctx_clone = ctx.clone();
            let tx = self.refresh_tx.clone();
            rt.spawn(async move {
                match (SysmonService { ctx: &ctx_clone }).install(true).await {
                    Ok((ok, msg)) => {
                        tracing::info!("install: ok={} msg={}", ok, msg);
                        let svc = SysmonService { ctx: &ctx_clone };
                        if let Ok(s) = svc.status().await {
                            if let Some(tx) = tx {
                                let _ = tx.send(SysmonRefresh {
                                    status: Some(s),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                    Err(e) => tracing::error!("install: {}", e),
                }
            });
            open = false;
        }
        if cancelled {
            self.pending_start_collect = false;
            open = false;
        }

        self.install_confirm_open = open;
    }

    // ── 内部工具方法 ──────────────────────────────────────────

    fn resolve_selected_idx(&self) -> Option<u32> {
        let key = self.selected.as_ref()?;
        if let Some(i) = self.sel_store_idx {
            if let Some(r) = self.rows.get(i as usize) {
                if key.matches(r) {
                    return Some(i);
                }
            }
        }
        self.rows.iter().position(|r| key.matches(r)).map(|p| p as u32)
    }

    fn close_detail(&mut self) {
        self.detail_visible = false;
        self.selected = None;
        self.sel_store_idx = None;
        self.shell.selected = None;
        self.process_chain = None;
        self.chain_pid = None;
        self.selected_chain_node = None;
    }

    fn enabled_event_ids(&self) -> Vec<u32> {
        self.event_configs
            .iter()
            .filter(|c| self.enabled_event_keys.contains(&c.key))
            .map(|c| c.event_id)
            .collect()
    }

    fn collect_event_types(&self) -> Vec<SysmonEventType> {
        let mut seen: HashSet<SysmonEventType> = HashSet::new();
        let mut out = Vec::new();
        for r in &self.rows {
            if r.event_type != SysmonEventType::Unknown && seen.insert(r.event_type.clone()) {
                out.push(r.event_type.clone());
            }
        }
        out.sort_by_key(|t| t.label());
        out
    }

    fn event_type_counts(&self) -> Vec<(SysmonEventType, usize)> {
        let mut map: HashMap<SysmonEventType, usize> = HashMap::new();
        for r in &self.rows {
            *map.entry(r.event_type.clone()).or_insert(0) += 1;
        }
        let mut v: Vec<_> = map.into_iter().collect();
        v.sort_by_key(|b| std::cmp::Reverse(b.1));
        v
    }

    fn export_csv(&self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let events: Vec<SysmonEvent> = self.events.iter().cloned().collect();
        if events.is_empty() {
            return;
        }
        let dir = ctx.app_dirs.root().to_path_buf();
        let ts = chrono::Local::now().format("%Y%m%d_%H%M%S");
        let default_name = format!("sysmon_export_{}.csv", ts);
        rt.spawn_blocking(move || {
            let Some(path) = crate::file_dialog::pick_save_csv(&dir, &default_name) else {
                return;
            };
            match write_csv(&path, &events) {
                Ok(()) => tracing::info!("exported {} events to {}", events.len(), path.display()),
                Err(e) => tracing::error!("csv export failed: {}", e),
            }
        });
    }
}

// ── 表格行绘制（零分配热路径）──────────────────────────────────

fn paint_row(
    row: &mut egui_extras::TableRow<'_, '_>,
    rctx: RowCtx,
    rows: &VecDeque<EventRow>,
    view: &[u32],
    selected: Option<&EventKey>,
    ext_badge_text: &str,
    pal: &Palette,
) {
    let item = &rows[view[rctx.index] as usize];
    let is_sel = selected.is_some_and(|k| k.matches(item));

    let bg = if is_sel {
        Some(pal.selected.bg)
    } else if item.is_suspicious {
        Some(pal.danger.bg)
    } else {
        None
    };
    let focus_bg = if rctx.focused && !is_sel { Some(pal.hover) } else { None };
    let fill = bg.or(focus_bg);

    // 1. timestamp（等宽，fg-secondary）
    row.col(|ui| {
        if let Some(c) = fill {
            table::paint_row_bg(ui, c);
        }
        table::cell_pad(ui);
        table::cell_mono_label(ui, &item.d_time, pal.fg_secondary);
    });

    // 2. event_type（语义角色软色徽章 + 外连 info 徽章）
    row.col(|ui| {
        if let Some(c) = fill {
            table::paint_row_bg(ui, c);
        }
        table::cell_pad(ui);
        let role = event_role(&item.event_type, pal);
        widgets::badge(ui, item.d_type_label, role.fg, role.bg, role.border);
        if item.is_external {
            ui.add_space(4.0);
            widgets::badge(ui, ext_badge_text, pal.info.fg, pal.info.bg, pal.info.border);
        }
    });

    // 3. destination（等宽截断 + 悬停全文）
    {
        let (_, resp) = row.col(|ui| {
            if let Some(c) = fill {
                table::paint_row_bg(ui, c);
            }
            table::cell_pad(ui);
            table::cell_mono_label(ui, &item.d_dest, pal.fg_primary);
        });
        table::row_hover(resp, &item.d_dest);
    }

    // 4. path（等宽截断 + 悬停全文）
    {
        let (_, resp) = row.col(|ui| {
            if let Some(c) = fill {
                table::paint_row_bg(ui, c);
            }
            table::cell_pad(ui);
            table::cell_mono_label(ui, &item.d_path, pal.fg_secondary);
        });
        table::row_hover(resp, &item.d_path);
    }
}

fn build_context_menu(
    ui: &mut egui::Ui,
    rows: &VecDeque<EventRow>,
    view: &[u32],
    vidx: usize,
    action: &Cell<MenuAction>,
) {
    let item = &rows[view[vidx] as usize];
    ui.set_min_width(160.0);
    ui.style_mut().spacing.button_padding = egui::vec2(8.0, 4.0);

    let has_dest = !item.d_dest.is_empty() && item.d_dest != "-";
    if ui
        .add_enabled(
            has_dest,
            egui::Button::new(t!("log-collector.detail.destination").as_ref()),
        )
        .clicked()
    {
        action.set(MenuAction::CopyDest);
        ui.close();
    }

    if ui.button(t!("network.context-menu.copy-row").as_ref()).clicked() {
        action.set(MenuAction::CopyRow);
        ui.close();
    }
}

// ── 语义角色映射（严格对齐 React types.ts EVENT_TYPE_SEVERITY + spec §2.2）──

fn event_role(t: &SysmonEventType, pal: &Palette) -> RoleColors {
    match t {
        SysmonEventType::ProcessTampering => pal.critical,
        SysmonEventType::DriverLoad
        | SysmonEventType::CreateRemoteThread
        | SysmonEventType::RawAccessRead
        | SysmonEventType::WmiEvent
        | SysmonEventType::FileDelete
        | SysmonEventType::FileDeleteDetected => pal.danger,
        SysmonEventType::FileCreateTime
        | SysmonEventType::ImageLoad
        | SysmonEventType::ProcessAccess
        | SysmonEventType::FileCreate
        | SysmonEventType::RegistryEvent
        | SysmonEventType::FileCreateStreamHash => pal.warning,
        SysmonEventType::NetworkConnect => pal.success,
        SysmonEventType::ProcessCreate
        | SysmonEventType::PipeEvent
        | SysmonEventType::Dns
        | SysmonEventType::DnsClient
        | SysmonEventType::ClipboardChange
        | SysmonEventType::TlsSni
        | SysmonEventType::DnsPcap => pal.info,
        SysmonEventType::ProcessTerminate | SysmonEventType::Unknown => pal.neutral,
    }
}

/// 明细行：统一复用 `widgets::detail_kv_row`。
fn detail_row(ui: &mut egui::Ui, label: &str, value: Option<&str>, mono: bool, hint: &str) {
    let pal = dtheme::palette();
    widgets::detail_kv_row(ui, label, value, mono, hint, &pal);
}

// ── Free helpers ──────────────────────────────────────────

fn pcap_to_sysmon_event(event: PcapEvent, synthetic_id: u64) -> SysmonEvent {
    let (event_type, event_id) = match event.event_kind {
        PcapEventKind::DnsQuery => (SysmonEventType::DnsPcap, 0),
        PcapEventKind::TlsSni => (SysmonEventType::TlsSni, 0),
    };
    let ts = event.timestamp;
    SysmonEvent {
        event_id,
        event_type,
        timestamp: theme::fmt_time_millis(ts),
        timestamp_epoch: ts as f64 / 1000.0,
        timestamp_valid: true,
        record_id: Some(synthetic_id),
        raw_data: HashMap::new(),
        process_id: 0,
        process_name: String::new(),
        process_path: String::new(),
        user: String::new(),
        rule_name: String::new(),
        query_name: event.domain,
        query_results: String::new(),
        query_status: 0,
        source_ip: event.src_ip,
        source_port: event.src_port,
        destination_ip: event.dst_ip,
        destination_port: event.dst_port,
        protocol: String::new(),
        initiated: true,
        is_external: false,
        source_process_id: 0,
        source_process_name: String::new(),
        source_process_path: String::new(),
        target_process_id: 0,
        target_process_name: String::new(),
        target_process_path: String::new(),
        start_address: String::new(),
        start_module: String::new(),
        start_function: String::new(),
        is_suspicious: false,
        target_filename: String::new(),
        creation_utc_time: String::new(),
    }
}

/// 对齐 React `EventTable.tsx::getDestination`。
fn destination_for(e: &SysmonEvent) -> String {
    match e.event_type {
        SysmonEventType::NetworkConnect => {
            if e.destination_ip.is_empty() && e.destination_port == 0 {
                "-".to_string()
            } else {
                format!("{}:{}", e.destination_ip, e.destination_port)
            }
        }
        SysmonEventType::Dns | SysmonEventType::DnsClient | SysmonEventType::TlsSni | SysmonEventType::DnsPcap => {
            if e.query_name.is_empty() {
                "-".to_string()
            } else {
                e.query_name.clone()
            }
        }
        SysmonEventType::CreateRemoteThread => {
            if e.source_process_name.is_empty() && e.target_process_name.is_empty() {
                "-".to_string()
            } else {
                format!("{} -> {}", e.source_process_name, e.target_process_name)
            }
        }
        SysmonEventType::FileCreate => {
            if e.target_filename.is_empty() {
                "-".to_string()
            } else {
                e.target_filename.clone()
            }
        }
        _ => {
            if !e.query_name.is_empty() {
                e.query_name.clone()
            } else if !e.process_name.is_empty() {
                e.process_name.clone()
            } else {
                "-".to_string()
            }
        }
    }
}

/// 对齐 React `EventTable.tsx::getPath`。
fn path_for(e: &SysmonEvent) -> String {
    match e.event_type {
        SysmonEventType::TlsSni | SysmonEventType::DnsPcap => String::new(),
        SysmonEventType::CreateRemoteThread => {
            if !e.source_process_path.is_empty() {
                e.source_process_path.clone()
            } else {
                e.target_process_path.clone()
            }
        }
        _ => e.process_path.clone(),
    }
}

fn format_hms(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{:02}:{:02}:{:02}", h, m, s)
}

fn fmt_event_time(e: &SysmonEvent) -> String {
    if e.timestamp_valid && e.timestamp_epoch > 0.0 {
        theme::fmt_time(e.timestamp_epoch as u64)
    } else if e.timestamp.is_empty() {
        "-".to_string()
    } else {
        e.timestamp.clone()
    }
}

fn nonempty(s: &str) -> Option<&str> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn write_csv(path: &std::path::Path, events: &[SysmonEvent]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::File::create(path)?;
    writeln!(
        f,
        "timestamp,event_type,event_id,process_name,pid,user,destination,query_name,source_ip,destination_ip,destination_port,protocol,path"
    )?;
    for e in events {
        let dest = destination_for(e);
        let p = path_for(e);
        writeln!(
            f,
            "{},{},{},{},{},{},{},{},{},{},{},{},{}",
            csv_escape(&e.timestamp),
            csv_escape(e.event_type.label()),
            e.event_id,
            csv_escape(&e.process_name),
            e.process_id,
            csv_escape(&e.user),
            csv_escape(&dest),
            csv_escape(&e.query_name),
            csv_escape(&e.source_ip),
            csv_escape(&e.destination_ip),
            e.destination_port,
            csv_escape(&e.protocol),
            csv_escape(&p),
        )?;
    }
    Ok(())
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}
