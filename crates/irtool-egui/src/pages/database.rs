//! 数据库检索页（Database Search）—— P6-5 范式页迁移。
//!
//! 严格遵循 P5/P6 范式并清零附录 B 的 W11 遗留项：
//! - W11 根治：`raw_json` 仅在后台 `spawn_blocking` 中解析一次为 `DbEvent`，
//!   入表时同步生成预格式化 `DbRow`（时间/类型名/目标/远程地址/路径全部预格式化），
//!   行渲染闭包 `paint_row` 零分配（禁止 `format!`/`clone`/`serde_json`）；
//! - 表格：`design::table::TableShell`（`schema = "db-search"`，5 列对齐 React
//!   `DatabaseSearchPage.tsx`，支持列头排序、右键菜单、列宽/密度/排序持久化）；
//! - 语义色对齐 `ui-design-spec.md` §7（修正旧版 DNS/网络连接红绿蓝倒置）；
//! - 修正旧版分页 `has_more` 重复累加 `offset` 的 bug（`events.len() < matched_count`）；
//! - 2 行胶囊筛选工具栏 + `DetailDock::Right/Bottom` 详情面板 + 全量 `rust_i18n::t!()`。

use std::cell::Cell;
use std::path::Path;
use std::sync::mpsc;

use eframe::egui;
use irtool_service::context::AppContext;
use irtool_service::services::monitor::MonitorService;
use irtool_service::types::{EventQuery, EventSource, MonitorEvent};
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
pub struct DbRefresh {
    pub events: Option<Vec<DbEvent>>,
    pub total_count: Option<u64>,
    pub matched_count: Option<u64>,
    pub type_counts: Option<Vec<(String, u64)>>,
    pub db_size: Option<u64>,
    pub error: Option<String>,
    pub feedback: Option<(bool, String)>,
    /// When true, events are appended (load-more) instead of replaced.
    pub append: bool,
}

// ── DbEvent (parsed once off UI thread, W11) ──────────────

#[derive(Clone, Debug)]
pub struct DbEvent {
    pub record_id: i64,
    pub event_type: String,
    pub timestamp: String,
    pub timestamp_epoch: f64,
    pub process_id: u32,
    pub process_name: String,
    pub process_path: String,
    pub user: String,
    pub query_name: String,
    pub query_results: String,
    pub query_status: u32,
    pub source_ip: String,
    pub source_port: u16,
    pub destination_ip: String,
    pub destination_port: u16,
    pub protocol: String,
    pub conn_state: String,
    pub initiated: bool,
    pub is_external: bool,
    pub source_process_id: u32,
    pub source_process_name: String,
    pub source_process_path: String,
    pub target_process_id: u32,
    pub target_process_name: String,
    pub target_process_path: String,
    pub start_address: String,
    pub start_module: String,
    pub target_filename: String,
    pub creation_utc_time: String,
    pub source: String,
    pub raw_json: String,
}

/// 预格式化行缓存（热路径零分配，与 `events` 1:1 平行）。
struct DbRow {
    record_id: i64,
    timestamp_epoch: f64,
    event_type: String,
    d_timestamp: String,
    d_type_label: String,
    d_destination: String,
    d_remote_addr: String,
    d_process_path: String,
}

impl DbRow {
    fn from_event(e: &DbEvent) -> Self {
        Self {
            record_id: e.record_id,
            timestamp_epoch: e.timestamp_epoch,
            event_type: e.event_type.clone(),
            d_timestamp: if e.timestamp.is_empty() {
                "-".to_string()
            } else {
                e.timestamp.clone()
            },
            d_type_label: event_type_label(&e.event_type).to_string(),
            d_destination: compute_destination(e),
            d_remote_addr: compute_remote_addr(e),
            d_process_path: e.process_path.clone(),
        }
    }
}

struct FeedbackBanner {
    is_success: bool,
    message: String,
}

// ── 筛选选项常量 ────────────────────────────────────────────

const SOURCE_VALUES: [&str; 5] = ["all", "sysmon", "dns_client", "pcap", "net_monitor"];
const SOURCE_KEYS: [&str; 5] = [
    "database-search.toolbar.source-all",
    "database-search.toolbar.source-sysmon",
    "database-search.toolbar.source-dns-client",
    "database-search.toolbar.source-pcap",
    "database-search.toolbar.source-net-monitor",
];

const EVENT_TYPE_VALUES: [&str; 9] = [
    "all",
    "dns",
    "dns_client",
    "network_connect",
    "network_monitor",
    "create_remote_thread",
    "file_create",
    "tls_sni",
    "dns_pcap",
];

// ── 表格列定义（对齐 React DatabaseSearchPage.tsx）────────────

fn columns_def() -> Vec<TableColumn> {
    vec![
        TableColumn {
            id: "timestamp",
            title_key: "database-search.table.timestamp",
            width: 152.0,
            min_width: 112.0,
            max_width: 240.0,
        },
        TableColumn {
            id: "event_type",
            title_key: "database-search.table.type",
            width: 112.0,
            min_width: 80.0,
            max_width: 200.0,
        },
        TableColumn {
            id: "destination",
            title_key: "database-search.table.destination",
            width: 210.0,
            min_width: 110.0,
            max_width: 480.0,
        },
        TableColumn {
            id: "remote_addr",
            title_key: "database-search.table.remote-addr",
            width: 156.0,
            min_width: 100.0,
            max_width: 280.0,
        },
        TableColumn {
            id: "process_path",
            title_key: "database-search.table.path",
            width: 290.0,
            min_width: 120.0,
            max_width: 680.0,
        },
    ]
}

// ── DatabasePageState ─────────────────────────────────────

pub struct DatabasePageState {
    // 数据层（events 与 rows 1:1 平行）
    pub events: Vec<DbEvent>,
    rows: Vec<DbRow>,
    pub selected_id: Option<i64>,
    sel_store_idx: Option<usize>,
    pub detail_visible: bool,
    pub detail_dock: DetailDock,

    // 筛选条件与互斥下拉槽（0=来源, 1=事件类型）
    pub source: String,
    pub event_type: String,
    pub process_name: String,
    pub key_field: String,
    pub search_text: String,
    pub load_limit: u32,
    load_limit_input: String,
    open_menu: Option<u8>,

    // 表格视图（TableShell + view 索引缓存）
    shell: TableShell,
    view: Vec<usize>,
    view_dirty: bool,

    // 查询分页与统计
    pub loading: bool,
    pub has_searched: bool,
    pub has_more: bool,
    pub total_count: u64,
    pub matched_count: u64,
    pub has_filters: bool,
    pub type_counts: Vec<(String, u64)>,
    pub db_size: u64,

    // 弹窗与横幅
    pub clear_confirm_open: bool,
    pub last_error: Option<String>,
    feedback: Option<FeedbackBanner>,

    // 异步通道（app.rs 注入）
    pub refresh_tx: Option<mpsc::Sender<DbRefresh>>,
}

impl Default for DatabasePageState {
    fn default() -> Self {
        let shell = TableShell::new_with_schema("db-search", 1, columns_def());
        Self {
            events: Vec::new(),
            rows: Vec::new(),
            selected_id: None,
            sel_store_idx: None,
            detail_visible: false,
            detail_dock: DetailDock::Right,
            source: "all".to_string(),
            event_type: "all".to_string(),
            process_name: String::new(),
            key_field: String::new(),
            search_text: String::new(),
            load_limit: 1000,
            load_limit_input: "1000".to_string(),
            open_menu: None,
            shell,
            view: Vec::new(),
            view_dirty: true,
            loading: false,
            has_searched: false,
            has_more: false,
            total_count: 0,
            matched_count: 0,
            has_filters: false,
            type_counts: Vec::new(),
            db_size: 0,
            clear_confirm_open: false,
            last_error: None,
            feedback: None,
            refresh_tx: None,
        }
    }
}

impl DatabasePageState {
    // ── 持久化（列宽 / 密度 / 排序）────────────────────────────

    pub fn load_table_state(&mut self, config_dir: &Path) {
        self.shell.load_table_state(config_dir);
    }

    pub fn save_table_state(&self, config_dir: &Path) {
        self.shell.save_table_state(config_dir);
    }

    // ── Refresh handling ───────────────────────────────────

    /// 应用异步刷新载荷（亦供 kittest 喂入样本）。
    pub fn apply_refresh(&mut self, r: DbRefresh) {
        if let Some(new_events) = r.events {
            let new_rows: Vec<DbRow> = new_events.iter().map(DbRow::from_event).collect();
            if r.append {
                self.events.extend(new_events);
                self.rows.extend(new_rows);
            } else {
                self.events = new_events;
                self.rows = new_rows;
            }
            self.loading = false;
            self.has_searched = true;
            self.reconcile_selection();
            self.view_dirty = true;
        }
        if let Some(c) = r.total_count {
            self.total_count = c;
        }
        if let Some(c) = r.matched_count {
            self.matched_count = c;
            if !self.has_filters && self.total_count == 0 {
                self.total_count = c;
            }
        }
        if let Some(c) = r.type_counts {
            self.type_counts = c;
        }
        if let Some(s) = r.db_size {
            self.db_size = s;
        }
        if let Some((ok, msg)) = r.feedback {
            self.feedback = Some(FeedbackBanner {
                is_success: ok,
                message: msg,
            });
        }
        if let Some(e) = r.error {
            self.last_error = Some(e);
            self.loading = false;
        }
        // 修正旧版 offset + events.len() 双重计数 bug
        self.has_more = (self.events.len() as u64) < self.matched_count;
    }

    fn reconcile_selection(&mut self) {
        if let Some(id) = self.selected_id {
            if let Some(idx) = self.rows.iter().position(|r| r.record_id == id) {
                self.sel_store_idx = Some(idx);
            } else {
                self.selected_id = None;
                self.sel_store_idx = None;
                self.detail_visible = false;
                self.shell.selected = None;
            }
        } else {
            self.sel_store_idx = None;
        }
    }

    fn rebuild_view(&mut self) {
        let mut out: Vec<usize> = (0..self.rows.len()).collect();
        if let Some((col_id, asc)) = self.shell.sort {
            let rows = &self.rows;
            out.sort_by(|&a, &b| {
                let ra = &rows[a];
                let rb = &rows[b];
                let ord = match col_id {
                    "timestamp" => ra
                        .timestamp_epoch
                        .total_cmp(&rb.timestamp_epoch)
                        .then_with(|| ra.record_id.cmp(&rb.record_id)),
                    "event_type" => ra.d_type_label.cmp(&rb.d_type_label),
                    "destination" => ra.d_destination.cmp(&rb.d_destination),
                    "remote_addr" => ra.d_remote_addr.cmp(&rb.d_remote_addr),
                    "process_path" => ra.d_process_path.cmp(&rb.d_process_path),
                    _ => ra.record_id.cmp(&rb.record_id),
                };
                if asc {
                    ord
                } else {
                    ord.reverse()
                }
            });
        }
        self.shell.selected = self
            .selected_id
            .and_then(|id| out.iter().position(|&si| self.rows[si].record_id == id));
        self.view = out;
        self.view_dirty = false;
    }

    /// 首次加载 db_size / total_count / type_counts。
    pub fn trigger_initial_load(&self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let Some(tx) = self.refresh_tx.clone() else { return };
        let ctx_clone = ctx.clone();
        rt.spawn(async move {
            let svc = MonitorService { ctx: &ctx_clone };
            let db_size = svc.get_db_size().await.ok();
            let total_count = svc.get_event_count().await.ok();
            let type_counts = svc.event_type_counts().await.ok();
            let _ = tx.send(DbRefresh {
                db_size,
                total_count,
                type_counts,
                ..Default::default()
            });
        });
    }

    /// 异步查询数据库分页。`offset == 0` 替换结果；`offset > 0` 追加加载更多。
    pub fn trigger_search(&mut self, ctx: &AppContext, rt: &tokio::runtime::Handle, offset: u32) {
        let Some(tx) = self.refresh_tx.clone() else { return };

        if let Ok(v) = self.load_limit_input.trim().parse::<u32>() {
            self.load_limit = v.clamp(100, 100_000);
            self.load_limit_input = self.load_limit.to_string();
        }

        self.loading = true;
        self.last_error = None;
        self.has_filters = self.compute_has_filters();
        let has_filters = self.has_filters;

        let query = EventQuery {
            source: if self.source == "all" {
                None
            } else {
                Some(self.source.clone())
            },
            event_type: if self.event_type == "all" {
                None
            } else {
                Some(self.event_type.clone())
            },
            process_name: opt_str(&self.process_name),
            key_field: opt_str(&self.key_field),
            is_external: None,
            search_text: opt_str(&self.search_text),
            limit: self.load_limit,
            offset,
        };

        let append = offset > 0;
        let ctx_clone = ctx.clone();
        rt.spawn(async move {
            let svc = MonitorService { ctx: &ctx_clone };
            match svc.search_event_page(query).await {
                Ok(page) => {
                    let matched = page.total;
                    // W11：在阻塞线程池一次性解析 raw_json，避免阻塞 UI 或 tokio 核心线程
                    let parsed = tokio::task::spawn_blocking(move || {
                        page.items.iter().map(monitor_event_to_db_event).collect::<Vec<_>>()
                    })
                    .await
                    .unwrap_or_default();

                    let db_size = svc.get_db_size().await.ok();
                    let type_counts = svc.event_type_counts().await.ok();
                    let _ = tx.send(DbRefresh {
                        events: Some(parsed),
                        total_count: if !has_filters { Some(matched) } else { None },
                        matched_count: Some(matched),
                        db_size,
                        type_counts,
                        append,
                        ..Default::default()
                    });
                }
                Err(e) => {
                    let _ = tx.send(DbRefresh {
                        error: Some(e.to_string()),
                        ..Default::default()
                    });
                }
            }
        });
    }

    // ── 主渲染入口 ──────────────────────────────────────────

    pub fn render(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();

        if self.view_dirty {
            self.rebuild_view();
        }

        ui.spacing_mut().item_spacing.y = 0.0;
        // 1. 胶囊筛选工具栏（Design v2 对称上下 8px 内边距 + 1px 底线）
        widgets::toolbar_bar(ui, &pal, |ui| {
            self.render_toolbar(ui, ctx, rt, &pal);
        });

        // 2. 反馈横幅（导出 / 清空）
        if self.feedback.is_some() {
            let mut dismiss = false;
            if let Some(ref fb) = self.feedback {
                let role = if fb.is_success { pal.success } else { pal.danger };
                egui::Frame::new()
                    .fill(role.bg)
                    .stroke(egui::Stroke::new(1.0, role.border))
                    .inner_margin(egui::Margin::symmetric(12, 6))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new(&fb.message).font(fonts::table()).color(role.fg));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if widgets::icon_button(ui, Icon::X, t!("common.close").as_ref(), false, &pal).clicked()
                                {
                                    dismiss = true;
                                }
                            });
                        });
                    });
            }
            if dismiss {
                self.feedback = None;
            }
        }

        // 3. 错误横幅
        if let Some(ref err) = self.last_error {
            let err_copy = err.clone();
            if banner::error_banner(ui, &err_copy) {
                self.last_error = None;
            }
        }

        // 4. 表格或空态
        if self.events.is_empty() {
            if self.loading {
                render_empty_state(
                    ui,
                    &pal,
                    Icon::Database,
                    t!("database-search.table.loading-title").as_ref(),
                    t!("database-search.table.loading-hint").as_ref(),
                    true,
                );
            } else if self.has_searched {
                render_empty_state(
                    ui,
                    &pal,
                    Icon::Search,
                    t!("database-search.table.no-match-title").as_ref(),
                    t!("database-search.table.no-match-hint").as_ref(),
                    false,
                );
            } else {
                render_empty_state(
                    ui,
                    &pal,
                    Icon::Database,
                    t!("database-search.table.empty-title").as_ref(),
                    t!("database-search.table.empty-hint").as_ref(),
                    false,
                );
            }
        } else {
            self.render_table(ui, ctx);
        }

        // 5. 清空确认弹窗
        if self.clear_confirm_open {
            self.render_clear_confirm(ui, ctx, rt, &pal);
        }
    }

    // ── 两行胶囊工具栏 ────────────────────────────────────────

    fn render_toolbar(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle, pal: &Palette) {
        let mut submit_search = false;

        // 统一样式：TextEdit 边框吃令牌
        {
            let v = &mut ui.style_mut().visuals;
            v.extreme_bg_color = pal.bg_elev1;
            v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, pal.border);
            v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, pal.border_strong);
            v.widgets.active.bg_stroke = egui::Stroke::new(1.0, pal.accent);
        }

        // Row 1：筛选条件（来源 / 事件类型 / 进程名 / IP域名 / 全文搜索）
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);

            // 来源下拉（互斥槽 0）
            let src_labels: Vec<String> = SOURCE_KEYS.iter().map(|k| t!(*k).to_string()).collect();
            let cur_src = SOURCE_VALUES.iter().position(|&v| v == self.source).unwrap_or(0);
            if let Some(next_i) = widgets::dropdown(
                ui,
                "db_source_dd",
                0,
                &mut self.open_menu,
                &src_labels,
                cur_src,
                104.0,
                pal,
            ) {
                self.source = SOURCE_VALUES[next_i].to_string();
                self.has_filters = self.compute_has_filters();
            }

            // 事件类型下拉（互斥槽 1）
            let type_labels: Vec<String> = EVENT_TYPE_VALUES
                .iter()
                .map(|&v| {
                    if v == "all" {
                        t!("database-search.toolbar.type-all").to_string()
                    } else {
                        event_type_label(v).to_string()
                    }
                })
                .collect();
            let cur_type = EVENT_TYPE_VALUES
                .iter()
                .position(|&v| v == self.event_type)
                .unwrap_or(0);
            if let Some(next_i) = widgets::dropdown(
                ui,
                "db_event_type_dd",
                1,
                &mut self.open_menu,
                &type_labels,
                cur_type,
                112.0,
                pal,
            ) {
                self.event_type = EVENT_TYPE_VALUES[next_i].to_string();
                self.has_filters = self.compute_has_filters();
            }

            // 进程名
            ui.label(
                egui::RichText::new(t!("database-search.toolbar.process-name").as_ref())
                    .font(fonts::caption())
                    .color(pal.fg_tertiary),
            );
            let pn_resp = widgets::text_input(
                ui,
                &mut self.process_name,
                128.0,
                t!("database-search.toolbar.fuzzy-hint").as_ref(),
                false,
                pal,
            );
            if pn_resp.changed() {
                self.has_filters = self.compute_has_filters();
            }
            if pn_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                submit_search = true;
            }

            // IP / 域名
            ui.label(
                egui::RichText::new(t!("database-search.toolbar.key-field").as_ref())
                    .font(fonts::caption())
                    .color(pal.fg_tertiary),
            );
            let kf_resp = widgets::text_input(
                ui,
                &mut self.key_field,
                136.0,
                t!("database-search.toolbar.fuzzy-hint").as_ref(),
                false,
                pal,
            );
            if kf_resp.changed() {
                self.has_filters = self.compute_has_filters();
            }
            if kf_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                submit_search = true;
            }

            // 全文搜索 raw_json
            ui.label(
                egui::RichText::new(t!("database-search.toolbar.full-text").as_ref())
                    .font(fonts::caption())
                    .color(pal.fg_tertiary),
            );
            let st_resp = widgets::search_input(
                ui,
                &mut self.search_text,
                180.0,
                t!("database-search.toolbar.raw-json-hint").as_ref(),
                pal,
            );
            if st_resp.changed() {
                self.has_filters = self.compute_has_filters();
            }
            if st_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                submit_search = true;
            }
        });

        ui.add_space(6.0);

        // Row 2：数量限制 + 操作按钮组（搜索 / 重置 / 加载更多 / 导出 CSV / 清空 / 密度）
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);

            // 搜索（主色胶囊）
            let search_lbl = if self.loading {
                t!("database-search.toolbar.searching")
            } else {
                t!("database-search.toolbar.search")
            };
            if widgets::flat_button(
                ui,
                Some(Icon::Search),
                search_lbl.as_ref(),
                pal.accent,
                pal.accent_hover(),
                pal.on_accent,
                None,
                !self.loading,
            )
            .clicked()
                && !self.loading
            {
                submit_search = true;
            }

            // 重置
            if widgets::flat_button(
                ui,
                Some(Icon::Refresh),
                t!("database-search.toolbar.reset").as_ref(),
                pal.bg_elev1,
                pal.hover,
                pal.fg_primary,
                Some(pal.border),
                !self.loading,
            )
            .clicked()
                && !self.loading
            {
                self.source = "all".to_string();
                self.event_type = "all".to_string();
                self.process_name.clear();
                self.key_field.clear();
                self.search_text.clear();
                self.has_filters = false;
                self.events.clear();
                self.rows.clear();
                self.view.clear();
                self.selected_id = None;
                self.sel_store_idx = None;
                self.detail_visible = false;
                self.shell.selected = None;
                self.has_searched = false;
                self.has_more = false;
                self.matched_count = 0;
            }

            // 查询数量
            ui.label(
                egui::RichText::new(t!("database-search.toolbar.limit").as_ref())
                    .font(fonts::caption())
                    .color(pal.fg_tertiary),
            );
            let limit_resp = widgets::text_input(ui, &mut self.load_limit_input, 78.0, "1000", true, pal);
            if limit_resp.changed() {
                if let Ok(v) = self.load_limit_input.trim().parse::<u32>() {
                    if v > 0 {
                        self.load_limit = v.clamp(100, 100_000);
                    }
                }
            }

            // 加载更多
            if self.has_more
                && widgets::flat_button(
                    ui,
                    None,
                    t!("database-search.toolbar.load-more").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.accent,
                    Some(pal.border),
                    !self.loading,
                )
                .clicked()
                && !self.loading
            {
                let next_offset = self.events.len() as u32;
                self.trigger_search(ctx, rt, next_offset);
            }

            widgets::vsep(ui, pal);

            // 导出 CSV
            let has_data = !self.events.is_empty();
            if widgets::flat_button(
                ui,
                Some(Icon::Download),
                t!("database-search.export-csv").as_ref(),
                pal.bg_elev1,
                pal.hover,
                pal.fg_primary,
                Some(pal.border),
                has_data && !self.loading,
            )
            .clicked()
                && has_data
                && !self.loading
            {
                self.export_csv(ctx, rt);
            }

            // 清空数据库（危险操作）
            if widgets::flat_button(
                ui,
                Some(Icon::Trash),
                t!("database-search.toolbar.clear").as_ref(),
                pal.bg_elev1,
                pal.hover,
                pal.danger.fg,
                Some(pal.border),
                !self.loading,
            )
            .clicked()
                && !self.loading
            {
                self.clear_confirm_open = true;
            }

            widgets::vsep(ui, pal);

            // 密度切换（持久化）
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

        if submit_search && !self.loading {
            self.trigger_search(ctx, rt, 0);
        }
    }

    // ── 表格（TableShell 零分配热路径）────────────────────────

    fn render_table(&mut self, ui: &mut egui::Ui, ctx: &AppContext) {
        let pal = dtheme::palette();
        let config_dir = ctx.app_dirs.config_dir();

        let DatabasePageState {
            rows,
            view,
            shell,
            selected_id,
            sel_store_idx,
            detail_visible,
            view_dirty,
            ..
        } = self;

        let menu_action = Cell::new(MenuAction::None);

        let out = shell.show(
            ui,
            view.len(),
            |row, rctx| {
                paint_row(row, rctx, rows, view, *selected_id, &pal);
            },
            |menu_ui, vidx| build_context_menu(menu_ui, rows, view, vidx, &menu_action),
        );

        if let Some(vi) = out.clicked.or(out.activated) {
            let si = view[vi];
            let id = rows[si].record_id;
            if *selected_id == Some(id) {
                *selected_id = None;
                *sel_store_idx = None;
                *detail_visible = false;
                shell.selected = None;
            } else {
                *selected_id = Some(id);
                *sel_store_idx = Some(si);
                *detail_visible = true;
            }
        }

        if let Some(vi) = out.secondary_clicked {
            let si = view[vi];
            let id = rows[si].record_id;
            if *selected_id != Some(id) {
                *selected_id = Some(id);
                *sel_store_idx = Some(si);
                *detail_visible = true;
            }
        }

        if out.sort_changed {
            *view_dirty = true;
        }
        if out.persist_dirty || out.sort_changed {
            shell.save_table_state(&config_dir);
        }

        // 执行右键菜单动作
        if let Some(si) = *sel_store_idx {
            if let Some(r) = rows.get(si) {
                match menu_action.get() {
                    MenuAction::None => {}
                    MenuAction::CopyDest => {
                        if !r.d_destination.is_empty() && r.d_destination != "-" {
                            ui.ctx().copy_text(r.d_destination.clone());
                        }
                    }
                    MenuAction::CopyRemote => {
                        if !r.d_remote_addr.is_empty() && r.d_remote_addr != "-" {
                            ui.ctx().copy_text(r.d_remote_addr.clone());
                        }
                    }
                    MenuAction::CopyPath => {
                        if !r.d_process_path.is_empty() {
                            ui.ctx().copy_text(r.d_process_path.clone());
                        }
                    }
                    MenuAction::CopyRow => {
                        let line = format!(
                            "{} [{}] {} {} {}",
                            r.d_timestamp, r.d_type_label, r.d_destination, r.d_remote_addr, r.d_process_path
                        );
                        ui.ctx().copy_text(line);
                    }
                }
            }
        }
    }

    // ── 详情面板（支持右/底 DetailDock 切换）──────────────────

    pub fn render_detail_panel(&mut self, ui: &mut egui::Ui, _ctx: &AppContext, _rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();
        let Some(event) = self.sel_store_idx.and_then(|i| self.events.get(i)).cloned() else {
            self.detail_visible = false;
            return;
        };
        let is_bottom = self.detail_dock == DetailDock::Bottom;
        let mut close_clicked = false;
        let mut toggle_dock = false;
        ui.spacing_mut().item_spacing.y = 0.0;

        // 1. 固定 Header（Design v2 统一右/底自适应）
        widgets::detail_header_bar(ui, &pal, is_bottom, |ui| {
            let (dock_icon, dock_tip_key) = match self.detail_dock {
                DetailDock::Right => (Icon::PanelLeft, "database-search.toolbar.detail-bottom"),
                DetailDock::Bottom => (Icon::PanelLeftOpen, "database-search.toolbar.detail-right"),
            };
            let dock_tip = t!(dock_tip_key);
            if is_bottom {
                ui.spacing_mut().item_spacing.x = 8.0;
                let r = event_type_role(&event.event_type, &pal);
                widgets::badge(ui, event_type_label(&event.event_type), r.fg, r.bg, r.border);
                widgets::badge(ui, &event.source, pal.neutral.fg, pal.neutral.bg, pal.neutral.border);
                ui.label(
                    egui::RichText::new(&event.timestamp)
                        .font(fonts::mono_caption())
                        .color(pal.fg_secondary),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), &pal).clicked() {
                        close_clicked = true;
                    }
                    if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), &pal).clicked() {
                        toggle_dock = true;
                    }
                });
            } else {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        let r = event_type_role(&event.event_type, &pal);
                        widgets::badge(ui, event_type_label(&event.event_type), r.fg, r.bg, r.border);
                        widgets::badge(ui, &event.source, pal.neutral.fg, pal.neutral.bg, pal.neutral.border);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), &pal).clicked()
                            {
                                close_clicked = true;
                            }
                            if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), &pal).clicked() {
                                toggle_dock = true;
                            }
                        });
                    });
                    ui.label(
                        egui::RichText::new(&event.timestamp)
                            .font(fonts::mono_caption())
                            .color(pal.fg_secondary),
                    );
                });
            }
        });

        if close_clicked {
            self.detail_visible = false;
            self.selected_id = None;
            self.sel_store_idx = None;
            self.shell.selected = None;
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
            .id_salt("db_detail_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 0.0;

                        // 公共字段
                        detail_row(
                            ui,
                            t!("database-search.detail.time").as_ref(),
                            nonempty(&event.timestamp),
                            true,
                            &pal,
                        );
                        let proc_val = if event.process_id > 0 {
                            if !event.process_name.is_empty() && event.process_name != "<unknown process>" {
                                Some(format!("{} ({})", event.process_name, event.process_id))
                            } else {
                                Some(format!("PID {}", event.process_id))
                            }
                        } else if !event.process_name.is_empty() && event.process_name != "<unknown process>" {
                            Some(event.process_name.clone())
                        } else {
                            None
                        };
                        detail_row(
                            ui,
                            t!("database-search.detail.process").as_ref(),
                            proc_val.as_deref(),
                            false,
                            &pal,
                        );
                        let clean_path = if event.process_path == "<unknown process>" {
                            None
                        } else {
                            nonempty(&event.process_path)
                        };
                        detail_row(ui, t!("database-search.detail.path").as_ref(), clean_path, true, &pal);
                        detail_row(
                            ui,
                            t!("database-search.detail.user").as_ref(),
                            nonempty(&event.user),
                            false,
                            &pal,
                        );

                        // 按事件类型展示专属字段
                        match event.event_type.as_str() {
                            "dns" | "dns_client" => {
                                ui.add_space(4.0);
                                widgets::separator(ui, pal.border);
                                ui.add_space(6.0);
                                detail_row(
                                    ui,
                                    t!("database-search.detail.domain").as_ref(),
                                    nonempty(&event.query_name),
                                    true,
                                    &pal,
                                );
                                detail_row(
                                    ui,
                                    t!("database-search.detail.query-results").as_ref(),
                                    nonempty(&event.query_results),
                                    true,
                                    &pal,
                                );
                                let st = if event.query_status == 0 {
                                    t!("database-search.detail.dns-ok").to_string()
                                } else {
                                    let code = event.query_status.to_string();
                                    t!("database-search.detail.dns-err", code = code.as_str()).to_string()
                                };
                                detail_row(ui, t!("database-search.detail.status").as_ref(), Some(&st), false, &pal);
                            }
                            "tls_sni" | "dns_pcap" => {
                                ui.add_space(4.0);
                                widgets::separator(ui, pal.border);
                                ui.add_space(6.0);
                                detail_row(
                                    ui,
                                    t!("database-search.detail.domain").as_ref(),
                                    nonempty(&event.query_name),
                                    true,
                                    &pal,
                                );
                                detail_row(
                                    ui,
                                    t!("database-search.detail.result").as_ref(),
                                    nonempty(&event.query_results),
                                    false,
                                    &pal,
                                );
                                let src = format_ip_port(&event.source_ip, event.source_port);
                                let dst = format_ip_port(&event.destination_ip, event.destination_port);
                                detail_row(
                                    ui,
                                    t!("database-search.detail.source").as_ref(),
                                    nonempty(&src),
                                    true,
                                    &pal,
                                );
                                detail_row(
                                    ui,
                                    t!("database-search.detail.target").as_ref(),
                                    nonempty(&dst),
                                    true,
                                    &pal,
                                );
                                detail_row(
                                    ui,
                                    t!("database-search.detail.protocol").as_ref(),
                                    nonempty(&event.protocol),
                                    false,
                                    &pal,
                                );
                            }
                            "network_connect" => {
                                ui.add_space(4.0);
                                widgets::separator(ui, pal.border);
                                ui.add_space(6.0);
                                let src = format_ip_port(&event.source_ip, event.source_port);
                                let dst = format_ip_port(&event.destination_ip, event.destination_port);
                                detail_row(
                                    ui,
                                    t!("database-search.detail.source").as_ref(),
                                    nonempty(&src),
                                    true,
                                    &pal,
                                );
                                detail_row(
                                    ui,
                                    t!("database-search.detail.target").as_ref(),
                                    nonempty(&dst),
                                    true,
                                    &pal,
                                );
                                detail_row(
                                    ui,
                                    t!("database-search.detail.protocol").as_ref(),
                                    nonempty(&event.protocol),
                                    false,
                                    &pal,
                                );
                                let dir_lbl = if event.initiated {
                                    t!("database-search.detail.outbound")
                                } else {
                                    t!("database-search.detail.inbound")
                                };
                                detail_row(
                                    ui,
                                    t!("database-search.detail.direction").as_ref(),
                                    Some(dir_lbl.as_ref()),
                                    false,
                                    &pal,
                                );
                                let ext_lbl = if event.is_external {
                                    t!("database-search.detail.yes")
                                } else {
                                    t!("database-search.detail.no")
                                };
                                detail_row(
                                    ui,
                                    t!("database-search.detail.external").as_ref(),
                                    Some(ext_lbl.as_ref()),
                                    false,
                                    &pal,
                                );
                            }
                            "network_monitor" => {
                                ui.add_space(4.0);
                                widgets::separator(ui, pal.border);
                                ui.add_space(6.0);
                                detail_row(
                                    ui,
                                    t!("database-search.detail.protocol").as_ref(),
                                    nonempty(&event.protocol),
                                    false,
                                    &pal,
                                );
                                detail_row(
                                    ui,
                                    t!("database-search.detail.status").as_ref(),
                                    nonempty(&event.conn_state),
                                    false,
                                    &pal,
                                );
                                let src = format_ip_port(&event.source_ip, event.source_port);
                                let dst = format_ip_port(&event.destination_ip, event.destination_port);
                                detail_row(
                                    ui,
                                    t!("database-search.detail.source").as_ref(),
                                    nonempty(&src),
                                    true,
                                    &pal,
                                );
                                detail_row(
                                    ui,
                                    t!("database-search.detail.target").as_ref(),
                                    nonempty(&dst),
                                    true,
                                    &pal,
                                );
                            }
                            "create_remote_thread" => {
                                ui.add_space(4.0);
                                widgets::separator(ui, pal.border);
                                ui.add_space(6.0);
                                let sp = if event.source_process_id > 0 {
                                    Some(format!("{} ({})", event.source_process_name, event.source_process_id))
                                } else {
                                    nonempty(&event.source_process_name).map(str::to_string)
                                };
                                let tp = if event.target_process_id > 0 {
                                    Some(format!("{} ({})", event.target_process_name, event.target_process_id))
                                } else {
                                    nonempty(&event.target_process_name).map(str::to_string)
                                };
                                detail_row(
                                    ui,
                                    t!("database-search.detail.source-process").as_ref(),
                                    sp.as_deref(),
                                    false,
                                    &pal,
                                );
                                detail_row(
                                    ui,
                                    t!("database-search.detail.source-path").as_ref(),
                                    nonempty(&event.source_process_path),
                                    true,
                                    &pal,
                                );
                                detail_row(
                                    ui,
                                    t!("database-search.detail.target-process").as_ref(),
                                    tp.as_deref(),
                                    false,
                                    &pal,
                                );
                                detail_row(
                                    ui,
                                    t!("database-search.detail.target-path").as_ref(),
                                    nonempty(&event.target_process_path),
                                    true,
                                    &pal,
                                );
                                detail_row(
                                    ui,
                                    t!("database-search.detail.start-address").as_ref(),
                                    nonempty(&event.start_address),
                                    true,
                                    &pal,
                                );
                                detail_row(
                                    ui,
                                    t!("database-search.detail.start-module").as_ref(),
                                    nonempty(&event.start_module),
                                    true,
                                    &pal,
                                );
                            }
                            "file_create" | "file_delete" | "file_delete_detected" => {
                                ui.add_space(4.0);
                                widgets::separator(ui, pal.border);
                                ui.add_space(6.0);
                                detail_row(
                                    ui,
                                    t!("database-search.detail.filename").as_ref(),
                                    nonempty(&event.target_filename),
                                    true,
                                    &pal,
                                );
                                detail_row(
                                    ui,
                                    t!("database-search.detail.creation-time").as_ref(),
                                    nonempty(&event.creation_utc_time),
                                    true,
                                    &pal,
                                );
                            }
                            _ => {}
                        }

                        // Footer
                        ui.add_space(10.0);
                        let id_s = event.record_id.to_string();
                        let footer = t!(
                            "database-search.detail.footer",
                            source = event.source.as_str(),
                            id = id_s.as_str()
                        );
                        ui.label(
                            egui::RichText::new(footer.as_ref())
                                .font(fonts::mono_caption())
                                .color(pal.fg_tertiary),
                        );
                    });
            });
    }

    // ── 底栏统计条 ───────────────────────────────────────────

    pub fn render_stats_bar(&self, ui: &mut egui::Ui) {
        let pal = dtheme::palette();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 12.0;

            if self.has_filters {
                stat_kv(
                    ui,
                    t!("database-search.stats.matched").as_ref(),
                    &self.matched_count.to_string(),
                    pal.fg_primary,
                    &pal,
                );
                stat_kv(
                    ui,
                    t!("database-search.stats.loaded").as_ref(),
                    &self.events.len().to_string(),
                    pal.accent,
                    &pal,
                );
                stat_kv(
                    ui,
                    t!("database-search.stats.total").as_ref(),
                    &self.total_count.to_string(),
                    pal.fg_tertiary,
                    &pal,
                );
            } else {
                stat_kv(
                    ui,
                    t!("database-search.stats.total").as_ref(),
                    &self.total_count.to_string(),
                    pal.fg_primary,
                    &pal,
                );
                if !self.events.is_empty() {
                    stat_kv(
                        ui,
                        t!("database-search.stats.loaded").as_ref(),
                        &self.events.len().to_string(),
                        pal.accent,
                        &pal,
                    );
                }
            }

            stat_kv(
                ui,
                t!("database-search.stats.db-size").as_ref(),
                &theme::fmt_bytes(self.db_size),
                pal.fg_secondary,
                &pal,
            );

            // 类型分布摘要（最多 6 项）
            for (et, count) in self.type_counts.iter().take(6) {
                ui.label(
                    egui::RichText::new(format!("{} {}", event_type_label(et), count))
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                );
            }
        });
    }

    // ── 清空确认弹窗 ──────────────────────────────────────────

    fn render_clear_confirm(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        pal: &Palette,
    ) {
        let mut open = self.clear_confirm_open;
        let mut confirmed = false;
        let mut cancelled = false;

        let title = t!("database-search.clear-confirm.title");
        widgets::show_modal(
            ui.ctx(),
            pal,
            widgets::ModalConfig {
                id: "db_clear_confirm_dlg",
                title: title.as_ref(),
                icon: Some(Icon::Trash),
                icon_color: Some(pal.danger.fg),
                width: 400.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(t!("database-search.clear-confirm.message").as_ref())
                            .font(fonts::body())
                            .color(pal.fg_primary),
                    )
                    .wrap(),
                );
            },
            |ui| {
                if widgets::flat_button(
                    ui,
                    Some(Icon::Trash),
                    t!("database-search.clear-confirm.confirm").as_ref(),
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
                    Some(pal.border_ctrl),
                    true,
                )
                .clicked()
                {
                    cancelled = true;
                }
            },
        );

        if confirmed {
            self.clear_events_async(ctx, rt);
            open = false;
        }
        if cancelled {
            open = false;
        }
        self.clear_confirm_open = open;
    }

    // ── 异步操作（清空 / 导出）─────────────────────────────────

    fn compute_has_filters(&self) -> bool {
        self.source != "all"
            || self.event_type != "all"
            || !self.process_name.trim().is_empty()
            || !self.key_field.trim().is_empty()
            || !self.search_text.trim().is_empty()
    }

    fn clear_events_async(&mut self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let Some(tx) = self.refresh_tx.clone() else { return };

        self.events.clear();
        self.rows.clear();
        self.view.clear();
        self.selected_id = None;
        self.sel_store_idx = None;
        self.detail_visible = false;
        self.shell.selected = None;
        self.has_more = false;
        self.matched_count = 0;

        let ctx_clone = ctx.clone();
        rt.spawn(async move {
            let svc = MonitorService { ctx: &ctx_clone };
            match svc.clear_events().await {
                Ok(count) => {
                    tracing::info!("cleared {} database events", count);
                    let db_size = svc.get_db_size().await.unwrap_or(0);
                    let _ = tx.send(DbRefresh {
                        events: Some(Vec::new()),
                        total_count: Some(0),
                        matched_count: Some(0),
                        type_counts: Some(Vec::new()),
                        db_size: Some(db_size),
                        feedback: Some((true, t!("database-search.banner.clear-success").to_string())),
                        ..Default::default()
                    });
                }
                Err(e) => {
                    let _ = tx.send(DbRefresh {
                        error: Some(e.to_string()),
                        ..Default::default()
                    });
                }
            }
        });
    }

    fn export_csv(&self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        if self.events.is_empty() {
            return;
        }
        let events = self.events.clone();
        let count = events.len();
        let dir = ctx.app_dirs.root().to_path_buf();
        let ts = chrono::Local::now().format("%Y%m%d_%H%M%S");
        let default_name = format!("database_export_{}.csv", ts);
        let tx = self.refresh_tx.clone();
        rt.spawn_blocking(move || {
            let Some(path) = crate::file_dialog::pick_save_csv(&dir, &default_name) else {
                return;
            };
            match write_csv(&path, &events) {
                Ok(()) => {
                    let p_str = path.display().to_string();
                    tracing::info!("exported {} db events to {}", count, p_str);
                    if let Some(tx) = tx {
                        let _ = tx.send(DbRefresh {
                            feedback: Some((
                                true,
                                t!(
                                    "database-search.banner.export-success",
                                    count = count.to_string().as_str(),
                                    path = p_str.as_str()
                                )
                                .to_string(),
                            )),
                            ..Default::default()
                        });
                    }
                }
                Err(e) => {
                    tracing::error!("db csv export failed: {}", e);
                    if let Some(tx) = tx {
                        let err_s = e.to_string();
                        let _ = tx.send(DbRefresh {
                            feedback: Some((
                                false,
                                t!("database-search.banner.export-failed", err = err_s.as_str()).to_string(),
                            )),
                            ..Default::default()
                        });
                    }
                }
            }
        });
    }
}

// ── 右键菜单 ───────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum MenuAction {
    None,
    CopyDest,
    CopyRemote,
    CopyPath,
    CopyRow,
}

fn build_context_menu(ui: &mut egui::Ui, rows: &[DbRow], view: &[usize], vidx: usize, action: &Cell<MenuAction>) {
    let Some(&si) = view.get(vidx) else { return };
    let Some(r) = rows.get(si) else { return };

    if ui
        .add_enabled(
            !r.d_destination.is_empty() && r.d_destination != "-",
            egui::Button::new(t!("database-search.context-menu.copy-dest").as_ref()),
        )
        .clicked()
    {
        action.set(MenuAction::CopyDest);
        ui.close();
    }
    if ui
        .add_enabled(
            !r.d_remote_addr.is_empty() && r.d_remote_addr != "-",
            egui::Button::new(t!("database-search.context-menu.copy-remote").as_ref()),
        )
        .clicked()
    {
        action.set(MenuAction::CopyRemote);
        ui.close();
    }
    if ui
        .add_enabled(
            !r.d_process_path.is_empty(),
            egui::Button::new(t!("database-search.context-menu.copy-path").as_ref()),
        )
        .clicked()
    {
        action.set(MenuAction::CopyPath);
        ui.close();
    }
    ui.separator();
    if ui
        .button(t!("database-search.context-menu.copy-row").as_ref())
        .clicked()
    {
        action.set(MenuAction::CopyRow);
        ui.close();
    }
}

// ── 表格行绘制（零分配热路径）────────────────────────────────

fn paint_row(
    row: &mut egui_extras::TableRow<'_, '_>,
    rctx: RowCtx,
    rows: &[DbRow],
    view: &[usize],
    selected_id: Option<i64>,
    pal: &Palette,
) {
    let item = &rows[view[rctx.index]];
    let is_sel = selected_id == Some(item.record_id);

    let bg = if is_sel {
        Some(pal.selected.bg)
    } else if rctx.focused {
        Some(pal.hover)
    } else {
        None
    };

    // 1. timestamp（等宽次级）
    row.col(|ui| {
        if let Some(c) = bg {
            table::paint_row_bg(ui, c);
        }
        table::cell_pad(ui);
        table::cell_mono_label(ui, &item.d_timestamp, pal.fg_secondary);
    });

    // 2. event_type（语义角色软色徽章，对齐 ui-design-spec §7）
    row.col(|ui| {
        if let Some(c) = bg {
            table::paint_row_bg(ui, c);
        }
        table::cell_pad(ui);
        let role = event_type_role(&item.event_type, pal);
        widgets::badge(ui, &item.d_type_label, role.fg, role.bg, role.border);
    });

    // 3. destination（等宽截断 + 悬停全文）
    {
        let (_, resp) = row.col(|ui| {
            if let Some(c) = bg {
                table::paint_row_bg(ui, c);
            }
            table::cell_pad(ui);
            table::cell_mono_label(ui, &item.d_destination, pal.fg_primary);
        });
        table::row_hover(resp, &item.d_destination);
    }

    // 4. remote_addr（等宽次级 + 悬停全文）
    {
        let (_, resp) = row.col(|ui| {
            if let Some(c) = bg {
                table::paint_row_bg(ui, c);
            }
            table::cell_pad(ui);
            table::cell_mono_label(ui, &item.d_remote_addr, pal.fg_secondary);
        });
        table::row_hover(resp, &item.d_remote_addr);
    }

    // 5. process_path（等宽三级 + 悬停全文）
    {
        let (_, resp) = row.col(|ui| {
            if let Some(c) = bg {
                table::paint_row_bg(ui, c);
            }
            table::cell_pad(ui);
            table::cell_mono_label(ui, &item.d_process_path, pal.fg_tertiary);
        });
        table::row_hover(resp, &item.d_process_path);
    }
}

// ── raw_json 一次性解析（W11）与辅助函数 ─────────────────────

/// 将数据库 `MonitorEvent` 一次性解析为 `DbEvent`（W11：只在异步拉取时执行一次）。
pub fn monitor_event_to_db_event(me: &MonitorEvent) -> DbEvent {
    let raw: serde_json::Value = serde_json::from_str(&me.raw_json).unwrap_or_default();
    let source_str = format!("{:?}", me.source);
    let timestamp = theme::fmt_time_millis(me.timestamp);

    fn s(v: &serde_json::Value, key: &str) -> String {
        v.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string()
    }
    fn n(v: &serde_json::Value, key: &str) -> u32 {
        v.get(key).and_then(|v| v.as_u64()).unwrap_or(0) as u32
    }
    fn n16(v: &serde_json::Value, key: &str) -> u16 {
        v.get(key).and_then(|v| v.as_u64()).unwrap_or(0) as u16
    }
    fn f(v: &serde_json::Value, key: &str) -> f64 {
        v.get(key).and_then(|v| v.as_f64()).unwrap_or(0.0)
    }

    let mut event = DbEvent {
        record_id: me.id,
        event_type: me.event_type.clone(),
        timestamp,
        timestamp_epoch: me.timestamp as f64 / 1000.0,
        process_id: 0,
        process_name: me.process_name.clone(),
        process_path: String::new(),
        user: String::new(),
        query_name: String::new(),
        query_results: String::new(),
        query_status: 0,
        source_ip: String::new(),
        source_port: 0,
        destination_ip: String::new(),
        destination_port: 0,
        protocol: String::new(),
        conn_state: String::new(),
        initiated: false,
        is_external: false,
        source_process_id: 0,
        source_process_name: String::new(),
        source_process_path: String::new(),
        target_process_id: 0,
        target_process_name: String::new(),
        target_process_path: String::new(),
        start_address: String::new(),
        start_module: String::new(),
        target_filename: String::new(),
        creation_utc_time: String::new(),
        source: source_str,
        raw_json: me.raw_json.clone(),
    };

    match me.source {
        EventSource::Pcap => {
            let event_kind = s(&raw, "event_kind");
            let is_tls = event_kind == "tls_sni";
            event.event_type = if is_tls {
                "tls_sni".to_string()
            } else {
                "dns_pcap".to_string()
            };
            let domain = s(&raw, "domain");
            event.query_name = if domain.is_empty() {
                me.key_field.clone()
            } else {
                domain
            };
            event.query_results = s(&raw, "query_type");
            event.source_ip = s(&raw, "src_ip");
            event.source_port = n16(&raw, "src_port");
            event.destination_ip = s(&raw, "dst_ip");
            event.destination_port = n16(&raw, "dst_port");
            event.protocol = if is_tls { "TCP".to_string() } else { "UDP".to_string() };
            event.initiated = true;
        }
        EventSource::NetMonitor => {
            event.event_type = "network_monitor".to_string();
            event.process_id = n(&raw, "pid");
            let pname = s(&raw, "process_name");
            if !pname.is_empty() {
                event.process_name = pname;
            }
            event.process_path = s(&raw, "process_path");
            event.conn_state = s(&raw, "state");
            if let Some(local) = raw.get("local") {
                event.source_ip = s(local, "addr");
                event.source_port = n16(local, "port");
            }
            if let Some(remote) = raw.get("remote") {
                event.destination_ip = s(remote, "addr");
                event.destination_port = n16(remote, "port");
            }
            if let Some(proto) = raw.get("proto").and_then(|v| v.as_str()) {
                event.protocol = proto.to_uppercase();
            }
            event.initiated = true;
        }
        EventSource::Sysmon | EventSource::DnsClient => {
            event.process_id = n(&raw, "process_id");
            let pname = s(&raw, "process_name");
            if !pname.is_empty() {
                event.process_name = pname;
            }
            event.process_path = s(&raw, "process_path");
            event.user = s(&raw, "user");
            event.query_name = s(&raw, "query_name");
            event.query_results = s(&raw, "query_results");
            event.query_status = n(&raw, "query_status");
            event.source_ip = s(&raw, "source_ip");
            event.source_port = n16(&raw, "source_port");
            event.destination_ip = s(&raw, "destination_ip");
            event.destination_port = n16(&raw, "destination_port");
            event.protocol = s(&raw, "protocol");
            event.initiated = raw.get("initiated").and_then(|v| v.as_bool()).unwrap_or(false);
            event.is_external = raw.get("is_external").and_then(|v| v.as_bool()).unwrap_or(false);
            event.source_process_id = n(&raw, "source_process_id");
            event.source_process_name = s(&raw, "source_process_name");
            event.source_process_path = s(&raw, "source_process_path");
            event.target_process_id = n(&raw, "target_process_id");
            event.target_process_name = s(&raw, "target_process_name");
            event.target_process_path = s(&raw, "target_process_path");
            event.start_address = s(&raw, "start_address");
            event.start_module = s(&raw, "start_module");
            event.target_filename = s(&raw, "target_filename");
            event.creation_utc_time = s(&raw, "creation_utc_time");
            let ts_epoch = f(&raw, "timestamp_epoch");
            if ts_epoch > 0.0 {
                event.timestamp_epoch = ts_epoch;
                event.timestamp = theme::fmt_time(ts_epoch as u64);
            }
        }
    }
    event
}

fn event_type_label(et: &str) -> &str {
    match et {
        "process_create" => "进程创建",
        "file_create_time" => "文件创建时间修改",
        "network_connect" => "网络连接",
        "process_terminate" => "进程终止",
        "driver_load" => "驱动加载",
        "image_load" => "DLL加载",
        "create_remote_thread" => "远程线程",
        "raw_access_read" => "原始磁盘访问",
        "process_access" => "进程访问",
        "file_create" => "文件创建",
        "registry_event" => "注册表事件",
        "file_create_stream_hash" => "文件流哈希",
        "pipe_event" => "管道事件",
        "wmi_event" => "WMI事件",
        "dns" => "DNS查询",
        "dns_client" => "DNS-Client",
        "file_delete" => "文件删除",
        "clipboard_change" => "剪贴板变化",
        "process_tampering" => "进程篡改",
        "file_delete_detected" => "文件删除检测",
        "unknown" => "未知",
        "tls_sni" => "TLS SNI",
        "dns_pcap" => "DNS抓包",
        "network_monitor" => "网络监控",
        _ => et,
    }
}

/// 语义角色映射（对齐 `ui-design-spec.md` §7 与 `sysmon.rs`）。
fn event_type_role(et: &str, pal: &Palette) -> RoleColors {
    match et {
        "process_tampering" => pal.critical,
        "driver_load"
        | "create_remote_thread"
        | "raw_access_read"
        | "wmi_event"
        | "file_delete"
        | "file_delete_detected" => pal.danger,
        "file_create_time"
        | "image_load"
        | "process_access"
        | "file_create"
        | "registry_event"
        | "file_create_stream_hash" => pal.warning,
        "network_connect" | "network_monitor" => pal.success,
        "process_create" | "pipe_event" | "dns" | "dns_client" | "clipboard_change" | "tls_sni" | "dns_pcap" => {
            pal.info
        }
        _ => pal.neutral,
    }
}

fn compute_destination(e: &DbEvent) -> String {
    let v = match e.event_type.as_str() {
        "network_connect" | "network_monitor" => format_ip_port(&e.destination_ip, e.destination_port),
        "dns" | "dns_client" | "tls_sni" | "dns_pcap" => e.query_name.clone(),
        "create_remote_thread" => {
            if e.source_process_name.is_empty() && e.target_process_name.is_empty() {
                String::new()
            } else {
                format!("{} -> {}", e.source_process_name, e.target_process_name)
            }
        }
        "file_create" | "file_delete" | "file_delete_detected" => e.target_filename.clone(),
        _ => {
            if !e.query_name.is_empty() {
                e.query_name.clone()
            } else {
                e.process_name.clone()
            }
        }
    };
    if v.is_empty() {
        "-".to_string()
    } else {
        v
    }
}

fn compute_remote_addr(e: &DbEvent) -> String {
    let v = if !e.destination_ip.is_empty() {
        format_ip_port(&e.destination_ip, e.destination_port)
    } else if !e.source_ip.is_empty() {
        format_ip_port(&e.source_ip, e.source_port)
    } else {
        String::new()
    };
    if v.is_empty() {
        "-".to_string()
    } else {
        v
    }
}

fn format_ip_port(ip: &str, port: u16) -> String {
    if ip.is_empty() {
        String::new()
    } else if port > 0 {
        format!("{}:{}", ip, port)
    } else {
        ip.to_string()
    }
}

fn render_empty_state(ui: &mut egui::Ui, pal: &Palette, ic: Icon, title: &str, hint: &str, show_spinner: bool) {
    ui.vertical_centered(|ui| {
        ui.add_space(48.0);
        if show_spinner {
            ui.spinner();
        } else {
            let (rect, _) = ui.allocate_exact_size(egui::Vec2::splat(44.0), egui::Sense::hover());
            icon::draw(ui, ic, rect.center(), 36.0, pal.fg_tertiary.gamma_multiply(0.6));
        }
        ui.add_space(10.0);
        ui.label(
            egui::RichText::new(title)
                .font(fonts::section())
                .strong()
                .color(pal.fg_secondary),
        );
        ui.add_space(4.0);
        ui.label(egui::RichText::new(hint).font(fonts::body()).color(pal.fg_tertiary));
    });
}

fn detail_row(ui: &mut egui::Ui, label: &str, value: Option<&str>, mono: bool, pal: &Palette) {
    widgets::detail_kv_row(ui, label, value, mono, t!("common.copy").as_ref(), pal);
}

fn stat_kv(ui: &mut egui::Ui, label: &str, value: &str, val_color: egui::Color32, pal: &Palette) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        ui.label(
            egui::RichText::new(format!("{}:", label))
                .font(fonts::caption())
                .color(pal.fg_secondary),
        );
        ui.label(
            egui::RichText::new(value)
                .font(fonts::caption())
                .strong()
                .color(val_color),
        );
    });
}

fn nonempty(s: &str) -> Option<&str> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn opt_str(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn write_csv(path: &Path, events: &[DbEvent]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::File::create(path)?;
    f.write_all(&[0xEF, 0xBB, 0xBF])?;
    writeln!(
        f,
        "timestamp,event_type,source,process_name,process_id,destination,query_name,source_ip,destination_ip,destination_port,protocol,process_path,raw_json"
    )?;
    for e in events {
        let dest = compute_destination(e);
        writeln!(
            f,
            "{},{},{},{},{},{},{},{},{},{},{},{},{}",
            csv_escape(&e.timestamp),
            csv_escape(&e.event_type),
            csv_escape(&e.source),
            csv_escape(&e.process_name),
            e.process_id,
            csv_escape(&dest),
            csv_escape(&e.query_name),
            csv_escape(&e.source_ip),
            csv_escape(&e.destination_ip),
            e.destination_port,
            csv_escape(&e.protocol),
            csv_escape(&e.process_path),
            csv_escape(&e.raw_json),
        )?;
    }
    Ok(())
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}
