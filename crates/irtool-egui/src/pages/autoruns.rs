//! 持久化检测页（Autoruns）—— P6-3 范式页迁移。
//!
//! 严格遵循 P5（`network.rs`）与 P6-2（`sysmon.rs`）定稿范式：
//! - 数据层：`items: Vec<AutorunItem>` 与 `rows: Vec<AutorunRow>` 1:1 平行维护，
//!   入表前预格式化全部列文本与检索串；`categories` / `stats` 随数据变更一次性重算。
//! - 视图层：`view: Vec<usize>` 缓存过滤 + 排序后的下标，`view_dirty` 时才重建；
//!   行渲染闭包 `paint_row` 零分配（禁止 `format!`/`clone`/`to_string`）。
//! - 表格：`design::table::TableShell`（列宽/排序/密度持久化到 `ui-state.json`，
//!   schema key = `"autoruns"`，对齐 React `AutorunsTable.tsx` / `columns.tsx`）。
//! - 视觉与交互：全量 `design::tokens` + `design::fonts` + `design::widgets` + `rust_i18n::t!`，
//!   支持 `DetailDock::Right` / `Bottom` 切换、批量哈希确认框、Sigcheck 弹窗、CSV 导出、
//!   跳转进程/注册表/服务/资源管理器。

use std::cell::Cell;
use std::collections::HashSet;
use std::path::Path;
use std::sync::mpsc;
use std::time::Instant;

use eframe::egui;
use irtool_service::context::AppContext;
use irtool_service::services::autoruns::AutorunsService;
use irtool_service::types::{
    AutorunItem, DeleteResult, ScanOptions, ScanPhase, ScanProgress, SignatureProgress, SignatureStatus,
};
use rust_i18n::t;

use crate::design::icon::{self, Icon};
use crate::design::table::{self, RowCtx, TableColumn, TableDensity, TableShell};
use crate::design::tokens::{Palette, RoleColors};
use crate::design::{fonts, theme as dtheme, widgets};
use crate::icon_cache::IconCache;
use crate::pages::network::DetailDock;
use crate::widgets::banner;

// ── 筛选枚举 ───────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StatusFilter {
    All,
    Enabled,
    Disabled,
}

impl StatusFilter {
    const ALL: [Self; 3] = [Self::All, Self::Enabled, Self::Disabled];

    fn idx(self) -> usize {
        match self {
            Self::All => 0,
            Self::Enabled => 1,
            Self::Disabled => 2,
        }
    }

    fn from_idx(i: usize) -> Self {
        Self::ALL.get(i).copied().unwrap_or(Self::All)
    }

    fn label_key(self) -> &'static str {
        match self {
            Self::All => "autoruns.toolbar.status-all",
            Self::Enabled => "autoruns.toolbar.status-enabled",
            Self::Disabled => "autoruns.toolbar.status-disabled",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SignatureFilter {
    All,
    Valid,
    Invalid,
    Unsigned,
}

impl SignatureFilter {
    const ALL: [Self; 4] = [Self::All, Self::Valid, Self::Invalid, Self::Unsigned];

    fn idx(self) -> usize {
        match self {
            Self::All => 0,
            Self::Valid => 1,
            Self::Invalid => 2,
            Self::Unsigned => 3,
        }
    }

    fn from_idx(i: usize) -> Self {
        Self::ALL.get(i).copied().unwrap_or(Self::All)
    }

    fn label_key(self) -> &'static str {
        match self {
            Self::All => "autoruns.toolbar.signature-all",
            Self::Valid => "autoruns.toolbar.signature-valid",
            Self::Invalid => "autoruns.toolbar.signature-invalid",
            Self::Unsigned => "autoruns.toolbar.signature-unsigned",
        }
    }
}

// ── 预格式化行缓存（热路径零分配）───────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SigKind {
    Valid,
    Invalid,
    Unsigned,
    NotVerified,
}

struct AutorunRow {
    id: u64,
    enabled: bool,
    file_exists: bool,
    sig_kind: SigKind,
    sig_sort_key: u8,
    has_image_path: bool,
    can_open_registry: bool,
    is_service: bool,

    // 预格式化列串（行闭包只借用 &str）
    d_category: String,
    d_signer: String,
    d_entry: String,
    d_image_path: String,
    d_launch_string: String,
    d_publisher: String,
    search_blob: String,
}

impl AutorunRow {
    fn from_item(item: &AutorunItem) -> Self {
        let (sig_kind, sig_sort_key, d_signer) = match &item.signature {
            SignatureStatus::Valid { signer } => (SigKind::Valid, 0, signer.clone()),
            SignatureStatus::NotVerified => (SigKind::NotVerified, 1, String::new()),
            SignatureStatus::Unsigned => (SigKind::Unsigned, 2, String::new()),
            SignatureStatus::Invalid { .. } => (SigKind::Invalid, 3, String::new()),
        };

        let d_image_path = item.image_path.clone().unwrap_or_default();
        let d_launch_string = item.launch_string.clone().unwrap_or_default();
        let search_blob = format!(
            "{} {} {} {} {} {}",
            item.entry, d_image_path, d_launch_string, item.publisher, item.location, item.category
        )
        .to_lowercase();

        let can_open_registry = item.location.contains("HKLM") || item.location.contains("HKCU");
        let is_service = item.category == "Services";

        Self {
            id: item.id,
            enabled: item.enabled,
            file_exists: item.file_exists,
            sig_kind,
            sig_sort_key,
            has_image_path: !d_image_path.is_empty(),
            can_open_registry,
            is_service,
            d_category: item.category.clone(),
            d_signer,
            d_entry: item.entry.clone(),
            d_image_path,
            d_launch_string,
            d_publisher: item.publisher.clone(),
            search_blob,
        }
    }
}

#[derive(Default, Clone, Copy)]
struct AutorunsStats {
    total: usize,
    signed: usize,
    disabled: usize,
}

/// 顶部反馈横幅（删除/导出/批量哈希结果）。
struct FeedbackBanner {
    is_success: bool,
    message: String,
}

/// 异步后台回传消息（删除/Sigcheck/CSV 导出/错误/哈希完成）。
enum AsyncMsg {
    DeleteResult { id: u64, result: DeleteResult },
    SigcheckResult { name: String, output: String },
    Feedback(FeedbackBanner),
    ScanError(String),
    HashFinished,
}

// ── 表格列定义（对齐 React columns.tsx）──────────────────────

fn columns_def() -> Vec<TableColumn> {
    vec![
        TableColumn {
            id: "enabled",
            title_key: "autoruns.table.enabled",
            width: 52.0,
            min_width: 44.0,
            max_width: 80.0,
        },
        TableColumn {
            id: "category",
            title_key: "autoruns.table.category",
            width: 112.0,
            min_width: 72.0,
            max_width: 220.0,
        },
        TableColumn {
            id: "signature",
            title_key: "autoruns.table.signature",
            width: 120.0,
            min_width: 76.0,
            max_width: 260.0,
        },
        TableColumn {
            id: "entry",
            title_key: "autoruns.table.entry",
            width: 200.0,
            min_width: 110.0,
            max_width: 420.0,
        },
        TableColumn {
            id: "image_path",
            title_key: "autoruns.table.image-path",
            width: 290.0,
            min_width: 120.0,
            max_width: 680.0,
        },
        TableColumn {
            id: "launch_string",
            title_key: "autoruns.table.launch-string",
            width: 240.0,
            min_width: 110.0,
            max_width: 640.0,
        },
        TableColumn {
            id: "publisher",
            title_key: "autoruns.table.publisher",
            width: 160.0,
            min_width: 90.0,
            max_width: 340.0,
        },
    ]
}

// ── AutorunsPageState ─────────────────────────────────────

pub struct AutorunsPageState {
    // 数据层（items 与 rows 1:1 平行维护）
    pub items: Vec<AutorunItem>,
    rows: Vec<AutorunRow>,
    categories: Vec<String>,
    stats: AutorunsStats,
    pub last_error: Option<String>,
    feedback: Option<FeedbackBanner>,

    // 扫描 / 签名验证 / 批量哈希进度
    pub scanning: bool,
    pub scan_progress: Option<ScanProgress>,
    pub last_scan_count: Option<usize>,
    scan_start_time: Option<Instant>,
    pub last_scan_duration: Option<std::time::Duration>,
    verifying_signatures: bool,
    signature_progress: Option<SignatureProgress>,
    calculating_hash: bool,
    hash_progress: Option<SignatureProgress>,

    // 筛选与下拉互斥槽（0=分类多选, 1=状态, 2=签名）
    pub search: String,
    pub status_filter: StatusFilter,
    pub sig_filter: SignatureFilter,
    pub category_filter: HashSet<String>,
    open_menu: Option<u8>,

    // 视图与表格（TableShell + view 索引缓存）
    shell: TableShell,
    view: Vec<usize>,
    view_dirty: bool,
    pub selected_id: Option<u64>,
    sel_store_idx: Option<usize>,
    pub detail_visible: bool,
    pub detail_dock: DetailDock,

    // 弹窗状态
    delete_confirm_open: bool,
    pending_delete_id: Option<u64>,
    batch_hash_confirm_open: bool,
    sigcheck_result: Option<(String, String)>,
    sigcheck_dialog_open: bool,

    // 异步回传通道
    async_tx: mpsc::Sender<AsyncMsg>,
    async_rx: mpsc::Receiver<AsyncMsg>,
    pub refresh_tx: Option<mpsc::Sender<Vec<AutorunItem>>>,

    // 跨页跳转请求（点击「查看运行状态」时跳转进程页并带入搜索词）
    pending_nav_process: Option<String>,

    // 可执行文件图标缓存
    icon_cache: IconCache,
    icons_need_preload: bool,
}

impl Default for AutorunsPageState {
    fn default() -> Self {
        let (async_tx, async_rx) = mpsc::channel();
        let mut shell = TableShell::new_with_schema("autoruns", 1, columns_def());
        shell.sort = Some(("category", true));
        Self {
            items: Vec::new(),
            rows: Vec::new(),
            categories: Vec::new(),
            stats: AutorunsStats::default(),
            last_error: None,
            feedback: None,
            scanning: false,
            scan_progress: None,
            last_scan_count: None,
            scan_start_time: None,
            last_scan_duration: None,
            verifying_signatures: false,
            signature_progress: None,
            calculating_hash: false,
            hash_progress: None,
            search: String::new(),
            status_filter: StatusFilter::All,
            sig_filter: SignatureFilter::All,
            category_filter: HashSet::new(),
            open_menu: None,
            shell,
            view: Vec::new(),
            view_dirty: true,
            selected_id: None,
            sel_store_idx: None,
            detail_visible: false,
            detail_dock: DetailDock::Right,
            delete_confirm_open: false,
            pending_delete_id: None,
            batch_hash_confirm_open: false,
            sigcheck_result: None,
            sigcheck_dialog_open: false,
            async_tx,
            async_rx,
            refresh_tx: None,
            pending_nav_process: None,
            icon_cache: IconCache::default(),
            icons_need_preload: false,
        }
    }
}

impl AutorunsPageState {
    // ── 持久化（列宽 / 密度 / 排序）────────────────────────────

    pub fn load_table_state(&mut self, config_dir: &Path) {
        self.shell.load_table_state(config_dir);
    }

    pub fn save_table_state(&self, config_dir: &Path) {
        self.shell.save_table_state(config_dir);
    }

    pub fn set_search(&mut self, query: String) {
        self.search = query;
        self.view_dirty = true;
    }

    // ── 数据接入（EventBus / 异步通道 → store）────────────────

    /// 全量替换条目并同步重建预格式化行缓存、分类列表与统计数。
    pub fn replace_items(&mut self, items: Vec<AutorunItem>) {
        self.rows = items.iter().map(AutorunRow::from_item).collect();
        self.items = items;
        self.rebuild_derived_meta();
        self.reconcile_selection();
        self.view_dirty = true;
        self.icons_need_preload = true;
    }

    pub fn handle_scan_progress(&mut self, progress: ScanProgress) {
        let is_complete = matches!(progress.phase, ScanPhase::Complete);
        self.scan_progress = Some(progress);
        self.scanning = !is_complete;
    }

    pub fn handle_signature_progress(&mut self, progress: SignatureProgress) {
        let done = progress.total > 0 && progress.current >= progress.total;
        self.verifying_signatures = !done;
        self.signature_progress = if done { None } else { Some(progress) };
    }

    pub fn handle_hash_progress(&mut self, progress: SignatureProgress) {
        let done = progress.total > 0 && progress.current >= progress.total;
        self.calculating_hash = !done;
        self.hash_progress = if done { None } else { Some(progress) };
    }

    pub fn handle_scan_complete(&mut self, count: usize) {
        self.scanning = false;
        self.scan_progress = None;
        self.last_scan_count = Some(count);
        self.last_scan_duration = self.scan_start_time.map(|t| t.elapsed());
        self.scan_start_time = None;
        self.view_dirty = true;
    }

    pub fn handle_scan_cancelled(&mut self, _task_id: u64) {
        self.scanning = false;
        self.scan_progress = None;
        self.scan_start_time = None;
    }

    pub fn handle_scan_failed(&mut self, _task_id: u64, error: String) {
        self.scanning = false;
        self.scan_progress = None;
        self.scan_start_time = None;
        self.last_error = Some(error);
    }

    /// 供 `app.rs` 消费跨页跳转进程页的请求（带入进程名或镜像路径）。
    pub fn take_nav_process_path(&mut self) -> Option<String> {
        self.pending_nav_process.take()
    }

    fn rebuild_derived_meta(&mut self) {
        let mut cat_set: HashSet<&str> = HashSet::new();
        let mut cats = Vec::new();
        let mut signed = 0usize;
        let mut disabled = 0usize;
        for row in &self.rows {
            if cat_set.insert(row.d_category.as_str()) {
                cats.push(row.d_category.clone());
            }
            if row.sig_kind == SigKind::Valid {
                signed += 1;
            }
            if !row.enabled {
                disabled += 1;
            }
        }
        cats.sort();
        self.categories = cats;
        // 清理已不存在的分类勾选项
        self.category_filter.retain(|c| cat_set.contains(c.as_str()));
        self.stats = AutorunsStats {
            total: self.rows.len(),
            signed,
            disabled,
        };
    }

    fn reconcile_selection(&mut self) {
        if let Some(id) = self.selected_id {
            if let Some(idx) = self.items.iter().position(|i| i.id == id) {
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
        let q = self.search.trim().to_lowercase();
        let mut out: Vec<usize> = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| match self.status_filter {
                StatusFilter::All => true,
                StatusFilter::Enabled => r.enabled,
                StatusFilter::Disabled => !r.enabled,
            })
            .filter(|(_, r)| match self.sig_filter {
                SignatureFilter::All => true,
                SignatureFilter::Valid => r.sig_kind == SigKind::Valid,
                SignatureFilter::Invalid => r.sig_kind == SigKind::Invalid,
                SignatureFilter::Unsigned => r.sig_kind == SigKind::Unsigned,
            })
            .filter(|(_, r)| self.category_filter.is_empty() || self.category_filter.contains(&r.d_category))
            .filter(|(_, r)| q.is_empty() || r.search_blob.contains(&q))
            .map(|(idx, _)| idx)
            .collect();

        if let Some((col_id, asc)) = self.shell.sort {
            let rows = &self.rows;
            out.sort_by(|&a, &b| {
                let ra = &rows[a];
                let rb = &rows[b];
                let ord = match col_id {
                    "enabled" => ra.enabled.cmp(&rb.enabled),
                    "category" => ra.d_category.cmp(&rb.d_category),
                    "signature" => ra.sig_sort_key.cmp(&rb.sig_sort_key),
                    "entry" => ra.d_entry.cmp(&rb.d_entry),
                    "image_path" => ra.d_image_path.cmp(&rb.d_image_path),
                    "launch_string" => ra.d_launch_string.cmp(&rb.d_launch_string),
                    "publisher" => ra.d_publisher.cmp(&rb.d_publisher),
                    _ => ra.id.cmp(&rb.id),
                };
                if asc { ord } else { ord.reverse() }
            });
        }

        self.shell.selected = self
            .selected_id
            .and_then(|id| out.iter().position(|&si| self.rows[si].id == id));
        self.view = out;
        self.view_dirty = false;
    }

    fn poll_async(&mut self) {
        while let Ok(msg) = self.async_rx.try_recv() {
            match msg {
                AsyncMsg::DeleteResult { id, result } => {
                    if result.success {
                        if let Some(pos) = self.items.iter().position(|i| i.id == id) {
                            self.items.remove(pos);
                            self.rows.remove(pos);
                            self.rebuild_derived_meta();
                            self.reconcile_selection();
                            self.view_dirty = true;
                        }
                        self.feedback = Some(FeedbackBanner {
                            is_success: true,
                            message: t!("autoruns.banner.delete-success", msg = result.message.as_str()).to_string(),
                        });
                    } else {
                        self.feedback = Some(FeedbackBanner {
                            is_success: false,
                            message: t!("autoruns.banner.delete-failed", msg = result.message.as_str()).to_string(),
                        });
                    }
                }
                AsyncMsg::SigcheckResult { name, output } => {
                    self.sigcheck_result = Some((name, output));
                    self.sigcheck_dialog_open = true;
                }
                AsyncMsg::Feedback(fb) => {
                    self.feedback = Some(fb);
                }
                AsyncMsg::ScanError(err) => {
                    self.scanning = false;
                    self.scan_progress = None;
                    self.scan_start_time = None;
                    self.last_error = Some(err);
                }
                AsyncMsg::HashFinished => {
                    self.calculating_hash = false;
                    self.hash_progress = None;
                    self.feedback = Some(FeedbackBanner {
                        is_success: true,
                        message: t!("autoruns.banner.hash-done").to_string(),
                    });
                }
            }
        }
    }

    // ── 主渲染入口 ──────────────────────────────────────────

    pub fn render(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();
        self.poll_async();

        // 图标按需预加载与主线程纹理上传
        if self.icons_need_preload {
            self.icons_need_preload = false;
            let paths: Vec<String> = self.items.iter().filter_map(|i| i.image_path.clone()).collect();
            self.icon_cache.preload(rt, paths);
        }
        self.icon_cache.poll(ui.ctx());

        if self.view_dirty {
            self.rebuild_view();
        }

        ui.spacing_mut().item_spacing.y = 0.0;
        // 1. 工具栏（Design v2 对称上下 8px 内边距 + 1px 底线）
        widgets::toolbar_bar(ui, &pal, |ui| {
            self.render_toolbar(ui, ctx, rt, &pal);
        });

        // 2. 反馈横幅（删除 / 导出 / 批量哈希）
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
                            ui.label(
                                egui::RichText::new(&fb.message)
                                    .font(fonts::table())
                                    .color(role.fg),
                            );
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
        if self.items.is_empty() {
            render_empty_state(
                ui,
                &pal,
                Icon::Shield,
                t!("autoruns.table.empty-title").as_ref(),
                t!("autoruns.table.empty-hint").as_ref(),
            );
        } else if self.view.is_empty() {
            render_empty_state(
                ui,
                &pal,
                Icon::Search,
                t!("autoruns.table.no-match-title").as_ref(),
                t!("autoruns.table.no-match-hint").as_ref(),
            );
        } else {
            self.render_table(ui, ctx, rt);
        }

        // 5. 确认 / 结果弹窗
        if self.delete_confirm_open {
            self.render_delete_confirm(ui, ctx, rt, &pal);
        }
        if self.batch_hash_confirm_open {
            self.render_batch_hash_confirm(ui, ctx, rt, &pal);
        }
        if self.sigcheck_dialog_open {
            self.render_sigcheck_dialog(ui, &pal);
        }
    }

    // ── 工具栏 ──────────────────────────────────────────────

    fn render_toolbar(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle, pal: &Palette) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;

            // 1. 扫描 / 取消扫描
            if self.scanning {
                let lbl = t!("autoruns.toolbar.cancel");
                if widgets::flat_button(
                    ui,
                    Some(Icon::X),
                    lbl.as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.danger.fg,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    if let Some(ref p) = self.scan_progress {
                        let task_id = p.task_id;
                        let ctx_clone = ctx.clone();
                        rt.spawn(async move {
                            let _ = (AutorunsService { ctx: &ctx_clone }).cancel_scan(task_id).await;
                        });
                    } else {
                        self.scanning = false;
                    }
                }
            } else {
                let lbl = t!("autoruns.toolbar.scan");
                if widgets::flat_button(
                    ui,
                    Some(Icon::Play),
                    lbl.as_ref(),
                    pal.accent,
                    pal.accent_hover(),
                    pal.on_accent,
                    None,
                    true,
                )
                .clicked()
                {
                    self.start_scan(ctx, rt);
                }
            }

            widgets::vsep(ui, pal);

            // 2. 分类多选下拉（互斥槽 0）
            self.render_category_dropdown(ui, pal);

            // 3. 状态下拉（互斥槽 1）
            let status_labels: Vec<String> = StatusFilter::ALL
                .iter()
                .map(|s| t!(s.label_key()).to_string())
                .collect();
            if let Some(next_i) = widgets::dropdown(
                ui,
                "autoruns_status_dd",
                1,
                &mut self.open_menu,
                &status_labels,
                self.status_filter.idx(),
                96.0,
                pal,
            ) {
                let next = StatusFilter::from_idx(next_i);
                if next != self.status_filter {
                    self.status_filter = next;
                    self.view_dirty = true;
                }
            }

            // 4. 签名下拉（互斥槽 2）
            let sig_labels: Vec<String> = SignatureFilter::ALL
                .iter()
                .map(|s| t!(s.label_key()).to_string())
                .collect();
            if let Some(next_i) = widgets::dropdown(
                ui,
                "autoruns_sig_dd",
                2,
                &mut self.open_menu,
                &sig_labels,
                self.sig_filter.idx(),
                104.0,
                pal,
            ) {
                let next = SignatureFilter::from_idx(next_i);
                if next != self.sig_filter {
                    self.sig_filter = next;
                    self.view_dirty = true;
                }
            }

            // 5. 弹性搜索框（防右详情栏展开时挤掉右侧按钮）
            {
                let v = &mut ui.style_mut().visuals;
                v.extreme_bg_color = pal.bg_elev1;
                v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, pal.border);
                v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, pal.border_strong);
                v.widgets.active.bg_stroke = egui::Stroke::new(1.0, pal.accent);
            }
            let placeholder = t!("autoruns.toolbar.search-placeholder");
            let right_reserve = 300.0;
            let search_w = (ui.available_width() - right_reserve).clamp(96.0, 260.0);
            let search_resp = ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .desired_width(search_w)
                    .hint_text(placeholder.as_ref()),
            );
            if search_resp.changed() {
                self.view_dirty = true;
            }
            if !self.search.is_empty()
                && widgets::icon_button(ui, Icon::X, t!("autoruns.toolbar.clear").as_ref(), false, pal).clicked()
            {
                self.search.clear();
                self.view_dirty = true;
            }

            widgets::vsep(ui, pal);

            // 6. 批量计算 Hash（弹确认框，对齐 React）
            let has_data = !self.items.is_empty();
            let hash_lbl = if self.calculating_hash {
                t!("autoruns.toolbar.calculating-hash")
            } else {
                t!("autoruns.toolbar.batch-hash")
            };
            if widgets::flat_button(
                ui,
                Some(Icon::Shield),
                hash_lbl.as_ref(),
                pal.bg_elev1,
                pal.hover,
                pal.fg_primary,
                Some(pal.border),
                has_data && !self.calculating_hash,
            )
            .clicked()
                && has_data
                && !self.calculating_hash
            {
                self.batch_hash_confirm_open = true;
            }

            // 7. 导出 CSV
            let exp_lbl = t!("autoruns.toolbar.export-csv");
            if widgets::flat_button(
                ui,
                Some(Icon::Download),
                exp_lbl.as_ref(),
                pal.bg_elev1,
                pal.hover,
                pal.fg_primary,
                Some(pal.border),
                has_data,
            )
            .clicked()
                && has_data
            {
                self.export_csv(ctx, rt);
            }

            // 8. 密度切换（持久化）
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

    fn render_category_dropdown(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        const SLOT: u8 = 0;
        let label = if self.category_filter.is_empty() {
            t!("autoruns.toolbar.all-categories").to_string()
        } else {
            format!(
                "{} ({})",
                t!("autoruns.toolbar.category-label"),
                self.category_filter.len()
            )
        };

        let is_open = self.open_menu == Some(SLOT);
        let galley = ui.painter().layout_no_wrap(label, fonts::table(), pal.fg_primary);
        let width = (galley.size().x + 36.0).max(98.0);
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
            if resp.hovered() { pal.fg_primary } else { pal.fg_tertiary },
        );
        // 稳定无障碍 label（不随选中数量漂移）
        resp.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::WidgetType::Button,
                true,
                t!("autoruns.toolbar.category-label").as_ref(),
            )
        });
        let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);

        let clicked = resp.clicked();
        if clicked {
            self.open_menu = if is_open { None } else { Some(SLOT) };
        }

        if self.open_menu == Some(SLOT) {
            let popup_id = egui::Id::new("autoruns_cat_popup");
            let popup_pos = egui::pos2(rect.left(), rect.bottom() + 5.0);
            let categories = self.categories.clone();
            let menu_w = width.max(196.0);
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
                                t!("autoruns.toolbar.select-all").as_ref(),
                                pal.accent,
                                pal,
                            )
                            .clicked()
                            {
                                for cat in &categories {
                                    self.category_filter.insert(cat.clone());
                                }
                                self.view_dirty = true;
                            }
                            if widgets::ghost_action_button(
                                ui,
                                t!("autoruns.toolbar.deselect-all").as_ref(),
                                pal.fg_secondary,
                                pal,
                            )
                            .clicked()
                            {
                                self.category_filter.clear();
                                self.view_dirty = true;
                            }
                        });
                        ui.add_space(2.0);
                        widgets::separator(ui, pal.border);
                        ui.add_space(2.0);

                        egui::ScrollArea::vertical()
                            .id_salt("autoruns_cat_popup_scroll")
                            .max_height(248.0)
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                if categories.is_empty() {
                                    ui.label(
                                        egui::RichText::new(t!("autoruns.table.empty-title").as_ref())
                                            .font(fonts::caption())
                                            .color(pal.fg_tertiary),
                                    );
                                } else {
                                    for cat in &categories {
                                        let checked = self.category_filter.contains(cat);
                                        if widgets::multi_select_item(ui, cat, checked, menu_w, pal) {
                                            if checked {
                                                self.category_filter.remove(cat);
                                            } else {
                                                self.category_filter.insert(cat.clone());
                                            }
                                            self.view_dirty = true;
                                        }
                                    }
                                }
                            });
                    });
                });

            // 几何矩形命中判断（点击子 checkbox 时绝不误关弹层）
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

    fn render_table(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();
        let config_dir = ctx.app_dirs.config_dir();

        // 在行闭包外部一次性取好 i18n 切片，确保行闭包零分配
        let sig_valid_lbl = t!("autoruns.sig.valid-short");
        let sig_invalid_lbl = t!("autoruns.sig.invalid-short");
        let sig_unsigned_lbl = t!("autoruns.sig.unsigned-short");
        let sig_labels = SigShortLabels {
            valid: sig_valid_lbl.as_ref(),
            invalid: sig_invalid_lbl.as_ref(),
            unsigned: sig_unsigned_lbl.as_ref(),
        };

        let AutorunsPageState {
            rows,
            view,
            shell,
            selected_id,
            sel_store_idx,
            detail_visible,
            view_dirty,
            icon_cache,
            ..
        } = self;

        let menu_action = Cell::new(MenuAction::None);

        let out = shell.show(
            ui,
            view.len(),
            |row, rctx| {
                paint_row(row, rctx, rows, view, *selected_id, icon_cache, &sig_labels, &pal);
            },
            |menu_ui, vidx| build_context_menu(menu_ui, rows, view, vidx, &menu_action, &pal),
        );

        // 单击 / Enter 切换选中与详情面板
        if let Some(vi) = out.clicked.or(out.activated) {
            let si = view[vi];
            let id = rows[si].id;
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

        // 右键未选行时先选中并打开详情
        if let Some(vi) = out.secondary_clicked {
            let si = view[vi];
            let id = rows[si].id;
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

        // 右键菜单动作执行（闭包外执行，避免借用冲突）
        let act = menu_action.get();
        if act != MenuAction::None {
            if let Some(si) = self.sel_store_idx {
                if let Some(item) = self.items.get(si).cloned() {
                    self.execute_ctx_action(act, &item, ui.ctx(), ctx, rt);
                }
            }
        }
    }

    // ── 详情面板（支持右/底 DetailDock 切换，对齐 React AutorunsDetail.tsx）──

    pub fn render_detail_panel(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();
        let Some(item) = self.sel_store_idx.and_then(|i| self.items.get(i)).cloned() else {
            self.detail_visible = false;
            return;
        };

        let is_bottom = self.detail_dock == DetailDock::Bottom;
        let (dock_icon, dock_tip_key) = match self.detail_dock {
            DetailDock::Right => (Icon::PanelLeft, "autoruns.toolbar.detail-bottom"),
            DetailDock::Bottom => (Icon::PanelLeftOpen, "autoruns.toolbar.detail-right"),
        };
        let dock_tip = t!(dock_tip_key);
        let mut close_clicked = false;
        let mut toggle_dock = false;

        // 1. 固定 Header（bg_subtle + 底 1px 分隔线）
        widgets::detail_header_bar(ui, &pal, is_bottom, |ui| {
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
                render_signature_badge(ui, &item.signature, &pal);
                widgets::badge(ui, &item.category, pal.neutral.fg, pal.neutral.bg, pal.neutral.border);
                if let Some(size) = item.file_size {
                    ui.label(
                        egui::RichText::new(format_size(size))
                            .font(fonts::mono_caption())
                            .color(pal.fg_tertiary),
                    );
                }
                if !item.enabled {
                    widgets::badge(
                        ui,
                        t!("autoruns.toolbar.status-disabled").as_ref(),
                        pal.neutral.fg,
                        pal.neutral.bg,
                        pal.neutral.border,
                    );
                }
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
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), &pal).clicked()
                            {
                                close_clicked = true;
                            }
                            if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), &pal).clicked() {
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
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        render_signature_badge(ui, &item.signature, &pal);
                        widgets::badge(ui, &item.category, pal.neutral.fg, pal.neutral.bg, pal.neutral.border);
                        if let Some(size) = item.file_size {
                            ui.label(
                                egui::RichText::new(format_size(size))
                                    .font(fonts::mono_caption())
                                    .color(pal.fg_tertiary),
                            );
                        }
                        if !item.enabled {
                            widgets::badge(
                                ui,
                                t!("autoruns.toolbar.status-disabled").as_ref(),
                                pal.neutral.fg,
                                pal.neutral.bg,
                                pal.neutral.border,
                            );
                        }
                    });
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

        // 2. 固定底部操作栏（在 ScrollArea 之前占位，确保永远贴底不滚动消失）
        let can_reg = item.location.contains("HKLM") || item.location.contains("HKCU");
        let can_explorer = item.image_path.is_some() && item.file_exists;
        let mut delete_clicked = false;
        let mut reg_clicked = false;
        let mut explorer_clicked = false;
        let mut hash_clicked = false;
        let mut view_proc_clicked = false;

        widgets::detail_footer_bar(ui, "autoruns_detail_footer", &pal, |ui| {
            if widgets::flat_button(
                ui,
                Some(Icon::Trash),
                t!("autoruns.detail.delete").as_ref(),
                pal.danger.fg,
                pal.danger_hover(),
                pal.on_accent,
                None,
                true,
            )
            .clicked()
            {
                delete_clicked = true;
            }
            if can_reg
                && widgets::flat_button(
                    ui,
                    None,
                    t!("autoruns.detail.jump-registry").as_ref(),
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
            if can_explorer
                && widgets::flat_button(
                    ui,
                    None,
                    t!("autoruns.context-menu.open-explorer").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border),
                    true,
                )
                .clicked()
            {
                explorer_clicked = true;
            }
            if item.image_path.is_some()
                && widgets::flat_button(
                    ui,
                    None,
                    t!("autoruns.context-menu.calculate-hash").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border),
                    true,
                )
                .clicked()
            {
                hash_clicked = true;
            }
            if item.image_path.is_some()
                && widgets::flat_button(
                    ui,
                    None,
                    t!("autoruns.detail.view-process").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border),
                    true,
                )
                .clicked()
            {
                view_proc_clicked = true;
            }
        });

        if delete_clicked {
            self.pending_delete_id = Some(item.id);
            self.delete_confirm_open = true;
        }
        if reg_clicked {
            if let Err(e) = AutorunsService::open_regedit(item.location.clone()) {
                self.last_error = Some(e.to_string());
            }
        }
        if explorer_clicked {
            if let Some(ref path) = item.image_path {
                if let Err(e) = AutorunsService::open_explorer(path.clone()) {
                    self.last_error = Some(e.to_string());
                }
            }
        }
        if hash_clicked {
            self.trigger_single_hash(item.id, ctx, rt);
        }
        if view_proc_clicked {
            if let Some(ref path) = item.image_path {
                self.pending_nav_process = Some(path.clone());
            }
        }

        // 3. 中部自适应滚动内容区（底栏宽屏双列，右栏单列）
        let copy_hint = t!("common.click-copy");
        let render_meta = |ui: &mut egui::Ui| {
            detail_row(ui, t!("autoruns.detail.publisher").as_ref(), Some(&item.publisher), false, &pal);
            detail_row(ui, t!("autoruns.detail.description").as_ref(), Some(&item.description), false, &pal);
            detail_row(ui, t!("autoruns.detail.timestamp").as_ref(), item.timestamp.as_deref(), true, &pal);
            if let Some(ref v) = item.file_version {
                detail_row(ui, t!("autoruns.detail.version").as_ref(), Some(v), false, &pal);
            }
            if let Some(ref s) = item.service_name {
                detail_row(ui, t!("autoruns.detail.service-name").as_ref(), Some(s), false, &pal);
            }
            if let Some(size) = item.file_size {
                let sz = format_size(size);
                detail_row(ui, t!("autoruns.detail.file-size").as_ref(), Some(&sz), false, &pal);
            }
            if !item.file_exists {
                ui.add_space(6.0);
                widgets::badge(
                    ui,
                    t!("autoruns.detail.file-not-found").as_ref(),
                    pal.danger.fg,
                    pal.danger.bg,
                    pal.danger.border,
                );
            }
            if !item.risk_reasons.is_empty() {
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(t!("autoruns.detail.risk-reasons").as_ref())
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                );
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    for reason in &item.risk_reasons {
                        widgets::badge(ui, reason, pal.warning.fg, pal.warning.bg, pal.warning.border);
                    }
                });
            }
        };

        let render_cards = |ui: &mut egui::Ui| {
            let mut first = true;
            if let Some(ref path) = item.image_path {
                if !path.is_empty() {
                    widgets::detail_code_card(
                        ui,
                        t!("autoruns.detail.image-path").as_ref(),
                        Some(path),
                        copy_hint.as_ref(),
                        &pal,
                        |_| {},
                    );
                    first = false;
                }
            }
            if let Some(ref ls) = item.launch_string {
                if !ls.is_empty() {
                    if !first {
                        ui.add_space(8.0);
                    }
                    widgets::detail_code_card(
                        ui,
                        t!("autoruns.detail.launch-string").as_ref(),
                        Some(ls),
                        copy_hint.as_ref(),
                        &pal,
                        |_| {},
                    );
                    first = false;
                }
            }
            if !item.location.is_empty() {
                if !first {
                    ui.add_space(8.0);
                }
                widgets::detail_code_card(
                    ui,
                    t!("autoruns.detail.location").as_ref(),
                    Some(&item.location),
                    copy_hint.as_ref(),
                    &pal,
                    |_| {},
                );
                first = false;
            }
            if let Some(ref h) = item.sha256 {
                if !h.is_empty() {
                    if !first {
                        ui.add_space(8.0);
                    }
                    widgets::detail_code_card(ui, "SHA-256", Some(h), copy_hint.as_ref(), &pal, |_| {});
                    first = false;
                }
            }
            if let Some(ref h) = item.md5 {
                if !h.is_empty() {
                    if !first {
                        ui.add_space(8.0);
                    }
                    widgets::detail_code_card(ui, "MD5", Some(h), copy_hint.as_ref(), &pal, |_| {});
                }
            }
        };

        egui::ScrollArea::vertical()
            .id_salt("autoruns_detail_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        let avail_w = ui.available_width();
                        if is_bottom && avail_w >= 680.0 {
                            let gap = 20.0;
                            let left_w = ((avail_w - gap) * 0.44).clamp(240.0, 420.0);
                            let right_w = (avail_w - gap - left_w).max(260.0);
                            ui.horizontal_top(|ui| {
                                ui.spacing_mut().item_spacing.x = gap;
                                ui.allocate_ui_with_layout(
                                    egui::vec2(left_w, 0.0),
                                    egui::Layout::top_down(egui::Align::LEFT),
                                    |ui| {
                                        ui.set_min_width(left_w);
                                        ui.set_max_width(left_w);
                                        ui.spacing_mut().item_spacing.y = 0.0;
                                        render_meta(ui);
                                    },
                                );
                                ui.allocate_ui_with_layout(
                                    egui::vec2(right_w, 0.0),
                                    egui::Layout::top_down(egui::Align::LEFT),
                                    |ui| {
                                        ui.set_min_width(right_w);
                                        ui.set_max_width(right_w);
                                        ui.spacing_mut().item_spacing.y = 0.0;
                                        render_cards(ui);
                                    },
                                );
                            });
                        } else {
                            ui.set_min_width(avail_w);
                            ui.spacing_mut().item_spacing.y = 0.0;
                            render_meta(ui);
                            ui.add_space(10.0);
                            render_cards(ui);
                        }
                    });
            });
    }

    // ── 统计栏（底栏）─────────────────────────────────────────

    pub fn render_stats_bar(&self, ui: &mut egui::Ui) {
        let pal = dtheme::palette();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 12.0;

            let filtered = self.view.len();
            let stats = self.stats;

            stat_kv(ui, t!("autoruns.stats.current").as_ref(), &filtered.to_string(), pal.fg_primary, &pal);
            stat_kv(ui, t!("autoruns.stats.total").as_ref(), &stats.total.to_string(), pal.fg_primary, &pal);
            stat_kv(
                ui,
                t!("autoruns.stats.signed").as_ref(),
                &format!("{}/{}", stats.signed, stats.total),
                pal.success.fg,
                &pal,
            );
            if stats.disabled > 0 {
                stat_kv(
                    ui,
                    t!("autoruns.stats.disabled").as_ref(),
                    &stats.disabled.to_string(),
                    pal.fg_tertiary,
                    &pal,
                );
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if self.scanning {
                    let msg = if let Some(ref p) = self.scan_progress {
                        let phase_lbl = t!(phase_key(&p.phase));
                        if p.total > 0 {
                            format!("{}… {}/{}", phase_lbl, p.current, p.total)
                        } else {
                            format!("{}…", phase_lbl)
                        }
                    } else {
                        t!("autoruns.phase.scanning").to_string()
                    };
                    ui.label(egui::RichText::new(msg).font(fonts::caption()).color(pal.accent));
                } else if self.verifying_signatures {
                    if let Some(ref p) = self.signature_progress {
                        let msg = format!("{}: {}/{}", t!("autoruns.stats.verifying"), p.current, p.total);
                        ui.label(egui::RichText::new(msg).font(fonts::caption()).color(pal.accent));
                    }
                } else if self.calculating_hash {
                    if let Some(ref p) = self.hash_progress {
                        let msg = format!("{}: {}/{}", t!("autoruns.stats.calculating-hash"), p.current, p.total);
                        ui.label(egui::RichText::new(msg).font(fonts::caption()).color(pal.accent));
                    } else {
                        ui.label(
                            egui::RichText::new(t!("autoruns.toolbar.calculating-hash").as_ref())
                                .font(fonts::caption())
                                .color(pal.accent),
                        );
                    }
                } else if let Some(dur) = self.last_scan_duration {
                    let secs = format!("{:.1}", dur.as_secs_f64());
                    let msg = t!("autoruns.stats.duration", secs = secs.as_str());
                    ui.label(
                        egui::RichText::new(msg.as_ref())
                            .font(fonts::caption())
                            .color(pal.fg_tertiary),
                    );
                }
            });
        });
    }

    // ── 弹窗：删除确认 / 批量哈希确认 / Sigcheck 结果 ──────────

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

        let (entry_name, category_name) = self
            .pending_delete_id
            .and_then(|id| self.items.iter().find(|i| i.id == id))
            .map(|i| (i.entry.clone(), i.category.clone()))
            .unwrap_or_default();

        let del_title = t!("autoruns.delete-confirm.title");
        widgets::show_modal(
            ui.ctx(),
            pal,
            widgets::ModalConfig {
                id: "autoruns_delete_confirm_dlg",
                title: del_title.as_ref(),
                icon: Some(Icon::Trash),
                icon_color: Some(pal.danger.fg),
                width: 420.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                let msg = t!(
                    "autoruns.delete-confirm.message",
                    entry = entry_name.as_str(),
                    category = category_name.as_str()
                );
                ui.label(egui::RichText::new(msg.as_ref()).font(fonts::body()).color(pal.fg_primary));
            },
            |ui| {
                if widgets::flat_button(
                    ui,
                    Some(Icon::Trash),
                    t!("autoruns.delete-confirm.confirm").as_ref(),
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
                let tx = self.async_tx.clone();
                let was_selected = self.selected_id == Some(entry_id);
                rt.spawn(async move {
                    let result = match (AutorunsService { ctx: &ctx_clone }).delete_entry(entry_id).await {
                        Ok(r) => r,
                        Err(e) => DeleteResult {
                            success: false,
                            message: e.to_string(),
                        },
                    };
                    let _ = tx.send(AsyncMsg::DeleteResult { id: entry_id, result });
                });
                if was_selected {
                    self.selected_id = None;
                    self.sel_store_idx = None;
                    self.detail_visible = false;
                    self.shell.selected = None;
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

    fn render_batch_hash_confirm(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        pal: &Palette,
    ) {
        let mut open = self.batch_hash_confirm_open;
        let mut confirmed = false;
        let mut cancelled = false;

        let hash_title = t!("autoruns.batch-hash.title");
        widgets::show_modal(
            ui.ctx(),
            pal,
            widgets::ModalConfig {
                id: "autoruns_batch_hash_dlg",
                title: hash_title.as_ref(),
                icon: None,
                icon_color: None,
                width: 420.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                ui.label(
                    egui::RichText::new(t!("autoruns.batch-hash.message").as_ref())
                        .font(fonts::body())
                        .color(pal.fg_primary),
                );
            },
            |ui| {
                if widgets::flat_button(
                    ui,
                    None,
                    t!("common.confirm").as_ref(),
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
            self.start_batch_hash(ctx, rt);
            open = false;
        }
        if cancelled {
            open = false;
        }
        self.batch_hash_confirm_open = open;
    }

    fn render_sigcheck_dialog(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        let mut open = self.sigcheck_dialog_open;
        let result = self.sigcheck_result.clone();
        let mut close_clicked = false;

        let mut copy_text_pending: Option<String> = None;

        let sig_title = t!("autoruns.sigcheck.title");
        widgets::show_modal(
            ui.ctx(),
            pal,
            widgets::ModalConfig {
                id: "autoruns_sigcheck_dlg",
                title: sig_title.as_ref(),
                icon: Some(Icon::Shield),
                icon_color: Some(pal.accent),
                width: 620.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                if let Some((name, text)) = &result {
                    let heading = t!("autoruns.sigcheck.file", name = name.as_str());
                    ui.label(
                        egui::RichText::new(heading.as_ref())
                            .font(fonts::section())
                            .strong()
                            .color(pal.fg_primary),
                    );
                    ui.add_space(8.0);
                    egui::Frame::new()
                        .fill(pal.bg_subtle)
                        .stroke(egui::Stroke::new(1.0, pal.border))
                        .corner_radius(egui::CornerRadius::same(crate::design::tokens::metrics::RADIUS_CTRL))
                        .inner_margin(egui::Margin::symmetric(10, 8))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            egui::ScrollArea::vertical().max_height(310.0).show(ui, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(text)
                                            .font(fonts::mono_table())
                                            .color(pal.fg_primary),
                                    )
                                    .selectable(true),
                                );
                            });
                        });
                }
            },
            |ui| {
                if widgets::flat_button(
                    ui,
                    None,
                    t!("autoruns.sigcheck.close").as_ref(),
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
                if let Some((_, text)) = &result {
                    if widgets::flat_button(
                        ui,
                        Some(Icon::Copy),
                        t!("autoruns.sigcheck.copy").as_ref(),
                        pal.bg_elev1,
                        pal.hover,
                        pal.fg_primary,
                        Some(pal.border),
                        true,
                    )
                    .clicked()
                    {
                        copy_text_pending = Some(text.clone());
                    }
                }
            },
        );

        if let Some(txt) = copy_text_pending {
            ui.ctx().copy_text(txt);
        }

        if close_clicked {
            open = false;
        }
        self.sigcheck_dialog_open = open;
    }

    // ── 动作执行（扫描 / 哈希 / Sigcheck / 导出 / 右键）────────

    fn start_scan(&mut self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let ctx_clone = ctx.clone();
        let tx = self.async_tx.clone();
        self.scanning = true;
        self.scan_progress = None;
        self.last_error = None;
        self.scan_start_time = Some(Instant::now());
        rt.spawn(async move {
            let opts = ScanOptions {
                include_hash: false,
                category_filter: None,
            };
            if let Err(e) = (AutorunsService { ctx: &ctx_clone }).scan(opts).await {
                tracing::error!("autoruns scan failed: {}", e);
                let _ = tx.send(AsyncMsg::ScanError(e.to_string()));
            }
        });
    }

    fn trigger_single_hash(&self, entry_id: u64, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let ctx_clone = ctx.clone();
        let refresh_tx = self.refresh_tx.clone();
        let async_tx = self.async_tx.clone();
        rt.spawn(async move {
            if let Err(e) = (AutorunsService { ctx: &ctx_clone }).calculate_hash(entry_id).await {
                let _ = async_tx.send(AsyncMsg::Feedback(FeedbackBanner {
                    is_success: false,
                    message: e.to_string(),
                }));
                return;
            }
            if let Some(tx) = refresh_tx {
                let items = AutorunsService { ctx: &ctx_clone }
                    .get_result()
                    .await
                    .unwrap_or_default();
                let _ = tx.send(items);
            }
        });
    }

    fn start_batch_hash(&mut self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let entry_ids: Vec<u64> = self
            .items
            .iter()
            .filter(|d| d.image_path.is_some() && d.file_exists && d.sha256.is_none())
            .map(|d| d.id)
            .collect();
        if entry_ids.is_empty() {
            return;
        }
        self.calculating_hash = true;
        self.hash_progress = None;
        let ctx_clone = ctx.clone();
        let refresh_tx = self.refresh_tx.clone();
        let async_tx = self.async_tx.clone();
        rt.spawn(async move {
            match (AutorunsService { ctx: &ctx_clone }).batch_calculate_hash(entry_ids).await {
                Ok(task_id) => {
                    while ctx_clone.tasks.is_active(task_id) {
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }
                    if let Some(tx) = refresh_tx {
                        let items = AutorunsService { ctx: &ctx_clone }
                            .get_result()
                            .await
                            .unwrap_or_default();
                        let _ = tx.send(items);
                    }
                    let _ = async_tx.send(AsyncMsg::HashFinished);
                }
                Err(e) => {
                    let _ = async_tx.send(AsyncMsg::HashFinished);
                    let _ = async_tx.send(AsyncMsg::Feedback(FeedbackBanner {
                        is_success: false,
                        message: e.to_string(),
                    }));
                }
            }
        });
    }

    fn export_csv(&self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        if self.items.is_empty() {
            return;
        }
        let items = self.items.clone();
        let count = items.len();
        let dir = ctx.app_dirs.root().to_path_buf();
        let ts = chrono::Local::now().format("%Y%m%d_%H%M%S");
        let default_name = format!("autoruns_export_{}.csv", ts);
        let tx = self.async_tx.clone();
        rt.spawn_blocking(move || {
            let Some(path) = crate::file_dialog::pick_save_csv(&dir, &default_name) else {
                return;
            };
            match write_csv(&path, &items) {
                Ok(()) => {
                    let p_str = path.display().to_string();
                    tracing::info!("exported {} autoruns to {}", count, p_str);
                    let _ = tx.send(AsyncMsg::Feedback(FeedbackBanner {
                        is_success: true,
                        message: t!(
                            "autoruns.banner.export-success",
                            count = count.to_string().as_str(),
                            path = p_str.as_str()
                        )
                        .to_string(),
                    }));
                }
                Err(e) => {
                    tracing::error!("autoruns csv export failed: {}", e);
                    let err_s = e.to_string();
                    let _ = tx.send(AsyncMsg::Feedback(FeedbackBanner {
                        is_success: false,
                        message: t!("autoruns.banner.export-failed", err = err_s.as_str()).to_string(),
                    }));
                }
            }
        });
    }

    fn execute_ctx_action(
        &mut self,
        action: MenuAction,
        item: &AutorunItem,
        egui_ctx: &egui::Context,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
    ) {
        match action {
            MenuAction::None => {}
            MenuAction::CopyRow => {
                let text = format!(
                    "{} {} {}",
                    item.entry,
                    item.image_path.as_deref().unwrap_or(""),
                    item.publisher
                );
                egui_ctx.copy_text(text);
            }
            MenuAction::CalcHash => {
                self.trigger_single_hash(item.id, ctx, rt);
            }
            MenuAction::Sigcheck => {
                if let Some(ref path) = item.image_path {
                    let path = path.clone();
                    let entry_name = item.entry.clone();
                    let ctx_clone = ctx.clone();
                    let tx = self.async_tx.clone();
                    rt.spawn(async move {
                        match (AutorunsService { ctx: &ctx_clone }).sigcheck_with_ctx(path).await {
                            Ok(output) => {
                                let _ = tx.send(AsyncMsg::SigcheckResult {
                                    name: entry_name,
                                    output,
                                });
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                tracing::error!("sigcheck failed: {}", msg);
                                let _ = tx.send(AsyncMsg::SigcheckResult {
                                    name: entry_name,
                                    output: format!("Error: {}", msg),
                                });
                            }
                        }
                    });
                }
            }
            MenuAction::Delete => {
                self.pending_delete_id = Some(item.id);
                self.delete_confirm_open = true;
            }
            MenuAction::OpenExplorer => {
                if let Some(ref path) = item.image_path {
                    if let Err(e) = AutorunsService::open_explorer(path.clone()) {
                        self.last_error = Some(e.to_string());
                    }
                }
            }
            MenuAction::OpenServices => {
                if let Err(e) = AutorunsService::open_services() {
                    self.last_error = Some(e.to_string());
                }
            }
            MenuAction::OpenRegistry => {
                if let Err(e) = AutorunsService::open_regedit(item.location.clone()) {
                    self.last_error = Some(e.to_string());
                }
            }
        }
    }
}

// ── 右键菜单 ───────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum MenuAction {
    None,
    CopyRow,
    CalcHash,
    Sigcheck,
    Delete,
    OpenExplorer,
    OpenServices,
    OpenRegistry,
}

fn build_context_menu(
    ui: &mut egui::Ui,
    rows: &[AutorunRow],
    view: &[usize],
    vidx: usize,
    action: &Cell<MenuAction>,
    pal: &Palette,
) {
    let Some(&si) = view.get(vidx) else { return };
    let Some(row) = rows.get(si) else { return };

    if ui.button(t!("autoruns.context-menu.copy-row").as_ref()).clicked() {
        action.set(MenuAction::CopyRow);
        ui.close();
    }
    if ui
        .add_enabled(
            row.has_image_path,
            egui::Button::new(t!("autoruns.context-menu.calculate-hash").as_ref()),
        )
        .clicked()
    {
        action.set(MenuAction::CalcHash);
        ui.close();
    }
    if ui
        .add_enabled(
            row.has_image_path,
            egui::Button::new(t!("autoruns.context-menu.sigcheck").as_ref()),
        )
        .clicked()
    {
        action.set(MenuAction::Sigcheck);
        ui.close();
    }
    if ui
        .add(egui::Button::new(
            egui::RichText::new(t!("autoruns.context-menu.delete").as_ref()).color(pal.danger.fg),
        ))
        .clicked()
    {
        action.set(MenuAction::Delete);
        ui.close();
    }

    ui.separator();

    if ui
        .add_enabled(
            row.has_image_path && row.file_exists,
            egui::Button::new(t!("autoruns.context-menu.open-explorer").as_ref()),
        )
        .clicked()
    {
        action.set(MenuAction::OpenExplorer);
        ui.close();
    }
    if row.is_service && ui.button(t!("autoruns.context-menu.open-services").as_ref()).clicked() {
        action.set(MenuAction::OpenServices);
        ui.close();
    }
    if row.can_open_registry && ui.button(t!("autoruns.context-menu.open-registry").as_ref()).clicked() {
        action.set(MenuAction::OpenRegistry);
        ui.close();
    }
}

// ── 表格行绘制（零分配热路径）────────────────────────────────

struct SigShortLabels<'a> {
    valid: &'a str,
    invalid: &'a str,
    unsigned: &'a str,
}

#[allow(clippy::too_many_arguments)]
fn paint_row(
    row: &mut egui_extras::TableRow<'_, '_>,
    rctx: RowCtx,
    rows: &[AutorunRow],
    view: &[usize],
    selected_id: Option<u64>,
    icon_cache: &IconCache,
    sig_lbl: &SigShortLabels<'_>,
    pal: &Palette,
) {
    let item = &rows[view[rctx.index]];
    let is_sel = selected_id == Some(item.id);

    // 行底色优先级：选中 > 文件缺失(warning) > 未签/无效签名(danger) > 键盘焦点(hover)
    let bg = if is_sel {
        Some(pal.selected.bg)
    } else if !item.file_exists {
        Some(pal.warning.bg)
    } else if matches!(item.sig_kind, SigKind::Unsigned | SigKind::Invalid) {
        Some(pal.danger.bg)
    } else if rctx.focused {
        Some(pal.hover)
    } else {
        None
    };

    let primary_fg = if item.enabled { pal.fg_primary } else { pal.fg_tertiary };
    let secondary_fg = if item.enabled { pal.fg_secondary } else { pal.fg_tertiary };

    // 1. enabled（lucide Check / X，禁裸 Unicode 符号防 tofu）
    row.col(|ui| {
        if let Some(c) = bg {
            table::paint_row_bg(ui, c);
        }
        table::cell_pad(ui);
        let (rect, _) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::hover());
        let (ic, col) = if item.enabled {
            (Icon::Check, pal.success.fg)
        } else {
            (Icon::X, pal.fg_tertiary)
        };
        icon::draw(ui, ic, rect.center(), 13.0, col);
    });

    // 2. category
    row.col(|ui| {
        if let Some(c) = bg {
            table::paint_row_bg(ui, c);
        }
        table::cell_pad(ui);
        table::cell_label(ui, &item.d_category, secondary_fg);
    });

    // 3. signature（语义角色软色徽章 + 签名方截断）
    {
        let (_, resp) = row.col(|ui| {
            if let Some(c) = bg {
                table::paint_row_bg(ui, c);
            }
            table::cell_pad(ui);
            match item.sig_kind {
                SigKind::Valid => {
                    let r: RoleColors = pal.success;
                    widgets::badge(ui, sig_lbl.valid, r.fg, r.bg, r.border);
                    if !item.d_signer.is_empty() {
                        ui.add_space(4.0);
                        table::cell_label(ui, &item.d_signer, secondary_fg);
                    }
                }
                SigKind::Invalid => {
                    let r: RoleColors = pal.danger;
                    widgets::badge(ui, sig_lbl.invalid, r.fg, r.bg, r.border);
                }
                SigKind::Unsigned => {
                    let r: RoleColors = pal.warning;
                    widgets::badge(ui, sig_lbl.unsigned, r.fg, r.bg, r.border);
                }
                SigKind::NotVerified => {
                    table::cell_label(ui, "-", pal.fg_tertiary);
                }
            }
        });
        table::row_hover(resp, &item.d_signer);
    }

    // 4. entry（16px 图标 + 条目名）
    {
        let (_, resp) = row.col(|ui| {
            if let Some(c) = bg {
                table::paint_row_bg(ui, c);
            }
            table::cell_pad(ui);
            let img_opt = if item.has_image_path {
                Some(item.d_image_path.as_str())
            } else {
                None
            };
            icon_cache.icon_or_placeholder(ui, img_opt, 15.0);
            ui.add_space(5.0);
            table::cell_label(ui, &item.d_entry, primary_fg);
        });
        table::row_hover(resp, &item.d_entry);
    }

    // 5. image_path（等宽 + 悬停全文）
    {
        let (_, resp) = row.col(|ui| {
            if let Some(c) = bg {
                table::paint_row_bg(ui, c);
            }
            table::cell_pad(ui);
            table::cell_mono_label(ui, &item.d_image_path, secondary_fg);
        });
        table::row_hover(resp, &item.d_image_path);
    }

    // 6. launch_string（等宽 + 悬停全文）
    {
        let (_, resp) = row.col(|ui| {
            if let Some(c) = bg {
                table::paint_row_bg(ui, c);
            }
            table::cell_pad(ui);
            table::cell_mono_label(ui, &item.d_launch_string, pal.fg_tertiary);
        });
        table::row_hover(resp, &item.d_launch_string);
    }

    // 7. publisher
    {
        let (_, resp) = row.col(|ui| {
            if let Some(c) = bg {
                table::paint_row_bg(ui, c);
            }
            table::cell_pad(ui);
            table::cell_label(ui, &item.d_publisher, secondary_fg);
        });
        table::row_hover(resp, &item.d_publisher);
    }
}

// ── UI 辅助函数 ────────────────────────────────────────────

fn render_empty_state(ui: &mut egui::Ui, pal: &Palette, ic: Icon, title: &str, hint: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space(48.0);
        let (rect, _) = ui.allocate_exact_size(egui::Vec2::splat(44.0), egui::Sense::hover());
        icon::draw(ui, ic, rect.center(), 36.0, pal.fg_tertiary.gamma_multiply(0.6));
        ui.add_space(10.0);
        ui.label(
            egui::RichText::new(title)
                .font(fonts::section())
                .strong()
                .color(pal.fg_secondary),
        );
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(hint)
                .font(fonts::body())
                .color(pal.fg_tertiary),
        );
    });
}

fn render_signature_badge(ui: &mut egui::Ui, sig: &SignatureStatus, pal: &Palette) {
    match sig {
        SignatureStatus::Valid { signer } => {
            widgets::badge(
                ui,
                t!("autoruns.sig.valid").as_ref(),
                pal.success.fg,
                pal.success.bg,
                pal.success.border,
            );
            if !signer.is_empty() {
                ui.label(
                    egui::RichText::new(format!("({})", signer))
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                );
            }
        }
        SignatureStatus::Invalid { .. } => {
            widgets::badge(
                ui,
                t!("autoruns.sig.invalid").as_ref(),
                pal.danger.fg,
                pal.danger.bg,
                pal.danger.border,
            );
        }
        SignatureStatus::Unsigned => {
            widgets::badge(
                ui,
                t!("autoruns.sig.unsigned").as_ref(),
                pal.warning.fg,
                pal.warning.bg,
                pal.warning.border,
            );
        }
        SignatureStatus::NotVerified => {
            widgets::badge(
                ui,
                t!("autoruns.sig.not-verified").as_ref(),
                pal.neutral.fg,
                pal.neutral.bg,
                pal.neutral.border,
            );
        }
    }
}

fn detail_row(ui: &mut egui::Ui, label: &str, value: Option<&str>, mono: bool, pal: &Palette) {
    widgets::detail_kv_row(ui, label, value, mono, t!("common.click-copy").as_ref(), pal);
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

fn format_size(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{} B", bytes);
    }
    if bytes < 1024 * 1024 {
        return format!("{:.1} KB", bytes as f64 / 1024.0);
    }
    format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
}

fn phase_key(phase: &ScanPhase) -> &'static str {
    match phase {
        ScanPhase::RunningAutorunsc => "autoruns.phase.running-autorunsc",
        ScanPhase::ParsingCsv => "autoruns.phase.parsing-csv",
        ScanPhase::CheckingFiles => "autoruns.phase.checking-files",
        ScanPhase::EvaluatingRisk => "autoruns.phase.evaluating-risk",
        ScanPhase::VerifyingSignatures => "autoruns.phase.verifying-signatures",
        ScanPhase::Complete => "autoruns.phase.complete",
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn write_csv(path: &Path, items: &[AutorunItem]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::File::create(path)?;
    // UTF-8 BOM 方便 Excel 直接打开中文不乱码
    f.write_all(&[0xEF, 0xBB, 0xBF])?;
    writeln!(
        f,
        "category,entry,enabled,location,image_path,launch_string,publisher,risk,signature,md5,sha256"
    )?;
    for d in items {
        let sig_kind = match d.signature {
            SignatureStatus::Valid { .. } => "valid",
            SignatureStatus::Invalid { .. } => "invalid",
            SignatureStatus::Unsigned => "unsigned",
            SignatureStatus::NotVerified => "not_verified",
        };
        writeln!(
            f,
            "{},{},{},{},{},{},{},{:?},{},{},{}",
            csv_escape(&d.category),
            csv_escape(&d.entry),
            d.enabled,
            csv_escape(&d.location),
            csv_escape(d.image_path.as_deref().unwrap_or("")),
            csv_escape(d.launch_string.as_deref().unwrap_or("")),
            csv_escape(&d.publisher),
            d.risk,
            sig_kind,
            csv_escape(d.md5.as_deref().unwrap_or("")),
            csv_escape(d.sha256.as_deref().unwrap_or("")),
        )?;
    }
    Ok(())
}
