use std::time::Duration;

use eframe::egui;
use irtool_service::context::AppContext;
use irtool_service::event_bus::AppEvent;
use irtool_service::services::autoruns::AutorunsService;
use irtool_service::services::monitor::MonitorService;
use irtool_service::services::tools::ToolsService;
use irtool_service::types::AutorunItem;
use irtool_service::types::ToolStatus;

use crate::design::fonts;
use crate::design::icon::{self as design_icon, Icon};
use crate::design::theme as dtheme;
use crate::design::tokens::metrics;
use crate::design::widgets::{self as dwidgets, ModalConfig};
use crate::event_bridge::EventBridge;
use crate::nav::Page;
use crate::pages::{
    autoruns::AutorunsPageState,
    browser_forensics::BrowserForensicsPageState,
    database::{DatabasePageState, DbRefresh},
    monitor::{MonitorPageState, MonitorRefresh},
    network::{DetailDock, NetworkPageState},
    process::{ProcessNavTarget, ProcessPageState},
    settings::{SettingsPageState, SettingsRefresh},
    sysmon::{SysmonPageState, SysmonRefresh},
    workspace::{WorkspacePageState, WorkspaceRefresh},
};
use crate::theme;

/// The main egui application struct.
pub struct IrtoolApp {
    // Infrastructure
    pub ctx: AppContext,
    pub rt: tokio::runtime::Runtime,
    pub event_bridge: EventBridge,

    // Navigation
    pub current_page: Page,
    /// 侧栏展开态（图标+文字 / 纯图标；session 内记忆）。
    pub sidebar_expanded: bool,

    // Global state
    pub is_admin: bool,
    theme_applied: bool,

    // Startup dialogs
    tools_check_open: bool,
    tools_status: Vec<ToolStatus>,
    tools_downloading: bool,
    tools_download_progress: std::collections::HashMap<String, u8>,
    tools_download_error: Option<String>,
    tools_download_done: bool,
    tools_refresh_tx: std::sync::mpsc::Sender<Vec<ToolStatus>>,
    tools_refresh_rx: std::sync::mpsc::Receiver<Vec<ToolStatus>>,

    // Per-page state
    pub network: NetworkPageState,
    pub process: ProcessPageState,
    pub autoruns: AutorunsPageState,
    pub browser_forensics: BrowserForensicsPageState,
    pub sysmon: SysmonPageState,
    pub monitor: MonitorPageState,
    pub database: DatabasePageState,
    pub workspace: WorkspacePageState,
    pub settings: SettingsPageState,

    // P7 独立告警弹窗（多视口）
    alert_popup: crate::alert_popup::AlertPopupManager,

    // Async data refresh channels
    autoruns_refresh_tx: std::sync::mpsc::Sender<Vec<AutorunItem>>,
    autoruns_refresh_rx: std::sync::mpsc::Receiver<Vec<AutorunItem>>,
    sysmon_refresh_rx: std::sync::mpsc::Receiver<SysmonRefresh>,
    monitor_refresh_rx: std::sync::mpsc::Receiver<MonitorRefresh>,
    database_refresh_rx: std::sync::mpsc::Receiver<DbRefresh>,
    workspace_refresh_rx: std::sync::mpsc::Receiver<WorkspaceRefresh>,
    settings_refresh_rx: std::sync::mpsc::Receiver<SettingsRefresh>,

    // Exit / background mode
    exit_check_pending: bool,
    is_background_mode: bool,
    exit_check_tx: std::sync::mpsc::Sender<bool>,
    exit_check_rx: std::sync::mpsc::Receiver<bool>,
    /// 为 true 时允许窗口关闭（跳过 CancelClose 拦截）。
    force_exit: bool,
    /// 后台监控运行中关闭窗口的确认对话框是否打开。
    exit_confirm_open: bool,

    // System tray
    #[allow(dead_code)]
    tray_icon: Option<tray_icon::TrayIcon>,
    tray_show_id: muda::MenuId,
    tray_quit_id: muda::MenuId,
    /// 托盘"退出"菜单设置的原子标志。窗口隐藏后 update() 不被调用，
    /// 需要通过原子标志在 update() 恢复执行时传递 force_exit 状态。
    force_exit_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// 标记 set_event_handler 是否已设置。
    tray_handler_set: bool,
    /// 日志 non_blocking guard，进程退出时 drop 以 flush 缓冲区。
    #[allow(dead_code)]
    log_guard: Option<tracing_appender::non_blocking::WorkerGuard>,
    /// 单实例互斥锁 guard，进程退出前持有以防止多实例。
    #[allow(dead_code)]
    single_instance_guard: Option<crate::single_instance::SingleInstanceGuard>,
}

impl IrtoolApp {
    pub fn new(
        ctx: AppContext,
        event_bridge: EventBridge,
        rt: tokio::runtime::Runtime,
        log_guard: tracing_appender::non_blocking::WorkerGuard,
        single_instance_guard: crate::single_instance::SingleInstanceGuard,
    ) -> Self {
        let is_admin = is_running_as_admin();

        // 主题/语言运行时初始化：读取 config/ui-state.json（无文件 → System / zh-CN），
        // System 按注册表 AppsUseLightTheme 解析；语言同路加载并应用 rust-i18n locale
        // （须在 create_tray 之前，保证托盘菜单文本使用启动语言）。
        let ui_state = dtheme::load_state(&ctx.app_dirs.config_dir());
        dtheme::init(ui_state.theme);
        dtheme::set_language(ui_state.language);

        let (autoruns_refresh_tx, autoruns_refresh_rx) = std::sync::mpsc::channel::<Vec<AutorunItem>>();
        let (sysmon_refresh_tx, sysmon_refresh_rx) = std::sync::mpsc::channel::<SysmonRefresh>();
        let (monitor_refresh_tx, monitor_refresh_rx) = std::sync::mpsc::channel::<MonitorRefresh>();
        let (database_refresh_tx, database_refresh_rx) = std::sync::mpsc::channel::<DbRefresh>();
        let (workspace_refresh_tx, workspace_refresh_rx) = std::sync::mpsc::channel::<WorkspaceRefresh>();
        let (settings_refresh_tx, settings_refresh_rx) = std::sync::mpsc::channel::<SettingsRefresh>();
        let (exit_check_tx, exit_check_rx) = std::sync::mpsc::channel::<bool>();

        let mut autoruns = AutorunsPageState::default();
        autoruns.refresh_tx = Some(autoruns_refresh_tx.clone());
        autoruns.load_table_state(&ctx.app_dirs.config_dir());

        let mut sysmon = SysmonPageState::default();
        sysmon.refresh_tx = Some(sysmon_refresh_tx);
        sysmon.load_table_state(&ctx.app_dirs.config_dir());
        // Kick off initial status / config fetch.
        sysmon.refresh_status(&ctx, rt.handle());

        let mut monitor = MonitorPageState::default();
        monitor.refresh_tx = Some(monitor_refresh_tx);
        monitor.trigger_config_load(&ctx, rt.handle());

        // 进程页：首次加载快照 + 恢复表格列宽/密度/排序
        let mut process = ProcessPageState::default();
        process.load_table_state(&ctx.app_dirs.config_dir());
        process.trigger_refresh(&ctx, rt.handle());

        let mut database = DatabasePageState::default();
        database.refresh_tx = Some(database_refresh_tx);
        database.load_table_state(&ctx.app_dirs.config_dir());
        database.trigger_initial_load(&ctx, rt.handle());

        let mut workspace = WorkspacePageState::default();
        workspace.refresh_tx = Some(workspace_refresh_tx);
        workspace.load_persisted(&ctx.app_dirs.config_dir());

        let mut settings = SettingsPageState::default();
        settings.refresh_tx = Some(settings_refresh_tx);

        // network / browser_forensics 页：启动时恢复表格持久化状态
        let mut network = NetworkPageState::default();
        network.load_table_state(&ctx.app_dirs.config_dir());

        let mut browser_forensics = BrowserForensicsPageState::default();
        browser_forensics.load_table_state(&ctx.app_dirs.config_dir());

        // 启动时检测外部工具是否缺失（参考主 UI AppShell 的逻辑）
        let (tools_refresh_tx, tools_refresh_rx) = std::sync::mpsc::channel::<Vec<ToolStatus>>();
        let ctx_for_tools = ctx.clone();
        let tools_tx_for_spawn = tools_refresh_tx.clone();
        rt.handle().spawn(async move {
            let svc = ToolsService { ctx: &ctx_for_tools };
            let result = svc.check().await.unwrap_or_default();
            let _ = tools_tx_for_spawn.send(result);
        });

        // 创建系统托盘图标（用于后台模式恢复窗口）
        let (tray_icon, tray_show_id, tray_quit_id) = create_tray();

        let force_exit_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

        Self {
            ctx,
            rt,
            event_bridge,
            current_page: Page::Network,
            sidebar_expanded: false,
            is_admin,
            theme_applied: false,
            tools_check_open: false,
            tools_status: Vec::new(),
            tools_downloading: false,
            tools_download_progress: std::collections::HashMap::new(),
            tools_download_error: None,
            tools_download_done: false,
            tools_refresh_tx,
            tools_refresh_rx,
            network,
            process,
            autoruns,
            browser_forensics,
            sysmon,
            monitor,
            database,
            workspace,
            settings,
            alert_popup: crate::alert_popup::AlertPopupManager::default(),
            autoruns_refresh_tx,
            autoruns_refresh_rx,
            sysmon_refresh_rx,
            monitor_refresh_rx,
            database_refresh_rx,
            workspace_refresh_rx,
            settings_refresh_rx,
            exit_check_pending: false,
            is_background_mode: false,
            exit_check_tx,
            exit_check_rx,
            force_exit: false,
            exit_confirm_open: false,
            tray_icon,
            tray_show_id,
            tray_quit_id,
            force_exit_flag,
            tray_handler_set: false,
            log_guard: Some(log_guard),
            single_instance_guard: Some(single_instance_guard),
        }
    }

    fn handle_event(&mut self, event: AppEvent, ctx: &egui::Context) {
        match event {
            AppEvent::NetworkSnapshot(payload) => {
                self.network.handle_snapshot(payload);
            }
            AppEvent::NetworkError(err) => {
                self.network.handle_error(err);
            }
            AppEvent::NetworkEnrichment(enrichment) => {
                self.network.handle_enrichment(enrichment);
            }
            AppEvent::MonitorAlert(alert) => {
                tracing::info!(
                    "monitor alert: rule={}, event={}, key={}",
                    alert.rule_name,
                    alert.event_type,
                    alert.key_field
                );
                self.monitor.push_alert(&alert);
                let dur = self.monitor.config.notify_config.popup_duration_secs;
                self.alert_popup.on_alert(&alert, dur);
            }
            AppEvent::BrowserMaliciousConnection(payload) => {
                tracing::info!(
                    "browser malicious connection: process={}, pid={}, domain={}, ip={}",
                    payload.process_name,
                    payload.pid,
                    payload.domain,
                    payload.ip,
                );
                self.browser_forensics
                    .on_malicious_connection(payload, &self.ctx, self.rt.handle());
            }
            AppEvent::ExtensionAttribution(payload) => {
                tracing::info!(
                    "extension attribution: {} {} → {} (ext={:?})",
                    payload.method,
                    payload.url,
                    payload.attribution_status,
                    payload.extension_name,
                );
                self.browser_forensics.push_extension_event(payload);
            }
            AppEvent::AutorunsProgress(p) => {
                self.autoruns.handle_scan_progress(p);
            }
            AppEvent::AutorunsSignatureProgress(p) => {
                self.autoruns.handle_signature_progress(p);
            }
            AppEvent::AutorunsHashProgress(p) => {
                self.autoruns.handle_hash_progress(p);
            }
            AppEvent::AutorunsScanComplete { count } => {
                self.autoruns.handle_scan_complete(count);
                // Spawn async data refresh; result arrives via channel
                let ctx_clone = self.ctx.clone();
                let tx = self.autoruns_refresh_tx.clone();
                // Also refresh workspace's autoruns data so the workspace tab stays in sync
                let ws_tx = self.workspace.refresh_tx.clone();
                self.rt.handle().spawn(async move {
                    let items = AutorunsService { ctx: &ctx_clone }
                        .get_result()
                        .await
                        .unwrap_or_default();
                    let _ = tx.send(items.clone());
                    if let Some(ws_tx) = ws_tx {
                        let _ = ws_tx.send(WorkspaceRefresh {
                            autorun_items: Some(items),
                            ..Default::default()
                        });
                    }
                });
            }
            AppEvent::AutorunsScanCancelled(task_id) => {
                self.autoruns.handle_scan_cancelled(task_id);
            }
            AppEvent::AutorunsScanFailed { task_id, error } => {
                self.autoruns.handle_scan_failed(task_id, error);
            }
            AppEvent::SysmonEvent(ev) => {
                self.sysmon.handle_sysmon_event(*ev);
            }
            AppEvent::PcapEvent(ev) => {
                self.sysmon.handle_pcap_event(ev);
            }
            AppEvent::ToolsDownloadProgress {
                tool_id,
                downloaded,
                total,
            } => {
                if total > 0 {
                    let pct = ((downloaded as f64 / total as f64) * 100.0) as u8;
                    self.tools_download_progress.insert(tool_id, pct);
                }
            }
            AppEvent::ToolsDownloadError { tool_id, error } => {
                let label = tool_label(&tool_id);
                let entry = format!("{}: {}", label, error);
                self.tools_download_error = Some(match self.tools_download_error.take() {
                    Some(prev) => format!("{}\n{}", prev, entry),
                    None => entry,
                });
            }
            AppEvent::ToolsDownloadComplete { errors } => {
                self.tools_downloading = false;
                self.tools_download_done = true;
                if errors == 0 {
                    self.tools_download_error = None;
                }
                // 下载完成后重新检测工具状态
                let ctx_clone = self.ctx.clone();
                let tx = self.tools_refresh_tx.clone();
                self.rt.handle().spawn(async move {
                    let svc = ToolsService { ctx: &ctx_clone };
                    let result = svc.check().await.unwrap_or_default();
                    let _ = tx.send(result);
                });
            }
            AppEvent::CloseRequested => {
                tracing::info!("close requested, shutting down");
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    /// 外部工具检测弹窗（Design v2 统一三段式模态弹窗：居中 + 遮罩 + 工具卡片 + 主次按钮）。
    fn render_tools_check(&mut self, ctx: &egui::Context) {
        if !self.tools_check_open {
            return;
        }
        let pal = dtheme::palette();
        let mut open = self.tools_check_open;
        let mut close_clicked = false;
        let mut recheck_clicked = false;
        let mut download_clicked = false;
        let mut relaunch_clicked = false;
        let title = rust_i18n::t!("shell.tools.title");
        let intro = rust_i18n::t!("shell.tools.intro");
        let source = rust_i18n::t!("shell.tools.source");

        dwidgets::show_modal(
            ctx,
            &pal,
            ModalConfig {
                id: "irtool_modal_tools_check",
                title: title.as_ref(),
                icon: Some(Icon::Download),
                icon_color: Some(pal.accent),
                width: 472.0,
                footer_hint: Some(source.as_ref()),
            },
            &mut open,
            |ui| {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(intro.as_ref())
                            .font(fonts::table())
                            .color(pal.fg_secondary),
                    )
                    .wrap(),
                );
                ui.add_space(4.0);

                if self.tools_status.is_empty() {
                    let checking = rust_i18n::t!("shell.tools.checking");
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            egui::RichText::new(checking.as_ref())
                                .font(fonts::table())
                                .color(pal.fg_tertiary),
                        );
                    });
                } else {
                    for tool in &self.tools_status {
                        let role = if tool.installed {
                            pal.success
                        } else if tool.optional {
                            pal.neutral
                        } else {
                            pal.warning
                        };
                        let tile_icon = if tool.installed {
                            Icon::Check
                        } else if tool.optional {
                            Icon::Shield
                        } else {
                            Icon::Bell
                        };
                        egui::Frame::new()
                            .fill(pal.bg_subtle)
                            .stroke(egui::Stroke::new(1.0, pal.border))
                            .corner_radius(egui::CornerRadius::same(metrics::RADIUS_CTRL))
                            .inner_margin(egui::Margin::symmetric(12, 10))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 10.0;
                                    // 左侧 28×28 状态图标块
                                    let (tile_r, _) =
                                        ui.allocate_exact_size(egui::Vec2::splat(28.0), egui::Sense::hover());
                                    let rad = egui::CornerRadius::same(metrics::RADIUS_CTRL);
                                    ui.painter().rect_filled(tile_r, rad, role.bg);
                                    ui.painter().rect_stroke(
                                        tile_r,
                                        rad,
                                        egui::Stroke::new(1.0, role.border),
                                        egui::StrokeKind::Inside,
                                    );
                                    design_icon::draw(ui, tile_icon, tile_r.center(), 14.0, role.fg);

                                    // 中间名称 + 详情
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 2.0;
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;
                                            ui.label(
                                                egui::RichText::new(tool_label(&tool.id))
                                                    .font(fonts::control())
                                                    .strong()
                                                    .color(pal.fg_primary),
                                            );
                                            if tool.optional {
                                                let optional = rust_i18n::t!("shell.tools.optional");
                                                egui::Frame::new()
                                                    .fill(pal.bg_elev2)
                                                    .corner_radius(egui::CornerRadius::same(4))
                                                    .inner_margin(egui::Margin::symmetric(5, 1))
                                                    .show(ui, |ui| {
                                                        ui.label(
                                                            egui::RichText::new(optional.as_ref())
                                                                .font(fonts::caption())
                                                                .color(pal.fg_tertiary),
                                                        );
                                                    });
                                            }
                                        });
                                        let missing = rust_i18n::t!("shell.tools.missing");
                                        let detail = if tool.installed {
                                            format!(
                                                "v{} — {}",
                                                tool.version.as_deref().unwrap_or("?"),
                                                tool.files.join(", ")
                                            )
                                        } else {
                                            format!("{}: {}", missing.as_ref(), tool.missing_files.join(", "))
                                        };
                                        ui.label(
                                            egui::RichText::new(detail)
                                                .font(fonts::mono_caption())
                                                .color(pal.fg_tertiary),
                                        );
                                    });

                                    // 右侧状态徽章
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        let badge_text = if tool.installed {
                                            rust_i18n::t!("common.installed")
                                        } else if tool.optional {
                                            rust_i18n::t!("shell.tools.optional")
                                        } else {
                                            rust_i18n::t!("shell.tools.missing")
                                        };
                                        dwidgets::badge(ui, badge_text.as_ref(), role.fg, role.bg, role.border);
                                    });
                                });
                            });
                    }
                }

                // 下载进度
                if self.tools_downloading && !self.tools_download_progress.is_empty() {
                    ui.add_space(4.0);
                    let entries: Vec<u8> = self.tools_download_progress.values().copied().collect();
                    let overall = if entries.is_empty() {
                        0
                    } else {
                        entries.iter().map(|&v| v as u32).sum::<u32>() / entries.len() as u32
                    };
                    ui.label(
                        egui::RichText::new(rust_i18n::t!("shell.tools.downloading", percent = overall).as_ref())
                            .font(fonts::caption())
                            .color(pal.fg_secondary),
                    );
                    let progress = overall as f32 / 100.0;
                    ui.add(egui::ProgressBar::new(progress).desired_width(ui.available_width()));
                }

                // 下载完成提示
                if self.tools_download_done && !self.tools_downloading {
                    ui.add_space(2.0);
                    if self.tools_download_error.is_none() {
                        let done = rust_i18n::t!("shell.tools.download-done");
                        egui::Frame::new()
                            .fill(pal.success.bg)
                            .stroke(egui::Stroke::new(1.0, pal.success.border))
                            .inner_margin(egui::Margin::symmetric(10, 8))
                            .corner_radius(egui::CornerRadius::same(metrics::RADIUS_CTRL))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    egui::RichText::new(done.as_ref())
                                        .font(fonts::caption())
                                        .color(pal.success.fg),
                                );
                            });
                    } else {
                        let partial = rust_i18n::t!("shell.tools.partial-failed");
                        let msg = format!(
                            "{}\n{}",
                            partial.as_ref(),
                            self.tools_download_error.as_deref().unwrap_or("")
                        );
                        egui::Frame::new()
                            .fill(pal.danger.bg)
                            .stroke(egui::Stroke::new(1.0, pal.danger.border))
                            .inner_margin(egui::Margin::symmetric(10, 8))
                            .corner_radius(egui::CornerRadius::same(metrics::RADIUS_CTRL))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    egui::RichText::new(msg)
                                        .font(fonts::caption())
                                        .color(pal.danger.fg),
                                );
                            });
                    }
                }

                // 错误信息（下载中）
                if self.tools_downloading {
                    if let Some(ref err) = self.tools_download_error {
                        ui.add_space(2.0);
                        let failed = rust_i18n::t!("shell.tools.download-failed");
                        let msg = format!("{}\n{}", failed.as_ref(), err);
                        egui::Frame::new()
                            .fill(pal.danger.bg)
                            .stroke(egui::Stroke::new(1.0, pal.danger.border))
                            .inner_margin(egui::Margin::symmetric(10, 8))
                            .corner_radius(egui::CornerRadius::same(metrics::RADIUS_CTRL))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    egui::RichText::new(msg)
                                        .font(fonts::caption())
                                        .color(pal.danger.fg),
                                );
                            });
                    }
                }
            },
            |ui| {
                // right_to_left：最右侧放主操作按钮
                let relaunch = rust_i18n::t!("shell.tools.relaunch");
                let recheck = rust_i18n::t!("shell.tools.recheck");
                let download_missing = rust_i18n::t!("shell.tools.download-missing");
                let close = rust_i18n::t!("shell.tools.close");

                let missing = self.tools_status.iter().any(|t| !t.installed);
                if self.tools_download_done && !self.tools_downloading && self.tools_download_error.is_none() {
                    if dwidgets::flat_button(
                        ui,
                        Some(Icon::Refresh),
                        relaunch.as_ref(),
                        pal.accent,
                        pal.accent_hover(),
                        pal.on_accent,
                        None,
                        true,
                    )
                    .clicked()
                    {
                        relaunch_clicked = true;
                    }
                } else if missing
                    && !self.tools_downloading
                    && !self.tools_download_done
                    && dwidgets::flat_button(
                        ui,
                        Some(Icon::Download),
                        download_missing.as_ref(),
                        pal.accent,
                        pal.accent_hover(),
                        pal.on_accent,
                        None,
                        true,
                    )
                    .clicked()
                {
                    download_clicked = true;
                }

                if dwidgets::flat_button(
                    ui,
                    None,
                    recheck.as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border_ctrl),
                    !self.tools_downloading,
                )
                .clicked()
                {
                    recheck_clicked = true;
                }

                if dwidgets::flat_button(
                    ui,
                    None,
                    close.as_ref(),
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
            self.tools_download_done = false;
            open = false;
        }

        if recheck_clicked {
            self.tools_download_done = false;
            let ctx_clone = self.ctx.clone();
            let tx = self.tools_refresh_tx.clone();
            self.tools_download_error = None;
            self.rt.handle().spawn(async move {
                let svc = ToolsService { ctx: &ctx_clone };
                let result = svc.check().await.unwrap_or_default();
                let _ = tx.send(result);
            });
        }

        if download_clicked {
            let missing: Vec<String> = self
                .tools_status
                .iter()
                .filter(|t| !t.installed)
                .map(|t| t.id.clone())
                .collect();
            if !missing.is_empty() {
                self.tools_downloading = true;
                self.tools_download_done = false;
                self.tools_download_progress.clear();
                self.tools_download_error = None;
                let ctx_clone = self.ctx.clone();
                self.rt.handle().spawn(async move {
                    let svc = ToolsService { ctx: &ctx_clone };
                    if let Err(e) = svc.download(missing).await {
                        tracing::error!("下载工具失败: {}", e);
                    }
                });
            }
        }

        if relaunch_clicked {
            // 退出后台模式
            let ctx_clone = self.ctx.clone();
            self.rt.handle().spawn(async move {
                let _ = irtool_service::services::app::AppService { ctx: &ctx_clone }
                    .force_quit()
                    .await;
            });

            // 释放单实例锁，通过 ShellExecuteW Win32 API 启动新实例
            // ShellExecuteW 原生 UTF-16 编码，完美支持中文/Unicode 路径
            self.single_instance_guard = None;
            let current_exe = std::env::current_exe().ok();

            #[cfg(windows)]
            {
                use windows::core::PCWSTR;
                use windows::Win32::UI::Shell::ShellExecuteW;
                use windows::Win32::UI::WindowsAndMessaging::SW_NORMAL;

                if let Some(exe_path) = current_exe {
                    let verb: Vec<u16> = "open\0".encode_utf16().collect();
                    let file: Vec<u16> = exe_path
                        .to_string_lossy()
                        .as_ref()
                        .encode_utf16()
                        .chain(std::iter::once(0))
                        .collect();
                    unsafe {
                        let _ = ShellExecuteW(
                            None,
                            PCWSTR(verb.as_ptr()),
                            PCWSTR(file.as_ptr()),
                            PCWSTR::null(),
                            PCWSTR::null(),
                            SW_NORMAL,
                        );
                    }
                }
            }

            #[cfg(not(windows))]
            {
                if let Some(exe_path) = current_exe {
                    let _ = std::process::Command::new(&exe_path).spawn();
                }
            }

            self.force_exit = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }

        self.tools_check_open = open;
    }

    /// 标记当前处于软件渲染（WARP / 纯 CPU），降低高频事件流重绘密度。
    pub fn set_software_renderer(&mut self, is_software: bool) {
        let ms = if is_software {
            crate::event_bridge::SOFTWARE_REPAINT_INTERVAL_MS
        } else {
            crate::event_bridge::HARDWARE_REPAINT_INTERVAL_MS
        };
        self.event_bridge.set_min_repaint_interval_ms(ms);
    }

    /// 请求退出：异步检查后台监控模式，根据结果决定隐藏到托盘或直接退出。
    pub fn request_exit(&mut self) {
        if self.exit_check_pending {
            return;
        }
        self.exit_check_pending = true;
        let ctx_clone = self.ctx.clone();
        let tx = self.exit_check_tx.clone();
        self.rt.spawn(async move {
            let svc = MonitorService { ctx: &ctx_clone };
            let is_bg = svc.is_background().await.unwrap_or(false);
            let _ = tx.send(is_bg);
        });
    }
}

/// 工具 ID 到中文显示名称的映射（与主 UI TOOL_LABELS 一致）。
fn tool_label(id: &str) -> &str {
    match id {
        "autoruns" => "Autoruns",
        "sigcheck" => "Sigcheck",
        "sysmon" => "Sysmon",
        _ => id,
    }
}

impl IrtoolApp {
    /// 主 UI 帧渲染逻辑（由 `eframe::App::ui` 与纯 CPU `softbuffer` 兜底后端共享）。
    pub fn render_ui(&mut self, ui: &mut egui::Ui) {
        // eframe 0.36: App::update(ctx) -> App::ui(&mut Ui)，Context 从 Ui 取。
        let ctx = ui.ctx().clone();

        // 拦截窗口关闭请求：检查后台模式后决定隐藏到托盘或退出
        if ctx.input(|i| i.viewport().close_requested()) && !self.force_exit {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.request_exit();
        }

        // 检查托盘"退出"菜单设置的原子标志
        if self.force_exit_flag.load(std::sync::atomic::Ordering::SeqCst) {
            self.force_exit = true;
            self.force_exit_flag.store(false, std::sync::atomic::Ordering::SeqCst);
        }

        // 首次 update：设置托盘事件处理器，直接用 Win32 API 操作窗口
        // （窗口被 Visible(false) 隐藏后 update() 不被调用，不能依赖缓冲区方式）
        if !self.tray_handler_set {
            self.tray_handler_set = true;
            let force_exit_flag = self.force_exit_flag.clone();
            let show_id = self.tray_show_id.clone();
            let quit_id = self.tray_quit_id.clone();

            // 托盘图标事件（双击恢复窗口）
            // 注意：set_event_handler 是进程级全局静态函数，后续调用会静默替换之前的处理器。
            // tray_handler_set 标志仅防止同一实例重复设置，无法阻止外部代码覆盖。
            tray_icon::TrayIconEvent::set_event_handler(Some(move |event| {
                if let tray_icon::TrayIconEvent::DoubleClick {
                    button: tray_icon::MouseButton::Left,
                    ..
                } = event
                {
                    show_and_activate_window();
                }
            }));

            // 托盘菜单事件（显示窗口 / 退出）
            muda::MenuEvent::set_event_handler(Some(move |event: muda::MenuEvent| {
                if event.id == show_id {
                    show_and_activate_window();
                } else if event.id == quit_id {
                    force_exit_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    show_and_activate_window();
                    post_close_to_window();
                }
            }));
        }

        // Apply theme on first update (when we have the real egui context)
        if !self.theme_applied {
            theme::apply(&ctx);
            self.theme_applied = true;
            self.event_bridge.attach_context(ctx.clone());
        }

        // 0. 全屏底层填充：防止 Panel 之间因 DPI 缩放/对齐产生缝隙，露出 eframe 默认深色背景。
        let screen = ctx.viewport_rect();
        ctx.layer_painter(egui::LayerId::background())
            .rect_filled(screen, 0.0, theme::bg_primary());

        // 1. Drain events from EventBus
        for event in self.event_bridge.drain() {
            self.handle_event(event, &ctx);
        }

        // 1b. Drain autoruns data refresh results
        while let Ok(items) = self.autoruns_refresh_rx.try_recv() {
            self.autoruns.replace_items(items);
        }

        // 1c. Drain sysmon async refresh results
        while let Ok(r) = self.sysmon_refresh_rx.try_recv() {
            self.sysmon.apply_refresh(r);
        }

        // 1d. Drain monitor async refresh results
        while let Ok(r) = self.monitor_refresh_rx.try_recv() {
            self.monitor.apply_refresh(r);
        }

        // 1e. Drain database async refresh results
        while let Ok(r) = self.database_refresh_rx.try_recv() {
            self.database.apply_refresh(r);
        }

        // 1f. Drain workspace async refresh results
        while let Ok(r) = self.workspace_refresh_rx.try_recv() {
            self.workspace.apply_refresh(r);
        }

        // 1g. Drain settings async refresh results
        while let Ok(r) = self.settings_refresh_rx.try_recv() {
            self.settings.apply_refresh(r);
        }

        // 1h. Drain tools check results — 缺失则弹窗
        while let Ok(statuses) = self.tools_refresh_rx.try_recv() {
            let was_downloading = self.tools_downloading;
            self.tools_status = statuses.clone();
            if was_downloading {
                // 下载完成后的重新检测，不自动关闭弹窗，让用户看到结果
            } else if statuses.iter().any(|t| !t.installed) {
                self.tools_check_open = true;
            }
        }

        // 1i. Drain exit background-mode check results
        while let Ok(is_bg) = self.exit_check_rx.try_recv() {
            self.exit_check_pending = false;
            self.is_background_mode = is_bg;
            if is_bg {
                // 后台监控运行中 → 弹确认框，不直接隐藏
                self.exit_confirm_open = true;
            } else {
                // 无后台监控 → 直接退出
                self.force_exit = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }

        // 1b. 8 向边缘 resize（decorations=false 后系统边框消失，统一归口 layout.rs）
        crate::layout::handle_window_edge_resize(&ctx);

        // 2. Top bar（Design v2 壳体：bg_base 冷灰底，满高 38px，右侧窗口控制贴边无多余留白）
        egui::Panel::top("topbar")
            .exact_size(metrics::TOPBAR_H)
            .frame(dtheme::shell_panel_frame(egui::Margin::ZERO))
            .show_separator_line(false)
            .show(ui, |ui| {
                self.render_topbar(ui);
            });

        // 3. Navigation rail（方案 A：bg_base 冷灰壳底 + 38×38 圆角浮卡选中态）
        let rail_target = if self.sidebar_expanded {
            metrics::RAIL_EXPANDED_W
        } else {
            metrics::RAIL_W
        };
        let rail_w = ctx.animate_value_with_time(egui::Id::new("sidebar_width"), rail_target, 0.12);
        egui::Panel::left("sidebar")
            .resizable(false)
            .exact_size(rail_w)
            .frame(dtheme::shell_panel_frame(egui::Margin::ZERO))
            .show_separator_line(false)
            .show(ui, |ui| {
                self.render_sidebar(ui);
            });

        // 4. Stats bar（Design v2：bg_base 壳底，28px 数学垂直居中）
        if matches!(
            self.current_page,
            Page::Network
                | Page::Process
                | Page::Autoruns
                | Page::BrowserForensics
                | Page::Sysmon
                | Page::Database
                | Page::Workspace
        ) {
            egui::Panel::bottom("stats_bar")
                .exact_size(metrics::STATUSBAR_H)
                .frame(dtheme::shell_panel_frame(egui::Margin::symmetric(12, 0)))
                .show_separator_line(true)
                .show(ui, |ui| {
                    ui.horizontal_centered(|ui| match self.current_page {
                        Page::Network => {
                            let (total, hist) = self.network.row_counts();
                            let text = if hist > 0 {
                                rust_i18n::t!(
                                    "network.stats.count-history",
                                    total = total.to_string(),
                                    history = hist.to_string()
                                )
                            } else {
                                rust_i18n::t!("network.stats.count", total = total.to_string())
                            };
                            ui.label(
                                egui::RichText::new(text.as_ref())
                                    .font(fonts::caption())
                                    .color(dtheme::palette().fg_secondary),
                            );
                        }
                        Page::Process => self.process.render_stats_bar(ui),
                        Page::Autoruns => self.autoruns.render_stats_bar(ui),
                        Page::BrowserForensics => self.browser_forensics.render_stats_bar(ui),
                        Page::Sysmon => self.sysmon.render_stats_bar(ui),
                        Page::Database => self.database.render_stats_bar(ui),
                        Page::Workspace => self.workspace.render_stats_bar(ui),
                        _ => {}
                    });
                });
        }

        // 4b. Detail panel (bottom, above stats bar — declared after so it stacks above)
        if self.current_page == Page::Network && self.network.detail_visible {
            // 详情可切右/底（Design v2 零外边距全铺三段式：固定顶栏 + 自适应内容区 + 固定底栏）
            let pal = dtheme::palette();
            let frame = egui::Frame::new()
                .fill(pal.bg_elev1)
                .inner_margin(egui::Margin::ZERO)
                .outer_margin(egui::Margin::ZERO)
                .stroke(egui::Stroke::NONE);
            match self.network.detail_dock {
                DetailDock::Right => {
                    egui::Panel::right("detail_panel_right")
                        .default_size(368.0)
                        .size_range(300.0..=580.0)
                        .resizable(true)
                        .frame(frame)
                        .show_separator_line(true)
                        .show(ui, |ui| {
                            // 顶部 1px border 与主工作区页片顶缘齐平
                            let top_r = ui.max_rect();
                            ui.painter().hline(
                                top_r.x_range(),
                                top_r.top() + 0.5,
                                egui::Stroke::new(1.0, pal.border),
                            );
                            self.network.render_detail_panel(ui, &self.ctx, self.rt.handle());
                        });
                }
                DetailDock::Bottom => {
                    egui::Panel::bottom("detail_panel_bottom")
                        .default_size(240.0)
                        .size_range(190.0..=440.0)
                        .resizable(true)
                        .frame(frame)
                        .show_separator_line(true)
                        .show(ui, |ui| {
                            self.network.render_detail_panel(ui, &self.ctx, self.rt.handle());
                        });
                }
            }
        } else if self.current_page == Page::Process
            && self.process.detail_visible
            && self.process.selected_pid.is_some()
        {
            let frame = theme::panel_frame(egui::Margin::symmetric(8, 4));
            match self.process.detail_dock {
                DetailDock::Right => {
                    egui::Panel::right("process_detail_panel_right")
                        .default_size(420.0)
                        .size_range(320.0..=680.0)
                        .resizable(true)
                        .frame(frame)
                        .show(ui, |ui| {
                            self.process
                                .render_detail_panel(ui, &self.ctx, self.rt.handle(), &self.sysmon.events);
                        });
                }
                DetailDock::Bottom => {
                    egui::Panel::bottom("process_detail_panel_bottom")
                        .default_size(280.0)
                        .size_range(160.0..=520.0)
                        .resizable(true)
                        .frame(frame)
                        .show(ui, |ui| {
                            self.process
                                .render_detail_panel(ui, &self.ctx, self.rt.handle(), &self.sysmon.events);
                        });
                }
            }
        } else if self.current_page == Page::Autoruns
            && self.autoruns.detail_visible
            && self.autoruns.selected_id.is_some()
        {
            let frame = theme::panel_frame(egui::Margin::symmetric(8, 4));
            match self.autoruns.detail_dock {
                DetailDock::Right => {
                    egui::Panel::right("autoruns_detail_panel_right")
                        .default_size(420.0)
                        .size_range(320.0..=680.0)
                        .resizable(true)
                        .frame(frame)
                        .show(ui, |ui| {
                            self.autoruns.render_detail_panel(ui, &self.ctx, self.rt.handle());
                        });
                }
                DetailDock::Bottom => {
                    egui::Panel::bottom("autoruns_detail_panel_bottom")
                        .default_size(280.0)
                        .size_range(160.0..=520.0)
                        .resizable(true)
                        .frame(frame)
                        .show(ui, |ui| {
                            self.autoruns.render_detail_panel(ui, &self.ctx, self.rt.handle());
                        });
                }
            }
            if let Some(path) = self.autoruns.take_nav_process_path() {
                self.process.set_search(path);
                self.current_page = Page::Process;
            }
        } else if self.current_page == Page::Sysmon && self.sysmon.detail_visible {
            let frame = theme::panel_frame(egui::Margin::symmetric(8, 4));
            match self.sysmon.detail_dock {
                DetailDock::Right => {
                    egui::Panel::right("sysmon_detail_panel_right")
                        .default_size(420.0)
                        .size_range(320.0..=680.0)
                        .resizable(true)
                        .frame(frame)
                        .show(ui, |ui| {
                            self.sysmon.render_detail_panel(ui, &self.ctx, self.rt.handle());
                        });
                }
                DetailDock::Bottom => {
                    egui::Panel::bottom("sysmon_detail_panel_bottom")
                        .default_size(280.0)
                        .size_range(160.0..=520.0)
                        .resizable(true)
                        .frame(frame)
                        .show(ui, |ui| {
                            self.sysmon.render_detail_panel(ui, &self.ctx, self.rt.handle());
                        });
                }
            }
        } else if self.current_page == Page::Database && self.database.detail_visible {
            let frame = theme::panel_frame(egui::Margin::symmetric(8, 4));
            match self.database.detail_dock {
                DetailDock::Right => {
                    egui::Panel::right("database_detail_panel_right")
                        .default_size(420.0)
                        .size_range(320.0..=680.0)
                        .resizable(true)
                        .frame(frame)
                        .show(ui, |ui| {
                            self.database.render_detail_panel(ui, &self.ctx, self.rt.handle());
                        });
                }
                DetailDock::Bottom => {
                    egui::Panel::bottom("database_detail_panel_bottom")
                        .default_size(280.0)
                        .size_range(160.0..=520.0)
                        .resizable(true)
                        .frame(frame)
                        .show(ui, |ui| {
                            self.database.render_detail_panel(ui, &self.ctx, self.rt.handle());
                        });
                }
            }
        } else if self.current_page == Page::Workspace && self.workspace.detail_visible {
            let frame = theme::panel_frame(egui::Margin::symmetric(8, 4));
            match self.workspace.detail_dock {
                DetailDock::Right => {
                    egui::Panel::right("workspace_detail_panel_right")
                        .default_size(400.0)
                        .size_range(300.0..=660.0)
                        .resizable(true)
                        .frame(frame)
                        .show(ui, |ui| {
                            self.workspace.render_detail_panel(ui, &self.ctx, self.rt.handle());
                        });
                }
                DetailDock::Bottom => {
                    egui::Panel::bottom("workspace_detail_panel_bottom")
                        .default_size(280.0)
                        .size_range(160.0..=520.0)
                        .resizable(true)
                        .frame(frame)
                        .show(ui, |ui| {
                            self.workspace.render_detail_panel(ui, &self.ctx, self.rt.handle());
                        });
                }
            }
        } else if self.current_page == Page::BrowserForensics && self.browser_forensics.detail_visible {
            let frame = theme::panel_frame(egui::Margin::symmetric(8, 4));
            match self.browser_forensics.detail_dock {
                DetailDock::Right => {
                    egui::Panel::right("bf_detail_panel_right")
                        .default_size(400.0)
                        .size_range(300.0..=660.0)
                        .resizable(true)
                        .frame(frame)
                        .show(ui, |ui| {
                            self.browser_forensics.render_detail_panel(ui);
                        });
                }
                DetailDock::Bottom => {
                    egui::Panel::bottom("bf_detail_panel_bottom")
                        .default_size(260.0)
                        .size_range(160.0..=500.0)
                        .resizable(true)
                        .frame(frame)
                        .show(ui, |ui| {
                            self.browser_forensics.render_detail_panel(ui);
                        });
                }
            }
        }

        // 5. Content area（方案 B Fluent 左上圆角内容页片，嵌在 bg_base 壳体上）
        // 固定 id_salt：egui 0.36 的 CentralPanel 走 ui.new_child()（auto_id），
        // 前方动态增删详情 Panel 会导致 CentralPanel 子树 ID 跳变（右键菜单瞬关/滚动重置）。
        ui.scope_builder(egui::UiBuilder::new().id_salt("central_panel_root"), |ui| {
            let pal = dtheme::palette();
            egui::CentralPanel::default()
                .frame(dtheme::shell_panel_frame(egui::Margin::ZERO))
                .show(ui, |ui| {
                    egui::Frame::new()
                        .fill(pal.bg_elev1)
                        .corner_radius(egui::CornerRadius {
                            nw: metrics::RADIUS_SHEET,
                            ne: 0,
                            sw: 0,
                            se: 0,
                        })
                        .stroke(egui::Stroke::new(1.0, pal.border))
                        .inner_margin(egui::Margin {
                            left: 1,
                            top: 1,
                            right: 0,
                            bottom: 0,
                        })
                        .outer_margin(egui::Margin::ZERO)
                        .show(ui, |ui| {
                            ui.set_min_size(ui.available_size());
                            match self.current_page {
                                Page::Network => {
                                    self.network.render(ui, &self.ctx, self.rt.handle());
                                }
                                Page::Process => {
                                    self.process
                                        .render(ui, &self.ctx, self.rt.handle(), &self.sysmon.events);
                                }
                                Page::Autoruns => {
                                    self.autoruns.render(ui, &self.ctx, self.rt.handle());
                                }
                                Page::BrowserForensics => {
                                    self.browser_forensics.show(ui, &self.ctx, self.rt.handle());
                                }
                                Page::Sysmon => {
                                    self.sysmon.render(ui, &self.ctx, self.rt.handle());
                                }
                                Page::Monitor => {
                                    self.monitor.render(ui, &self.ctx, self.rt.handle());
                                    if self.monitor.take_nav_settings() {
                                        self.current_page = Page::Settings;
                                    }
                                }
                                Page::Database => {
                                    self.database.render(ui, &self.ctx, self.rt.handle());
                                }
                                Page::Workspace => {
                                    self.workspace.render(ui, &self.ctx, self.rt.handle());
                                }
                                Page::Settings => {
                                    self.settings.render(ui, &self.ctx, self.rt.handle());
                                }
                            }
                        });
                });
        });

        // 6. P7 独立告警弹窗（eframe viewport 多窗口 + 点击跳页与恢复主窗）
        self.alert_popup.show(ui.ctx());
        if let Some(jump) = self.alert_popup.take_jump() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Focus);
            self.current_page = jump.page;
            if !jump.key_field.is_empty() {
                match jump.page {
                    Page::Network => self.network.set_search(jump.key_field),
                    Page::Sysmon => self.sysmon.set_search(jump.key_field),
                    _ => {}
                }
            }
        }

        // 5b. 消费进程页跨页跳转请求（右键菜单 / 详情 Tab 均可能触发）
        if let Some(target) = self.process.take_nav_request() {
            match target {
                ProcessNavTarget::Network(pid) => {
                    self.network.set_search(pid.to_string());
                    self.current_page = Page::Network;
                }
                ProcessNavTarget::Sysmon(pid) => {
                    self.sysmon.set_search(pid.to_string());
                    self.current_page = Page::Sysmon;
                }
                ProcessNavTarget::Autoruns(path) => {
                    self.autoruns.set_search(path);
                    self.current_page = Page::Autoruns;
                }
                ProcessNavTarget::BrowserForensics => {
                    self.current_page = Page::BrowserForensics;
                }
            }
        }

        // 6. Startup dialogs (tools check)
        self.render_tools_check(&ctx);

        // 6b. Exit confirmation dialog (Design v2 统一三段式模态弹窗)
        if self.exit_confirm_open {
            let pal = dtheme::palette();
            let title = rust_i18n::t!("shell.exit-confirm.title");
            let msg1 = rust_i18n::t!("shell.exit-confirm.msg1");
            let msg2 = rust_i18n::t!("shell.exit-confirm.msg2");
            let mut open = self.exit_confirm_open;
            let mut action = 0u8; // 1 = background, 2 = quit, 3 = cancel
            dwidgets::show_modal(
                &ctx,
                &pal,
                ModalConfig {
                    id: "irtool_modal_exit_confirm",
                    title: title.as_ref(),
                    icon: Some(Icon::Bell),
                    icon_color: Some(pal.warning.fg),
                    width: 420.0,
                    footer_hint: None,
                },
                &mut open,
                |ui| {
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(msg1.as_ref())
                                .font(fonts::body())
                                .color(pal.fg_primary),
                        )
                        .wrap(),
                    );
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(msg2.as_ref())
                                .font(fonts::table())
                                .color(pal.fg_secondary),
                        )
                        .wrap(),
                    );
                },
                |ui| {
                    if dwidgets::flat_button(
                        ui,
                        None,
                        rust_i18n::t!("shell.exit-confirm.background").as_ref(),
                        pal.accent,
                        pal.accent_hover(),
                        pal.on_accent,
                        None,
                        true,
                    )
                    .clicked()
                    {
                        action = 1;
                    }
                    if dwidgets::flat_button(
                        ui,
                        None,
                        rust_i18n::t!("shell.exit-confirm.quit").as_ref(),
                        pal.danger.fg,
                        pal.danger_hover(),
                        pal.on_accent,
                        None,
                        true,
                    )
                    .clicked()
                    {
                        action = 2;
                    }
                    if dwidgets::flat_button(
                        ui,
                        None,
                        rust_i18n::t!("common.cancel").as_ref(),
                        pal.bg_elev1,
                        pal.hover,
                        pal.fg_primary,
                        Some(pal.border_ctrl),
                        true,
                    )
                    .clicked()
                    {
                        action = 3;
                    }
                },
            );
            self.exit_confirm_open = open;
            match action {
                1 => {
                    self.exit_confirm_open = false;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                }
                2 => {
                    self.exit_confirm_open = false;
                    self.force_exit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                3 => {
                    self.exit_confirm_open = false;
                }
                _ => {}
            }
        }

        // 7. Request periodic repaint for polling updates
        ctx.request_repaint_after(Duration::from_millis(1000));
    }

    /// 退出前清理（由 `eframe::App::on_exit` 与纯 CPU 后端共享）。
    pub fn shutdown(&mut self) {
        tracing::info!("egui frontend exiting");
        // 持久化已迁移表格状态（列宽/密度/排序）
        let config_dir = self.ctx.app_dirs.config_dir();
        self.network.save_table_state(&config_dir);
        self.sysmon.save_table_state(&config_dir);
        self.autoruns.save_table_state(&config_dir);
        self.process.save_table_state(&config_dir);
        self.database.save_table_state(&config_dir);
        self.workspace.save_table_state(&config_dir);
        self.browser_forensics.save_table_state(&config_dir);
        // 重置后台模式，防止下次启动时状态不一致
        let ctx = self.ctx.clone();
        self.rt.block_on(async move {
            let svc = MonitorService { ctx: &ctx };
            let _ = svc.exit_background().await;
        });
    }
}

impl eframe::App for IrtoolApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render_ui(ui);
    }

    fn on_exit(&mut self) {
        self.shutdown();
    }
}

#[cfg(windows)]
fn is_running_as_admin() -> bool {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut size = 0u32;
        let result = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        )
        .is_ok()
            && elevation.TokenIsElevated != 0;
        let _ = windows::Win32::Foundation::CloseHandle(token);
        result
    }
}

#[cfg(not(windows))]
fn is_running_as_admin() -> bool {
    false
}

/// 通过 FindWindowW 查找 IRtool 窗口并显示/激活。
/// 窗口被 Visible(false) 隐藏后，egui 的 update() 不被调用，
/// 因此托盘菜单事件需要直接用 Win32 API 操作窗口。
#[cfg(windows)]
fn show_and_activate_window() {
    use windows::core::w;
    use windows::Win32::UI::WindowsAndMessaging::{FindWindowW, SetForegroundWindow, ShowWindow, SW_SHOW};
    unsafe {
        if let Ok(hwnd) = FindWindowW(w!("winit-window-class-name"), w!("IRtool")) {
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = SetForegroundWindow(hwnd);
        }
    }
}

#[cfg(not(windows))]
fn show_and_activate_window() {}

/// 向 IRtool 窗口发送 WM_CLOSE 消息，触发 winit 关闭流程。
/// WM_CLOSE 是窗口消息，winit 会处理并触发 update()。
#[cfg(windows)]
fn post_close_to_window() {
    use windows::core::w;
    use windows::Win32::Foundation::{LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW, WM_CLOSE};
    unsafe {
        if let Ok(hwnd) = FindWindowW(w!("winit-window-class-name"), w!("IRtool")) {
            let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM::default(), LPARAM::default());
        }
    }
}

#[cfg(not(windows))]
fn post_close_to_window() {}

/// 创建系统托盘图标和菜单。
/// 返回 (TrayIcon, 显示窗口菜单项ID, 退出菜单项ID)。
/// 注意：菜单文本取启动时语言（托盘菜单无法逐帧刷新）。
fn create_tray() -> (Option<tray_icon::TrayIcon>, muda::MenuId, muda::MenuId) {
    use tray_icon::menu::{Menu, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, TrayIconBuilder};

    let menu = Menu::new();
    let show_item = MenuItem::new(rust_i18n::t!("shell.tray.show").as_ref(), true, None);
    let quit_item = MenuItem::new(rust_i18n::t!("shell.tray.quit").as_ref(), true, None);
    let sep = PredefinedMenuItem::separator();
    let _ = menu.append(&show_item);
    let _ = menu.append(&sep);
    let _ = menu.append(&quit_item);

    let show_id = show_item.id().clone();
    let quit_id = quit_item.id().clone();

    // 加载图标（与窗口图标相同的 PNG）
    let icon_bytes = include_bytes!("../assets/icon.png");
    let icon = image::load_from_memory(icon_bytes).ok().and_then(|img| {
        let rgba = img.to_rgba8();
        let (w, h) = rgba.dimensions();
        Icon::from_rgba(rgba.to_vec(), w, h).ok()
    });

    let tooltip = format!("{} - {}", rust_i18n::t!("app.name"), rust_i18n::t!("app.tagline"));
    let mut builder = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip(tooltip);

    if let Some(icon) = icon {
        builder = builder.with_icon(icon);
    }

    let tray = builder.build().ok();

    (tray, show_id, quit_id)
}
