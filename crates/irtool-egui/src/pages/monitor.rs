//! 后台监控与告警页（Background Monitoring）—— P6-6 范式页迁移。
//!
//! 严格遵循 `design::tokens` / `design::fonts` / `design::widgets` / `rust_i18n::t!()`：
//! - 卡片式仪表盘与配置表单（对齐 React `BackgroundMonitoringPage.tsx`）：
//!   运行状态 4×2 遥测格 / 实时告警记录（接通 `AppEvent::MonitorAlert`，上限 200 环形缓冲）/
//!   存储配置 / 日志采集事件开关 + DNS·SNI 弹窗 / 网络监控 / 规则与通知（直跳设置）/ 3 列快速预设；
//! - 修复旧版数值输入每帧重置 `to_string()`、数据库路径被压成 100px、保存失败 `saving` 锁死问题；
//! - 零硬编码色值、零裸字号、零裸 Unicode 符号（全用 Lucide 图标）。

use std::collections::VecDeque;
use std::sync::mpsc;
use std::time::Instant;

use eframe::egui;
use irtool_service::context::AppContext;
use irtool_service::services::monitor::MonitorService;
use irtool_service::types::{Alert, MonitorConfig, RuntimeTelemetry};
use rust_i18n::t;

use crate::design::icon::{self, Icon};
use crate::design::tokens::Palette;
use crate::design::{fonts, theme as dtheme, widgets};
use crate::theme;
use crate::widgets::banner;

// ── 常量 ───────────────────────────────────────────────────

const MAX_ALERTS: usize = 200;

const EVENT_TYPES: [(&str, &str); 6] = [
    ("dns", "monitor-page.events.dns"),
    ("network_connect", "monitor-page.events.network_connect"),
    ("create_remote_thread", "monitor-page.events.create_remote_thread"),
    ("file_create", "monitor-page.events.file_create"),
    ("tls_sni", "monitor-page.events.tls_sni"),
    ("dns_pcap", "monitor-page.events.dns_pcap"),
];

// ── 异步刷新载荷 ────────────────────────────────────────────

#[derive(Default)]
pub struct MonitorRefresh {
    pub config: Option<MonitorConfig>,
    pub telemetry: Option<RuntimeTelemetry>,
    pub is_background: Option<bool>,
    pub event_count: Option<u64>,
    pub db_size: Option<u64>,
    pub error: Option<String>,
    pub feedback: Option<(bool, String)>,
}

/// 预格式化的实时告警记录。
struct AlertRow {
    d_time: String,
    rule_name: String,
    event_type: String,
    process_name: String,
    key_field: String,
    action_taken: String,
}

impl AlertRow {
    fn from_alert(a: &Alert) -> Self {
        Self {
            d_time: theme::fmt_time_millis(a.timestamp),
            rule_name: a.rule_name.clone(),
            event_type: a.event_type.clone(),
            process_name: a.process_name.clone(),
            key_field: a.key_field.clone(),
            action_taken: a.action_taken.clone(),
        }
    }
}

struct FeedbackBanner {
    is_success: bool,
    message: String,
}

// ── MonitorPageState ─────────────────────────────────────

pub struct MonitorPageState {
    pub config: MonitorConfig,
    pub telemetry: Option<RuntimeTelemetry>,
    pub is_background: bool,
    pub event_count: u64,
    pub db_size: u64,
    pub saving: bool,

    // 实时告警环形缓冲（最新在前）
    alerts: VecDeque<AlertRow>,

    // 数值输入草稿（避免每帧 to_string() 与编辑态打架）
    retention_days_input: String,
    max_size_input: String,
    capture_dur_input: String,
    popup_dur_input: String,
    cmdline_enrich: u32,
    open_menu: Option<u8>,

    // 弹窗与反馈
    pub confirm_dialog_open: bool,
    pub dns_sni_dialog_open: bool,
    pub last_error: Option<String>,
    feedback: Option<FeedbackBanner>,
    pending_nav_settings: bool,

    last_poll: Option<Instant>,
    pub refresh_tx: Option<mpsc::Sender<MonitorRefresh>>,
}

impl Default for MonitorPageState {
    fn default() -> Self {
        let cfg = MonitorConfig::default();
        let retention_days_input = cfg.retention_days.to_string();
        let max_size_input = cfg.max_size_mb.to_string();
        let capture_dur_input = cfg.max_duration_secs.to_string();
        let popup_dur_input = cfg.notify_config.popup_duration_secs.to_string();
        let cmdline_enrich = cfg.cmdline_enrich;
        Self {
            config: cfg,
            telemetry: None,
            is_background: false,
            event_count: 0,
            db_size: 0,
            saving: false,
            alerts: VecDeque::new(),
            retention_days_input,
            max_size_input,
            capture_dur_input,
            popup_dur_input,
            cmdline_enrich,
            open_menu: None,
            confirm_dialog_open: false,
            dns_sni_dialog_open: false,
            last_error: None,
            feedback: None,
            pending_nav_settings: false,
            last_poll: None,
            refresh_tx: None,
        }
    }
}

impl MonitorPageState {
    fn sync_inputs_from_config(&mut self) {
        self.retention_days_input = self.config.retention_days.to_string();
        self.max_size_input = self.config.max_size_mb.to_string();
        self.capture_dur_input = self.config.max_duration_secs.to_string();
        self.popup_dur_input = self.config.notify_config.popup_duration_secs.to_string();
        self.cmdline_enrich = self.config.cmdline_enrich;
    }

    /// 供 `app.rs` 在收到 `AppEvent::MonitorAlert` 时推入实时告警记录。
    pub fn push_alert(&mut self, alert: &Alert) {
        self.alerts.push_front(AlertRow::from_alert(alert));
        while self.alerts.len() > MAX_ALERTS {
            self.alerts.pop_back();
        }
    }

    /// 供 `app.rs` 消费「前往设置」跳转请求。
    pub fn take_nav_settings(&mut self) -> bool {
        std::mem::take(&mut self.pending_nav_settings)
    }

    /// 应用异步刷新载荷。
    pub fn apply_refresh(&mut self, r: MonitorRefresh) {
        if let Some(c) = r.config {
            self.config = c;
            self.sync_inputs_from_config();
            self.saving = false;
        }
        if let Some(t) = r.telemetry {
            self.telemetry = Some(t);
        }
        if let Some(b) = r.is_background {
            self.is_background = b;
        }
        if let Some(c) = r.event_count {
            self.event_count = c;
        }
        if let Some(s) = r.db_size {
            self.db_size = s;
        }
        if let Some((ok, msg)) = r.feedback {
            self.feedback = Some(FeedbackBanner {
                is_success: ok,
                message: msg,
            });
            self.saving = false;
        }
        if let Some(err) = r.error {
            self.last_error = Some(err);
            self.saving = false;
        }
    }

    pub fn trigger_config_load(&self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let Some(tx) = self.refresh_tx.clone() else { return };
        let ctx_clone = ctx.clone();
        rt.spawn(async move {
            let svc = MonitorService { ctx: &ctx_clone };
            match svc.get_config().await {
                Ok(c) => {
                    let _ = tx.send(MonitorRefresh {
                        config: Some(c),
                        ..Default::default()
                    });
                }
                Err(e) => {
                    tracing::error!("monitor get_config: {}", e);
                    let _ = tx.send(MonitorRefresh {
                        error: Some(e.to_string()),
                        ..Default::default()
                    });
                }
            }
        });
    }

    pub fn trigger_poll(&self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let Some(tx) = self.refresh_tx.clone() else { return };
        let ctx_clone = ctx.clone();
        rt.spawn(async move {
            let svc = MonitorService { ctx: &ctx_clone };
            let (telemetry, is_background, event_count, db_size) = tokio::join!(
                svc.get_telemetry(),
                svc.is_background(),
                svc.get_event_count(),
                svc.get_db_size(),
            );
            let _ = tx.send(MonitorRefresh {
                telemetry: telemetry.ok(),
                is_background: is_background.ok(),
                event_count: event_count.ok(),
                db_size: db_size.ok(),
                ..Default::default()
            });
        });
    }

    // ── 主渲染入口 ──────────────────────────────────────────

    pub fn render(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();

        // 每 3 秒轮询遥测；首次顺带拉取配置
        let should_poll = self.last_poll.is_none_or(|t| t.elapsed().as_secs() >= 3);
        if should_poll {
            let is_first = self.last_poll.is_none();
            self.last_poll = Some(Instant::now());
            if is_first {
                self.trigger_config_load(ctx, rt);
            }
            self.trigger_poll(ctx, rt);
        }

        // 反馈横幅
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

        // 错误横幅
        if let Some(ref err) = self.last_error {
            let err_copy = err.clone();
            if banner::error_banner(ui, &err_copy) {
                self.last_error = None;
            }
        }

        // 统一样式：TextEdit 边框吃令牌
        {
            let v = &mut ui.style_mut().visuals;
            v.extreme_bg_color = pal.bg_base;
            v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, pal.border);
            v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, pal.border_strong);
            v.widgets.active.bg_stroke = egui::Stroke::new(1.0, pal.accent);
        }

        egui::ScrollArea::vertical()
            .id_salt("monitor_page_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                egui::Frame::new().inner_margin(egui::Margin::same(16)).show(ui, |ui| {
                    let content_w = ui.available_width().min(920.0);
                    ui.set_max_width(content_w);

                    self.render_status_section(ui, ctx, rt, &pal);
                    ui.add_space(12.0);
                    self.render_alerts_section(ui, &pal);
                    ui.add_space(12.0);
                    self.render_storage_section(ui, ctx, rt, &pal);
                    ui.add_space(12.0);
                    self.render_event_section(ui, &pal);
                    ui.add_space(12.0);
                    self.render_network_section(ui, &pal);
                    ui.add_space(12.0);
                    self.render_rules_section(ui, &pal);
                    ui.add_space(12.0);
                    self.render_presets_section(ui, ctx, rt, &pal);
                    ui.add_space(16.0);
                });
            });

        if self.confirm_dialog_open {
            self.render_confirm_dialog(ui, ctx, rt, &pal);
        }
        if self.dns_sni_dialog_open {
            self.render_dns_sni_dialog(ui, &pal);
        }
    }

    // ── Section 1: 运行状态 ──────────────────────────────────

    fn render_status_section(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        pal: &Palette,
    ) {
        let mut enter_bg = false;
        let mut exit_bg = false;

        widgets::panel_frame(pal, egui::Margin::same(14)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            ui.horizontal(|ui| {
                section_header(ui, Icon::Cpu, t!("monitor-page.status.title").as_ref(), pal);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.is_background {
                        if widgets::flat_button(
                            ui,
                            Some(Icon::Square),
                            t!("monitor-page.status.exit-bg").as_ref(),
                            pal.danger.fg,
                            pal.danger_hover(),
                            pal.on_accent,
                            None,
                            true,
                        )
                        .clicked()
                        {
                            exit_bg = true;
                        }
                    } else if widgets::flat_button(
                        ui,
                        Some(Icon::Play),
                        t!("monitor-page.status.enter-bg").as_ref(),
                        pal.accent,
                        pal.accent_hover(),
                        pal.on_accent,
                        None,
                        true,
                    )
                    .clicked()
                    {
                        enter_bg = true;
                    }
                });
            });

            ui.add_space(10.0);
            widgets::separator(ui, pal.border);
            ui.add_space(10.0);

            let col_w = ((ui.available_width() - 16.0 * 3.0) / 4.0).max(96.0);
            egui::Grid::new("monitor_status_grid")
                .num_columns(4)
                .spacing([16.0, 12.0])
                .min_col_width(col_w)
                .show(ui, |ui| {
                    // Row 1
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new(t!("monitor-page.status.mode").as_ref())
                                .font(fonts::caption())
                                .color(pal.fg_tertiary),
                        );
                        ui.add_space(2.0);
                        if self.is_background {
                            widgets::badge(
                                ui,
                                t!("monitor-page.status.mode-bg").as_ref(),
                                pal.success.fg,
                                pal.success.bg,
                                pal.success.border,
                            );
                        } else {
                            widgets::badge(
                                ui,
                                t!("monitor-page.status.mode-fg").as_ref(),
                                pal.neutral.fg,
                                pal.neutral.bg,
                                pal.neutral.border,
                            );
                        }
                    });

                    let uptime = self
                        .telemetry
                        .as_ref()
                        .map(|tel| theme::fmt_uptime(tel.started_at))
                        .unwrap_or_else(|| "-".to_string());
                    status_cell(
                        ui,
                        t!("monitor-page.status.uptime").as_ref(),
                        &uptime,
                        pal.fg_primary,
                        pal,
                    );

                    let written = self
                        .telemetry
                        .as_ref()
                        .map(|tel| tel.events_written.to_string())
                        .unwrap_or_else(|| "0".to_string());
                    status_cell(
                        ui,
                        t!("monitor-page.status.events-written").as_ref(),
                        &written,
                        pal.fg_primary,
                        pal,
                    );

                    let dropped_n = self.telemetry.as_ref().map(|tel| tel.events_dropped).unwrap_or(0);
                    let drop_col = if dropped_n > 0 { pal.warning.fg } else { pal.fg_primary };
                    status_cell(
                        ui,
                        t!("monitor-page.status.events-dropped").as_ref(),
                        &dropped_n.to_string(),
                        drop_col,
                        pal,
                    );
                    ui.end_row();

                    // Row 2
                    let last_ev = self
                        .telemetry
                        .as_ref()
                        .and_then(|tel| tel.last_event_at)
                        .map(theme::fmt_time_millis)
                        .unwrap_or_else(|| "-".to_string());
                    status_cell(
                        ui,
                        t!("monitor-page.status.last-event").as_ref(),
                        &last_ev,
                        pal.fg_primary,
                        pal,
                    );

                    status_cell(
                        ui,
                        t!("monitor-page.status.db-records").as_ref(),
                        &self.event_count.to_string(),
                        pal.fg_primary,
                        pal,
                    );

                    status_cell(
                        ui,
                        t!("monitor-page.status.db-size").as_ref(),
                        &theme::fmt_bytes(self.db_size),
                        pal.fg_primary,
                        pal,
                    );

                    let last_err = self
                        .telemetry
                        .as_ref()
                        .and_then(|tel| tel.last_error.as_deref())
                        .unwrap_or("-");
                    let err_col = if last_err == "-" {
                        pal.fg_tertiary
                    } else {
                        pal.danger.fg
                    };
                    status_cell(
                        ui,
                        t!("monitor-page.status.last-error").as_ref(),
                        last_err,
                        err_col,
                        pal,
                    );
                    ui.end_row();
                });
        });

        if enter_bg {
            self.confirm_dialog_open = true;
        }
        if exit_bg {
            let ctx_clone = ctx.clone();
            let tx = self.refresh_tx.clone();
            rt.spawn(async move {
                let svc = MonitorService { ctx: &ctx_clone };
                match svc.exit_background().await {
                    Ok(()) => {
                        let b = svc.is_background().await.unwrap_or(false);
                        if let Some(tx) = tx {
                            let _ = tx.send(MonitorRefresh {
                                is_background: Some(b),
                                feedback: Some((true, t!("monitor-page.banner.bg-exited").to_string())),
                                ..Default::default()
                            });
                        }
                    }
                    Err(e) => {
                        tracing::error!("exit background: {}", e);
                        if let Some(tx) = tx {
                            let _ = tx.send(MonitorRefresh {
                                error: Some(e.to_string()),
                                ..Default::default()
                            });
                        }
                    }
                }
            });
        }
    }

    // ── Section 2: 实时告警记录 ───────────────────────────────

    fn render_alerts_section(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        let mut clear_alerts = false;
        widgets::panel_frame(pal, egui::Margin::same(14)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                section_header(ui, Icon::Bell, t!("monitor-page.alerts.title").as_ref(), pal);
                if !self.alerts.is_empty() {
                    widgets::badge(
                        ui,
                        &self.alerts.len().to_string(),
                        pal.danger.fg,
                        pal.danger.bg,
                        pal.danger.border,
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !self.alerts.is_empty()
                        && widgets::flat_button(
                            ui,
                            Some(Icon::Trash),
                            t!("monitor-page.alerts.clear").as_ref(),
                            pal.bg_elev1,
                            pal.hover,
                            pal.fg_secondary,
                            Some(pal.border),
                            true,
                        )
                        .clicked()
                    {
                        clear_alerts = true;
                    }
                });
            });

            ui.add_space(8.0);
            if self.alerts.is_empty() {
                ui.label(
                    egui::RichText::new(t!("monitor-page.alerts.empty").as_ref())
                        .font(fonts::table())
                        .color(pal.fg_tertiary),
                );
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("monitor_alerts_scroll")
                    .max_height(160.0)
                    .show(ui, |ui| {
                        for a in &self.alerts {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                ui.label(
                                    egui::RichText::new(&a.d_time)
                                        .font(fonts::mono_caption())
                                        .color(pal.fg_tertiary),
                                );
                                widgets::badge(ui, &a.rule_name, pal.danger.fg, pal.danger.bg, pal.danger.border);
                                widgets::badge(ui, &a.event_type, pal.info.fg, pal.info.bg, pal.info.border);
                                if !a.process_name.is_empty() {
                                    ui.label(
                                        egui::RichText::new(&a.process_name)
                                            .font(fonts::table())
                                            .color(pal.fg_primary),
                                    );
                                }
                                if !a.key_field.is_empty() {
                                    ui.label(
                                        egui::RichText::new(&a.key_field)
                                            .font(fonts::mono_table())
                                            .color(pal.fg_secondary),
                                    );
                                }
                                if !a.action_taken.is_empty() {
                                    ui.label(
                                        egui::RichText::new(&a.action_taken)
                                            .font(fonts::caption())
                                            .color(pal.fg_tertiary),
                                    );
                                }
                            });
                            ui.add_space(4.0);
                        }
                    });
            }
        });
        if clear_alerts {
            self.alerts.clear();
        }
    }

    // ── Section 3: 存储配置 ──────────────────────────────────

    fn render_storage_section(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        pal: &Palette,
    ) {
        let mut save = false;
        widgets::panel_frame(pal, egui::Margin::same(14)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section_header(ui, Icon::Database, t!("monitor-page.storage.title").as_ref(), pal);
            ui.add_space(10.0);

            // 保留天数
            ui.horizontal(|ui| {
                field_label(ui, t!("monitor-page.storage.retention-days").as_ref(), pal);
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.retention_days_input)
                        .desired_width(96.0)
                        .font(fonts::mono_table()),
                );
                if resp.changed() {
                    if let Ok(v) = self.retention_days_input.trim().parse::<u32>() {
                        self.config.retention_days = v;
                    }
                }
                ui.label(
                    egui::RichText::new(t!("monitor-page.storage.retention-hint").as_ref())
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                );
            });
            ui.add_space(6.0);

            // 大小限制
            ui.horizontal(|ui| {
                field_label(ui, t!("monitor-page.storage.max-size").as_ref(), pal);
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.max_size_input)
                        .desired_width(96.0)
                        .font(fonts::mono_table()),
                );
                if resp.changed() {
                    if let Ok(v) = self.max_size_input.trim().parse::<u32>() {
                        self.config.max_size_mb = v;
                    }
                }
                ui.label(
                    egui::RichText::new(t!("monitor-page.storage.max-size-hint").as_ref())
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                );
            });
            ui.add_space(6.0);

            // 存储路径（自适应宽）
            ui.horizontal(|ui| {
                field_label(ui, t!("monitor-page.storage.db-path").as_ref(), pal);
                let w = (ui.available_width() - 12.0).clamp(180.0, 520.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.config.db_path)
                        .desired_width(w)
                        .font(fonts::mono_table())
                        .hint_text(t!("monitor-page.storage.db-path-hint").as_ref()),
                );
            });

            ui.add_space(10.0);
            let save_lbl = if self.saving {
                t!("monitor-page.storage.saving")
            } else {
                t!("monitor-page.storage.save")
            };
            if widgets::flat_button(
                ui,
                Some(Icon::Check),
                save_lbl.as_ref(),
                pal.bg_elev1,
                pal.hover,
                pal.fg_primary,
                Some(pal.border),
                !self.saving,
            )
            .clicked()
                && !self.saving
            {
                save = true;
            }
        });

        if save {
            self.save_config(ctx, rt);
        }
    }

    // ── Section 4: 日志采集事件 ──────────────────────────────

    fn render_event_section(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        let mut open_dns_sni = false;
        widgets::panel_frame(pal, egui::Margin::same(14)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                section_header(ui, Icon::Shield, t!("monitor-page.events.title").as_ref(), pal);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if widgets::flat_button(
                        ui,
                        Some(Icon::Settings),
                        t!("monitor-page.events.configure").as_ref(),
                        pal.bg_elev1,
                        pal.hover,
                        pal.fg_primary,
                        Some(pal.border),
                        true,
                    )
                    .clicked()
                    {
                        open_dns_sni = true;
                    }
                });
            });

            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(t!("monitor-page.events.persist-label").as_ref())
                    .font(fonts::caption())
                    .color(pal.fg_tertiary),
            );
            ui.add_space(6.0);

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
                for (key, i18n_key) in EVENT_TYPES {
                    let active = self.config.persist_event_types.iter().any(|k| k == key);
                    let lbl = t!(i18n_key);
                    let (ic, rest, fg, outline) = if active {
                        (
                            Some(Icon::Check),
                            pal.selected.bg,
                            pal.accent,
                            Some(pal.selected.border),
                        )
                    } else {
                        (None, pal.bg_elev1, pal.fg_secondary, Some(pal.border))
                    };
                    if widgets::flat_button(ui, ic, lbl.as_ref(), rest, pal.hover, fg, outline, true).clicked() {
                        if active {
                            self.config.persist_event_types.retain(|k| k != key);
                        } else {
                            self.config.persist_event_types.push(key.to_string());
                        }
                    }
                }
            });
        });

        if open_dns_sni {
            self.dns_sni_dialog_open = true;
        }
    }

    // ── Section 5: 网络监控 ──────────────────────────────────

    fn render_network_section(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        widgets::panel_frame(pal, egui::Margin::same(14)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section_header(ui, Icon::Activity, t!("monitor-page.network.title").as_ref(), pal);
            ui.add_space(10.0);

            ui.horizontal(|ui| {
                field_label(ui, t!("monitor-page.network.capture-duration").as_ref(), pal);
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.capture_dur_input)
                        .desired_width(96.0)
                        .font(fonts::mono_table()),
                );
                if resp.changed() {
                    if let Ok(v) = self.capture_dur_input.trim().parse::<u32>() {
                        self.config.max_duration_secs = v;
                    }
                }
                ui.label(
                    egui::RichText::new(t!("monitor-page.network.duration-hint").as_ref())
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                );
            });
            ui.add_space(6.0);

            ui.horizontal(|ui| {
                field_label(ui, t!("monitor-page.network.cmdline-enrich").as_ref(), pal);
                let opts = [
                    t!("monitor-page.network.enrich-off").to_string(),
                    t!("monitor-page.network.enrich-bg").to_string(),
                ];
                let cur = if self.cmdline_enrich == 0 { 0 } else { 1 };
                if let Some(next_i) = widgets::dropdown(
                    ui,
                    "monitor_cmdline_enrich_dd",
                    0,
                    &mut self.open_menu,
                    &opts,
                    cur,
                    96.0,
                    pal,
                ) {
                    self.cmdline_enrich = next_i as u32;
                    self.config.cmdline_enrich = self.cmdline_enrich;
                }
            });
        });
    }

    // ── Section 6: 规则与通知 ────────────────────────────────

    fn render_rules_section(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        let mut go_settings = false;
        widgets::panel_frame(pal, egui::Margin::same(14)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                section_header(ui, Icon::Bell, t!("monitor-page.rules.title").as_ref(), pal);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if widgets::flat_button(
                        ui,
                        Some(Icon::Settings),
                        t!("monitor-page.rules.go-settings").as_ref(),
                        pal.bg_elev1,
                        pal.hover,
                        pal.accent,
                        Some(pal.border),
                        true,
                    )
                    .clicked()
                    {
                        go_settings = true;
                    }
                });
            });
            ui.add_space(8.0);

            if self.config.rules.is_empty() {
                ui.label(
                    egui::RichText::new(t!("monitor-page.rules.empty").as_ref())
                        .font(fonts::table())
                        .color(pal.fg_tertiary),
                );
            } else {
                for rule in &self.config.rules {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if rule.enabled {
                            widgets::badge(
                                ui,
                                t!("monitor-page.rules.enabled").as_ref(),
                                pal.success.fg,
                                pal.success.bg,
                                pal.success.border,
                            );
                        } else {
                            widgets::badge(
                                ui,
                                t!("monitor-page.rules.disabled").as_ref(),
                                pal.neutral.fg,
                                pal.neutral.bg,
                                pal.neutral.border,
                            );
                        }
                        let name = if rule.name.is_empty() {
                            t!("monitor-page.rules.unnamed").to_string()
                        } else {
                            rule.name.clone()
                        };
                        ui.label(egui::RichText::new(name).font(fonts::table()).color(pal.fg_primary));
                        for et in rule.event_types.iter().take(3) {
                            widgets::badge(ui, et, pal.info.fg, pal.info.bg, pal.info.border);
                        }
                        if rule.event_types.len() > 3 {
                            ui.label(
                                egui::RichText::new(format!("+{}", rule.event_types.len() - 3))
                                    .font(fonts::caption())
                                    .color(pal.fg_tertiary),
                            );
                        }
                        if self.config.notify_config.popup_rule_ids.contains(&rule.id) {
                            widgets::badge(
                                ui,
                                t!("monitor-page.rules.popup").as_ref(),
                                pal.warning.fg,
                                pal.warning.bg,
                                pal.warning.border,
                            );
                        }
                        if self.config.notify_config.feishu_rule_ids.contains(&rule.id) {
                            widgets::badge(
                                ui,
                                t!("monitor-page.rules.feishu").as_ref(),
                                pal.info.fg,
                                pal.info.bg,
                                pal.info.border,
                            );
                        }
                    });
                    ui.add_space(4.0);
                }
            }

            ui.add_space(8.0);
            widgets::separator(ui, pal.border);
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                field_label(ui, t!("monitor-page.rules.popup-duration").as_ref(), pal);
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.popup_dur_input)
                        .desired_width(84.0)
                        .font(fonts::mono_table()),
                );
                if resp.changed() {
                    if let Ok(v) = self.popup_dur_input.trim().parse::<u32>() {
                        self.config.notify_config.popup_duration_secs = v;
                    }
                }
                ui.label(
                    egui::RichText::new(t!("monitor-page.rules.popup-duration-hint").as_ref())
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                );
            });
        });

        if go_settings {
            self.pending_nav_settings = true;
        }
    }

    // ── Section 7: 快速预设 ──────────────────────────────────

    fn render_presets_section(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        pal: &Palette,
    ) {
        let mut apply_save = false;
        let mut picked_preset: Option<u8> = None;

        widgets::panel_frame(pal, egui::Margin::same(14)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section_header(ui, Icon::Sliders, t!("monitor-page.presets.title").as_ref(), pal);
            ui.add_space(10.0);

            let card_w = ((ui.available_width() - 20.0) / 3.0).max(160.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                if preset_card(
                    ui,
                    card_w,
                    t!("monitor-page.presets.low").as_ref(),
                    t!("monitor-page.presets.low-desc").as_ref(),
                    pal,
                ) {
                    picked_preset = Some(0);
                }
                if preset_card(
                    ui,
                    card_w,
                    t!("monitor-page.presets.balanced").as_ref(),
                    t!("monitor-page.presets.balanced-desc").as_ref(),
                    pal,
                ) {
                    picked_preset = Some(1);
                }
                if preset_card(
                    ui,
                    card_w,
                    t!("monitor-page.presets.deep").as_ref(),
                    t!("monitor-page.presets.deep-desc").as_ref(),
                    pal,
                ) {
                    picked_preset = Some(2);
                }
            });

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let save_lbl = if self.saving {
                    t!("monitor-page.storage.saving")
                } else {
                    t!("monitor-page.presets.apply-save")
                };
                if widgets::flat_button(
                    ui,
                    Some(Icon::Check),
                    save_lbl.as_ref(),
                    pal.accent,
                    pal.accent_hover(),
                    pal.on_accent,
                    None,
                    !self.saving,
                )
                .clicked()
                    && !self.saving
                {
                    apply_save = true;
                }
                ui.label(
                    egui::RichText::new(t!("monitor-page.presets.hint").as_ref())
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                );
            });
        });

        if let Some(p) = picked_preset {
            let name = match p {
                0 => {
                    self.config.persist_event_types = vec!["dns".to_string(), "network_connect".to_string()];
                    self.config.enable_sni = false;
                    self.config.enable_dns_pcap = false;
                    t!("monitor-page.presets.low").to_string()
                }
                1 => {
                    self.config.persist_event_types = vec![
                        "dns".to_string(),
                        "network_connect".to_string(),
                        "create_remote_thread".to_string(),
                        "file_create".to_string(),
                    ];
                    self.config.enable_sni = false;
                    self.config.enable_dns_pcap = false;
                    t!("monitor-page.presets.balanced").to_string()
                }
                _ => {
                    let mut all: Vec<String> = EVENT_TYPES.iter().map(|(k, _)| (*k).to_string()).collect();
                    all.push("network_monitor".to_string());
                    self.config.persist_event_types = all;
                    self.config.enable_sni = true;
                    self.config.enable_dns_pcap = true;
                    t!("monitor-page.presets.deep").to_string()
                }
            };
            self.feedback = Some(FeedbackBanner {
                is_success: true,
                message: t!("monitor-page.banner.preset-applied", name = name.as_str()).to_string(),
            });
        }

        if apply_save {
            self.save_config(ctx, rt);
        }
    }

    // ── 弹窗：进入后台确认 / DNS·SNI 配置 ────────────────────

    fn render_confirm_dialog(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        pal: &Palette,
    ) {
        let mut open = self.confirm_dialog_open;
        let mut confirmed = false;
        let mut cancelled = false;

        let title = t!("monitor-page.bg-dialog.title");
        widgets::show_modal(
            ui.ctx(),
            pal,
            widgets::ModalConfig {
                id: "monitor_enter_bg_dlg",
                title: title.as_ref(),
                icon: Some(Icon::Play),
                icon_color: Some(pal.accent),
                width: 400.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(t!("monitor-page.bg-dialog.desc").as_ref())
                            .font(fonts::body())
                            .color(pal.fg_primary),
                    )
                    .wrap(),
                );
            },
            |ui| {
                if widgets::flat_button(
                    ui,
                    Some(Icon::Play),
                    t!("monitor-page.bg-dialog.confirm").as_ref(),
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
                    Some(pal.border_ctrl),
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
        if confirmed {
            open = false;
            let ctx_clone = ctx.clone();
            let tx = self.refresh_tx.clone();
            rt.spawn(async move {
                let svc = MonitorService { ctx: &ctx_clone };
                match svc.enter_background().await {
                    Ok(()) => {
                        let b = svc.is_background().await.unwrap_or(true);
                        if let Some(tx) = tx {
                            let _ = tx.send(MonitorRefresh {
                                is_background: Some(b),
                                feedback: Some((true, t!("monitor-page.banner.bg-entered").to_string())),
                                ..Default::default()
                            });
                        }
                    }
                    Err(e) => {
                        tracing::error!("enter background: {}", e);
                        if let Some(tx) = tx {
                            let _ = tx.send(MonitorRefresh {
                                error: Some(e.to_string()),
                                ..Default::default()
                            });
                        }
                    }
                }
            });
        }
        self.confirm_dialog_open = open;
    }

    fn render_dns_sni_dialog(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        let mut open = self.dns_sni_dialog_open;
        let mut close = false;

        let title = t!("monitor-page.dns-sni-dialog.title");
        widgets::show_modal(
            ui.ctx(),
            pal,
            widgets::ModalConfig {
                id: "monitor_dns_sni_dlg",
                title: title.as_ref(),
                icon: Some(Icon::Sliders),
                icon_color: Some(pal.accent),
                width: 420.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(t!("monitor-page.dns-sni-dialog.desc").as_ref())
                            .font(fonts::table())
                            .color(pal.fg_secondary),
                    )
                    .wrap(),
                );
                ui.add_space(4.0);

                egui::Frame::new()
                    .fill(pal.bg_subtle)
                    .stroke(egui::Stroke::new(1.0, pal.border))
                    .corner_radius(egui::CornerRadius::same(6))
                    .inner_margin(egui::Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.checkbox(
                                &mut self.config.enable_dns_pcap,
                                t!("monitor-page.dns-sni-dialog.pcap-dns").as_ref(),
                            );
                            widgets::badge(
                                ui,
                                t!("monitor-page.dns-sni-dialog.high-cost").as_ref(),
                                pal.warning.fg,
                                pal.warning.bg,
                                pal.warning.border,
                            );
                        });
                        ui.label(
                            egui::RichText::new(t!("monitor-page.dns-sni-dialog.pcap-dns-desc").as_ref())
                                .font(fonts::caption())
                                .color(pal.fg_tertiary),
                        );
                    });

                egui::Frame::new()
                    .fill(pal.bg_subtle)
                    .stroke(egui::Stroke::new(1.0, pal.border))
                    .corner_radius(egui::CornerRadius::same(6))
                    .inner_margin(egui::Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.checkbox(
                                &mut self.config.enable_sni,
                                t!("monitor-page.dns-sni-dialog.tls-sni").as_ref(),
                            );
                            widgets::badge(
                                ui,
                                t!("monitor-page.dns-sni-dialog.high-cost").as_ref(),
                                pal.warning.fg,
                                pal.warning.bg,
                                pal.warning.border,
                            );
                        });
                        ui.label(
                            egui::RichText::new(t!("monitor-page.dns-sni-dialog.tls-sni-desc").as_ref())
                                .font(fonts::caption())
                                .color(pal.fg_tertiary),
                        );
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
                    close = true;
                }
            },
        );

        if close {
            open = false;
        }
        self.dns_sni_dialog_open = open;
    }

    // ── 保存配置 ─────────────────────────────────────────────

    fn save_config(&mut self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        self.saving = true;
        let mut config = self.config.clone();
        config.cmdline_enrich = self.cmdline_enrich;
        let ctx_clone = ctx.clone();
        let tx = self.refresh_tx.clone();
        rt.spawn(async move {
            let svc = MonitorService { ctx: &ctx_clone };
            match svc.update_config(config).await {
                Ok(()) => {
                    let latest = svc.get_config().await.ok();
                    if let Some(tx) = tx {
                        let _ = tx.send(MonitorRefresh {
                            config: latest,
                            feedback: Some((true, t!("monitor-page.banner.save-success").to_string())),
                            ..Default::default()
                        });
                    }
                }
                Err(e) => {
                    tracing::error!("monitor update_config: {}", e);
                    if let Some(tx) = tx {
                        let _ = tx.send(MonitorRefresh {
                            error: Some(e.to_string()),
                            ..Default::default()
                        });
                    }
                }
            }
        });
    }
}

// ── UI 辅助函数 ────────────────────────────────────────────

fn section_header(ui: &mut egui::Ui, ic: Icon, title: &str, pal: &Palette) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let (rect, _) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::hover());
        icon::draw(ui, ic, rect.center(), 15.0, pal.fg_secondary);
        ui.label(
            egui::RichText::new(title)
                .font(fonts::section())
                .strong()
                .color(pal.fg_primary),
        );
    });
}

fn field_label(ui: &mut egui::Ui, text: &str, pal: &Palette) {
    ui.allocate_ui_with_layout(
        egui::vec2(96.0, 22.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.add(
                egui::Label::new(egui::RichText::new(text).font(fonts::table()).color(pal.fg_secondary))
                    .selectable(false),
            );
        },
    );
}

fn status_cell(ui: &mut egui::Ui, label: &str, value: &str, color: egui::Color32, pal: &Palette) {
    ui.vertical(|ui| {
        ui.label(egui::RichText::new(label).font(fonts::caption()).color(pal.fg_tertiary));
        ui.add_space(2.0);
        ui.add(
            egui::Label::new(egui::RichText::new(value).font(fonts::mono_table()).color(color))
                .truncate()
                .selectable(false),
        );
    });
}

fn preset_card(ui: &mut egui::Ui, width: f32, title: &str, desc: &str, pal: &Palette) -> bool {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, 76.0), egui::Sense::click());
    let fill = if resp.hovered() { pal.hover } else { pal.bg_base };
    let border = if resp.hovered() { pal.accent } else { pal.border };
    let p = ui.painter();
    p.rect_filled(rect, egui::CornerRadius::same(6), fill);
    p.rect_stroke(
        rect,
        egui::CornerRadius::same(6),
        egui::Stroke::new(1.0, border),
        egui::StrokeKind::Inside,
    );

    let inner = rect.shrink2(egui::vec2(10.0, 8.0));
    let title_galley = p.layout_no_wrap(title.to_string(), fonts::table(), pal.fg_primary);
    p.galley(inner.min, title_galley, pal.fg_primary);

    let desc_galley = p.layout(desc.to_string(), fonts::caption(), pal.fg_tertiary, inner.width());
    p.galley(
        egui::pos2(inner.left(), inner.top() + 20.0),
        desc_galley,
        pal.fg_tertiary,
    );

    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, title));
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}
