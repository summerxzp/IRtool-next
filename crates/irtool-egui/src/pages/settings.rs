//! 系统设置页（Settings）—— P6-7 范式页迁移。
//!
//! 严格遵循 `design::tokens` / `design::fonts` / `design::widgets` / `rust_i18n::t!()`：
//! - 左侧 176px 导航栏（告警规则 / 通知配置 / 数据源 / 导入导出 + 底部语言下拉）；
//! - 右侧卡片式表单（`widgets::panel_frame` + `widgets::flat_button` + `widgets::badge` + Lucide 图标）；
//! - 零硬编码色值、零裸字号、零裸 Unicode 符号（替换旧 `√`/`!`/`×`）；
//! - 修复规则新增毫秒碰撞 ID、支持 React `{ monitor_config }` 与裸 `MonitorConfig` 双格式导入、
//!   持久 `popup_dur_input` 草稿输入与飞书 Webhook 聚焦自动显码编辑。

use std::collections::HashMap;

use eframe::egui;
use rust_i18n::t;

use irtool_service::context::AppContext;
use irtool_service::services::monitor::MonitorService;
use irtool_service::types::MonitorConfig;

use crate::design::icon::{self, Icon};
use crate::design::tokens::Palette;
use crate::design::{fonts, theme as dtheme, widgets};
use crate::widgets::banner;

// ── 事件类型选项 ──────────────────────────────────────────

const EVENT_TYPE_OPTIONS: &[(&str, &str)] = &[
    ("dns", "settings.event-types.dns"),
    ("dns_client", "settings.event-types.dns-client"),
    ("network_connect", "settings.event-types.network-connect"),
    ("network_monitor", "settings.event-types.network-monitor"),
    ("tls_sni", "settings.event-types.tls-sni"),
    ("dns_pcap", "settings.event-types.dns-pcap"),
    ("create_remote_thread", "settings.event-types.create-remote-thread"),
    ("file_create", "settings.event-types.file-create"),
];

fn event_type_label(config_key: &str) -> String {
    let key = EVENT_TYPE_OPTIONS
        .iter()
        .find(|(k, _)| *k == config_key)
        .map(|(_, i)| *i)
        .unwrap_or(config_key);
    t!(key).to_string()
}

// ── Tab 枚举 ──────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SettingsTab {
    AlertRules,
    Notification,
    DataSource,
    ImportExport,
}

// ── 异步刷新载荷 ──────────────────────────────────────────

#[derive(Default)]
pub struct SettingsRefresh {
    pub config: Option<MonitorConfig>,
    pub error: Option<String>,
    pub success: Option<String>,
    pub feishu_test_done: bool,
    pub feishu_test_error: Option<String>,
}

// ── 页面状态 ──────────────────────────────────────────────

pub struct SettingsPageState {
    pub config: MonitorConfig,
    pub active_tab: SettingsTab,
    pub saving: bool,
    pub loading: bool,

    /// 每条规则的 targets 输入（逗号分隔字符串）
    pub targets_input: HashMap<String, String>,

    /// 飞书 Webhook URL（独立编辑，保存时写回 config）
    pub feishu_webhook_url: String,
    pub revealed_feishu_url: bool,
    pub testing_feishu: bool,

    /// 弹窗时长草稿字符串（避免每帧重绘冲突）
    popup_dur_input: String,
    /// 语言下拉展开状态
    open_menu: Option<u8>,
    /// 单调递增序号，保证同毫秒连续新增规则不碰撞 ID
    next_rule_seq: u64,

    pub last_error: Option<String>,
    pub last_success: Option<String>,

    pub refresh_tx: Option<std::sync::mpsc::Sender<SettingsRefresh>>,
    pub config_loaded: bool,
}

impl Default for SettingsPageState {
    fn default() -> Self {
        let cfg = MonitorConfig::default();
        let popup_dur_input = cfg.notify_config.popup_duration_secs.to_string();
        Self {
            config: cfg,
            active_tab: SettingsTab::AlertRules,
            saving: false,
            loading: false,
            targets_input: HashMap::new(),
            feishu_webhook_url: String::new(),
            revealed_feishu_url: false,
            testing_feishu: false,
            popup_dur_input,
            open_menu: None,
            next_rule_seq: 1,
            last_error: None,
            last_success: None,
            refresh_tx: None,
            config_loaded: false,
        }
    }
}

impl SettingsPageState {
    // ── 公共方法 ──────────────────────────────────────────

    fn sync_drafts_from_config(&mut self) {
        let mut ti = HashMap::new();
        for rule in &self.config.rules {
            ti.insert(rule.id.clone(), rule.targets.join(", "));
        }
        self.targets_input = ti;
        self.feishu_webhook_url = self.config.notify_config.feishu_webhook_url.clone();
        self.popup_dur_input = self.config.notify_config.popup_duration_secs.to_string();
    }

    pub fn apply_refresh(&mut self, r: SettingsRefresh) {
        if let Some(config) = r.config {
            self.config = config;
            self.sync_drafts_from_config();
            self.config_loaded = true;
            self.loading = false;
        }
        if let Some(e) = r.error {
            self.last_error = Some(e);
            self.saving = false;
            self.loading = false;
        }
        if let Some(s) = r.success {
            self.last_success = Some(s);
            self.saving = false;
        }
        if r.feishu_test_done {
            self.testing_feishu = false;
            if let Some(e) = r.feishu_test_error {
                self.last_error = Some(e);
            } else {
                self.last_success = Some(t!("settings.notification.test-success").to_string());
            }
        }
    }

    pub fn trigger_config_load(&self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let Some(tx) = self.refresh_tx.clone() else { return };
        let ctx = ctx.clone();
        rt.spawn(async move {
            let svc = MonitorService { ctx: &ctx };
            match svc.get_config().await {
                Ok(config) => {
                    let _ = tx.send(SettingsRefresh {
                        config: Some(config),
                        ..Default::default()
                    });
                }
                Err(e) => {
                    let _ = tx.send(SettingsRefresh {
                        error: Some(t!("settings.load-failed", e = e.to_string()).to_string()),
                        ..Default::default()
                    });
                }
            }
        });
    }

    pub fn save_config(&self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let Some(tx) = self.refresh_tx.clone() else { return };
        let mut config = self.config.clone();
        for rule in &mut config.rules {
            if let Some(input) = self.targets_input.get(&rule.id) {
                rule.targets = input
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
        config.notify_config.feishu_webhook_url = self.feishu_webhook_url.clone();

        let ctx = ctx.clone();
        rt.spawn(async move {
            let svc = MonitorService { ctx: &ctx };
            match svc.update_config(config).await {
                Ok(()) => {
                    let _ = tx.send(SettingsRefresh {
                        success: Some(t!("settings.save-success").to_string()),
                        ..Default::default()
                    });
                }
                Err(e) => {
                    let _ = tx.send(SettingsRefresh {
                        error: Some(t!("settings.save-failed-detail", e = e.to_string()).to_string()),
                        ..Default::default()
                    });
                }
            }
        });
    }

    fn test_feishu(&self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let Some(tx) = self.refresh_tx.clone() else { return };
        let url = self.feishu_webhook_url.clone();
        let ctx = ctx.clone();
        rt.spawn(async move {
            match MonitorService::test_feishu(url).await {
                Ok(()) => {
                    let _ = tx.send(SettingsRefresh {
                        feishu_test_done: true,
                        ..Default::default()
                    });
                }
                Err(e) => {
                    let _ = tx.send(SettingsRefresh {
                        feishu_test_done: true,
                        feishu_test_error: Some(
                            t!("settings.notification.test-failed-detail", e = e.to_string()).to_string(),
                        ),
                        ..Default::default()
                    });
                }
            }
            let _ = ctx;
        });
    }

    // ── 规则操作 ──────────────────────────────────────────

    fn add_rule(&mut self) {
        let seq = self.next_rule_seq;
        self.next_rule_seq = self.next_rule_seq.saturating_add(1);
        let id = format!("rule-{}-{}", chrono::Utc::now().timestamp_millis(), seq);
        let rule = irtool_service::types::MonitorRule {
            id: id.clone(),
            name: String::new(),
            targets: vec![],
            event_types: vec![],
            enabled: true,
        };
        self.targets_input.insert(id, String::new());
        self.config.rules.push(rule);
    }

    fn remove_rule(&mut self, id: &str) {
        self.config.rules.retain(|r| r.id != id);
        self.targets_input.remove(id);
        self.config.notify_config.popup_rule_ids.retain(|i| i != id);
        self.config.notify_config.feishu_rule_ids.retain(|i| i != id);
    }

    fn toggle_popup_rule(&mut self, rule_id: &str) {
        let ids = &mut self.config.notify_config.popup_rule_ids;
        if let Some(pos) = ids.iter().position(|i| i == rule_id) {
            ids.remove(pos);
        } else {
            ids.push(rule_id.to_string());
        }
    }

    fn toggle_feishu_rule(&mut self, rule_id: &str) {
        let ids = &mut self.config.notify_config.feishu_rule_ids;
        if let Some(pos) = ids.iter().position(|i| i == rule_id) {
            ids.remove(pos);
        } else {
            ids.push(rule_id.to_string());
        }
    }

    fn select_all_popup(&mut self, select: bool) {
        if select {
            self.config.notify_config.popup_rule_ids = self.config.rules.iter().map(|r| r.id.clone()).collect();
        } else {
            self.config.notify_config.popup_rule_ids.clear();
        }
    }

    fn select_all_feishu(&mut self, select: bool) {
        if select {
            self.config.notify_config.feishu_rule_ids = self.config.rules.iter().map(|r| r.id.clone()).collect();
        } else {
            self.config.notify_config.feishu_rule_ids.clear();
        }
    }

    // ── 主渲染 ────────────────────────────────────────────

    pub fn render(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();

        if !self.config_loaded && !self.loading {
            self.loading = true;
            self.trigger_config_load(ctx, rt);
        }

        // 左侧导航栏（176px，bg_elev1，右侧 1px 分隔线）
        egui::Panel::left("settings_sidebar")
            .default_size(176.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(pal.bg_elev1)
                    .inner_margin(egui::Margin::symmetric(10, 14)),
            )
            .show_separator_line(true)
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(t!("settings.title").as_ref())
                        .font(fonts::caption())
                        .strong()
                        .color(pal.fg_tertiary),
                );
                ui.add_space(8.0);

                let tabs = [
                    (
                        SettingsTab::AlertRules,
                        Icon::Shield,
                        t!("settings.tabs.alert-rules").to_string(),
                    ),
                    (
                        SettingsTab::Notification,
                        Icon::Bell,
                        t!("settings.tabs.notification").to_string(),
                    ),
                    (
                        SettingsTab::DataSource,
                        Icon::Database,
                        t!("settings.tabs.data-source").to_string(),
                    ),
                    (
                        SettingsTab::ImportExport,
                        Icon::Download,
                        t!("settings.tabs.import-export").to_string(),
                    ),
                ];

                for (tab, ic, label) in tabs {
                    let is_active = self.active_tab == tab;
                    if settings_nav_item(ui, ic, &label, is_active, &pal) {
                        self.active_tab = tab;
                    }
                    ui.add_space(2.0);
                }

                // 语言切换沉底（各语言自称，不随当前语言翻译）
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.add_space(4.0);
                    let current = dtheme::language();
                    let langs = dtheme::Language::ALL;
                    let labels: Vec<String> = langs.iter().map(|l| l.native_label().to_string()).collect();
                    let cur_idx = langs.iter().position(|l| *l == current).unwrap_or(0);
                    if let Some(next_i) = widgets::dropdown(
                        ui,
                        "settings_language_dd",
                        0,
                        &mut self.open_menu,
                        &labels,
                        cur_idx,
                        ui.available_width(),
                        &pal,
                    ) {
                        let next_lang = langs[next_i];
                        dtheme::set_language(next_lang);
                        dtheme::store_mode(dtheme::mode(), &ctx.app_dirs.config_dir());
                        ui.ctx().request_repaint();
                    }
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(t!("shell.settings.language").as_ref())
                            .font(fonts::caption())
                            .color(pal.fg_tertiary),
                    );
                });
            });

        // 右侧内容区
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(pal.bg_base))
            .show(ui, |ui| {
                // 统一 TextEdit 边框吃令牌
                {
                    let v = &mut ui.style_mut().visuals;
                    v.extreme_bg_color = pal.bg_base;
                    v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, pal.border);
                    v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, pal.border_strong);
                    v.widgets.active.bg_stroke = egui::Stroke::new(1.0, pal.accent);
                }

                // 成功横幅
                if let Some(ok) = self.last_success.clone() {
                    let mut dismiss = false;
                    egui::Frame::new()
                        .fill(pal.success.bg)
                        .stroke(egui::Stroke::new(1.0, pal.success.border))
                        .inner_margin(egui::Margin::symmetric(12, 6))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(&ok)
                                        .font(fonts::table())
                                        .color(pal.success.fg),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if widgets::icon_button(ui, Icon::X, t!("common.close").as_ref(), false, &pal)
                                        .clicked()
                                    {
                                        dismiss = true;
                                    }
                                });
                            });
                        });
                    if dismiss {
                        self.last_success = None;
                    }
                }

                // 错误横幅
                if let Some(err) = self.last_error.clone() {
                    if banner::error_banner(ui, &err) {
                        self.last_error = None;
                    }
                }

                egui::ScrollArea::vertical()
                    .id_salt("settings_scroll")
                    .auto_shrink([false; 2])
                    .show(ui, |ui| {
                        egui::Frame::new()
                            .inner_margin(egui::Margin::same(16))
                            .show(ui, |ui| {
                                let content_w = ui.available_width().min(780.0);
                                ui.set_max_width(content_w);

                                match self.active_tab {
                                    SettingsTab::AlertRules => self.render_alert_rules(ui, ctx, rt, &pal),
                                    SettingsTab::Notification => self.render_notification(ui, ctx, rt, &pal),
                                    SettingsTab::DataSource => self.render_data_source(ui, ctx, rt, &pal),
                                    SettingsTab::ImportExport => self.render_import_export(ui, ctx, &pal),
                                }
                                ui.add_space(16.0);
                            });
                    });
            });
    }

    // ── Tab 1: 告警规则 ──────────────────────────────────

    fn render_alert_rules(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        pal: &Palette,
    ) {
        let mut do_save = false;
        let mut do_add = false;
        let mut do_export = false;
        let mut do_import = false;

        ui.horizontal(|ui| {
            section_header(ui, Icon::Shield, t!("settings.alert-rules.title").as_ref(), pal);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                if widgets::flat_button(
                    ui,
                    Some(Icon::Check),
                    if self.saving {
                        t!("settings.alert-rules.saving")
                    } else {
                        t!("settings.alert-rules.save")
                    }
                    .as_ref(),
                    pal.accent,
                    pal.accent_hover(),
                    pal.on_accent,
                    None,
                    !self.saving,
                )
                .clicked()
                    && !self.saving
                {
                    do_save = true;
                }
                if widgets::flat_button(
                    ui,
                    Some(Icon::Sliders),
                    t!("settings.alert-rules.add").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    do_add = true;
                }
                if widgets::flat_button(
                    ui,
                    Some(Icon::Download),
                    t!("settings.alert-rules.export").as_ref(),
                    pal.bg_elev1,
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
                    Some(Icon::FileText),
                    t!("settings.alert-rules.import").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_secondary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    do_import = true;
                }
            });
        });

        if do_save {
            self.saving = true;
            self.save_config(ctx, rt);
        }
        if do_add {
            self.add_rule();
        }
        if do_export {
            self.export_rules(ctx);
        }
        if do_import {
            self.import_rules(ctx);
        }

        ui.add_space(12.0);

        if self.config.rules.is_empty() {
            widgets::panel_frame(pal, egui::Margin::same(24)).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.label(
                        egui::RichText::new(t!("settings.alert-rules.empty").as_ref())
                            .font(fonts::table())
                            .color(pal.fg_tertiary),
                    );
                });
            });
            return;
        }

        let mut remove_id: Option<String> = None;
        for rule in &mut self.config.rules {
            let rule_id = rule.id.clone();
            widgets::panel_frame(pal, egui::Margin::same(14)).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.push_id(&rule_id, |ui| {
                    // 第一行：规则名 + 启用开关 + 删除
                    ui.horizontal(|ui| {
                        let name_w = (ui.available_width() - 180.0).clamp(160.0, 360.0);
                        ui.add(
                            egui::TextEdit::singleline(&mut rule.name)
                                .hint_text(t!("settings.alert-rules.rule-name").as_ref())
                                .desired_width(name_w)
                                .font(fonts::table()),
                        );

                        ui.add_space(6.0);
                        ui.checkbox(&mut rule.enabled, "");
                        if rule.enabled {
                            widgets::badge(
                                ui,
                                t!("settings.alert-rules.enabled").as_ref(),
                                pal.success.fg,
                                pal.success.bg,
                                pal.success.border,
                            );
                        } else {
                            widgets::badge(
                                ui,
                                t!("settings.alert-rules.disabled").as_ref(),
                                pal.neutral.fg,
                                pal.neutral.bg,
                                pal.neutral.border,
                            );
                        }

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if widgets::flat_button(
                                ui,
                                Some(Icon::Trash),
                                t!("settings.alert-rules.delete").as_ref(),
                                pal.danger.bg,
                                pal.hover,
                                pal.danger.fg,
                                Some(pal.danger.border),
                                true,
                            )
                            .clicked()
                            {
                                remove_id = Some(rule_id.clone());
                            }
                        });
                    });

                    ui.add_space(8.0);

                    // 第二行：匹配目标
                    let targets_str = self.targets_input.entry(rule_id.clone()).or_default();
                    let target_w = (ui.available_width() - 4.0).max(200.0);
                    ui.add(
                        egui::TextEdit::singleline(targets_str)
                            .hint_text(t!("settings.alert-rules.targets-placeholder").as_ref())
                            .desired_width(target_w)
                            .font(fonts::mono_table()),
                    );

                    ui.add_space(8.0);

                    // 第三行：事件类型胶囊开关
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                        for (key, _) in EVENT_TYPE_OPTIONS {
                            let label = event_type_label(key);
                            let selected = rule.event_types.iter().any(|et| et == *key);
                            let (ic, rest, fg, outline) = if selected {
                                (Some(Icon::Check), pal.selected.bg, pal.accent, Some(pal.selected.border))
                            } else {
                                (None, pal.bg_elev1, pal.fg_secondary, Some(pal.border))
                            };
                            if widgets::flat_button(ui, ic, &label, rest, pal.hover, fg, outline, true).clicked() {
                                if selected {
                                    rule.event_types.retain(|et| et != *key);
                                } else {
                                    rule.event_types.push((*key).to_string());
                                }
                            }
                        }
                    });
                });
            });
            ui.add_space(10.0);
        }

        if let Some(id) = remove_id {
            self.remove_rule(&id);
        }
    }

    // ── Tab 2: 通知配置 ──────────────────────────────────

    fn render_notification(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        pal: &Palette,
    ) {
        let mut do_save = false;
        ui.horizontal(|ui| {
            section_header(ui, Icon::Bell, t!("settings.notification.title").as_ref(), pal);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::flat_button(
                    ui,
                    Some(Icon::Check),
                    if self.saving {
                        t!("settings.alert-rules.saving")
                    } else {
                        t!("settings.alert-rules.save")
                    }
                    .as_ref(),
                    pal.accent,
                    pal.accent_hover(),
                    pal.on_accent,
                    None,
                    !self.saving,
                )
                .clicked()
                    && !self.saving
                {
                    do_save = true;
                }
            });
        });

        if do_save {
            self.saving = true;
            self.save_config(ctx, rt);
        }

        ui.add_space(12.0);

        // ── 弹窗通知卡片 ──
        widgets::panel_frame(pal, egui::Margin::same(14)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(t!("settings.notification.popup").as_ref())
                        .font(fonts::section())
                        .strong()
                        .color(pal.fg_primary),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if widgets::flat_button(
                        ui,
                        None,
                        t!("settings.notification.deselect-all").as_ref(),
                        pal.bg_elev1,
                        pal.hover,
                        pal.fg_secondary,
                        Some(pal.border),
                        true,
                    )
                    .clicked()
                    {
                        self.select_all_popup(false);
                    }
                    if widgets::flat_button(
                        ui,
                        None,
                        t!("settings.notification.select-all").as_ref(),
                        pal.bg_elev1,
                        pal.hover,
                        pal.fg_secondary,
                        Some(pal.border),
                        true,
                    )
                    .clicked()
                    {
                        self.select_all_popup(true);
                    }
                });
            });
            ui.add_space(8.0);

            if self.config.rules.is_empty() {
                ui.label(
                    egui::RichText::new(t!("settings.notification.no-rules").as_ref())
                        .font(fonts::table())
                        .color(pal.fg_tertiary),
                );
            } else {
                let mut toggles: Vec<String> = Vec::new();
                for rule in &self.config.rules {
                    ui.push_id(("popup_rule", &rule.id), |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            let checked = self.config.notify_config.popup_rule_ids.iter().any(|i| i == &rule.id);
                            let mut c = checked;
                            let name = if rule.name.is_empty() {
                                t!("settings.notification.untitled").to_string()
                            } else {
                                rule.name.clone()
                            };
                            ui.checkbox(&mut c, &name);
                            if c != checked {
                                toggles.push(rule.id.clone());
                            }
                            for et in &rule.event_types {
                                widgets::badge(
                                    ui,
                                    &event_type_label(et),
                                    pal.info.fg,
                                    pal.info.bg,
                                    pal.info.border,
                                );
                            }
                        });
                    });
                    ui.add_space(4.0);
                }
                for id in toggles {
                    self.toggle_popup_rule(&id);
                }
            }

            ui.add_space(8.0);
            widgets::separator(ui, pal.border);
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                field_label(ui, t!("settings.notification.popup-duration").as_ref(), pal);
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
                    egui::RichText::new(t!("settings.notification.popup-duration-hint").as_ref())
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                );
            });
        });

        ui.add_space(12.0);

        // ── 飞书通知卡片 ──
        let mut do_test_feishu = false;
        widgets::panel_frame(pal, egui::Margin::same(14)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(t!("settings.notification.feishu").as_ref())
                        .font(fonts::section())
                        .strong()
                        .color(pal.fg_primary),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if widgets::flat_button(
                        ui,
                        None,
                        t!("settings.notification.deselect-all").as_ref(),
                        pal.bg_elev1,
                        pal.hover,
                        pal.fg_secondary,
                        Some(pal.border),
                        true,
                    )
                    .clicked()
                    {
                        self.select_all_feishu(false);
                    }
                    if widgets::flat_button(
                        ui,
                        None,
                        t!("settings.notification.select-all").as_ref(),
                        pal.bg_elev1,
                        pal.hover,
                        pal.fg_secondary,
                        Some(pal.border),
                        true,
                    )
                    .clicked()
                    {
                        self.select_all_feishu(true);
                    }
                });
            });
            ui.add_space(8.0);

            if self.config.rules.is_empty() {
                ui.label(
                    egui::RichText::new(t!("settings.notification.no-rules").as_ref())
                        .font(fonts::table())
                        .color(pal.fg_tertiary),
                );
            } else {
                let mut toggles: Vec<String> = Vec::new();
                for rule in &self.config.rules {
                    ui.push_id(("feishu_rule", &rule.id), |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            let checked = self.config.notify_config.feishu_rule_ids.iter().any(|i| i == &rule.id);
                            let mut c = checked;
                            let name = if rule.name.is_empty() {
                                t!("settings.notification.untitled").to_string()
                            } else {
                                rule.name.clone()
                            };
                            ui.checkbox(&mut c, &name);
                            if c != checked {
                                toggles.push(rule.id.clone());
                            }
                            for et in &rule.event_types {
                                widgets::badge(
                                    ui,
                                    &event_type_label(et),
                                    pal.info.fg,
                                    pal.info.bg,
                                    pal.info.border,
                                );
                            }
                        });
                    });
                    ui.add_space(4.0);
                }
                for id in toggles {
                    self.toggle_feishu_rule(&id);
                }
            }

            ui.add_space(8.0);
            widgets::separator(ui, pal.border);
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                field_label(ui, t!("settings.notification.webhook-url").as_ref(), pal);
                let url_w = (ui.available_width() - 152.0).clamp(180.0, 420.0);
                if self.revealed_feishu_url {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.feishu_webhook_url)
                            .hint_text("https://open.feishu.cn/...")
                            .desired_width(url_w)
                            .font(fonts::mono_table()),
                    );
                } else {
                    let mut masked = mask_url(&self.feishu_webhook_url);
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut masked)
                            .hint_text("https://open.feishu.cn/...")
                            .desired_width(url_w)
                            .font(fonts::mono_table()),
                    );
                    if resp.gained_focus() {
                        self.revealed_feishu_url = true;
                    }
                }

                let toggle_lbl = if self.revealed_feishu_url {
                    t!("settings.notification.hide")
                } else {
                    t!("settings.notification.show")
                };
                if widgets::flat_button(
                    ui,
                    None,
                    toggle_lbl.as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_secondary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    self.revealed_feishu_url = !self.revealed_feishu_url;
                }

                let can_test = !self.testing_feishu && !self.feishu_webhook_url.is_empty();
                let test_lbl = if self.testing_feishu {
                    t!("settings.notification.testing")
                } else {
                    t!("settings.notification.test")
                };
                if widgets::flat_button(
                    ui,
                    None,
                    test_lbl.as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    if can_test { pal.accent } else { pal.fg_tertiary },
                    Some(pal.border),
                    can_test,
                )
                .clicked()
                    && can_test
                {
                    do_test_feishu = true;
                }
            });
        });

        if do_test_feishu {
            self.testing_feishu = true;
            self.test_feishu(ctx, rt);
        }
    }

    // ── Tab 3: 数据源 ────────────────────────────────────

    fn render_data_source(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        pal: &Palette,
    ) {
        let mut do_save = false;
        ui.horizontal(|ui| {
            section_header(ui, Icon::Database, t!("settings.data-source.title").as_ref(), pal);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::flat_button(
                    ui,
                    Some(Icon::Check),
                    if self.saving {
                        t!("settings.alert-rules.saving")
                    } else {
                        t!("settings.alert-rules.save")
                    }
                    .as_ref(),
                    pal.accent,
                    pal.accent_hover(),
                    pal.on_accent,
                    None,
                    !self.saving,
                )
                .clicked()
                    && !self.saving
                {
                    do_save = true;
                }
            });
        });

        if do_save {
            self.saving = true;
            self.save_config(ctx, rt);
        }

        ui.add_space(12.0);

        // TLS SNI
        widgets::panel_frame(pal, egui::Margin::same(14)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.checkbox(&mut self.config.enable_sni, t!("settings.data-source.sni").as_ref());
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add_space(22.0);
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new(t!("settings.data-source.sni-desc").as_ref())
                            .font(fonts::caption())
                            .color(pal.fg_secondary),
                    );
                    ui.add_space(2.0);
                    ui.label(
                        egui::RichText::new(t!("settings.data-source.sni-source").as_ref())
                            .font(fonts::caption())
                            .color(pal.fg_tertiary),
                    );
                });
            });
        });

        ui.add_space(10.0);

        // DNS 抓包
        widgets::panel_frame(pal, egui::Margin::same(14)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.checkbox(
                &mut self.config.enable_dns_pcap,
                t!("settings.data-source.dns-pcap").as_ref(),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add_space(22.0);
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new(t!("settings.data-source.dns-pcap-desc").as_ref())
                            .font(fonts::caption())
                            .color(pal.fg_secondary),
                    );
                    ui.add_space(2.0);
                    ui.label(
                        egui::RichText::new(t!("settings.data-source.dns-pcap-source").as_ref())
                            .font(fonts::caption())
                            .color(pal.fg_tertiary),
                    );
                });
            });
        });
    }

    // ── Tab 4: 导入导出 ──────────────────────────────────

    fn render_import_export(&mut self, ui: &mut egui::Ui, ctx: &AppContext, pal: &Palette) {
        section_header(ui, Icon::Download, t!("settings.import-export.title").as_ref(), pal);
        ui.add_space(12.0);

        widgets::panel_frame(pal, egui::Margin::same(14)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                egui::RichText::new(t!("settings.import-export.desc").as_ref())
                    .font(fonts::table())
                    .color(pal.fg_secondary),
            );
            ui.add_space(12.0);

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(8.0, 8.0);
                if widgets::flat_button(
                    ui,
                    Some(Icon::Download),
                    t!("settings.import-export.export").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    self.export_config(ctx);
                }
                if widgets::flat_button(
                    ui,
                    Some(Icon::FileText),
                    t!("settings.import-export.import").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    self.import_config(ctx);
                }
                if widgets::flat_button(
                    ui,
                    Some(Icon::Download),
                    t!("settings.alert-rules.export").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_secondary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    self.export_rules(ctx);
                }
                if widgets::flat_button(
                    ui,
                    Some(Icon::FileText),
                    t!("settings.alert-rules.import").as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_secondary,
                    Some(pal.border),
                    true,
                )
                .clicked()
                {
                    self.import_rules(ctx);
                }
            });
        });
    }

    // ── 导入导出操作 ──────────────────────────────────────

    fn report_success(&mut self, msg: String) {
        self.last_error = None;
        self.last_success = Some(msg);
    }

    fn report_error(&mut self, msg: String) {
        self.last_success = None;
        self.last_error = Some(msg);
    }

    fn export_config(&mut self, ctx: &AppContext) {
        let payload = serde_json::json!({
            "monitor_config": self.config,
            "exported_at": chrono::Utc::now().to_rfc3339(),
        });
        let json = serde_json::to_string_pretty(&payload).unwrap_or_default();
        let default_name = format!("irtool-config-{}.json", chrono::Utc::now().format("%Y%m%d"));
        let Some(path) = crate::file_dialog::pick_save_json(&ctx.app_dirs.config_dir(), &default_name) else {
            return;
        };
        match std::fs::write(&path, &json) {
            Ok(()) => self.report_success(
                t!("settings.import-export.config-exported", path = path.display().to_string()).to_string(),
            ),
            Err(e) => self.report_error(
                t!("settings.import-export.export-failed-detail", e = e.to_string()).to_string(),
            ),
        }
    }

    fn import_config(&mut self, ctx: &AppContext) {
        let Some(path) = crate::file_dialog::pick_open_json(&ctx.app_dirs.config_dir()) else {
            return;
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                // 兼容 React 包装结构 `{ monitor_config: ... }` 与裸 `MonitorConfig`
                let parsed: Result<MonitorConfig, serde_json::Error> =
                    serde_json::from_str::<serde_json::Value>(&text).and_then(|val| {
                        if let Some(inner) = val.get("monitor_config").or_else(|| val.get("app_config")) {
                            serde_json::from_value::<MonitorConfig>(inner.clone())
                        } else {
                            serde_json::from_value::<MonitorConfig>(val)
                        }
                    });
                match parsed {
                    Ok(config) => {
                        self.config = config;
                        self.sync_drafts_from_config();
                        self.report_success(
                            t!("settings.import-export.config-imported", path = path.display().to_string()).to_string(),
                        );
                    }
                    Err(e) => self.report_error(
                        t!("settings.import-export.import-failed-detail", e = e.to_string()).to_string(),
                    ),
                }
            }
            Err(e) => self.report_error(
                t!(
                    "settings.import-export.read-failed",
                    e = e.to_string(),
                    path = path.display().to_string()
                )
                .to_string(),
            ),
        }
    }

    fn export_rules(&mut self, ctx: &AppContext) {
        let json = serde_json::to_string_pretty(&self.config.rules).unwrap_or_default();
        let default_name = format!(
            "irtool-alert-rules-{}.json",
            chrono::Utc::now().format("%Y%m%d")
        );
        let Some(path) = crate::file_dialog::pick_save_json(&ctx.app_dirs.config_dir(), &default_name) else {
            return;
        };
        match std::fs::write(&path, &json) {
            Ok(()) => self.report_success(
                t!("settings.alert-rules.export-success", path = path.display().to_string()).to_string(),
            ),
            Err(e) => self.report_error(
                t!("settings.alert-rules.export-failed-detail", e = e.to_string()).to_string(),
            ),
        }
    }

    fn import_rules(&mut self, ctx: &AppContext) {
        let Some(path) = crate::file_dialog::pick_open_json(&ctx.app_dirs.config_dir()) else {
            return;
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str::<Vec<irtool_service::types::MonitorRule>>(&text) {
                Ok(imported) => {
                    let existing_ids: std::collections::HashSet<_> =
                        self.config.rules.iter().map(|r| r.id.clone()).collect();
                    for rule in imported {
                        if !existing_ids.contains(&rule.id) {
                            self.targets_input.insert(rule.id.clone(), rule.targets.join(", "));
                            self.config.rules.push(rule);
                        }
                    }
                    self.report_success(
                        t!("settings.alert-rules.import-success", path = path.display().to_string()).to_string(),
                    );
                }
                Err(e) => self.report_error(
                    t!("settings.alert-rules.import-failed-detail", e = e.to_string()).to_string(),
                ),
            },
            Err(e) => self.report_error(
                t!(
                    "settings.alert-rules.import-read-failed",
                    e = e.to_string(),
                    path = path.display().to_string()
                )
                .to_string(),
            ),
        }
    }
}

// ── UI 辅助函数 ────────────────────────────────────────────

fn settings_nav_item(ui: &mut egui::Ui, ic: Icon, label: &str, active: bool, pal: &Palette) -> bool {
    let w = ui.available_width().max(120.0);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 30.0), egui::Sense::click());
    let bg = if active {
        pal.selected.bg
    } else if resp.hovered() {
        pal.hover
    } else {
        egui::Color32::TRANSPARENT
    };
    let fg = if active { pal.accent } else { pal.fg_secondary };

    if bg != egui::Color32::TRANSPARENT {
        ui.painter().rect_filled(rect, egui::CornerRadius::same(6), bg);
    }
    let ic_center = egui::pos2(rect.left() + 15.0, rect.center().y);
    icon::draw(ui, ic, ic_center, 14.0, fg);
    let p = ui.painter();
    let galley = p.layout_no_wrap(label.to_string(), fonts::table(), fg);
    let text_pos = egui::pos2(rect.left() + 28.0, rect.center().y - galley.size().y * 0.5);
    p.galley(text_pos, galley, fg);

    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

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
                egui::Label::new(
                    egui::RichText::new(text)
                        .font(fonts::table())
                        .color(pal.fg_secondary),
                )
                .selectable(false),
            );
        },
    );
}

/// 遮罩 URL，只显示首尾部分
fn mask_url(url: &str) -> String {
    if url.is_empty() {
        return String::new();
    }
    let head_end = url.char_indices().nth(4).map(|(i, _)| i).unwrap_or(url.len());
    if url.chars().count() <= 12 {
        return format!("{}****", &url[..head_end]);
    }
    let tail_start = url.char_indices().rev().nth(3).map(|(i, _)| i).unwrap_or(0);
    format!("{}****{}", &url[..head_end], &url[tail_start..])
}
