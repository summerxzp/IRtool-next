//! P7 独立告警弹窗（eframe 多视口 `show_viewport_immediate` + CPU/嵌入式兜底）。
//!
//! 行为对齐 React `AlertPopupWindow.tsx`：
//! - 屏幕右下角置顶无边框小窗（360×128，左侧 3px `pal.danger.fg` 竖条，不占任务栏）；
//! - 10s（或配置中的 `popup_duration_secs`，0 = 不自动关）自动关闭；
//! - 点击弹窗主体：恢复/聚焦主窗口并跳转到对应页面（网络监控 / Sysmon / 后台监控），同时关闭弹窗；
//! - 在不支持原生多视口的后端（如纯 CPU softbuffer 或 kittest 无头测试）自动退化为右下角置顶嵌入式浮窗，不崩溃。

use std::time::{Duration, Instant};

use eframe::egui;
use irtool_service::types::Alert;
use rust_i18n::t;

use crate::design::icon::{self, Icon};
use crate::design::tokens::Palette;
use crate::design::{fonts, theme as dtheme, widgets};
use crate::nav::Page;
use crate::theme;

const POPUP_WIDTH: f32 = 360.0;
const POPUP_HEIGHT: f32 = 128.0;
const POPUP_MARGIN_X: f32 = 20.0;
const POPUP_MARGIN_Y: f32 = 64.0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertJump {
    pub page: Page,
    pub key_field: String,
}

#[derive(Clone, Debug)]
struct ActivePopup {
    rule_name: String,
    key_field: String,
    event_type: String,
    process_name: String,
    timestamp: String,
    shown_at: Instant,
    duration_secs: u32,
}

#[derive(Default)]
pub struct AlertPopupManager {
    active: Option<ActivePopup>,
    pending_jump: Option<AlertJump>,
}

impl AlertPopupManager {
    /// 当收到 `AppEvent::MonitorAlert` 时调用。
    /// 若 `action_taken` 显式不含 `"popup"` 且非空（例如仅飞书通知），则跳过桌面弹窗。
    pub fn on_alert(&mut self, alert: &Alert, duration_secs: u32) {
        let wants_popup = alert.action_taken.is_empty() || alert.action_taken.to_lowercase().contains("popup");
        if !wants_popup {
            return;
        }
        self.active = Some(ActivePopup {
            rule_name: if alert.rule_name.is_empty() {
                t!("alert-popup.title").to_string()
            } else {
                alert.rule_name.clone()
            },
            key_field: alert.key_field.clone(),
            event_type: alert.event_type.clone(),
            process_name: alert.process_name.clone(),
            timestamp: theme::fmt_time_millis(alert.timestamp),
            shown_at: Instant::now(),
            duration_secs,
        });
    }

    pub fn is_open(&self) -> bool {
        self.active.is_some()
    }

    pub fn dismiss(&mut self) {
        self.active = None;
    }

    pub fn take_jump(&mut self) -> Option<AlertJump> {
        self.pending_jump.take()
    }

    /// 每帧调用：处理自动关闭倒计时并渲染独立视口（或嵌入式兜底浮窗）。
    pub fn show(&mut self, ctx: &egui::Context) {
        let Some(ref popup) = self.active else {
            return;
        };

        // 倒计时自动关闭
        if popup.duration_secs > 0 {
            let elapsed = popup.shown_at.elapsed();
            let limit = Duration::from_secs(popup.duration_secs as u64);
            if elapsed >= limit {
                self.active = None;
                return;
            }
            ctx.request_repaint_after(Duration::from_millis(500));
        }

        let snapshot = popup.clone();
        let pal = dtheme::palette();

        // 计算右下角坐标（优先使用主屏尺寸，缺失时交给系统默认定位）
        let monitor_size = ctx.input(|i| i.viewport().monitor_size);
        let mut builder = egui::ViewportBuilder::default()
            .with_title(t!("alert-popup.title").as_ref())
            .with_inner_size([POPUP_WIDTH, POPUP_HEIGHT])
            .with_decorations(false)
            .with_always_on_top()
            .with_resizable(false)
            .with_taskbar(false);
        if let Some(ms) = monitor_size {
            let x = (ms.x - POPUP_WIDTH - POPUP_MARGIN_X).max(16.0);
            let y = (ms.y - POPUP_HEIGHT - POPUP_MARGIN_Y).max(16.0);
            builder = builder.with_position([x, y]);
        }

        let mut clicked_body = false;
        let mut clicked_close = false;
        let vp_id = egui::ViewportId::from_hash_of("irtool_alert_popup_vp");

        ctx.show_viewport_immediate(vp_id, builder, |vp_ui, class| {
            // 确保原生子视口同步应用主题字体与色板
            if class != egui::ViewportClass::EmbeddedWindow {
                dtheme::apply(vp_ui.ctx());
            }
            if vp_ui.ctx().input(|i| i.viewport().close_requested()) {
                clicked_close = true;
            }

            if class == egui::ViewportClass::EmbeddedWindow {
                vp_ui.set_width(POPUP_WIDTH);
                render_popup_card(vp_ui, &snapshot, &pal, &mut clicked_body, &mut clicked_close);
            } else {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().fill(pal.bg_elev1))
                    .show(vp_ui, |ui| {
                        render_popup_card(ui, &snapshot, &pal, &mut clicked_body, &mut clicked_close);
                    });
            }
        });

        if clicked_close {
            self.active = None;
        } else if clicked_body {
            self.pending_jump = Some(AlertJump {
                page: target_page_for_event(&snapshot.event_type),
                key_field: snapshot.key_field,
            });
            self.active = None;
        }
    }
}

fn target_page_for_event(event_type: &str) -> Page {
    match event_type {
        "network_monitor" => Page::Network,
        "dns" | "dns_client" | "network_connect" | "create_remote_thread" | "file_create" | "tls_sni" | "dns_pcap" => {
            Page::Sysmon
        }
        _ => Page::Monitor,
    }
}

fn render_popup_card(
    ui: &mut egui::Ui,
    popup: &ActivePopup,
    pal: &Palette,
    clicked_body: &mut bool,
    clicked_close: &mut bool,
) {
    let frame_resp = egui::Frame::new()
        .fill(pal.bg_elev1)
        .stroke(egui::Stroke::new(1.0, pal.border_strong))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::ZERO)
        .show(ui, |ui| {
            ui.set_width(POPUP_WIDTH);
            ui.set_min_height(POPUP_HEIGHT);

            // 顶部栏
            egui::Frame::new()
                .fill(pal.bg_elev2)
                .inner_margin(egui::Margin::symmetric(12, 7))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let (ic_r, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                        icon::draw(ui, Icon::Bell, ic_r.center(), 13.0, pal.danger.fg);
                        ui.label(
                            egui::RichText::new(t!("alert-popup.title").as_ref())
                                .font(fonts::table())
                                .strong()
                                .color(pal.danger.fg),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if widgets::icon_button(ui, Icon::X, t!("common.close").as_ref(), false, pal).clicked() {
                                *clicked_close = true;
                            }
                            ui.label(
                                egui::RichText::new(&popup.timestamp)
                                    .font(fonts::mono_caption())
                                    .color(pal.fg_tertiary),
                            );
                        });
                    });
                });

            // 主体内容（可点击跳页）
            let body_resp = egui::Frame::new()
                .inner_margin(egui::Margin {
                    left: 14,
                    right: 12,
                    top: 8,
                    bottom: 8,
                })
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        egui::RichText::new(&popup.rule_name)
                            .font(fonts::section())
                            .strong()
                            .color(pal.fg_primary),
                    );
                    ui.add_space(4.0);
                    if !popup.key_field.is_empty() {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(&popup.key_field)
                                    .font(fonts::mono_table())
                                    .color(pal.fg_secondary),
                            )
                            .truncate()
                            .selectable(false),
                        );
                    }
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if !popup.event_type.is_empty() {
                            widgets::badge(ui, &popup.event_type, pal.info.fg, pal.info.bg, pal.info.border);
                        }
                        if !popup.process_name.is_empty() {
                            ui.label(
                                egui::RichText::new(&popup.process_name)
                                    .font(fonts::caption())
                                    .color(pal.fg_tertiary),
                            );
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                egui::RichText::new(t!("alert-popup.click-to-view").as_ref())
                                    .font(fonts::caption())
                                    .color(pal.accent),
                            );
                        });
                    });
                })
                .response
                .interact(egui::Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            body_resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &popup.rule_name));

            if body_resp.clicked() && !*clicked_close {
                *clicked_body = true;
            }
        });

    // 左侧 3px danger 强调条（对齐 AlertPopupWindow.tsx borderLeft: 3px solid var(--danger)）
    let card_rect = frame_resp.response.rect;
    let stripe = egui::Rect::from_min_max(card_rect.min, egui::pos2(card_rect.min.x + 3.0, card_rect.max.y));
    ui.painter().rect_filled(
        stripe,
        egui::CornerRadius {
            nw: 6,
            sw: 6,
            ne: 0,
            se: 0,
        },
        pal.danger.fg,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_alert(action: &str, ev_type: &str) -> Alert {
        Alert {
            id: 1,
            timestamp: 1_787_003_612_000,
            rule_name: "C2 域名命中".to_string(),
            event_type: ev_type.to_string(),
            process_name: "powershell.exe".to_string(),
            key_field: "c2.evil.example".to_string(),
            action_taken: action.to_string(),
            raw_json: String::new(),
        }
    }

    #[test]
    fn popup_filters_non_popup_actions_and_routes_pages() {
        let mut mgr = AlertPopupManager::default();
        mgr.on_alert(&sample_alert("feishu", "dns"), 10);
        assert!(!mgr.is_open(), "feishu-only alert should not open popup");

        mgr.on_alert(&sample_alert("popup+feishu", "dns"), 10);
        assert!(mgr.is_open());
        assert_eq!(target_page_for_event("dns"), Page::Sysmon);
        assert_eq!(target_page_for_event("network_monitor"), Page::Network);
        assert_eq!(target_page_for_event("custom"), Page::Monitor);

        mgr.dismiss();
        assert!(!mgr.is_open());
    }
}
