//! P7 独立告警弹窗 kittest（嵌入式兜底路径 + 点击跳转 + 关闭按钮）。

use eframe::egui;
use egui_kittest::kittest::Queryable;
use egui_kittest::Harness;
use irtool_egui::alert_popup::{AlertJump, AlertPopupManager};
use irtool_egui::design::{fonts, theme as dtheme};
use irtool_egui::nav::Page;
use irtool_service::types::Alert;

fn sample_alert(event_type: &str, rule_name: &str, key_field: &str) -> Alert {
    Alert {
        id: 42,
        timestamp: 1_787_003_612_000,
        rule_name: rule_name.to_string(),
        event_type: event_type.to_string(),
        process_name: "powershell.exe".to_string(),
        key_field: key_field.to_string(),
        action_taken: "popup+feishu".to_string(),
        raw_json: String::new(),
    }
}

fn setup_ctx(ctx: &egui::Context) {
    fonts::install_fonts(ctx);
    dtheme::apply(ctx);
}

#[test]
fn p7_alert_popup_click_body_jumps_and_dismisses() {
    rust_i18n::set_locale("zh-CN");
    let mut mgr = AlertPopupManager::default();
    mgr.on_alert(&sample_alert("dns", "C2 恶意域名命中", "c2.evil.example"), 30);
    assert!(mgr.is_open());

    let mut harness = Harness::builder()
        .with_size(egui::vec2(640.0, 320.0))
        .build_ui_state(
            |ui, mgr: &mut AlertPopupManager| {
                setup_ctx(ui.ctx());
                mgr.show(ui.ctx());
            },
            mgr,
        );
    harness.run_steps(2);

    // 点击弹窗主体（以规则名注册的无障碍按钮）
    harness
        .get_by_role_and_label(egui::accesskit::Role::Button, "C2 恶意域名命中")
        .click();
    harness.run_steps(2);

    let mgr = harness.state_mut();
    assert!(!mgr.is_open(), "点击跳转后弹窗应关闭");
    assert_eq!(
        mgr.take_jump(),
        Some(AlertJump {
            page: Page::Sysmon,
            key_field: "c2.evil.example".to_string(),
        })
    );
}

#[test]
fn p7_alert_popup_close_button_dismisses_without_jump() {
    rust_i18n::set_locale("zh-CN");
    let mut mgr = AlertPopupManager::default();
    mgr.on_alert(&sample_alert("network_monitor", "外连可疑 IP", "198.51.100.23"), 30);

    let mut harness = Harness::builder()
        .with_size(egui::vec2(640.0, 320.0))
        .build_ui_state(
            |ui, mgr: &mut AlertPopupManager| {
                setup_ctx(ui.ctx());
                mgr.show(ui.ctx());
            },
            mgr,
        );
    harness.run_steps(2);

    harness.get_by_label("关闭").click();
    harness.run_steps(2);

    let mgr = harness.state_mut();
    assert!(!mgr.is_open(), "点击关闭后弹窗应关闭");
    assert_eq!(mgr.take_jump(), None, "点击关闭不应触发跳页");
}
