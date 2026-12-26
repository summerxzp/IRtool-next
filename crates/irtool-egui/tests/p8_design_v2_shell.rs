//! Design v2（Fluent-Graphite）视觉与壳体集成验证（kittest 无头截图）。
//!
//! 覆盖：
//! - 38px 满高顶栏 + 方案 A 冷灰侧边栏（38×38 圆角浮卡选中态）+ 方案 B 左上圆角工作区页片 + 28px 居中状态栏；
//! - 网络监控对称 8px 工具栏（30px 等高按钮/下拉/搜索框 + 静默禁用态）+ 软色圆点状态徽章 + 3px 左侧行选中竖条；
//! - 统一居中三段式模态弹窗（scrim 遮罩 + 44/16/50 对称三段 + 工具卡片 + 主次按钮），输出 Light/Dark 4 张验收图。

use std::path::PathBuf;

use eframe::egui;
use egui_kittest::kittest::Queryable;
use egui_kittest::Harness;
use irtool_net_monitor::{CmdlineStatus, ConnState, Family, NetConn, NetEndpoint, Proto};
use irtool_service::context::AppContext;
use irtool_service::dto::network::NetworkSnapshotPayload;

use irtool_egui::design::icon::{self, Icon};
use irtool_egui::design::tokens::metrics;
use irtool_egui::design::{fonts, theme as dtheme, widgets};
use irtool_egui::pages::network::{DetailDock, NetworkPageState};

fn sample_live_snapshot() -> NetworkSnapshotPayload {
    let rows = vec![
        (
            780,
            "wininit.exe",
            "0.0.0.0",
            49664,
            "*",
            0,
            ConnState::Listen,
            Proto::Tcp,
            r"C:\Windows\System32\wininit.exe",
        ),
        (
            28316,
            "Antigravity.exe",
            "127.0.0.1",
            44517,
            "127.0.0.1",
            20701,
            ConnState::Established,
            Proto::Tcp,
            r"C:\Users\SUMMER\AppData\Local\Programs\Antigravity\Antigravity.exe",
        ),
        (
            27852,
            "FlClashCore.exe",
            "127.0.0.1",
            7890,
            "127.0.0.1",
            54332,
            ConnState::Established,
            Proto::Tcp,
            r"D:\Software\FlClash\FlClashCore.exe",
        ),
        (
            14920,
            "powershell.exe",
            "192.168.1.11",
            58312,
            "198.51.100.42",
            443,
            ConnState::CloseWait,
            Proto::Tcp,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        ),
        (
            12144,
            "GameViewerServer.exe",
            "127.0.0.1",
            45886,
            "*",
            0,
            ConnState::Listen,
            Proto::Tcp,
            r"D:\Software\UU\GameViewer\bin\GameViewerServer.exe",
        ),
        (
            8268,
            "wetype_renderer.exe",
            "192.168.1.11",
            60587,
            "101.91.29.17",
            443,
            ConnState::Established,
            Proto::Tcp,
            r"C:\Program Files\Tencent\WeType\3.0.1\wetype_renderer.exe",
        ),
        (
            0,
            "System Idle",
            "192.168.1.11",
            60660,
            "23.220.70.144",
            80,
            ConnState::TimeWait,
            Proto::Tcp,
            "",
        ),
        (
            3504,
            "svchost.exe",
            "*",
            5353,
            "*",
            0,
            ConnState::None,
            Proto::Udp,
            r"C:\Windows\System32\svchost.exe",
        ),
    ];
    let items: Vec<NetConn> = rows
        .into_iter()
        .map(|(pid, name, la, lp, ra, rp, state, proto, path)| NetConn {
            proto,
            family: Family::V4,
            local: NetEndpoint {
                addr: la.to_string(),
                port: lp,
            },
            remote: NetEndpoint {
                addr: ra.to_string(),
                port: rp,
            },
            state,
            pid,
            process_name: Some(name.to_string()),
            process_path: if path.is_empty() { None } else { Some(path.to_string()) },
            process_cmdline: None,
            cmdline_status: CmdlineStatus::Ready,
            first_seen: 1_796_800_000,
            last_seen: 1_796_800_033,
            is_current: true,
        })
        .collect();
    NetworkSnapshotPayload {
        timestamp: 1_796_800_033,
        items,
    }
}

struct ShellFixture {
    ctx: AppContext,
    rt: tokio::runtime::Runtime,
    network: NetworkPageState,
    modal_open: bool,
    primary_clicked: bool,
    tool_checked: [bool; 3],
}

fn render_mock_shell(ui: &mut egui::Ui, f: &mut ShellFixture) {
    let pal = dtheme::palette();

    // 1. 38px TopBar（bg_base 壳底，右侧窗口控制满高贴边）
    egui::Panel::top("v2_topbar")
        .exact_size(metrics::TOPBAR_H)
        .frame(dtheme::shell_panel_frame(egui::Margin::ZERO))
        .show_separator_line(false)
        .show(ui, |ui| {
            ui.set_min_height(metrics::TOPBAR_H);
            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.add_space(12.0);
                let (lr, _) = ui.allocate_exact_size(egui::Vec2::splat(22.0), egui::Sense::hover());
                icon::draw_app_logo(ui, lr.center(), 22.0);
                ui.label(
                    egui::RichText::new("IRtool")
                        .font(fonts::body())
                        .strong()
                        .color(pal.fg_primary),
                );
                ui.label(
                    egui::RichText::new(concat!("v", env!("CARGO_PKG_VERSION")))
                        .font(fonts::mono_caption())
                        .color(pal.fg_tertiary),
                );
                let (sr, _) = ui.allocate_exact_size(egui::vec2(1.0, 14.0), egui::Sense::hover());
                ui.painter().rect_filled(sr, 0.0, pal.border);
                let (dr, _) = ui.allocate_exact_size(egui::Vec2::splat(7.0), egui::Sense::hover());
                ui.painter().circle_filled(dr.center(), 3.5, pal.success.fg);
                ui.label(
                    egui::RichText::new("管理员")
                        .font(fonts::table())
                        .color(pal.fg_secondary),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    for ic in [Icon::X, Icon::Square] {
                        let (r, _) = ui.allocate_exact_size(
                            egui::vec2(metrics::WIN_CTRL_W, metrics::TOPBAR_H),
                            egui::Sense::hover(),
                        );
                        icon::draw(ui, ic, r.center(), 12.5, pal.fg_secondary);
                    }
                });
            });
        });

    // 2. 方案 A 侧栏（58px bg_base 底 + 38×38 圆角浮卡选中态）
    egui::Panel::left("v2_rail")
        .resizable(false)
        .exact_size(metrics::RAIL_W)
        .frame(dtheme::shell_panel_frame(egui::Margin::ZERO))
        .show_separator_line(false)
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            ui.add_space(8.0);
            let icons = [
                (Icon::PanelLeft, false),
                (Icon::Activity, true),
                (Icon::FileText, false),
                (Icon::Shield, false),
                (Icon::Cpu, false),
                (Icon::Briefcase, false),
            ];
            for (ic, active) in icons {
                let (full, _) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), metrics::RAIL_BTN),
                    egui::Sense::hover(),
                );
                let btn = egui::Rect::from_center_size(full.center(), egui::Vec2::splat(metrics::RAIL_BTN));
                let rad = egui::CornerRadius::same(metrics::RADIUS_NAV);
                if active {
                    let p = ui.painter();
                    p.rect_filled(btn, rad, pal.nav_active_bg);
                    p.rect_stroke(btn, rad, egui::Stroke::new(1.0, pal.border), egui::StrokeKind::Inside);
                }
                icon::draw(
                    ui,
                    ic,
                    btn.center(),
                    18.0,
                    if active { pal.accent } else { pal.fg_secondary },
                );
                ui.add_space(4.0);
            }
        });

    // 3. 28px 底部状态栏
    egui::Panel::bottom("v2_stats")
        .exact_size(metrics::STATUSBAR_H)
        .frame(dtheme::shell_panel_frame(egui::Margin::symmetric(12, 0)))
        .show_separator_line(true)
        .show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                ui.label(
                    egui::RichText::new("8 条连接")
                        .font(fonts::caption())
                        .color(pal.fg_secondary),
                );
            });
        });

    // 3b. 详情面板（与 app.rs 一致，支持右侧 / 底栏自适应停靠）
    if f.network.detail_visible {
        let frame = egui::Frame::new()
            .fill(pal.bg_elev1)
            .inner_margin(egui::Margin::ZERO)
            .outer_margin(egui::Margin::ZERO)
            .stroke(egui::Stroke::NONE);
        match f.network.detail_dock {
            DetailDock::Right => {
                egui::Panel::right("v2_detail_right")
                    .default_size(368.0)
                    .size_range(300.0..=580.0)
                    .resizable(true)
                    .frame(frame)
                    .show_separator_line(true)
                    .show(ui, |ui| {
                        let top_r = ui.max_rect();
                        ui.painter()
                            .hline(top_r.x_range(), top_r.top() + 0.5, egui::Stroke::new(1.0, pal.border));
                        f.network.render_detail_panel(ui, &f.ctx, f.rt.handle());
                    });
            }
            DetailDock::Bottom => {
                egui::Panel::bottom("v2_detail_bottom")
                    .default_size(240.0)
                    .size_range(190.0..=440.0)
                    .resizable(true)
                    .frame(frame)
                    .show_separator_line(true)
                    .show(ui, |ui| {
                        f.network.render_detail_panel(ui, &f.ctx, f.rt.handle());
                    });
            }
        }
    }

    // 4. 方案 B Fluent 左上圆角工作区页片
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
                .show(ui, |ui| {
                    ui.set_min_size(ui.available_size());
                    f.network.render(ui, &f.ctx, f.rt.handle());
                });
        });

    // 5. 统一居中三段式「外部工具管理」弹窗
    if f.modal_open {
        let mut open = f.modal_open;
        let mut dl_clicked = false;
        let mut close_clicked = false;
        let mut toggle_idx: Option<usize> = None;
        widgets::show_modal(
            ui.ctx(),
            &pal,
            widgets::ModalConfig {
                id: "v2_tools_modal",
                title: "外部工具管理",
                icon: Some(Icon::Download),
                icon_color: Some(pal.accent),
                width: 500.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(
                            "以下工具需要从 Microsoft 官方下载，IRtool 不会内置或二次分发这些二进制文件。",
                        )
                        .font(fonts::table())
                        .color(pal.fg_secondary),
                    )
                    .wrap(),
                );
                let items = [
                    ("Autoruns", "v14.12 — autorunsc64.exe", true, false),
                    ("Sigcheck", "v2.06 — sigcheck64.exe", true, true),
                    ("Sysmon", "缺失: Sysmon64.exe", false, false),
                ];
                for (idx, (name, detail, installed, optional)) in items.into_iter().enumerate() {
                    let role = if installed {
                        pal.success
                    } else if optional {
                        pal.neutral
                    } else {
                        pal.warning
                    };
                    let tile_ic = if installed {
                        Icon::Check
                    } else if optional {
                        Icon::Shield
                    } else {
                        Icon::Bell
                    };
                    let checked = if installed { true } else { f.tool_checked[idx] };
                    let cb_enabled = !installed;
                    egui::Frame::new()
                        .fill(pal.bg_subtle)
                        .stroke(egui::Stroke::new(1.0, pal.border))
                        .corner_radius(egui::CornerRadius::same(metrics::RADIUS_CTRL))
                        .inner_margin(egui::Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            let row_w = ui.available_width();
                            ui.allocate_ui_with_layout(
                                egui::Vec2::new(row_w, 34.0),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 10.0;
                                    if widgets::checkbox_box(ui, checked, cb_enabled, name, &pal).clicked()
                                        && cb_enabled
                                    {
                                        toggle_idx = Some(idx);
                                    }
                                    let (ir, _) = ui.allocate_exact_size(egui::Vec2::splat(28.0), egui::Sense::hover());
                                    ui.painter().rect_filled(
                                        ir,
                                        egui::CornerRadius::same(metrics::RADIUS_CTRL),
                                        role.bg,
                                    );
                                    ui.painter().rect_stroke(
                                        ir,
                                        egui::CornerRadius::same(metrics::RADIUS_CTRL),
                                        egui::Stroke::new(1.0, role.border),
                                        egui::StrokeKind::Inside,
                                    );
                                    icon::draw(ui, tile_ic, ir.center(), 14.0, role.fg);
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 2.0;
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;
                                            ui.label(
                                                egui::RichText::new(name)
                                                    .font(fonts::control())
                                                    .strong()
                                                    .color(pal.fg_primary),
                                            );
                                            if optional {
                                                egui::Frame::new()
                                                    .fill(pal.bg_elev2)
                                                    .corner_radius(egui::CornerRadius::same(4))
                                                    .inner_margin(egui::Margin::symmetric(5, 1))
                                                    .show(ui, |ui| {
                                                        ui.label(
                                                            egui::RichText::new("可选")
                                                                .font(fonts::caption())
                                                                .color(pal.fg_tertiary),
                                                        );
                                                    });
                                            }
                                        });
                                        ui.label(
                                            egui::RichText::new(detail)
                                                .font(fonts::mono_caption())
                                                .color(pal.fg_tertiary),
                                        );
                                    });
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        widgets::badge(
                                            ui,
                                            if installed {
                                                "已下载"
                                            } else if optional {
                                                "可选"
                                            } else {
                                                "缺失"
                                            },
                                            role.fg,
                                            role.bg,
                                            role.border,
                                        );
                                    });
                                },
                            );
                        });
                }
                ui.add_space(2.0);
                ui.add(
                    egui::Label::new(
                        egui::RichText::new("来源: download.sysinternals.com (Microsoft 官方)")
                            .font(fonts::mono_caption())
                            .color(pal.fg_tertiary),
                    )
                    .wrap(),
                );
            },
            |ui| {
                if widgets::flat_button(
                    ui,
                    Some(Icon::Download),
                    "一键下载缺失工具",
                    pal.accent,
                    pal.accent_hover(),
                    pal.on_accent,
                    None,
                    f.tool_checked[2],
                )
                .clicked()
                {
                    dl_clicked = true;
                }
                let _ = widgets::flat_button(
                    ui,
                    None,
                    "重新检测",
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border_ctrl),
                    true,
                );
                if widgets::flat_button(
                    ui,
                    None,
                    "关闭",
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
        if let Some(idx) = toggle_idx {
            f.tool_checked[idx] = !f.tool_checked[idx];
        }
        if dl_clicked {
            f.primary_clicked = true;
        }
        if close_clicked {
            open = false;
        }
        f.modal_open = open;
    }
}

fn save_shot(harness: &mut Harness<ShellFixture>, name: &str) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/shots-design-v2");
    let _ = std::fs::create_dir_all(&dir);
    let img = harness.render().expect("kittest render");
    let out = dir.join(name);
    img.save(&out).expect("save design-v2 screenshot");
    println!("screenshot: {}", out.display());
}

#[test]
fn p8_design_v2_shell_light_dark_and_modal() {
    rust_i18n::set_locale("zh-CN");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    let app_dirs = irtool_core::AppDirs::detect();
    let ctx = AppContext::new(app_dirs);

    let mut network = NetworkPageState::default();
    network.load_table_state(&ctx.app_dirs.config_dir());
    network.handle_snapshot(sample_live_snapshot());

    let fixture = ShellFixture {
        ctx,
        rt,
        network,
        modal_open: false,
        primary_clicked: false,
        tool_checked: [true, true, true],
    };

    let mut harness = Harness::builder().with_size(egui::vec2(1280.0, 720.0)).build_ui_state(
        |ui, f: &mut ShellFixture| {
            render_mock_shell(ui, f);
        },
        fixture,
    );

    // Light mode baseline + click a row to show 3px left selection bar + Right Detail Panel
    dtheme::init(dtheme::ThemeMode::Light);
    dtheme::apply(&harness.ctx);
    harness.run_steps(3);
    harness.root().get_by_label("FlClashCore.exe").click();
    harness.run_steps(3);
    save_shot(&mut harness, "07_detail_right.png");

    // Verify kill-confirm modal interpolates real PID & process name (no {{pid}}/{{name}})
    harness
        .root()
        .get_all_by_label("终止进程")
        .min_by_key(|n| n.rect().top().to_bits())
        .unwrap()
        .click();
    harness.run_steps(3);
    assert!(
        harness
            .root()
            .query_by_label("将终止 PID 27852 (FlClashCore.exe)。此操作不可撤销。")
            .is_some(),
        "终止确认弹窗必须正确渲染实际 PID 与进程名"
    );
    save_shot(&mut harness, "09_kill_confirm_interpolated.png");
    harness.root().get_by_label("取消").click();
    harness.run_steps(3);

    // Switch detail panel to Bottom dock and verify responsive 2-column layout
    harness.root().get_by_label("切换到底部停靠").click();
    harness.run_steps(3);
    save_shot(&mut harness, "08_detail_bottom.png");

    // Close detail panel before capturing full-width clean table & dropdown shots
    harness.state_mut().network.detail_visible = false;
    harness.run_steps(3);
    save_shot(&mut harness, "01_network_light.png");

    // Capture snug single-select dropdown ("全部协议")
    harness.root().get_by_label("全部协议").click();
    harness.run_steps(2);
    save_shot(&mut harness, "05_proto_dropdown.png");

    // Capture upgraded multi-select checkbox dropdown ("全部状态")
    harness.root().get_by_label("全部状态").click();
    harness.run_steps(2);
    save_shot(&mut harness, "06_state_multiselect.png");
    // Close multi-select by clicking trigger again
    harness.root().get_by_label("全部状态").click();
    harness.run_steps(2);

    // Light mode unified modal
    harness.state_mut().modal_open = true;
    harness.run_steps(3);
    save_shot(&mut harness, "02_tools_modal_light.png");

    // Verify modal primary & close buttons work reliably
    harness.root().get_by_label("一键下载缺失工具").click();
    harness.run_steps(2);
    assert!(harness.state().primary_clicked, "点击弹窗主按钮应触发动作");

    // Dark mode unified modal
    dtheme::init(dtheme::ThemeMode::Dark);
    dtheme::apply(&harness.ctx);
    harness.run_steps(3);
    save_shot(&mut harness, "03_tools_modal_dark.png");

    // Close modal via footer button and capture Dark mode main page
    harness
        .root()
        .get_all_by_label("关闭")
        .last()
        .expect("应存在弹窗底部关闭按钮")
        .click();
    harness.run_steps(3);
    assert!(!harness.state().modal_open, "点击关闭按钮后弹窗应关闭");
    save_shot(&mut harness, "04_network_dark.png");
}
