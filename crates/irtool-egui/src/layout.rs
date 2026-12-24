use eframe::egui::{self, Color32, Pos2, Sense, Vec2};

use crate::app::IrtoolApp;
use crate::design::fonts;
use crate::design::icon::{self as design_icon, Icon};
use crate::design::theme as dtheme;
use crate::design::tokens::{metrics, Palette};
use crate::nav::Page;

/// 导航钮边长（方案 A 浮卡风格：38×38，圆角 8）。
const RAIL_BTN: f32 = metrics::RAIL_BTN;

/// 无边框窗口 8 向边缘 resize 热区宽度（顶栏避让与边缘检测共享单一真源）。
pub(crate) const RESIZE_EDGE: f32 = 6.0;
pub(crate) const RESIZE_TOP_EDGE: f32 = 4.0;

/// 无边框窗口（`decorations = false`）8 向边缘缩放检测。
///
/// 非最大化且未拖动其他 egui 控件时：
/// - 悬停边缘即切换对应方向的系统缩放光标；
/// - 左键按下瞬间（`primary_pressed`）发一次 `ViewportCommand::BeginResize(dir)`，交给 OS 原生 resize 循环。
pub(crate) fn handle_window_edge_resize(ctx: &egui::Context) {
    let maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    if maximized {
        return;
    }
    let (primary_pressed, pos) = ctx.input(|i| {
        (
            i.pointer.primary_pressed(),
            i.pointer.interact_pos().or_else(|| i.pointer.hover_pos()),
        )
    });
    // 若用户正在拖动窗口内部控件（非本帧刚在边缘按下），不抢占光标或触发 resize。
    // 注意：不能在 primary_pressed 帧直接判 egui_is_using_pointer()，否则 egui 的 fuzzy hit_test
    // 会把距边缘 2~4pt 的相邻控件吸入 click_id，导致边缘按下瞬间无法触发 BeginResize。
    if !primary_pressed && ctx.egui_is_using_pointer() {
        return;
    }
    let Some(pos) = pos else {
        return;
    };
    let screen = ctx.viewport_rect();
    let near_t = pos.y - screen.top() < RESIZE_TOP_EDGE;
    let near_b = screen.bottom() - pos.y < RESIZE_EDGE;
    let near_l = pos.x - screen.left() < RESIZE_EDGE;
    let near_r = screen.right() - pos.x < RESIZE_EDGE;

    use egui::viewport::ResizeDirection;
    let dir = match (near_t, near_b, near_l, near_r) {
        (true, false, true, false) => Some(ResizeDirection::NorthWest),
        (true, false, false, true) => Some(ResizeDirection::NorthEast),
        (true, false, false, false) => Some(ResizeDirection::North),
        (false, true, true, false) => Some(ResizeDirection::SouthWest),
        (false, true, false, true) => Some(ResizeDirection::SouthEast),
        (false, true, false, false) => Some(ResizeDirection::South),
        (false, false, true, false) => Some(ResizeDirection::West),
        (false, false, false, true) => Some(ResizeDirection::East),
        _ => None,
    };
    if let Some(d) = dir {
        let cur = match d {
            ResizeDirection::North | ResizeDirection::South => egui::CursorIcon::ResizeVertical,
            ResizeDirection::West | ResizeDirection::East => egui::CursorIcon::ResizeHorizontal,
            ResizeDirection::NorthWest | ResizeDirection::SouthEast => egui::CursorIcon::ResizeNwSe,
            ResizeDirection::NorthEast | ResizeDirection::SouthWest => egui::CursorIcon::ResizeNeSw,
        };
        ctx.set_cursor_icon(cur);
        if ctx.input(|i| i.pointer.primary_pressed()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(d));
        }
    }
}

/// 顶栏拖拽与双击最大化热区处理（对齐官方 `custom_window_frame` 模式）：
/// - `max.x` 止于右侧按钮区左缘 `controls_left`，彻底规避 `egui::hit_test` 双轨穿透；
/// - 非最大化时避让顶部/左侧边缘 resize 热区，避免 `BeginResize` 与 `StartDrag` 竞争。
pub(crate) fn handle_title_bar_interaction(ui: &mut egui::Ui, outer_rect: egui::Rect, controls_left: f32) {
    let maximized = ui.ctx().input(|i| i.viewport().maximized.unwrap_or(false));
    let mut title_bar_rect = outer_rect;
    title_bar_rect.max.x = controls_left.min(title_bar_rect.max.x);
    if !maximized {
        let screen = ui.ctx().viewport_rect();
        title_bar_rect.min.y = title_bar_rect.min.y.max(screen.top() + RESIZE_TOP_EDGE);
        title_bar_rect.min.x = title_bar_rect.min.x.max(screen.left() + RESIZE_EDGE);
    }
    if title_bar_rect.is_positive() {
        let title_bar_resp = ui.interact(
            title_bar_rect,
            egui::Id::new("irtool_title_bar"),
            Sense::click_and_drag(),
        );
        if title_bar_resp.double_clicked() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
        }
        if title_bar_resp.drag_started_by(egui::PointerButton::Primary) {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }
    }
}

impl IrtoolApp {
    /// Non-selectable label helper.
    fn ui_label(&self, ui: &mut egui::Ui, text: impl Into<egui::WidgetText>) -> egui::Response {
        ui.add(egui::Label::new(text).selectable(false))
    }

    /// 把当前主题 mode 落盘（ui-state.json，跟随 portable 数据目录）。
    fn persist_theme(&self) {
        dtheme::store_mode(dtheme::mode(), &self.ctx.app_dirs.config_dir());
    }

    /// Render the top bar with app info and global status.
    /// 视觉基准：React TopBar.tsx + demo toolbar（surface 底 / chip / 右侧动作区）。
    /// 交互遵循 egui 0.36 官方 `custom_window_frame` 模式，并规避两个边界坑：
    /// 1. `title_bar_rect` 右界止于右侧交互按钮区左缘（egui `hit_test` 对 `Sense::click` 与
    ///    `Sense::drag` 分轨返回，若重叠加在按钮下，按下按钮并微移鼠标会穿透触发窗口拖动）；
    /// 2. 非最大化时避让顶部/左侧 resize 热区（`RESIZE_TOP_EDGE` / `RESIZE_EDGE`），避免竞争。
    pub fn render_topbar(&mut self, ui: &mut egui::Ui) {
        let pal = dtheme::palette();
        ui.set_min_height(metrics::TOPBAR_H);

        let outer_rect = ui.max_rect();
        let mut controls_left = outer_rect.right();

        ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            ui.add_space(12.0);

            // Brand Shield 徽标 + 应用名 + 版本
            let (logo_r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
            ui.painter()
                .rect_filled(logo_r, egui::CornerRadius::same(4), pal.accent);
            design_icon::draw(ui, Icon::Shield, logo_r.center(), 11.0, pal.on_accent);

            self.ui_label(
                ui,
                egui::RichText::new("IRtool")
                    .font(fonts::body())
                    .strong()
                    .color(pal.fg_primary),
            );
            self.ui_label(
                ui,
                egui::RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                    .font(fonts::mono_caption())
                    .color(pal.fg_tertiary),
            );

            // 精致 1px×14px 竖分隔线
            let (sep_r, _) = ui.allocate_exact_size(Vec2::new(1.0, 14.0), Sense::hover());
            ui.painter().rect_filled(sep_r, 0.0, pal.border);

            // Admin chip（状态点 + 次级文字）
            let admin_text = if self.is_admin {
                rust_i18n::t!("status.admin")
            } else {
                rust_i18n::t!("status.non-admin")
            };
            let (admin_text_ref, admin_dot) =
                (&admin_text, if self.is_admin { pal.success.fg } else { pal.warning.fg });
            Self::dot_chip(ui, &pal, admin_text_ref, admin_dot);

            // ── 窗口控制（右到左：关闭/最大化/最小化 满高贴右缘，主题切换带 6px 间距）──
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                let btn_w = metrics::WIN_CTRL_W;
                let btn_h = metrics::TOPBAR_H;

                // 关闭（走 close 拦截：后台监控时弹确认，hover 红底白叉）
                let (crect, cresp) = ui.allocate_exact_size(Vec2::new(btn_w, btn_h), Sense::click());
                {
                    let hot = cresp.hovered();
                    if hot {
                        ui.painter().rect_filled(crect, 0.0, pal.danger.fg);
                    }
                    design_icon::draw(
                        ui,
                        Icon::X,
                        crect.center(),
                        13.0,
                        if hot { pal.on_accent } else { pal.fg_secondary },
                    );
                }
                cresp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "关闭"));
                if cresp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }

                // 最大化 / 还原（lucide Square 单框 / Copy 双框）
                let maximized = ui.ctx().input(|i| i.viewport().maximized.unwrap_or(false));
                let (mrect, mresp) = ui.allocate_exact_size(Vec2::new(btn_w, btn_h), Sense::click());
                {
                    let hot = mresp.hovered();
                    if hot {
                        ui.painter().rect_filled(mrect, 0.0, pal.hover);
                    }
                    let icon = if maximized { Icon::Copy } else { Icon::Square };
                    design_icon::draw(
                        ui,
                        icon,
                        mrect.center(),
                        12.0,
                        if hot { pal.fg_primary } else { pal.fg_secondary },
                    );
                }
                mresp.widget_info(|| {
                    egui::WidgetInfo::labeled(
                        egui::WidgetType::Button,
                        true,
                        if maximized { "还原" } else { "最大化" },
                    )
                });
                if mresp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
                }

                // 最小化（横线）
                let (nrect, nresp) = ui.allocate_exact_size(Vec2::new(btn_w, btn_h), Sense::click());
                {
                    let hot = nresp.hovered();
                    let p = ui.painter();
                    if hot {
                        p.rect_filled(nrect, 0.0, pal.hover);
                    }
                    let y = nrect.center().y;
                    let col = if hot { pal.fg_primary } else { pal.fg_secondary };
                    p.line_segment(
                        [
                            egui::pos2(nrect.center().x - 5.5, y),
                            egui::pos2(nrect.center().x + 5.5, y),
                        ],
                        egui::Stroke::new(1.2, col),
                    );
                }
                nresp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "最小化"));
                if nresp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                }

                ui.add_space(6.0);
                let theme_resp = self.theme_toggle(ui);
                controls_left = theme_resp.rect.left();
                if theme_resp.clicked() {
                    // Light → Dark → System 循环（图标/文字标当前态），立即应用并落盘
                    dtheme::cycle(ui.ctx());
                    self.persist_theme();
                }
            });
        });

        // 标题栏拖拽与双击最大化热区（仅覆盖左侧信息与中间空白，几何隔离右侧按钮与边缘 resize 区）
        handle_title_bar_interaction(ui, outer_rect, controls_left);
    }

    /// 状态点 + 文字 chip（demo status_bars env_chip：7px 圆点 + fg-secondary 文字）。
    fn dot_chip(ui: &mut egui::Ui, pal: &Palette, label: &str, dot: Color32) {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
        ui.painter().circle_filled(rect.center(), 3.5, dot);
        ui.add(
            egui::Label::new(egui::RichText::new(label).font(fonts::table()).color(pal.fg_secondary)).selectable(false),
        );
        ui.add_space(6.0);
    }

    /// 主题切换按钮：图标标当前态（☀/🌙/🖥）+ 文字（浅色/深色/跟随系统），
    /// 点击循环 Light → Dark → System（React 版当前为亮暗两态切换，三态为本侧超集）。
    fn theme_toggle(&mut self, ui: &mut egui::Ui) -> egui::Response {
        let pal = dtheme::palette();
        let mode = dtheme::mode();
        let (icon, key) = match mode {
            dtheme::ThemeMode::Light => (Icon::Sun, "shell.theme.light"),
            dtheme::ThemeMode::Dark => (Icon::Moon, "shell.theme.dark"),
            dtheme::ThemeMode::System => (Icon::Monitor, "shell.theme.system"),
        };
        let label = rust_i18n::t!(key);
        let tip = rust_i18n::t!("shell.theme.toggle-tip", mode = label.as_ref());

        let galley = ui
            .painter()
            .layout_no_wrap(label.as_ref().to_string(), fonts::control(), pal.fg_secondary);
        let h = 26.0;
        let w = 8.0 + 16.0 + 5.0 + galley.size().x + 8.0;
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, h), Sense::click());
        {
            let p = ui.painter();
            if resp.hovered() || resp.contains_pointer() {
                p.rect_filled(rect, egui::CornerRadius::same(6), pal.hover);
            }
        }
        design_icon::draw(
            ui,
            icon,
            Pos2::new(rect.left() + 8.0 + 8.0, rect.center().y),
            16.0,
            pal.fg_secondary,
        );
        ui.painter().galley(
            Pos2::new(rect.left() + 8.0 + 16.0 + 5.0, rect.center().y - galley.size().y / 2.0),
            galley,
            pal.fg_secondary,
        );
        resp.on_hover_text(tip).on_hover_cursor(egui::CursorIcon::PointingHand)
    }

    /// Render the navigation rail（Design v2 · 方案 A 极简浮卡风格）：
    /// - 冷灰 `bg_base` 壳底 + 38×38 圆角 8px 按钮，上下 8px 对称留白；
    /// - 选中态为抬升 `nav_active_bg` 卡片 + 1px `border` 描边 + `accent` 图标文字（无粗竖条）。
    pub fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        let pal = dtheme::palette();
        let expanded = self.sidebar_expanded;
        ui.spacing_mut().item_spacing.y = 0.0;
        ui.add_space(8.0);

        // 展开 / 收起 toggle（panel-left 图标）
        let toggle_icon = if expanded { Icon::PanelLeftOpen } else { Icon::PanelLeft };
        let toggle_tip = if expanded {
            rust_i18n::t!("shell.sidebar.collapse")
        } else {
            rust_i18n::t!("shell.sidebar.expand")
        };
        if Self::rail_row(ui, &pal, toggle_icon, &toggle_tip, false, expanded).clicked() {
            self.sidebar_expanded = !self.sidebar_expanded;
        }
        ui.add_space(6.0);

        for page in Page::MAIN {
            self.rail_item_page(ui, &pal, page, expanded);
            ui.add_space(4.0);
        }

        // 沉底区（bottom_up 逆序渲染）：设置 ← 分隔线 ← 次级组 ← 分隔线
        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            ui.add_space(8.0);
            self.rail_item_page(ui, &pal, Page::Settings, expanded);
            ui.add_space(6.0);
            Self::rail_sep(ui, &pal, expanded);
            ui.add_space(6.0);
            for page in Page::SECONDARY.iter().rev() {
                self.rail_item_page(ui, &pal, *page, expanded);
                ui.add_space(4.0);
            }
            ui.add_space(2.0);
            Self::rail_sep(ui, &pal, expanded);
        });
    }

    fn rail_item_page(&mut self, ui: &mut egui::Ui, pal: &Palette, page: Page, expanded: bool) {
        let active = self.current_page == page;
        let label = page.label().to_string();
        if Self::rail_row(ui, pal, page.icon(), &label, active, expanded).clicked() {
            self.current_page = page;
        }
    }

    fn rail_sep(ui: &mut egui::Ui, pal: &Palette, expanded: bool) {
        let full_w = ui.available_width();
        let (rect, _) = ui.allocate_exact_size(Vec2::new(full_w, 1.0), Sense::hover());
        let line_w = if expanded { (full_w - 20.0).max(20.0) } else { 28.0 };
        let line = egui::Rect::from_center_size(rect.center(), Vec2::new(line_w, 1.0));
        ui.painter().rect_filled(line, 0.0, pal.border);
    }

    /// 导航行（方案 A 浮卡样式）：收起态 38×38 圆角 8px 数学居中；展开态左右各缩进 8px。
    fn rail_row(
        ui: &mut egui::Ui,
        pal: &Palette,
        icon: Icon,
        label: &str,
        active: bool,
        expanded: bool,
    ) -> egui::Response {
        let full_w = ui.available_width();
        let (full, resp) = ui.allocate_exact_size(Vec2::new(full_w, RAIL_BTN), Sense::click());
        let btn = if expanded {
            egui::Rect::from_min_max(
                egui::pos2(full.left() + 8.0, full.top()),
                egui::pos2(full.right() - 8.0, full.bottom()),
            )
        } else {
            egui::Rect::from_center_size(full.center(), Vec2::splat(RAIL_BTN))
        };
        let rad = egui::CornerRadius::same(metrics::RADIUS_NAV);
        if active {
            ui.painter().rect_filled(btn, rad, pal.nav_active_bg);
            ui.painter()
                .rect_stroke(btn, rad, egui::Stroke::new(1.0, pal.border), egui::StrokeKind::Inside);
        } else if resp.hovered() {
            ui.painter().rect_filled(btn, rad, pal.hover);
        }

        let col = if active {
            pal.accent
        } else if resp.hovered() {
            pal.fg_primary
        } else {
            pal.fg_secondary
        };
        let icon_center = if expanded {
            egui::pos2(btn.left() + 19.0, btn.center().y)
        } else {
            btn.center()
        };
        design_icon::draw(ui, icon, icon_center, 18.0, col);
        if expanded {
            ui.painter().text(
                egui::pos2(btn.left() + 38.0, btn.center().y),
                egui::Align2::LEFT_CENTER,
                label,
                fonts::control(),
                col,
            );
        }
        resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
        if expanded {
            resp.on_hover_cursor(egui::CursorIcon::PointingHand)
        } else {
            resp.on_hover_text(label)
                .on_hover_cursor(egui::CursorIcon::PointingHand)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Event, Modifiers, PointerButton, RawInput, Rect, ViewportCommand, ViewportId};

    const WIN_W: f32 = 1000.0;
    const WIN_H: f32 = 700.0;
    const TOPBAR_H: f32 = metrics::TOPBAR_H;
    const CONTROLS_LEFT: f32 = 800.0;

    fn run_frame(
        ctx: &egui::Context,
        time: f64,
        maximized: bool,
        events: Vec<Event>,
    ) -> (Vec<ViewportCommand>, egui::CursorIcon) {
        let mut raw = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(WIN_W, WIN_H))),
            time: Some(time),
            events,
            ..Default::default()
        };
        raw.viewports.entry(ViewportId::ROOT).or_default().maximized = Some(maximized);

        let mut output = ctx.run_ui(raw, |ui| {
            handle_window_edge_resize(ui.ctx());
            egui::Panel::top("topbar")
                .exact_size(TOPBAR_H)
                .frame(egui::Frame::NONE)
                .show_separator_line(false)
                .show(ui, |ui| {
                    let outer_rect = ui.max_rect();
                    // 模拟右侧窗口控制按钮区
                    let btn_rect = Rect::from_min_max(
                        Pos2::new(CONTROLS_LEFT, outer_rect.top()),
                        Pos2::new(WIN_W, outer_rect.bottom()),
                    );
                    let _ = ui.interact(btn_rect, egui::Id::new("mock_controls"), Sense::click());
                    handle_title_bar_interaction(ui, outer_rect, CONTROLS_LEFT);
                });
        });
        output.textures_delta.set.clear();
        output.textures_delta.free.clear();
        let cmds = output
            .viewport_output
            .remove(&ViewportId::ROOT)
            .map(|v| v.commands)
            .unwrap_or_default();
        (cmds, output.platform_output.cursor_icon)
    }

    #[test]
    fn titlebar_drag_emits_start_drag_and_not_resize() {
        let ctx = egui::Context::default();
        let start = Pos2::new(300.0, 22.0);
        let moved = Pos2::new(325.0, 22.0);
        // 首帧建立布局
        run_frame(&ctx, 0.0, false, vec![Event::PointerMoved(start)]);
        // 按下
        let (cmds_down, _) = run_frame(
            &ctx,
            0.016,
            false,
            vec![Event::PointerButton {
                pos: start,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            }],
        );
        assert!(
            !cmds_down.iter().any(|c| matches!(c, ViewportCommand::BeginResize(_))),
            "pressing inside titlebar must not trigger BeginResize"
        );
        // 拖动超过阈值
        let (cmds_drag, _) = run_frame(&ctx, 0.032, false, vec![Event::PointerMoved(moved)]);
        assert!(
            cmds_drag.iter().any(|c| matches!(c, ViewportCommand::StartDrag)),
            "dragging blank titlebar must emit ViewportCommand::StartDrag, got {:?}",
            cmds_drag
        );
    }

    #[test]
    fn titlebar_double_click_toggles_maximized() {
        let ctx = egui::Context::default();
        let p = Pos2::new(400.0, 22.0);
        run_frame(&ctx, 0.0, false, vec![Event::PointerMoved(p)]);
        // 第一次点击
        run_frame(
            &ctx,
            0.05,
            false,
            vec![Event::PointerButton {
                pos: p,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            }],
        );
        run_frame(
            &ctx,
            0.08,
            false,
            vec![Event::PointerButton {
                pos: p,
                button: PointerButton::Primary,
                pressed: false,
                modifiers: Modifiers::NONE,
            }],
        );
        // 第二次点击
        run_frame(
            &ctx,
            0.12,
            false,
            vec![Event::PointerButton {
                pos: p,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            }],
        );
        let (cmds, _) = run_frame(
            &ctx,
            0.15,
            false,
            vec![Event::PointerButton {
                pos: p,
                button: PointerButton::Primary,
                pressed: false,
                modifiers: Modifiers::NONE,
            }],
        );
        assert!(
            cmds.iter().any(|c| matches!(c, ViewportCommand::Maximized(true))),
            "double clicking titlebar must emit Maximized(true), got {:?}",
            cmds
        );
    }

    #[test]
    fn dragging_over_right_controls_does_not_start_window_drag() {
        let ctx = egui::Context::default();
        let start = Pos2::new(860.0, 22.0);
        let moved = Pos2::new(890.0, 22.0);
        run_frame(&ctx, 0.0, false, vec![Event::PointerMoved(start)]);
        run_frame(
            &ctx,
            0.016,
            false,
            vec![Event::PointerButton {
                pos: start,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            }],
        );
        let (cmds, _) = run_frame(&ctx, 0.032, false, vec![Event::PointerMoved(moved)]);
        assert!(
            !cmds.iter().any(|c| matches!(c, ViewportCommand::StartDrag)),
            "dragging over topbar controls must NOT trigger StartDrag, got {:?}",
            cmds
        );
    }

    #[test]
    fn eight_way_edge_resize_and_maximized_guard() {
        use egui::viewport::ResizeDirection as Dir;
        let cases = [
            (Pos2::new(2.0, 2.0), Dir::NorthWest, egui::CursorIcon::ResizeNwSe),
            (
                Pos2::new(WIN_W - 2.0, 2.0),
                Dir::NorthEast,
                egui::CursorIcon::ResizeNeSw,
            ),
            (Pos2::new(500.0, 2.0), Dir::North, egui::CursorIcon::ResizeVertical),
            (
                Pos2::new(2.0, WIN_H - 2.0),
                Dir::SouthWest,
                egui::CursorIcon::ResizeNeSw,
            ),
            (
                Pos2::new(WIN_W - 2.0, WIN_H - 2.0),
                Dir::SouthEast,
                egui::CursorIcon::ResizeNwSe,
            ),
            (
                Pos2::new(500.0, WIN_H - 2.0),
                Dir::South,
                egui::CursorIcon::ResizeVertical,
            ),
            (Pos2::new(2.0, 350.0), Dir::West, egui::CursorIcon::ResizeHorizontal),
            (
                Pos2::new(WIN_W - 2.0, 350.0),
                Dir::East,
                egui::CursorIcon::ResizeHorizontal,
            ),
        ];

        for (pos, expected_dir, expected_cursor) in cases {
            let ctx = egui::Context::default();
            let (_, cur) = run_frame(&ctx, 0.0, false, vec![Event::PointerMoved(pos)]);
            assert_eq!(cur, expected_cursor, "hover cursor mismatch at {:?}", pos);

            let (cmds, _) = run_frame(
                &ctx,
                0.016,
                false,
                vec![Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed: true,
                    modifiers: Modifiers::NONE,
                }],
            );
            assert!(
                cmds.iter().any(|c| *c == ViewportCommand::BeginResize(expected_dir)),
                "pressing at {:?} must emit BeginResize({:?}), got {:?}",
                pos,
                expected_dir,
                cmds
            );
            assert!(
                !cmds.iter().any(|c| matches!(c, ViewportCommand::StartDrag)),
                "pressing at {:?} must not emit StartDrag",
                pos
            );

            // 最大化状态下禁止边缘缩放
            let ctx_max = egui::Context::default();
            let (cmds_max, cur_max) = run_frame(
                &ctx_max,
                0.0,
                true,
                vec![
                    Event::PointerMoved(pos),
                    Event::PointerButton {
                        pos,
                        button: PointerButton::Primary,
                        pressed: true,
                        modifiers: Modifiers::NONE,
                    },
                ],
            );
            assert_eq!(
                cur_max,
                egui::CursorIcon::Default,
                "maximized must not set resize cursor"
            );
            assert!(
                !cmds_max.iter().any(|c| matches!(c, ViewportCommand::BeginResize(_))),
                "maximized must not emit BeginResize"
            );
        }
    }

    #[test]
    fn dragging_internal_widget_to_edge_does_not_trigger_resize() {
        let ctx = egui::Context::default();
        let inside = Pos2::new(300.0, 22.0);
        let right_edge = Pos2::new(WIN_W - 2.0, 22.0);
        run_frame(&ctx, 0.0, false, vec![Event::PointerMoved(inside)]);
        run_frame(
            &ctx,
            0.016,
            false,
            vec![Event::PointerButton {
                pos: inside,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            }],
        );
        let (cmds, cur) = run_frame(&ctx, 0.032, false, vec![Event::PointerMoved(right_edge)]);
        assert_ne!(
            cur,
            egui::CursorIcon::ResizeHorizontal,
            "dragging from inside to edge must not hijack cursor"
        );
        assert!(
            !cmds.iter().any(|c| matches!(c, ViewportCommand::BeginResize(_))),
            "dragging from inside to edge must not emit BeginResize"
        );
    }
}
