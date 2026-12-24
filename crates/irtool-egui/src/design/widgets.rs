//! 组件公共样式（spec §4 · Design v2 Fluent-Graphite）——吃令牌的通用 widget 集。
//!
//! 约束：函数体内禁止出现任何硬编码色值（spec §6-1），全部颜色经参数或
//! [`Palette`](super::tokens::Palette) 传入；尺寸/圆角统一取自 [`tokens::metrics`]。

use super::fonts;
use super::icon::{self, Icon};
use super::theme as dtheme;
use super::tokens::{metrics, Palette};
use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Margin, Order, Pos2, Rect, Sense, Stroke, StrokeKind, Vec2,
};

/// 绘制 Fluent 控件底部 1px 微加深触感线（方案 B 标志细节）。
fn paint_ctrl_bottom_edge(p: &egui::Painter, rect: Rect, color: Color32) {
    let inset = 3.0;
    if rect.width() > inset * 2.0 + 2.0 {
        p.line_segment(
            [
                Pos2::new(rect.left() + inset, rect.bottom() - 0.5),
                Pos2::new(rect.right() - inset, rect.bottom() - 0.5),
            ],
            Stroke::new(1.0, color),
        );
    }
}

/// 软色徽章（默认 API，spec §4 Badge · 方案 B 状态圆点形态）：
/// bg 软底 + fg 文字 + border 软边 + 左侧 5.5px 状态圆点（实色变体 `border == TRANSPARENT` 不画圆点），
/// 圆角 5 / 高 20 / caption 字号。颜色取 `role.{x}` 三件套。
pub fn badge(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32, border: Color32) -> egui::Response {
    let has_dot = border != Color32::TRANSPARENT;
    let galley = ui.painter().layout_no_wrap(text.to_string(), fonts::caption(), fg);
    let pad_x = 7.0;
    let dot_space = if has_dot { 5.5 + 5.0 } else { 0.0 };
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(galley.size().x + dot_space + pad_x * 2.0, 20.0),
        Sense::hover(),
    );
    let p = ui.painter();
    let rad = CornerRadius::same(metrics::RADIUS_BADGE);
    p.rect_filled(rect, rad, bg);
    if has_dot {
        p.rect_stroke(rect, rad, Stroke::new(1.0, border), StrokeKind::Inside);
        p.circle_filled(Pos2::new(rect.left() + pad_x + 2.75, rect.center().y), 2.75, fg);
    }
    p.galley(
        Pos2::new(rect.left() + pad_x + dot_space, rect.center().y - galley.size().y / 2.0),
        galley,
        fg,
    );
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, text));
    resp
}

/// 实色徽章（强调变体，spec §2.2 用法约定）：fill（= role.fg）底 + on 色文字，
/// 仅用于 critical/danger 的强提醒（不画圆点）。
pub fn badge_solid(ui: &mut egui::Ui, text: &str, fill: Color32, on: Color32) -> egui::Response {
    badge(ui, text, on, fill, Color32::TRANSPARENT)
}

/// Chip（状态点 + 文字，spec §4 Chip）：7px 圆点（tint=role.fg）+ label（fg_secondary 档）。
pub fn chip(ui: &mut egui::Ui, label: &str, value: &str, tint: Color32, label_col: Color32) -> egui::Response {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        let (rect, resp) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
        ui.painter().circle_filled(rect.center(), 3.5, tint);
        ui.label(egui::RichText::new(label).size(fonts::size::TABLE).color(label_col));
        if !value.is_empty() {
            ui.label(egui::RichText::new(value).size(fonts::size::TABLE).strong().color(tint));
        }
        ui.add_space(6.0);
        resp
    })
    .inner
}

/// 统计条 count chip：label + 强调 value（tint），5px 固定间距。
pub fn count_chip(ui: &mut egui::Ui, label: &str, value: &str, tint: Color32, label_col: Color32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        ui.label(egui::RichText::new(label).size(fonts::size::TABLE).color(label_col));
        ui.label(egui::RichText::new(value).size(fonts::size::TABLE).strong().color(tint));
    });
    ui.add_space(8.0);
}

/// 空态（spec §4 EmptyState）：44px 矢量图标位 + 主文案 + 引导文案（禁止裸 Unicode 字符防豆腐块）。
pub fn empty_state(ui: &mut egui::Ui, pal: &Palette, ic: Icon, title: &str, hint: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space(40.0);
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(44.0), Sense::hover());
        ui.painter().circle_filled(rect.center(), 22.0, pal.bg_subtle);
        icon::draw(ui, ic, rect.center(), 22.0, pal.fg_tertiary.gamma_multiply(0.85));
        ui.add_space(10.0);
        ui.label(
            egui::RichText::new(title)
                .font(fonts::section())
                .strong()
                .color(pal.fg_secondary),
        );
        if !hint.is_empty() {
            ui.add_space(3.0);
            ui.label(egui::RichText::new(hint).font(fonts::body()).color(pal.fg_tertiary));
        }
    });
}

/// 面板 Frame（spec §4 各弹层/面板公共底）：elev-1 底 + border 描边 + 圆角 8。
pub fn panel_frame(pal: &Palette, margin: impl Into<Margin>) -> egui::Frame {
    egui::Frame::default()
        .fill(pal.bg_elev1)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(metrics::RADIUS_POPOVER))
        .inner_margin(margin)
}

/// 统一工具栏容器（严格对称内边距：左右 12 / 上下 8 + 底部 1px 物理像素齐边分隔线），
/// 彻底消除 `CentralPanel(Margin::ZERO)` + `ui.separator()` 导致的「上窄下宽」不对称。
pub fn toolbar_bar(ui: &mut egui::Ui, pal: &Palette, add_contents: impl FnOnce(&mut egui::Ui)) {
    let resp = egui::Frame::new()
        .fill(pal.bg_subtle)
        .corner_radius(CornerRadius {
            nw: metrics::RADIUS_SHEET.saturating_sub(1),
            ne: 0,
            sw: 0,
            se: 0,
        })
        .inner_margin(Margin::symmetric(metrics::TOOLBAR_PAD_X, metrics::TOOLBAR_PAD_Y))
        .outer_margin(Margin::ZERO)
        .stroke(Stroke::NONE)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
            add_contents(ui);
        })
        .response;
    let ppp = ui.ctx().pixels_per_point();
    let y = (resp.rect.bottom() * ppp).round() / ppp;
    ui.painter().hline(resp.rect.x_range(), y, Stroke::new(1.0, pal.border));
}

/// 统一弹层容器 Frame（下拉菜单 / 多选弹层共用：圆角 8、强描边、克制阴影）。
pub fn popover_frame(pal: &Palette, margin: i8) -> egui::Frame {
    egui::Frame::default()
        .fill(pal.bg_elev1)
        .stroke(Stroke::new(1.0, pal.border_strong))
        .corner_radius(CornerRadius::same(metrics::RADIUS_POPOVER))
        .inner_margin(Margin::same(margin))
        .shadow(egui::Shadow {
            offset: [0, 6],
            blur: 18,
            spread: 0,
            color: pal.shadow_color,
        })
}

/// 统一下拉触发按钮（单选与多选下拉共用：严格 30px 高、6px 圆角、Fluent 底边、ChevronDown）。
pub fn dropdown_trigger(ui: &mut egui::Ui, label: &str, width: f32, is_open: bool, pal: &Palette) -> egui::Response {
    let font = FontId::proportional(12.0);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font, pal.fg_primary);
    let min_w = (galley.size().x + 36.0).max(width);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(min_w, metrics::CTRL_H), Sense::click());

    let p = ui.painter();
    let rad = CornerRadius::same(metrics::RADIUS_CTRL);
    p.rect_filled(
        rect,
        rad,
        if resp.hovered() && !is_open {
            pal.hover
        } else {
            pal.bg_elev1
        },
    );
    let bc = if is_open {
        pal.accent
    } else if resp.hovered() {
        pal.border_strong
    } else {
        pal.border_ctrl
    };
    p.rect_stroke(rect, rad, Stroke::new(1.0, bc), StrokeKind::Inside);
    if !is_open {
        paint_ctrl_bottom_edge(p, rect, pal.ctrl_bottom_edge);
    }
    p.galley(
        Pos2::new(rect.left() + 10.0, rect.center().y - galley.size().y / 2.0),
        galley,
        pal.fg_primary,
    );
    icon::draw(
        ui,
        Icon::ChevronDown,
        Pos2::new(rect.right() - 15.0, rect.center().y),
        13.0,
        if resp.hovered() || is_open {
            pal.fg_primary
        } else {
            pal.fg_tertiary
        },
    );
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// 统一搜索输入框（严格 30px 高、6px 圆角、内置 Search 图标与有值清空钮、聚焦 accent 描边），
/// 保证与工具栏内按钮/下拉同轴等高。
pub fn search_input(ui: &mut egui::Ui, text: &mut String, width: f32, hint: &str, pal: &Palette) -> egui::Response {
    let has_clear = !text.is_empty();
    let clear_reserve = if has_clear { 20.0 } else { 0.0 };
    let inner_w = (width - 36.0 - clear_reserve).max(48.0);
    let mut cleared = false;
    let frame_resp = egui::Frame::new()
        .fill(pal.bg_elev1)
        .corner_radius(CornerRadius::same(metrics::RADIUS_CTRL))
        .stroke(Stroke::new(1.0, pal.border_ctrl))
        .inner_margin(Margin {
            left: 9,
            right: 6,
            top: 0,
            bottom: 0,
        })
        .show(ui, |ui| {
            ui.set_min_height(metrics::CTRL_H - 2.0);
            ui.set_max_height(metrics::CTRL_H - 2.0);
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let (ic_r, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                icon::draw(ui, Icon::Search, ic_r.center(), 13.0, pal.fg_tertiary);
                let resp = ui.add(
                    egui::TextEdit::singleline(text)
                        .frame(egui::Frame::NONE)
                        .desired_width(inner_w)
                        .font(fonts::table())
                        .hint_text(egui::RichText::new(hint).font(fonts::table()).color(pal.fg_tertiary)),
                );
                if has_clear {
                    let (cr, cresp) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::click());
                    if cresp.hovered() {
                        ui.painter().rect_filled(cr, CornerRadius::same(4), pal.hover);
                    }
                    icon::draw(
                        ui,
                        Icon::X,
                        cr.center(),
                        10.5,
                        if cresp.hovered() {
                            pal.fg_primary
                        } else {
                            pal.fg_tertiary
                        },
                    );
                    if cresp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                        cleared = true;
                    }
                }
                resp
            })
            .inner
        });
    let mut edit_resp = frame_resp.inner;
    if cleared {
        text.clear();
        edit_resp.mark_changed();
    }
    let rect = frame_resp.response.rect;
    let rad = CornerRadius::same(metrics::RADIUS_CTRL);
    if edit_resp.has_focus() {
        ui.painter()
            .rect_stroke(rect, rad, Stroke::new(1.5, pal.accent), StrokeKind::Inside);
    } else if frame_resp.response.hovered() || edit_resp.hovered() {
        ui.painter()
            .rect_stroke(rect, rad, Stroke::new(1.0, pal.border_strong), StrokeKind::Inside);
    } else {
        paint_ctrl_bottom_edge(ui.painter(), rect, pal.ctrl_bottom_edge);
    }
    edit_resp
}

/// 统一单行文本输入框（严格 30px 高、6px 圆角、聚焦 accent 描边），
/// 与 `search_input` / `flat_button` / `dropdown` 同轴等高，用于域名/PID/数量/时间戳等工具栏字段。
pub fn text_input(
    ui: &mut egui::Ui,
    text: &mut String,
    width: f32,
    hint: &str,
    mono: bool,
    pal: &Palette,
) -> egui::Response {
    let inner_w = (width - 18.0).max(32.0);
    let font = if mono { fonts::mono_table() } else { fonts::table() };
    let frame_resp = egui::Frame::new()
        .fill(pal.bg_elev1)
        .corner_radius(CornerRadius::same(metrics::RADIUS_CTRL))
        .stroke(Stroke::new(1.0, pal.border_ctrl))
        .inner_margin(Margin {
            left: 9,
            right: 9,
            top: 0,
            bottom: 0,
        })
        .show(ui, |ui| {
            ui.set_min_height(metrics::CTRL_H - 2.0);
            ui.set_max_height(metrics::CTRL_H - 2.0);
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(text)
                        .frame(egui::Frame::NONE)
                        .desired_width(inner_w)
                        .font(font.clone())
                        .hint_text(egui::RichText::new(hint).font(font).color(pal.fg_tertiary)),
                )
            })
            .inner
        });
    let edit_resp = frame_resp.inner;
    let rect = frame_resp.response.rect;
    let rad = CornerRadius::same(metrics::RADIUS_CTRL);
    if edit_resp.has_focus() {
        ui.painter()
            .rect_stroke(rect, rad, Stroke::new(1.5, pal.accent), StrokeKind::Inside);
    } else if frame_resp.response.hovered() || edit_resp.hovered() {
        ui.painter()
            .rect_stroke(rect, rad, Stroke::new(1.0, pal.border_strong), StrokeKind::Inside);
    } else {
        paint_ctrl_bottom_edge(ui.painter(), rect, pal.ctrl_bottom_edge);
    }
    edit_resp
}

/// 分段切换控件（30px 高，`bg_subtle` 槽底 + 选中项悬浮 `bg_elev1` 卡片），用于 Chrome/Edge、列表/树等二元或少量互斥切换。
pub fn segmented_control(ui: &mut egui::Ui, items: &[&str], active_idx: usize, pal: &Palette) -> Option<usize> {
    let mut clicked = None;
    egui::Frame::new()
        .fill(pal.bg_subtle)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(metrics::RADIUS_CTRL))
        .inner_margin(Margin::same(2))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for (i, &label) in items.iter().enumerate() {
                    let is_active = i == active_idx;
                    let fg = if is_active { pal.fg_primary } else { pal.fg_secondary };
                    let galley = ui
                        .painter()
                        .layout_no_wrap(label.to_string(), FontId::proportional(12.5), fg);
                    let w = (galley.size().x + 22.0).max(52.0);
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, metrics::CTRL_H - 4.0), Sense::click());
                    let p = ui.painter();
                    let rad = CornerRadius::same(4);
                    if is_active {
                        p.rect_filled(rect, rad, pal.bg_elev1);
                        p.rect_stroke(rect, rad, Stroke::new(1.0, pal.border), StrokeKind::Inside);
                    } else if resp.hovered() {
                        p.rect_filled(rect, rad, pal.hover);
                    }
                    let text_col = if is_active {
                        pal.accent
                    } else if resp.hovered() {
                        pal.fg_primary
                    } else {
                        pal.fg_secondary
                    };
                    let galley = ui
                        .painter()
                        .layout_no_wrap(label.to_string(), FontId::proportional(12.5), text_col);
                    p.galley(
                        Pos2::new(
                            rect.center().x - galley.size().x / 2.0,
                            rect.center().y - galley.size().y / 2.0,
                        ),
                        galley,
                        text_col,
                    );
                    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
                    if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() && !is_active {
                        clicked = Some(i);
                    }
                }
            });
        });
    clicked
}

/// 轻量化下划线页签项（Design v2：36px 高，无重边框，激活态 2px accent 底线 + 主题色文字），
/// 用于浏览器取证等二级导航页签，与上方按钮工具栏明确拉开视觉层次。
pub fn tab_strip_item(
    ui: &mut egui::Ui,
    icon: Option<Icon>,
    label: &str,
    active: bool,
    pal: &Palette,
) -> egui::Response {
    let fg = if active { pal.accent } else { pal.fg_secondary };
    let font = FontId::proportional(12.5);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font.clone(), fg);
    let icon_w = if icon.is_some() { 13.5 + 6.0 } else { 0.0 };
    let pad_x = 12.0;
    let size = Vec2::new(galley.size().x + icon_w + pad_x * 2.0, 36.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());

    if resp.hovered() && !active {
        let hover_rect = rect.shrink2(Vec2::new(2.0, 4.0));
        ui.painter()
            .rect_filled(hover_rect, CornerRadius::same(metrics::RADIUS_CTRL), pal.hover);
    }

    let draw_fg = if active {
        pal.accent
    } else if resp.hovered() {
        pal.fg_primary
    } else {
        pal.fg_secondary
    };
    let mut tx = rect.left() + pad_x;
    if let Some(ic) = icon {
        icon::draw(ui, ic, Pos2::new(tx + 6.75, rect.center().y), 13.5, draw_fg);
        tx += 19.5;
    }
    let galley = ui.painter().layout_no_wrap(label.to_string(), font, draw_fg);
    ui.painter()
        .galley(Pos2::new(tx, rect.center().y - galley.size().y / 2.0), galley, draw_fg);

    if active {
        let bar_rect = Rect::from_min_max(
            Pos2::new(rect.left() + 8.0, rect.bottom() - 2.0),
            Pos2::new(rect.right() - 8.0, rect.bottom()),
        );
        ui.painter().rect_filled(bar_rect, CornerRadius::same(1), pal.accent);
    }

    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// 全宽 1px 分隔线。
pub fn separator(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, 0.0, color);
}

// ── 工具栏与按钮组件（Design v2 Fluent-Graphite）────────────────────

/// 胶囊按钮（spec §4 Button）：30px 高、圆角 6、左右对称 12px 内边距、可选图标 + 文字。
/// - 启用态带 1px Fluent 底部微加深边（触感克制）；
/// - 禁用态统一收敛为中性静默线框（`bg_subtle` + `border` + `fg_tertiary`），避免高饱和危险色变粉。
#[allow(clippy::too_many_arguments)]
pub fn flat_button(
    ui: &mut egui::Ui,
    icon: Option<Icon>,
    label: &str,
    rest: Color32,
    hovered: Color32,
    fg: Color32,
    outline: Option<Color32>,
    enabled: bool,
) -> egui::Response {
    let pal = dtheme::palette();
    let effective_fg = if enabled { fg } else { pal.fg_tertiary };
    let font = FontId::proportional(12.5);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font, effective_fg);
    let icon_w = if icon.is_some() { 14.0 + 6.0 } else { 0.0 };
    let size = Vec2::new(galley.size().x + icon_w + metrics::CTRL_PAD_X * 2.0, metrics::CTRL_H);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(size, sense);

    let p = ui.painter();
    let rad = CornerRadius::same(metrics::RADIUS_CTRL);
    if !enabled {
        p.rect_filled(rect, rad, pal.bg_subtle);
        p.rect_stroke(rect, rad, Stroke::new(1.0, pal.border), StrokeKind::Inside);
    } else {
        let fill = if resp.hovered() { hovered } else { rest };
        p.rect_filled(rect, rad, fill);
        if let Some(oc) = outline {
            let stroke_col = if resp.hovered() { pal.border_strong } else { oc };
            p.rect_stroke(rect, rad, Stroke::new(1.0, stroke_col), StrokeKind::Inside);
        }
        paint_ctrl_bottom_edge(p, rect, pal.ctrl_bottom_edge);
    }

    let mut tx = rect.left() + metrics::CTRL_PAD_X;
    if let Some(ic) = icon {
        icon::draw(ui, ic, Pos2::new(tx + 7.0, rect.center().y), 14.0, effective_fg);
        tx += icon_w;
    }
    ui.painter().galley(
        Pos2::new(tx, rect.center().y - galley.size().y / 2.0),
        galley,
        effective_fg,
    );
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, label));
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// 自绘下拉（Design v2）：30px 描边胶囊 + Fluent 底部微边 + ChevronDown，
/// 弹层圆角 8、对称 4px 内边距、28px 项高、选中态 `selected.bg` + `accent` 对勾。
#[allow(clippy::too_many_arguments)]
pub fn dropdown<S: AsRef<str>>(
    ui: &mut egui::Ui,
    id: &'static str,
    slot: u8,
    open: &mut Option<u8>,
    model: &[S],
    current: usize,
    width: f32,
    pal: &Palette,
) -> Option<usize> {
    let is_open = *open == Some(slot);
    let resp = dropdown_trigger(ui, model[current].as_ref(), width, is_open, pal);
    let rect = resp.rect;

    let clicked = resp.clicked();
    if clicked {
        *open = if is_open { None } else { Some(slot) };
    }

    let mut selected = None;
    if *open == Some(slot) {
        selected = show_menu(ui.ctx(), id, rect, model, current, pal);
        if selected.is_some() || (!clicked && ui.ctx().input(|i| i.pointer.any_click())) {
            *open = None;
        }
    }
    selected
}

fn show_menu<S: AsRef<str>>(
    ctx: &egui::Context,
    id: &'static str,
    btn: Rect,
    model: &[S],
    current: usize,
    pal: &Palette,
) -> Option<usize> {
    let mut selected = None;
    egui::Area::new(egui::Id::new(id))
        .order(Order::Foreground)
        .fixed_pos(Pos2::new(btn.left(), btn.bottom() + 5.0))
        .show(ctx, |ui| {
            popover_frame(pal, 4).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                // 按选项实际文本宽与触发按钮宽取紧致宽度（避免 Area 内 available_width() 撑宽到半屏）
                let font = FontId::proportional(12.0);
                let max_text_w = model
                    .iter()
                    .map(|item| {
                        ui.painter()
                            .layout_no_wrap(item.as_ref().to_string(), font.clone(), pal.fg_primary)
                            .size()
                            .x
                    })
                    .fold(0.0_f32, f32::max);
                let menu_w = (max_text_w + 42.0).max(btn.width()).clamp(112.0, 260.0);
                ui.set_width(menu_w);

                for (i, item) in model.iter().enumerate() {
                    let sel = i == current;
                    let (row, rresp) = ui.allocate_exact_size(Vec2::new(menu_w, 28.0), Sense::click());
                    let pr = ui.painter_at(row);
                    let item_rad = CornerRadius::same(metrics::RADIUS_CTRL);
                    if sel {
                        pr.rect_filled(row, item_rad, pal.selected.bg);
                    } else if rresp.hovered() {
                        pr.rect_filled(row, item_rad, pal.hover);
                    }
                    let fg = if sel { pal.accent } else { pal.fg_primary };
                    let galley = pr.layout_no_wrap(item.as_ref().to_string(), font.clone(), fg);
                    pr.galley(
                        Pos2::new(row.left() + 9.0, row.center().y - galley.size().y / 2.0),
                        galley,
                        fg,
                    );
                    if sel {
                        icon::draw(
                            ui,
                            Icon::Check,
                            Pos2::new(row.right() - 14.0, row.center().y),
                            12.0,
                            pal.accent,
                        );
                    }
                    rresp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, item.as_ref()));
                    if rresp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                        selected = Some(i);
                    }
                }
            });
        });
    selected
}

/// 多选下拉弹层内的单行复选项（Design v2：28px 高、圆角 6px hover、15×15 自绘精致复选框 + 对勾）。
/// 返回是否在本帧发生点击切换（调用方自行反转状态）。
pub fn multi_select_item(ui: &mut egui::Ui, label: &str, checked: bool, width: f32, pal: &Palette) -> bool {
    let (row, resp) = ui.allocate_exact_size(Vec2::new(width, 28.0), Sense::click());
    let p = ui.painter_at(row);
    let item_rad = CornerRadius::same(metrics::RADIUS_CTRL);
    if resp.hovered() {
        p.rect_filled(row, item_rad, pal.hover);
    }

    let box_rect = Rect::from_center_size(Pos2::new(row.left() + 16.0, row.center().y), Vec2::splat(15.0));
    let box_rad = CornerRadius::same(4);
    if checked {
        p.rect_filled(box_rect, box_rad, pal.accent);
        icon::draw(ui, Icon::Check, box_rect.center(), 10.5, pal.on_accent);
    } else {
        p.rect_filled(box_rect, box_rad, pal.bg_elev1);
        p.rect_stroke(
            box_rect,
            box_rad,
            Stroke::new(
                1.0,
                if resp.hovered() {
                    pal.border_strong
                } else {
                    pal.border_ctrl
                },
            ),
            StrokeKind::Inside,
        );
    }

    let fg = if checked { pal.fg_primary } else { pal.fg_secondary };
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), FontId::proportional(12.0), fg);
    ui.painter().galley(
        Pos2::new(box_rect.right() + 8.0, row.center().y - galley.size().y / 2.0),
        galley,
        fg,
    );
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Checkbox, true, checked, label));
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

/// 独立复选框控件（Design v2：16×16 圆角 4px，对齐 `multi_select_item` 视觉，禁用态收敛为柔和中性）。
pub fn checkbox_box(ui: &mut egui::Ui, checked: bool, enabled: bool, label: &str, pal: &Palette) -> egui::Response {
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(16.0), sense);
    let p = ui.painter();
    let rad = CornerRadius::same(4);
    if !enabled {
        if checked {
            p.rect_filled(rect, rad, pal.bg_elev2);
            p.rect_stroke(rect, rad, Stroke::new(1.0, pal.border_ctrl), StrokeKind::Inside);
            icon::draw(ui, Icon::Check, rect.center(), 10.5, pal.fg_tertiary);
        } else {
            p.rect_filled(rect, rad, pal.bg_subtle);
            p.rect_stroke(rect, rad, Stroke::new(1.0, pal.border), StrokeKind::Inside);
        }
    } else if checked {
        let fill = if resp.hovered() { pal.accent_hover() } else { pal.accent };
        p.rect_filled(rect, rad, fill);
        icon::draw(ui, Icon::Check, rect.center(), 10.5, pal.on_accent);
    } else {
        p.rect_filled(rect, rad, pal.bg_elev1);
        p.rect_stroke(
            rect,
            rad,
            Stroke::new(
                1.0,
                if resp.hovered() {
                    pal.border_strong
                } else {
                    pal.border_ctrl
                },
            ),
            StrokeKind::Inside,
        );
    }
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Checkbox, enabled, checked, label));
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// 轻量化文本操作钮（用于多选弹层顶部「全选 / 清空」等轻量动作）。
pub fn ghost_action_button(ui: &mut egui::Ui, label: &str, fg: Color32, pal: &Palette) -> egui::Response {
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), FontId::proportional(11.5), fg);
    let size = Vec2::new(galley.size().x + 14.0, 24.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    if resp.hovered() {
        ui.painter().rect_filled(rect, CornerRadius::same(5), pal.hover);
    }
    ui.painter().galley(
        Pos2::new(rect.left() + 7.0, rect.center().y - galley.size().y / 2.0),
        galley,
        fg,
    );
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// 图标钮（30×30，圆角 6，hover 软底，tooltip + 手型光标）。
pub fn icon_button(ui: &mut egui::Ui, icon: Icon, tip: &str, active: bool, pal: &Palette) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(metrics::CTRL_H), Sense::click());
    let p = ui.painter();
    let rad = CornerRadius::same(metrics::RADIUS_CTRL);
    if active || (resp.hovered() && resp.enabled()) {
        p.rect_filled(rect, rad, if active { pal.selected.bg } else { pal.hover });
        if active {
            p.rect_stroke(rect, rad, Stroke::new(1.0, pal.selected.border), StrokeKind::Inside);
        }
    }
    let col = if active {
        pal.accent
    } else if resp.hovered() {
        pal.fg_primary
    } else {
        pal.fg_secondary
    };
    icon::draw(ui, icon, rect.center(), 15.0, col);
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, tip));
    resp.on_hover_text(tip).on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// 竖分隔线（工具栏按钮组分隔）。
pub fn vsep(ui: &mut egui::Ui, pal: &Palette) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(1.0, 16.0), Sense::hover());
    ui.painter().rect_filled(rect, 0.0, pal.border);
}

// ── 统一模态弹窗组件（Design v2 · 居中 + 遮罩 + 44/16/50 严密三段式）────

/// 统一模态弹窗配置。
pub struct ModalConfig<'a> {
    pub id: &'static str,
    pub title: &'a str,
    pub icon: Option<Icon>,
    pub icon_color: Option<Color32>,
    pub width: f32,
    pub footer_hint: Option<&'a str>,
}

/// 渲染统一模态弹窗：全屏半透明 scrim 遮罩 + 视口居中 10px 圆角卡片 +
/// Header(44px，均等左右 16px) / Body(四边均等 16px) / Footer(50px，`bg_base` 分区底，左右 16px)。
/// 按 `Esc` 或点击右上角关闭钮自动置 `*open = false`。
pub fn show_modal(
    ctx: &egui::Context,
    pal: &Palette,
    cfg: ModalConfig<'_>,
    open: &mut bool,
    body: impl FnOnce(&mut egui::Ui),
    footer_actions: impl FnOnce(&mut egui::Ui),
) {
    if !*open {
        return;
    }
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        *open = false;
        return;
    }

    let screen = ctx.viewport_rect();
    // 1. 全屏半透明遮罩层（Order::Middle 覆盖全部面板，严格位于 Order::Foreground 弹窗卡片之下）
    egui::Area::new(egui::Id::new(cfg.id).with("scrim"))
        .order(Order::Middle)
        .fixed_pos(screen.min)
        .interactable(true)
        .show(ctx, |ui| {
            let (r, _) = ui.allocate_exact_size(screen.size(), Sense::click());
            ui.painter().rect_filled(r, 0.0, pal.scrim);
        });

    let mut close_clicked = false;
    let modal_w = cfg.width.min((screen.width() - 32.0).max(280.0));

    // 2. 视口严格居中卡片
    egui::Area::new(egui::Id::new(cfg.id).with("card"))
        .order(Order::Foreground)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            let rad = CornerRadius::same(metrics::RADIUS_MODAL);
            egui::Frame::new()
                .fill(pal.bg_elev1)
                .stroke(Stroke::new(1.0, pal.border_strong))
                .corner_radius(rad)
                .inner_margin(Margin::ZERO)
                .shadow(egui::Shadow {
                    offset: [0, 14],
                    blur: 36,
                    spread: 0,
                    color: pal.shadow_color,
                })
                .show(ui, |ui| {
                    ui.set_width(modal_w);
                    ui.spacing_mut().item_spacing.y = 0.0;

                    // ── Header (44px，上下数学居中，左右 16px 对称) ──
                    let hdr_resp = egui::Frame::new()
                        .fill(pal.bg_elev1)
                        .corner_radius(CornerRadius {
                            nw: metrics::RADIUS_MODAL,
                            ne: metrics::RADIUS_MODAL,
                            sw: 0,
                            se: 0,
                        })
                        .inner_margin(Margin::symmetric(metrics::MODAL_PAD, 0))
                        .show(ui, |ui| {
                            let inner_w = modal_w - (metrics::MODAL_PAD as f32) * 2.0;
                            ui.allocate_ui_with_layout(
                                Vec2::new(inner_w, metrics::MODAL_HEADER_H),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    if let Some(ic) = cfg.icon {
                                        let (ir, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                                        icon::draw(ui, ic, ir.center(), 15.0, cfg.icon_color.unwrap_or(pal.accent));
                                    }
                                    ui.label(
                                        egui::RichText::new(cfg.title)
                                            .font(fonts::section())
                                            .strong()
                                            .color(pal.fg_primary),
                                    );
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        let close_tip = rust_i18n::t!("common.close");
                                        let (cr, cresp) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::click());
                                        if cresp.hovered() {
                                            ui.painter().rect_filled(
                                                cr,
                                                CornerRadius::same(metrics::RADIUS_CTRL),
                                                pal.hover,
                                            );
                                        }
                                        icon::draw(
                                            ui,
                                            Icon::X,
                                            cr.center(),
                                            14.0,
                                            if cresp.hovered() {
                                                pal.fg_primary
                                            } else {
                                                pal.fg_secondary
                                            },
                                        );
                                        cresp.widget_info(|| {
                                            egui::WidgetInfo::labeled(
                                                egui::WidgetType::Button,
                                                true,
                                                close_tip.as_ref(),
                                            )
                                        });
                                        if cresp
                                            .on_hover_text(close_tip.as_ref())
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .clicked()
                                        {
                                            close_clicked = true;
                                        }
                                    });
                                },
                            );
                        })
                        .response;
                    ui.painter().hline(
                        hdr_resp.rect.x_range(),
                        hdr_resp.rect.bottom(),
                        Stroke::new(1.0, pal.border),
                    );

                    // ── Body (四边严格均等 16px，超长内容限制最大高度避免顶出视口) ──
                    let max_body_h = (screen.height() - 160.0).max(180.0);
                    egui::Frame::new()
                        .fill(pal.bg_elev1)
                        .inner_margin(Margin::same(metrics::MODAL_PAD))
                        .show(ui, |ui| {
                            ui.set_width(modal_w - (metrics::MODAL_PAD as f32) * 2.0);
                            ui.set_max_height(max_body_h);
                            ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                            body(ui);
                        });

                    // ── Footer (50px，bg_base 分区底 + 顶部 1px border + 左右 16px 对称) ──
                    let ftr_resp = egui::Frame::new()
                        .fill(pal.bg_base)
                        .corner_radius(CornerRadius {
                            nw: 0,
                            ne: 0,
                            sw: metrics::RADIUS_MODAL,
                            se: metrics::RADIUS_MODAL,
                        })
                        .inner_margin(Margin::symmetric(metrics::MODAL_PAD, 0))
                        .show(ui, |ui| {
                            let inner_w = modal_w - (metrics::MODAL_PAD as f32) * 2.0;
                            ui.allocate_ui_with_layout(
                                Vec2::new(inner_w, metrics::MODAL_FOOTER_H),
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    footer_actions(ui);
                                    if let Some(hint) = cfg.footer_hint {
                                        let remain = ui.available_width();
                                        if remain > 24.0 {
                                            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                                ui.set_max_width(remain);
                                                ui.add(
                                                    egui::Label::new(
                                                        egui::RichText::new(hint)
                                                            .font(fonts::mono_caption())
                                                            .color(pal.fg_tertiary),
                                                    )
                                                    .truncate(),
                                                )
                                                .on_hover_text(hint);
                                            });
                                        }
                                    }
                                },
                            );
                        })
                        .response;
                    ui.painter().hline(
                        ftr_resp.rect.x_range(),
                        ftr_resp.rect.top(),
                        Stroke::new(1.0, pal.border),
                    );
                });
        });

    if close_clicked {
        *open = false;
    }
}

// ── 统一详情面板公共控件（Design v2 · 右侧/底栏双停靠共享）────────────

/// 详情面板头部 26×26 图标钮（圆角 6px + hover 软底 + tooltip + 手型光标）。
pub fn detail_header_icon_btn(ui: &mut egui::Ui, icon: Icon, tip: &str, pal: &Palette) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::click());
    if resp.hovered() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(metrics::RADIUS_CTRL), pal.hover);
    }
    icon::draw(
        ui,
        icon,
        rect.center(),
        13.5,
        if resp.hovered() {
            pal.fg_primary
        } else {
            pal.fg_secondary
        },
    );
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, tip));
    resp.on_hover_text(tip).on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// 详情面板固定顶栏容器（`bg_subtle` 轻表面 + 底部 1px 物理像素齐边线）。
/// - `is_bottom == true` 时单行 `26px` 固定高，省垂直空间；
/// - `is_bottom == false` 时自适应两行，防长标题裁切。
pub fn detail_header_bar(ui: &mut egui::Ui, pal: &Palette, is_bottom: bool, add_contents: impl FnOnce(&mut egui::Ui)) {
    let resp = egui::Frame::new()
        .fill(pal.bg_subtle)
        .inner_margin(Margin::symmetric(14, if is_bottom { 8 } else { 10 }))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if is_bottom {
                let w = ui.available_width();
                ui.allocate_ui_with_layout(
                    Vec2::new(w, 26.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    add_contents,
                );
            } else {
                add_contents(ui);
            }
        })
        .response;
    let ppp = ui.ctx().pixels_per_point();
    let y = (resp.rect.bottom() * ppp).round() / ppp;
    ui.painter().hline(resp.rect.x_range(), y, Stroke::new(1.0, pal.border));
}

/// 详情面板钉底操作区（自适应换行：单行 48px，按钮多于窄栏宽度时自动优雅折行无裁切；`bg_base` 分区底 + 顶 1px border）。
pub fn detail_footer_bar(ui: &mut egui::Ui, id: &'static str, pal: &Palette, add_actions: impl FnOnce(&mut egui::Ui)) {
    egui::Panel::bottom(id)
        .resizable(false)
        .frame(
            egui::Frame::new()
                .fill(pal.bg_base)
                .inner_margin(Margin::symmetric(14, 9)),
        )
        .show_separator_line(true)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
                add_actions(ui);
            });
        });
}

/// 详情面板精细属性行（上下对称 6px 留白 + 底部 1px row_line 细线 + 点击复制）。
pub fn detail_kv_row(ui: &mut egui::Ui, label: &str, value: Option<&str>, mono: bool, copy_hint: &str, pal: &Palette) {
    let Some(value) = value else { return };
    if value.is_empty() {
        return;
    }
    let resp = egui::Frame::new()
        .inner_margin(Margin::symmetric(0, 6))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(egui::RichText::new(label).font(fonts::caption()).color(pal.fg_tertiary));
                let text = if mono {
                    egui::RichText::new(value)
                        .font(fonts::mono_table())
                        .color(pal.fg_primary)
                } else {
                    egui::RichText::new(value).font(fonts::table()).color(pal.fg_primary)
                };
                let val_resp = ui.add(egui::Label::new(text).wrap().sense(Sense::click()));
                if val_resp.clicked() {
                    ui.ctx().copy_text(value.to_string());
                }
                if val_resp.hovered() {
                    val_resp
                        .on_hover_text(copy_hint)
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                }
            });
        })
        .response;
    let ppp = ui.ctx().pixels_per_point();
    let y = (resp.rect.bottom() * ppp).round() / ppp;
    ui.painter()
        .hline(resp.rect.x_range(), y, Stroke::new(1.0, pal.row_line));
}

/// 详情面板等宽代码卡片（`bg_subtle` + 1px border + 圆角 6px + 可选右侧徽章 + 点击复制）。
pub fn detail_code_card(
    ui: &mut egui::Ui,
    title: &str,
    content: Option<&str>,
    copy_hint: &str,
    pal: &Palette,
    right_slot: impl FnOnce(&mut egui::Ui),
) {
    let text = content.filter(|s| !s.is_empty()).unwrap_or("-");
    egui::Frame::new()
        .fill(pal.bg_subtle)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(metrics::RADIUS_CTRL))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 5.0;
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(title)
                            .font(fonts::caption())
                            .strong()
                            .color(pal.fg_secondary),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), right_slot);
                });
                let resp = ui.add(
                    egui::Label::new(
                        egui::RichText::new(text)
                            .font(fonts::mono_caption())
                            .color(if text == "-" { pal.fg_tertiary } else { pal.fg_primary }),
                    )
                    .wrap()
                    .sense(Sense::click()),
                );
                if resp.clicked() && text != "-" {
                    ui.ctx().copy_text(text.to_string());
                }
                if resp.hovered() && text != "-" {
                    resp.on_hover_text(copy_hint)
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                }
            });
        });
}
