//! 设计令牌（Semantic 层）——IRtool Design v2（Fluent-Graphite 定稿）。
//!
//! 视觉定调（2026-12-09 确认）：
//! - **配色**：方案 A 冷石墨中性阶（去黄感、低噪声、高对比，克制冷靛蓝 accent）
//! - **布局与控件**：方案 B Win11 Fluent 布局与实体触感（左上圆角内容页片、30px 控件、
//!   1px 底部微加深边、带状态圆点徽章、3px 左侧行选中竖条、居中三段式对称弹窗）
//! - **侧边导航栏**：方案 A 浮卡选中态（冷灰壳底 + 抬升卡片底 + 1px 描边 + accent 图标文字）
//!
//! 页面代码禁止绕过本模块直接写 `Color32::from_rgb` 或裸尺寸常量（spec §6-1）。

use eframe::egui::Color32;

/// 统一几何、间距与圆角规范（单一真源，消除上窄下宽等不对称边距）。
pub mod metrics {
    /// 顶栏总高（含满高右侧窗口控制钮，上下数学居中）。
    pub const TOPBAR_H: f32 = 38.0;
    /// 底部状态栏总高（上下数学居中）。
    pub const STATUSBAR_H: f32 = 28.0;
    /// 侧边导航栏收起宽。
    pub const RAIL_W: f32 = 58.0;
    /// 侧边导航栏展开宽。
    pub const RAIL_EXPANDED_W: f32 = 168.0;
    /// 侧边导航钮高/收起边长。
    pub const RAIL_BTN: f32 = 38.0;
    /// 顶栏窗口控制钮宽。
    pub const WIN_CTRL_W: f32 = 42.0;

    /// 工具栏统一控件高（按钮 / 下拉 / 搜索框）。
    pub const CTRL_H: f32 = 30.0;
    /// 工具栏按钮左右内边距（对称）。
    pub const CTRL_PAD_X: f32 = 12.0;
    /// 工具栏容器内边距（左右 12 / 上下对称 8）。
    pub const TOOLBAR_PAD_X: i8 = 12;
    pub const TOOLBAR_PAD_Y: i8 = 8;

    /// 表格表头高。
    pub const TABLE_HEADER_H: f32 = 30.0;
    /// 表格紧凑行高。
    pub const TABLE_ROW_COMPACT: f32 = 28.0;
    /// 表格标准行高。
    pub const TABLE_ROW_STANDARD: f32 = 32.0;

    /// 弹窗头部高（左右均等 16px）。
    pub const MODAL_HEADER_H: f32 = 44.0;
    /// 弹窗底部操作区高（左右均等 16px）。
    pub const MODAL_FOOTER_H: f32 = 50.0;
    /// 弹窗正文四边均等内边距。
    pub const MODAL_PAD: i8 = 16;

    /// 圆角阶梯（严格 4 档）。
    pub const RADIUS_BADGE: u8 = 5;
    pub const RADIUS_CTRL: u8 = 6;
    pub const RADIUS_NAV: u8 = 8;
    pub const RADIUS_POPOVER: u8 = 8;
    pub const RADIUS_SHEET: u8 = 8;
    pub const RADIUS_MODAL: u8 = 10;
}

const fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb(
        ((hex >> 16) & 0xFF) as u8,
        ((hex >> 8) & 0xFF) as u8,
        (hex & 0xFF) as u8,
    )
}

/// 向黑色方向线性混合（浅色主题的 hover 派生方向）。
pub const fn mix_toward_black(c: Color32, t: f32) -> Color32 {
    let t = if t < 0.0 {
        0.0
    } else if t > 1.0 {
        1.0
    } else {
        t
    };
    Color32::from_rgb(
        (c.r() as f32 * (1.0 - t)) as u8,
        (c.g() as f32 * (1.0 - t)) as u8,
        (c.b() as f32 * (1.0 - t)) as u8,
    )
}

/// 向白色方向线性混合（深色主题的 hover 派生方向）。
pub const fn mix_toward_white(c: Color32, t: f32) -> Color32 {
    let t = if t < 0.0 {
        0.0
    } else if t > 1.0 {
        1.0
    } else {
        t
    };
    Color32::from_rgb(
        (c.r() as f32 + (255.0 - c.r() as f32) * t) as u8,
        (c.g() as f32 + (255.0 - c.g() as f32) * t) as u8,
        (c.b() as f32 + (255.0 - c.b() as f32) * t) as u8,
    )
}

/// 角色 bg 的 alpha（浅色 10%→26 / 深色 13%→34；默认通用 11%→28）。
pub const ROLE_BG_ALPHA: u8 = 28;
/// 角色 border 的 alpha（24%→61）。
pub const ROLE_BORDER_ALPHA: u8 = 61;

/// fg 上叠 alpha。
const fn with_alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied_const(c.r(), c.g(), c.b(), a)
}

/// 语义角色三件套（spec §2.2）：fg 前景 / bg 软底 / border 软边。
#[derive(Clone, Copy, Debug)]
pub struct RoleColors {
    /// 前景：文字/图标/状态点/实色徽章背景。
    pub fg: Color32,
    /// 背景：软色徽章/高亮行。
    pub bg: Color32,
    /// 边框：软色徽章边框。
    pub border: Color32,
}

impl RoleColors {
    pub const fn from_fg(fg: Color32) -> Self {
        RoleColors {
            fg,
            bg: with_alpha(fg, ROLE_BG_ALPHA),
            border: with_alpha(fg, ROLE_BORDER_ALPHA),
        }
    }

    const fn from_fg_dark(fg: Color32) -> Self {
        RoleColors {
            fg,
            bg: with_alpha(fg, 36),
            border: with_alpha(fg, 74),
        }
    }
}

/// 双主题调色板（Design v2 · 冷石墨色阶 + Fluent 表面层次）。
#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub dark: bool,

    // ── 中性色阶梯 ──────────────────────────────────────────────
    /// 壳体底（顶栏 / 侧栏 / 状态栏 / 弹窗底栏）：light #F4F5F7 / dark #0E1015
    pub bg_base: Color32,
    /// 主工作画布 / 表格 / 卡片 / 弹层底：light #FFFFFF / dark #151821
    pub bg_elev1: Color32,
    /// 次级表面（分组条 / 标签底 / 禁用态底）：light #ECEEF2 / dark #1E222E
    pub bg_elev2: Color32,
    /// 轻度过渡表面（工具栏 / 表头 / 详情面板 / 弹窗内卡片）：light #F8F9FB / dark #191D28
    pub bg_subtle: Color32,
    /// 常规结构分隔线：light #E3E6EC / dark #242936
    pub border: Color32,
    /// 控件边框（按钮 / 下拉 / 输入框）：light #D9DDE6 / dark #2C3242
    pub border_ctrl: Color32,
    /// 强描边（hover 态 / 下拉弹层 / 弹窗外框）：light #C7CDD9 / dark #3A4256
    pub border_strong: Color32,
    /// Fluent 控件底部 1px 微加深触感线（浅色微暗 / 深色微亮高光）
    pub ctrl_bottom_edge: Color32,
    /// 主文字：light #161922 / dark #E7EAF0
    pub fg_primary: Color32,
    /// 次级文字 / 表头：light #525A6B / dark #959EB0
    pub fg_secondary: Color32,
    /// 辅助文字 / 占位 / 禁用态文字：light #8790A2 / dark #646D80
    pub fg_tertiary: Color32,
    /// 品牌 / 主按钮 / 选中强调：light #3B6CE8 / dark #5B8BFF
    pub accent: Color32,

    // ── 壳体与交互扩展色 ────────────────────────────────────────
    /// 侧栏底（与 bg_base 一致，保证壳体浑然一体）
    pub rail: Color32,
    /// 侧栏选中浮卡底（方案 A：light #FFFFFF / dark #1D2230）
    pub nav_active_bg: Color32,
    /// 行 / 按钮 hover 底：light #F1F3F7 / dark #1E2330
    pub hover: Color32,
    /// 表格行分隔细线：light #EEF0F4 / dark #1D222E
    pub row_line: Color32,
    /// 弹窗半透明遮罩层（scrim）
    pub scrim: Color32,
    /// 弹窗 / 弹层投影色
    pub shadow_color: Color32,

    // ── 语义角色三件套（spec §2.2，共 8 个 role）──────────────
    pub critical: RoleColors,
    pub danger: RoleColors,
    pub warning: RoleColors,
    pub success: RoleColors,
    pub info: RoleColors,
    pub neutral: RoleColors,
    pub dim: RoleColors,
    pub selected: RoleColors,

    /// 实色徽章 / 主按钮文字色（#FFFFFF）
    pub on_accent: Color32,
}

impl Palette {
    /// 交互态 hover 派生：浅色向黑混合 14%，深色向白混合 14%。
    pub const fn hover_shift(&self, c: Color32) -> Color32 {
        if self.dark {
            mix_toward_white(c, 0.14)
        } else {
            mix_toward_black(c, 0.14)
        }
    }

    pub const fn accent_hover(&self) -> Color32 {
        self.hover_shift(self.accent)
    }

    pub const fn danger_hover(&self) -> Color32 {
        self.hover_shift(self.danger.fg)
    }

    /// 浅色主题（冷石墨中性灰 + 克制冷靛蓝，绝不偏黄）。
    pub const fn light() -> Self {
        let bg_base = rgb(0xF4F5F7);
        let bg_elev1 = rgb(0xFFFFFF);
        let bg_elev2 = rgb(0xECEEF2);
        let bg_subtle = rgb(0xF8F9FB);
        let border = rgb(0xE3E6EC);
        let border_ctrl = rgb(0xD9DDE6);
        let border_strong = rgb(0xC7CDD9);
        let fg_primary = rgb(0x161922);
        let fg_secondary = rgb(0x525A6B);
        let fg_tertiary = rgb(0x8790A2);
        let accent = rgb(0x3B6CE8);
        Palette {
            dark: false,
            bg_base,
            bg_elev1,
            bg_elev2,
            bg_subtle,
            border,
            border_ctrl,
            border_strong,
            ctrl_bottom_edge: Color32::from_rgba_unmultiplied_const(15, 23, 42, 26),
            fg_primary,
            fg_secondary,
            fg_tertiary,
            accent,
            rail: bg_base,
            nav_active_bg: bg_elev1,
            hover: rgb(0xF1F3F7),
            row_line: rgb(0xEEF0F4),
            scrim: Color32::from_rgba_unmultiplied_const(15, 23, 42, 72),
            shadow_color: Color32::from_rgba_unmultiplied_const(15, 23, 42, 34),
            critical: RoleColors::from_fg(rgb(0x9E1C20)),
            danger: RoleColors::from_fg(rgb(0xD03438)),
            warning: RoleColors::from_fg(rgb(0xB47409)),
            success: RoleColors::from_fg(rgb(0x1B8A4B)),
            info: RoleColors::from_fg(accent),
            neutral: RoleColors::from_fg(fg_secondary),
            dim: RoleColors::from_fg(fg_tertiary),
            selected: RoleColors::from_fg(accent),
            on_accent: Color32::WHITE,
        }
    }

    /// 深色主题（冷石墨深底 + 清晰微边框 + 高辨识冷蓝）。
    pub const fn dark() -> Self {
        let bg_base = rgb(0x0E1015);
        let bg_elev1 = rgb(0x151821);
        let bg_elev2 = rgb(0x1E222E);
        let bg_subtle = rgb(0x191D28);
        let border = rgb(0x242936);
        let border_ctrl = rgb(0x2C3242);
        let border_strong = rgb(0x3A4256);
        let fg_primary = rgb(0xE7EAF0);
        let fg_secondary = rgb(0x959EB0);
        let fg_tertiary = rgb(0x646D80);
        let accent = rgb(0x5B8BFF);
        Palette {
            dark: true,
            bg_base,
            bg_elev1,
            bg_elev2,
            bg_subtle,
            border,
            border_ctrl,
            border_strong,
            ctrl_bottom_edge: Color32::from_rgba_unmultiplied_const(255, 255, 255, 16),
            fg_primary,
            fg_secondary,
            fg_tertiary,
            accent,
            rail: bg_base,
            nav_active_bg: rgb(0x1D2230),
            hover: rgb(0x1E2330),
            row_line: rgb(0x1D222E),
            scrim: Color32::from_rgba_unmultiplied_const(4, 6, 10, 148),
            shadow_color: Color32::from_rgba_unmultiplied_const(0, 0, 0, 118),
            critical: RoleColors::from_fg_dark(rgb(0xDC2626)),
            danger: RoleColors::from_fg_dark(rgb(0xF0565B)),
            warning: RoleColors::from_fg_dark(rgb(0xEAB338)),
            success: RoleColors::from_fg_dark(rgb(0x34C976)),
            info: RoleColors::from_fg_dark(accent),
            neutral: RoleColors::from_fg_dark(fg_secondary),
            dim: RoleColors::from_fg_dark(fg_tertiary),
            selected: RoleColors::from_fg_dark(accent),
            on_accent: Color32::WHITE,
        }
    }
}
