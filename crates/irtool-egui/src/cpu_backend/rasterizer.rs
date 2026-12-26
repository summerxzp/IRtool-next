//! 纯 Rust CPU 2D 光栅化器，面向 `egui 0.36` 的 `ClippedPrimitive` / `epaint::Mesh`。
//!
//! 渲染数学与 `egui-wgpu` 的 `egui.wgsl` (`fs_main_gamma_framebuffer`) 对齐：
//! - `Color32` 与纹理像素均为 sRGB 空间下的 premultiplied RGBA
//! - 颜色调制：`src = vertex_color * sample_texture(uv)`
//! - 帧缓冲混合（`softbuffer` `0x00RRGGBB` sRGB 目标）：
//!   `out = saturating_add(src_rgb, dst_rgb * (1 - src_a))`
//!
//! 性能优化：
//! 1. **轴对齐单色矩形快速路径**：检测连续两三角形组成轴对齐纯色/常量 UV 矩形，
//!    不透明时直接 slice `fill`，半透明时行循环定点数混合。
//! 2. **轴对齐纹理矩形快速路径**：覆盖 99%+ 文字字形、Lucide SVG 图标与进程图标；
//!    跳过三角形边方程/重心坐标计算，将垂直纹理行切片与权重外提至 X 循环外，并在 1:1 像素对齐或 Nearest 时走单点直采。
//! 3. **精确扫描线 Span 光栅化（严格 top-left 填充规则）**：圆角内容页片/卡片/按钮的三角扇
//!    在每条扫描线直接求精确 `[xl, xr)` 区间并用 `slice::fill` 批量填充，抗锯齿羽化条与阴影跳过 95%+ 空白包围盒像素，
//!    同时保证相邻共享边三角形零重混、无缝隙。

use std::collections::HashMap;

use egui::epaint::{ClippedPrimitive, ImageData, Mesh, Primitive, Vertex};
use egui::{Color32, Rect, TextureFilter, TextureId, TextureOptions, TextureWrapMode, TexturesDelta};

/// CPU 侧维护的纹理数据（sRGB premultiplied RGBA）。
struct CpuTexture {
    width: usize,
    height: usize,
    pixels: Vec<Color32>,
    options: TextureOptions,
}

impl CpuTexture {
    fn from_image_data(data: &ImageData, options: TextureOptions) -> Self {
        match data {
            ImageData::Color(color_img) => Self {
                width: color_img.size[0],
                height: color_img.size[1],
                pixels: color_img.pixels.clone(),
                options,
            },
        }
    }

    fn patch(&mut self, pos: [usize; 2], data: &ImageData, options: TextureOptions) {
        self.options = options;
        let ImageData::Color(patch_img) = data;
        let [px, py] = pos;
        let [pw, ph] = patch_img.size;
        for row in 0..ph {
            let dst_y = py + row;
            if dst_y >= self.height {
                break;
            }
            let src_start = row * pw;
            let dst_start = dst_y * self.width + px;
            let copy_w = pw.min(self.width.saturating_sub(px));
            if copy_w > 0 {
                self.pixels[dst_start..dst_start + copy_w]
                    .copy_from_slice(&patch_img.pixels[src_start..src_start + copy_w]);
            }
        }
    }

    #[inline]
    fn wrap_coord(coord: i32, size: i32, mode: TextureWrapMode) -> usize {
        match mode {
            TextureWrapMode::ClampToEdge => coord.clamp(0, size - 1) as usize,
            TextureWrapMode::Repeat => coord.rem_euclid(size) as usize,
            TextureWrapMode::MirroredRepeat => {
                let period = size * 2;
                let m = coord.rem_euclid(period);
                let idx = if m < size { m } else { period - 1 - m };
                idx.clamp(0, size - 1) as usize
            }
        }
    }

    #[inline]
    fn texel(&self, x: i32, y: i32) -> Color32 {
        let tx = Self::wrap_coord(x, self.width as i32, self.options.wrap_mode);
        let ty = Self::wrap_coord(y, self.height as i32, self.options.wrap_mode);
        self.pixels[ty * self.width + tx]
    }

    /// 按 `TextureFilter` 采样纹理（Linear 模式公式严格对齐 `egui.wgsl` 手动双线性采样）。
    #[inline]
    fn sample(&self, u: f32, v: f32) -> Color32 {
        if self.width == 0 || self.height == 0 {
            return Color32::WHITE;
        }
        let w = self.width as f32;
        let h = self.height as f32;
        if self.options.magnification == TextureFilter::Nearest && self.options.minification == TextureFilter::Nearest {
            let tx = (u * w).floor() as i32;
            let ty = (v * h).floor() as i32;
            return self.texel(tx, ty);
        }

        let px = u * w - 0.5;
        let py = v * h - 0.5;
        let x0 = px.floor() as i32;
        let y0 = py.floor() as i32;
        let fx = px - x0 as f32;
        let fy = py - y0 as f32;

        // 整数定点权重 [0..=256]，避免每像素大量浮点乘加
        let wx1 = (fx * 256.0 + 0.5) as u32;
        let wy1 = (fy * 256.0 + 0.5) as u32;
        let wx0 = 256 - wx1;
        let wy0 = 256 - wy1;

        let c00 = self.texel(x0, y0);
        let c10 = self.texel(x0 + 1, y0);
        let c01 = self.texel(x0, y0 + 1);
        let c11 = self.texel(x0 + 1, y0 + 1);

        // 快速退出：四个邻域全零（字形空白区极常见，单次 32 位位或判定）
        if (color_bits(c00) | color_bits(c10) | color_bits(c01) | color_bits(c11)) == 0 {
            return Color32::TRANSPARENT;
        }

        bilerp_color32(c00, c10, c01, c11, wx0, wx1, wy0, wy1)
    }
}

/// 纯 CPU 光栅化器（跨帧复用纹理表）。
#[derive(Default)]
pub struct CpuRasterizer {
    textures: HashMap<TextureId, CpuTexture>,
}

impl CpuRasterizer {
    pub fn new() -> Self {
        Self::default()
    }

    /// 应用本帧 egui 产生的纹理增量（创建/局部补丁/释放），并清空 `delta`
    /// 以满足 `epaint 0.36` `TexturesDelta::drop` 的已消费断言。
    pub fn apply_textures_delta(&mut self, delta: &mut TexturesDelta) {
        for (id, image_deltas) in delta.set.drain() {
            for image_delta in image_deltas {
                match image_delta.pos {
                    Some(pos) => {
                        if let Some(existing) = self.textures.get_mut(&id) {
                            existing.patch(pos, &image_delta.image, image_delta.options);
                        } else {
                            self.textures
                                .insert(id, CpuTexture::from_image_data(&image_delta.image, image_delta.options));
                        }
                    }
                    None => {
                        self.textures
                            .insert(id, CpuTexture::from_image_data(&image_delta.image, image_delta.options));
                    }
                }
            }
        }
        for id in delta.free.drain() {
            self.textures.remove(&id);
        }
    }

    /// 光栅化所有裁剪图元到 `softbuffer` 格式帧缓冲（`0x00RRGGBB`）。
    pub fn render(
        &self,
        primitives: &[ClippedPrimitive],
        pixels_per_point: f32,
        clear_color: Color32,
        framebuffer: &mut [u32],
        fb_w: usize,
        fb_h: usize,
    ) {
        if fb_w == 0 || fb_h == 0 || framebuffer.len() < fb_w * fb_h {
            return;
        }
        framebuffer[..fb_w * fb_h].fill(pack_rgb(clear_color.r(), clear_color.g(), clear_color.b()));

        for ClippedPrimitive { clip_rect, primitive } in primitives {
            let Some(clip) = clip_rect_to_px(*clip_rect, pixels_per_point, fb_w, fb_h) else {
                continue;
            };
            if let Primitive::Mesh(mesh) = primitive {
                self.render_mesh(mesh, pixels_per_point, clip, framebuffer, fb_w);
            }
        }
    }

    fn render_mesh(&self, mesh: &Mesh, ppp: f32, clip: PixelClip, framebuffer: &mut [u32], fb_w: usize) {
        if mesh.indices.len() < 3 || mesh.vertices.is_empty() {
            return;
        }
        let tex = self.textures.get(&mesh.texture_id);
        let verts = &mesh.vertices;
        let indices = &mesh.indices;

        let mut i = 0;
        while i + 2 < indices.len() {
            // 尝试将连续两三角形合并为轴对齐单色或纹理矩形快速路径
            if i + 5 < indices.len() {
                let idx6 = &indices[i..i + 6];
                if let Some((rx0, ry0, rx1, ry1, color)) = detect_axis_aligned_solid_rect(verts, idx6, ppp, tex) {
                    fill_rect_clipped(framebuffer, fb_w, clip, rx0, ry0, rx1, ry1, color);
                    i += 6;
                    continue;
                }
                if let Some(tex) = tex {
                    if let Some(trect) = detect_axis_aligned_textured_rect(verts, idx6, ppp) {
                        fill_textured_rect_clipped(framebuffer, fb_w, clip, trect, tex);
                        i += 6;
                        continue;
                    }
                }
            }

            let i0 = indices[i] as usize;
            let i1 = indices[i + 1] as usize;
            let i2 = indices[i + 2] as usize;
            i += 3;

            if i0 >= verts.len() || i1 >= verts.len() || i2 >= verts.len() {
                continue;
            }
            rasterize_triangle(verts[i0], verts[i1], verts[i2], ppp, tex, clip, framebuffer, fb_w);
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct PixelClip {
    x0: usize,
    y0: usize,
    x1: usize,
    y1: usize,
}

#[derive(Clone, Copy, Debug)]
struct TexturedRect {
    rx0: f32,
    ry0: f32,
    rx1: f32,
    ry1: f32,
    u0: f32,
    u1: f32,
    v0: f32,
    v1: f32,
    color: Color32,
}

#[inline]
fn clip_rect_to_px(rect: Rect, ppp: f32, fb_w: usize, fb_h: usize) -> Option<PixelClip> {
    if !rect.is_positive() {
        return None;
    }
    let x0 = (rect.min.x * ppp).floor().max(0.0) as usize;
    let y0 = (rect.min.y * ppp).floor().max(0.0) as usize;
    let x1 = (rect.max.x * ppp).ceil().max(0.0).min(fb_w as f32) as usize;
    let y1 = (rect.max.y * ppp).ceil().max(0.0).min(fb_h as f32) as usize;
    if x0 >= x1 || y0 >= y1 {
        None
    } else {
        Some(PixelClip { x0, y0, x1, y1 })
    }
}

/// 公共几何校验：6 顶点（2 三角形）是否严格构成非退化轴对齐矩形，返回 `(min_x, min_y, max_x, max_y)`。
#[inline]
fn check_axis_aligned_rect_geom(v: &[Vertex; 6]) -> Option<(f32, f32, f32, f32)> {
    let mut min_x = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for vert in v {
        min_x = min_x.min(vert.pos.x);
        max_x = max_x.max(vert.pos.x);
        min_y = min_y.min(vert.pos.y);
        max_y = max_y.max(vert.pos.y);
    }

    const EPS: f32 = 1e-4;
    if max_x - min_x <= EPS || max_y - min_y <= EPS {
        return None;
    }

    for vert in v {
        let on_x = (vert.pos.x - min_x).abs() <= EPS || (vert.pos.x - max_x).abs() <= EPS;
        let on_y = (vert.pos.y - min_y).abs() <= EPS || (vert.pos.y - max_y).abs() <= EPS;
        if !on_x || !on_y {
            return None;
        }
    }

    let area1 = edge_fn_xy(v[0].pos.x, v[0].pos.y, v[1].pos.x, v[1].pos.y, v[2].pos.x, v[2].pos.y).abs();
    let area2 = edge_fn_xy(v[3].pos.x, v[3].pos.y, v[4].pos.x, v[4].pos.y, v[5].pos.x, v[5].pos.y).abs();
    let rect_area2 = 2.0 * (max_x - min_x) * (max_y - min_y);
    if rect_area2 <= EPS || ((area1 + area2) - rect_area2).abs() > rect_area2 * 1e-3 + EPS {
        return None;
    }
    Some((min_x, min_y, max_x, max_y))
}

/// 检测连续 6 个索引（2 个三角形）是否构成轴对齐单色/单 UV 矩形。
/// 返回物理像素范围与最终调制色（与像素中心覆盖规则一致）。
#[inline]
fn detect_axis_aligned_solid_rect(
    verts: &[Vertex],
    idx6: &[u32],
    ppp: f32,
    tex: Option<&CpuTexture>,
) -> Option<(f32, f32, f32, f32, Color32)> {
    let i0 = idx6[0] as usize;
    let i1 = idx6[1] as usize;
    let i2 = idx6[2] as usize;
    let i3 = idx6[3] as usize;
    let i4 = idx6[4] as usize;
    let i5 = idx6[5] as usize;
    let len = verts.len();
    if i0 >= len || i1 >= len || i2 >= len || i3 >= len || i4 >= len || i5 >= len {
        return None;
    }

    let v = [verts[i0], verts[i1], verts[i2], verts[i3], verts[i4], verts[i5]];
    let c0 = v[0].color;
    let uv0 = v[0].uv;
    if v[1..].iter().any(|vert| vert.color != c0 || vert.uv != uv0) {
        return None;
    }

    let (min_x, min_y, max_x, max_y) = check_axis_aligned_rect_geom(&v)?;
    let tex_color = tex.map_or(Color32::WHITE, |t| t.sample(uv0.x, uv0.y));
    let final_color = mul_color32(c0, tex_color);
    Some((min_x * ppp, min_y * ppp, max_x * ppp, max_y * ppp, final_color))
}

/// 检测连续 6 个索引（2 个三角形）是否构成轴对齐、常量顶点色、可分离线性 UV 的纹理矩形
/// （覆盖 egui 全部字形、Lucide SVG 图标、进程图标）。
#[inline]
fn detect_axis_aligned_textured_rect(verts: &[Vertex], idx6: &[u32], ppp: f32) -> Option<TexturedRect> {
    let i0 = idx6[0] as usize;
    let i1 = idx6[1] as usize;
    let i2 = idx6[2] as usize;
    let i3 = idx6[3] as usize;
    let i4 = idx6[4] as usize;
    let i5 = idx6[5] as usize;
    let len = verts.len();
    if i0 >= len || i1 >= len || i2 >= len || i3 >= len || i4 >= len || i5 >= len {
        return None;
    }

    let v = [verts[i0], verts[i1], verts[i2], verts[i3], verts[i4], verts[i5]];
    let c0 = v[0].color;
    if is_zero_color(c0) || v[1..].iter().any(|vert| vert.color != c0) {
        return None;
    }

    let (min_x, min_y, max_x, max_y) = check_axis_aligned_rect_geom(&v)?;
    const EPS: f32 = 1e-4;
    const UV_EPS: f32 = 1e-5;

    let mut u_left: Option<f32> = None;
    let mut u_right: Option<f32> = None;
    let mut v_top: Option<f32> = None;
    let mut v_bottom: Option<f32> = None;

    for vert in &v {
        let is_left = (vert.pos.x - min_x).abs() <= EPS;
        let is_top = (vert.pos.y - min_y).abs() <= EPS;
        let target_u = if is_left { &mut u_left } else { &mut u_right };
        match *target_u {
            Some(prev) if (prev - vert.uv.x).abs() > UV_EPS => return None,
            None => *target_u = Some(vert.uv.x),
            _ => {}
        }
        let target_v = if is_top { &mut v_top } else { &mut v_bottom };
        match *target_v {
            Some(prev) if (prev - vert.uv.y).abs() > UV_EPS => return None,
            None => *target_v = Some(vert.uv.y),
            _ => {}
        }
    }

    Some(TexturedRect {
        rx0: min_x * ppp,
        ry0: min_y * ppp,
        rx1: max_x * ppp,
        ry1: max_y * ppp,
        u0: u_left?,
        u1: u_right?,
        v0: v_top?,
        v1: v_bottom?,
        color: c0,
    })
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn fill_rect_clipped(
    framebuffer: &mut [u32],
    fb_w: usize,
    clip: PixelClip,
    rx0: f32,
    ry0: f32,
    rx1: f32,
    ry1: f32,
    color: Color32,
) {
    if is_zero_color(color) {
        return;
    }

    // 像素中心 (x + 0.5) 落在 [rx0, rx1) 内
    let x0 = ((rx0 - 0.5).ceil() as isize).max(clip.x0 as isize) as usize;
    let y0 = ((ry0 - 0.5).ceil() as isize).max(clip.y0 as isize) as usize;
    let x1 = ((rx1 - 0.5).ceil() as isize).min(clip.x1 as isize).max(0) as usize;
    let y1 = ((ry1 - 0.5).ceil() as isize).min(clip.y1 as isize).max(0) as usize;
    if x0 >= x1 || y0 >= y1 {
        return;
    }

    if color.a() == 255 {
        let packed = pack_rgb(color.r(), color.g(), color.b());
        for y in y0..y1 {
            let row = y * fb_w;
            framebuffer[row + x0..row + x1].fill(packed);
        }
    } else {
        for y in y0..y1 {
            let row = y * fb_w;
            for dst in &mut framebuffer[row + x0..row + x1] {
                *dst = blend_premul(*dst, color);
            }
        }
    }
}

/// 轴对齐纹理矩形高速光栅化：垂直行与权重外提至 X 循环外，1:1 像素对齐或 Nearest 时走单点直采。
fn fill_textured_rect_clipped(
    framebuffer: &mut [u32],
    fb_w: usize,
    clip: PixelClip,
    tr: TexturedRect,
    tex: &CpuTexture,
) {
    if tex.width == 0 || tex.height == 0 || is_zero_color(tr.color) {
        return;
    }

    let x0 = ((tr.rx0 - 0.5).ceil() as isize).max(clip.x0 as isize) as usize;
    let y0 = ((tr.ry0 - 0.5).ceil() as isize).max(clip.y0 as isize) as usize;
    let x1 = ((tr.rx1 - 0.5).ceil() as isize).min(clip.x1 as isize).max(0) as usize;
    let y1 = ((tr.ry1 - 0.5).ceil() as isize).min(clip.y1 as isize).max(0) as usize;
    if x0 >= x1 || y0 >= y1 {
        return;
    }

    let tw = tex.width;
    let th = tex.height;
    let tw_f = tw as f32;
    let th_f = th as f32;
    let tw_max = (tw - 1) as i32;
    let th_max = (th - 1) as i32;
    let vc = tr.color;

    let inv_w = 1.0 / (tr.rx1 - tr.rx0);
    let inv_h = 1.0 / (tr.ry1 - tr.ry0);
    let du_dx_tex = (tr.u1 - tr.u0) * inv_w * tw_f;
    let dv_dy_tex = (tr.v1 - tr.v0) * inv_h * th_f;
    let u_start_tex = (tr.u0 + ((x0 as f32 + 0.5) - tr.rx0) * (tr.u1 - tr.u0) * inv_w) * tw_f;
    let v_start_tex = (tr.v0 + ((y0 as f32 + 0.5) - tr.ry0) * (tr.v1 - tr.v0) * inv_h) * th_f;

    let clamp_mode = tex.options.wrap_mode == TextureWrapMode::ClampToEdge;
    let is_nearest =
        tex.options.magnification == TextureFilter::Nearest && tex.options.minification == TextureFilter::Nearest;
    // 1:1 像素对齐检测：当纹素步长为 1 且起始采样正好落在纹素中心 (k + 0.5) 时，双线性与最近邻数学等价
    let is_exact_1to1 = !is_nearest
        && (du_dx_tex - 1.0).abs() < 1e-3
        && (dv_dy_tex - 1.0).abs() < 1e-3
        && ((u_start_tex - 0.5) - (u_start_tex - 0.5).round()).abs() < 1e-3
        && ((v_start_tex - 0.5) - (v_start_tex - 0.5).round()).abs() < 1e-3;

    if is_nearest || is_exact_1to1 {
        for y in y0..y1 {
            let v_tex = v_start_tex + (y - y0) as f32 * dv_dy_tex;
            let ty_i = if is_nearest {
                v_tex.floor() as i32
            } else {
                (v_tex - 0.5).round() as i32
            };
            let ty = if clamp_mode {
                ty_i.clamp(0, th_max) as usize
            } else {
                CpuTexture::wrap_coord(ty_i, th as i32, tex.options.wrap_mode)
            };
            let tex_row = &tex.pixels[ty * tw..(ty + 1) * tw];
            let dst_row = &mut framebuffer[y * fb_w + x0..y * fb_w + x1];

            if is_exact_1to1 && clamp_mode {
                let start_tx = (u_start_tex - 0.5).round() as i32;
                for (tx_i, dst) in (start_tx..).zip(dst_row.iter_mut()) {
                    let tx = tx_i.clamp(0, tw_max) as usize;
                    let tc = tex_row[tx];
                    if color_bits(tc) != 0 {
                        let src = mul_color32(vc, tc);
                        if color_bits(src) != 0 {
                            *dst = blend_premul(*dst, src);
                        }
                    }
                }
            } else {
                let mut u_tex = u_start_tex;
                for dst in dst_row.iter_mut() {
                    let tx_i = if is_nearest {
                        u_tex.floor() as i32
                    } else {
                        (u_tex - 0.5).round() as i32
                    };
                    let tx = if clamp_mode {
                        tx_i.clamp(0, tw_max) as usize
                    } else {
                        CpuTexture::wrap_coord(tx_i, tw as i32, tex.options.wrap_mode)
                    };
                    let tc = tex_row[tx];
                    if color_bits(tc) != 0 {
                        let src = mul_color32(vc, tc);
                        if color_bits(src) != 0 {
                            *dst = blend_premul(*dst, src);
                        }
                    }
                    u_tex += du_dx_tex;
                }
            }
        }
        return;
    }

    // 通用双线性采样：行索引与垂直权重外提至 X 循环外
    for y in y0..y1 {
        let py = v_start_tex + (y - y0) as f32 * dv_dy_tex - 0.5;
        let ty0_i = py.floor() as i32;
        let ty1_i = ty0_i + 1;
        let wy1 = ((py - ty0_i as f32) * 256.0 + 0.5) as u32;
        let wy0 = 256 - wy1;

        let (ty0, ty1) = if clamp_mode {
            (ty0_i.clamp(0, th_max) as usize, ty1_i.clamp(0, th_max) as usize)
        } else {
            (
                CpuTexture::wrap_coord(ty0_i, th as i32, tex.options.wrap_mode),
                CpuTexture::wrap_coord(ty1_i, th as i32, tex.options.wrap_mode),
            )
        };
        let row0 = &tex.pixels[ty0 * tw..(ty0 + 1) * tw];
        let row1 = &tex.pixels[ty1 * tw..(ty1 + 1) * tw];
        let dst_row = &mut framebuffer[y * fb_w + x0..y * fb_w + x1];

        let mut px = u_start_tex - 0.5;
        for dst in dst_row.iter_mut() {
            let tx0_i = px.floor() as i32;
            let tx1_i = tx0_i + 1;
            let (tx0, tx1) = if clamp_mode {
                (tx0_i.clamp(0, tw_max) as usize, tx1_i.clamp(0, tw_max) as usize)
            } else {
                (
                    CpuTexture::wrap_coord(tx0_i, tw as i32, tex.options.wrap_mode),
                    CpuTexture::wrap_coord(tx1_i, tw as i32, tex.options.wrap_mode),
                )
            };
            let c00 = row0[tx0];
            let c10 = row0[tx1];
            let c01 = row1[tx0];
            let c11 = row1[tx1];

            if (color_bits(c00) | color_bits(c10) | color_bits(c01) | color_bits(c11)) != 0 {
                let wx1 = ((px - tx0_i as f32) * 256.0 + 0.5) as u32;
                let wx0 = 256 - wx1;
                let tc = bilerp_color32(c00, c10, c01, c11, wx0, wx1, wy0, wy1);
                let src = mul_color32(vc, tc);
                if color_bits(src) != 0 {
                    *dst = blend_premul(*dst, src);
                }
            }
            px += du_dx_tex;
        }
    }
}

/// 沿当前扫描线精确求解单条边 `w(t) = w0 + t * dw_dx` 在 `[lo, hi)`（`t = x - bx0`）内的有效子区间。
/// 通过边界像素回验保证与逐像素 `inside_tri` 在浮点舍入下完全等价（零共享边重混、零缝隙）。
#[inline]
fn clip_span_edge(w0: f32, dw_dx: f32, tl: bool, mut lo: isize, mut hi: isize) -> (isize, isize) {
    if lo >= hi {
        return (lo, hi);
    }
    let pass = |val: f32| if tl { val >= 0.0 } else { val > 0.0 };
    if dw_dx == 0.0 {
        return if pass(w0) { (lo, hi) } else { (hi, hi) };
    }
    let root = -w0 / dw_dx;
    if dw_dx > 0.0 {
        let mut t = if tl {
            root.ceil() as isize
        } else {
            (root.floor() as isize).saturating_add(1)
        };
        t = t.clamp(lo, hi);
        while t > lo && pass(w0 + (t - 1) as f32 * dw_dx) {
            t -= 1;
        }
        while t < hi && !pass(w0 + t as f32 * dw_dx) {
            t += 1;
        }
        lo = t;
    } else {
        let mut t_end = if tl {
            (root.floor() as isize).saturating_add(1)
        } else {
            root.ceil() as isize
        };
        t_end = t_end.clamp(lo, hi);
        while t_end < hi && pass(w0 + t_end as f32 * dw_dx) {
            t_end += 1;
        }
        while t_end > lo && !pass(w0 + (t_end - 1) as f32 * dw_dx) {
            t_end -= 1;
        }
        hi = t_end;
    }
    (lo, hi)
}

#[allow(clippy::too_many_arguments)]
fn rasterize_triangle(
    v0: Vertex,
    mut v1: Vertex,
    mut v2: Vertex,
    ppp: f32,
    tex: Option<&CpuTexture>,
    clip: PixelClip,
    framebuffer: &mut [u32],
    fb_w: usize,
) {
    let x0 = v0.pos.x * ppp;
    let y0 = v0.pos.y * ppp;
    let mut x1 = v1.pos.x * ppp;
    let mut y1 = v1.pos.y * ppp;
    let mut x2 = v2.pos.x * ppp;
    let mut y2 = v2.pos.y * ppp;

    let mut area = edge_fn_xy(x0, y0, x1, y1, x2, y2);
    if area.abs() < 1e-6 {
        return;
    }
    if area < 0.0 {
        std::mem::swap(&mut v1, &mut v2);
        std::mem::swap(&mut x1, &mut x2);
        std::mem::swap(&mut y1, &mut y2);
        area = -area;
    }

    // 包围盒与裁剪框求交
    let min_x = x0.min(x1).min(x2);
    let max_x = x0.max(x1).max(x2);
    let min_y = y0.min(y1).min(y2);
    let max_y = y0.max(y1).max(y2);

    let bx0 = ((min_x - 0.5).floor() as isize).max(clip.x0 as isize) as usize;
    let by0 = ((min_y - 0.5).floor() as isize).max(clip.y0 as isize) as usize;
    let bx1 = ((max_x + 0.5).ceil() as isize).min(clip.x1 as isize).max(0) as usize;
    let by1 = ((max_y + 0.5).ceil() as isize).min(clip.y1 as isize).max(0) as usize;
    if bx0 >= bx1 || by0 >= by1 {
        return;
    }

    let inv_area = 1.0 / area;
    let span_len = (bx1 - bx0) as isize;

    // 边方程增量（屏幕坐标 Y 向下，area > 0 时内侧 edge_fn >= 0）
    let dw0_dx = -(y2 - y1);
    let dw0_dy = x2 - x1;
    let dw1_dx = -(y0 - y2);
    let dw1_dy = x0 - x2;
    let dw2_dx = -(y1 - y0);
    let dw2_dy = x1 - x0;

    // Top-left 规则：上边 (dy == 0 && dx > 0) 或左边 (dy < 0) 包含边界点
    let tl0 = is_top_left_edge(x1, y1, x2, y2);
    let tl1 = is_top_left_edge(x2, y2, x0, y0);
    let tl2 = is_top_left_edge(x0, y0, x1, y1);

    let start_px = bx0 as f32 + 0.5;
    let start_py = by0 as f32 + 0.5;
    let mut w0_row = edge_fn_xy(x1, y1, x2, y2, start_px, start_py);
    let mut w1_row = edge_fn_xy(x2, y2, x0, y0, start_px, start_py);
    let mut w2_row = edge_fn_xy(x0, y0, x1, y1, start_px, start_py);

    let const_color = v0.color == v1.color && v1.color == v2.color;
    let const_uv = v0.uv == v1.uv && v1.uv == v2.uv;

    // 特化路径 A：常量色 + 常量 UV（圆角面板/卡片/按钮三角扇 → 扫描线 span 批量 fill）
    if const_color && const_uv {
        let tex_c = tex.map_or(Color32::WHITE, |t| t.sample(v0.uv.x, v0.uv.y));
        let final_c = mul_color32(v0.color, tex_c);
        if is_zero_color(final_c) {
            return;
        }
        let opaque_packed = (final_c.a() == 255).then(|| pack_rgb(final_c.r(), final_c.g(), final_c.b()));
        for y in by0..by1 {
            let (lo, hi) = clip_span_edge(w0_row, dw0_dx, tl0, 0, span_len);
            let (lo, hi) = clip_span_edge(w1_row, dw1_dx, tl1, lo, hi);
            let (lo, hi) = clip_span_edge(w2_row, dw2_dx, tl2, lo, hi);
            if lo < hi {
                let row = y * fb_w;
                let dst_span = &mut framebuffer[row + bx0 + lo as usize..row + bx0 + hi as usize];
                match opaque_packed {
                    Some(packed) => dst_span.fill(packed),
                    None => {
                        for dst in dst_span {
                            *dst = blend_premul(*dst, final_c);
                        }
                    }
                }
            }
            w0_row += dw0_dy;
            w1_row += dw1_dy;
            w2_row += dw2_dy;
        }
        return;
    }

    // 特化路径 B：常量顶点色 + 非轴对齐纹理三角形（扫描线 span + 线性步进 UV）
    if const_color {
        let vc = v0.color;
        if is_zero_color(vc) {
            return;
        }
        let Some(tex) = tex else {
            return;
        };
        let u0 = v0.uv.x;
        let u1 = v1.uv.x;
        let u2 = v2.uv.x;
        let tv0 = v0.uv.y;
        let tv1 = v1.uv.y;
        let tv2 = v2.uv.y;
        let du_dx = (dw0_dx * u0 + dw1_dx * u1 + dw2_dx * u2) * inv_area;
        let dv_dx = (dw0_dx * tv0 + dw1_dx * tv1 + dw2_dx * tv2) * inv_area;

        for y in by0..by1 {
            let (lo, hi) = clip_span_edge(w0_row, dw0_dx, tl0, 0, span_len);
            let (lo, hi) = clip_span_edge(w1_row, dw1_dx, tl1, lo, hi);
            let (lo, hi) = clip_span_edge(w2_row, dw2_dx, tl2, lo, hi);
            if lo < hi {
                let t = lo as f32;
                let b0 = (w0_row + t * dw0_dx) * inv_area;
                let b1 = (w1_row + t * dw1_dx) * inv_area;
                let b2 = (w2_row + t * dw2_dx) * inv_area;
                let mut u = b0 * u0 + b1 * u1 + b2 * u2;
                let mut v = b0 * tv0 + b1 * tv1 + b2 * tv2;
                let row = y * fb_w;
                for dst in &mut framebuffer[row + bx0 + lo as usize..row + bx0 + hi as usize] {
                    let tc = tex.sample(u, v);
                    if color_bits(tc) != 0 {
                        let src = mul_color32(vc, tc);
                        if color_bits(src) != 0 {
                            *dst = blend_premul(*dst, src);
                        }
                    }
                    u += du_dx;
                    v += dv_dx;
                }
            }
            w0_row += dw0_dy;
            w1_row += dw1_dy;
            w2_row += dw2_dy;
        }
        return;
    }

    // 通用路径 C：渐变顶点色（抗锯齿羽化边缘、阴影渐变）→ 扫描线 span 跳过全部空白包围盒 + 线性步进 RGBA
    let const_tex_color = if const_uv {
        Some(tex.map_or(Color32::WHITE, |t| t.sample(v0.uv.x, v0.uv.y)))
    } else {
        None
    };

    let r0 = v0.color.r() as f32;
    let r1 = v1.color.r() as f32;
    let r2 = v2.color.r() as f32;
    let g0 = v0.color.g() as f32;
    let g1 = v1.color.g() as f32;
    let g2 = v2.color.g() as f32;
    let bl0 = v0.color.b() as f32;
    let bl1 = v1.color.b() as f32;
    let bl2 = v2.color.b() as f32;
    let a0 = v0.color.a() as f32;
    let a1 = v1.color.a() as f32;
    let a2 = v2.color.a() as f32;

    let dr_dx = (dw0_dx * r0 + dw1_dx * r1 + dw2_dx * r2) * inv_area;
    let dg_dx = (dw0_dx * g0 + dw1_dx * g1 + dw2_dx * g2) * inv_area;
    let db_dx = (dw0_dx * bl0 + dw1_dx * bl1 + dw2_dx * bl2) * inv_area;
    let da_dx = (dw0_dx * a0 + dw1_dx * a1 + dw2_dx * a2) * inv_area;
    let du_dx = (dw0_dx * v0.uv.x + dw1_dx * v1.uv.x + dw2_dx * v2.uv.x) * inv_area;
    let dv_dx = (dw0_dx * v0.uv.y + dw1_dx * v1.uv.y + dw2_dx * v2.uv.y) * inv_area;

    for y in by0..by1 {
        let (lo, hi) = clip_span_edge(w0_row, dw0_dx, tl0, 0, span_len);
        let (lo, hi) = clip_span_edge(w1_row, dw1_dx, tl1, lo, hi);
        let (lo, hi) = clip_span_edge(w2_row, dw2_dx, tl2, lo, hi);
        if lo < hi {
            let t = lo as f32;
            let b0 = (w0_row + t * dw0_dx) * inv_area;
            let b1 = (w1_row + t * dw1_dx) * inv_area;
            let b2 = (w2_row + t * dw2_dx) * inv_area;
            let mut cr = b0 * r0 + b1 * r1 + b2 * r2;
            let mut cg = b0 * g0 + b1 * g1 + b2 * g2;
            let mut cb = b0 * bl0 + b1 * bl1 + b2 * bl2;
            let mut ca = b0 * a0 + b1 * a1 + b2 * a2;
            let mut u = b0 * v0.uv.x + b1 * v1.uv.x + b2 * v2.uv.x;
            let mut v = b0 * v0.uv.y + b1 * v1.uv.y + b2 * v2.uv.y;

            let row = y * fb_w;
            for dst in &mut framebuffer[row + bx0 + lo as usize..row + bx0 + hi as usize] {
                let vc = Color32::from_rgba_premultiplied(
                    cr.clamp(0.0, 255.0) as u8,
                    cg.clamp(0.0, 255.0) as u8,
                    cb.clamp(0.0, 255.0) as u8,
                    ca.clamp(0.0, 255.0) as u8,
                );
                if color_bits(vc) != 0 {
                    let tc = match const_tex_color {
                        Some(c) => c,
                        None => match tex {
                            Some(t) => t.sample(u, v),
                            None => Color32::WHITE,
                        },
                    };
                    let src = mul_color32(vc, tc);
                    if color_bits(src) != 0 {
                        *dst = blend_premul(*dst, src);
                    }
                }
                cr += dr_dx;
                cg += dg_dx;
                cb += db_dx;
                ca += da_dx;
                u += du_dx;
                v += dv_dx;
            }
        }
        w0_row += dw0_dy;
        w1_row += dw1_dy;
        w2_row += dw2_dy;
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn bilerp_color32(
    c00: Color32,
    c10: Color32,
    c01: Color32,
    c11: Color32,
    wx0: u32,
    wx1: u32,
    wy0: u32,
    wy1: u32,
) -> Color32 {
    let w00 = wx0 * wy0;
    let w10 = wx1 * wy0;
    let w01 = wx0 * wy1;
    let w11 = wx1 * wy1;

    let r = ((c00.r() as u32 * w00 + c10.r() as u32 * w10 + c01.r() as u32 * w01 + c11.r() as u32 * w11 + 32768) >> 16)
        as u8;
    let g = ((c00.g() as u32 * w00 + c10.g() as u32 * w10 + c01.g() as u32 * w01 + c11.g() as u32 * w11 + 32768) >> 16)
        as u8;
    let b = ((c00.b() as u32 * w00 + c10.b() as u32 * w10 + c01.b() as u32 * w01 + c11.b() as u32 * w11 + 32768) >> 16)
        as u8;
    let a = ((c00.a() as u32 * w00 + c10.a() as u32 * w10 + c01.a() as u32 * w01 + c11.a() as u32 * w11 + 32768) >> 16)
        as u8;
    Color32::from_rgba_premultiplied(r, g, b, a)
}

#[inline]
fn color_bits(c: Color32) -> u32 {
    u32::from_ne_bytes(c.to_array())
}

#[inline]
fn edge_fn_xy(ax: f32, ay: f32, bx: f32, by: f32, px: f32, py: f32) -> f32 {
    (bx - ax) * (py - ay) - (by - ay) * (px - ax)
}

#[inline]
fn is_top_left_edge(ax: f32, ay: f32, bx: f32, by: f32) -> bool {
    let dy = by - ay;
    let dx = bx - ax;
    dy < 0.0 || (dy == 0.0 && dx > 0.0)
}

#[inline]
fn is_zero_color(c: Color32) -> bool {
    color_bits(c) == 0
}

#[inline]
fn mul_color32(a: Color32, b: Color32) -> Color32 {
    if b == Color32::WHITE {
        return a;
    }
    if a == Color32::WHITE {
        return b;
    }
    let r = ((a.r() as u32 * b.r() as u32 + 127) / 255) as u8;
    let g = ((a.g() as u32 * b.g() as u32 + 127) / 255) as u8;
    let bl = ((a.b() as u32 * b.b() as u32 + 127) / 255) as u8;
    let al = ((a.a() as u32 * b.a() as u32 + 127) / 255) as u8;
    Color32::from_rgba_premultiplied(r, g, bl, al)
}

#[inline]
fn pack_rgb(r: u8, g: u8, b: u8) -> u32 {
    ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}

/// Premultiplied alpha 混合到不透明 `0x00RRGGBB` 帧缓冲：
/// `out = saturating_add(src_rgb, dst_rgb * (255 - src_a) / 255)`。
#[inline]
fn blend_premul(dst: u32, src: Color32) -> u32 {
    let sa = src.a();
    if sa == 255 {
        return pack_rgb(src.r(), src.g(), src.b());
    }
    let inv_a = (255 - sa) as u32;
    let dr = (dst >> 16) & 0xFF;
    let dg = (dst >> 8) & 0xFF;
    let db = dst & 0xFF;

    let or = (src.r() as u32 + (dr * inv_a + 127) / 255).min(255) as u8;
    let og = (src.g() as u32 + (dg * inv_a + 127) / 255).min(255) as u8;
    let ob = (src.b() as u32 + (db * inv_a + 127) / 255).min(255) as u8;
    pack_rgb(or, og, ob)
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::epaint::{ColorImage, ImageDelta};
    use egui::{pos2, Pos2};

    fn make_rect_mesh(min: Pos2, max: Pos2, color: Color32, tex: TextureId, uv_min: Pos2, uv_max: Pos2) -> Mesh {
        let mut mesh = Mesh::with_texture(tex);
        mesh.vertices = vec![
            Vertex {
                pos: pos2(min.x, min.y),
                uv: pos2(uv_min.x, uv_min.y),
                color,
            },
            Vertex {
                pos: pos2(max.x, min.y),
                uv: pos2(uv_max.x, uv_min.y),
                color,
            },
            Vertex {
                pos: pos2(max.x, max.y),
                uv: pos2(uv_max.x, uv_max.y),
                color,
            },
            Vertex {
                pos: pos2(min.x, max.y),
                uv: pos2(uv_min.x, uv_max.y),
                color,
            },
        ];
        mesh.indices = vec![0, 1, 2, 0, 2, 3];
        mesh
    }

    #[test]
    fn solid_rect_and_clip_work() {
        let rast = CpuRasterizer::new();
        let mesh = make_rect_mesh(
            pos2(2.0, 2.0),
            pos2(8.0, 8.0),
            Color32::from_rgb(0x3a, 0x7a, 0xf0),
            TextureId::default(),
            pos2(0.0, 0.0),
            pos2(0.0, 0.0),
        );
        let prim = ClippedPrimitive {
            clip_rect: Rect::from_min_max(pos2(4.0, 4.0), pos2(6.0, 6.0)),
            primitive: Primitive::Mesh(mesh),
        };
        let mut fb = vec![0u32; 10 * 10];
        rast.render(&[prim], 1.0, Color32::WHITE, &mut fb, 10, 10);

        let blue = pack_rgb(0x3a, 0x7a, 0xf0);
        let white = pack_rgb(0xff, 0xff, 0xff);
        assert_eq!(fb[3 * 10 + 3], white, "outside clip should remain white");
        assert_eq!(fb[4 * 10 + 4], blue, "inside clip should be painted");
        assert_eq!(fb[5 * 10 + 5], blue, "inside clip should be painted");
        assert_eq!(fb[6 * 10 + 6], white, "outside clip max should remain white");
    }

    #[test]
    fn premul_alpha_blend_and_shared_edge_no_double_blend() {
        // 用拆分的单三角形验证扫描线 span 精确满足 top-left 共享斜边规则（零重混、零缝隙）
        let rast = CpuRasterizer::new();
        let semi = Color32::from_rgba_premultiplied(100, 0, 0, 128);
        let mut mesh = Mesh::with_texture(TextureId::default());
        mesh.vertices = vec![
            Vertex {
                pos: pos2(0.0, 0.0),
                uv: pos2(0.0, 0.0),
                color: semi,
            },
            Vertex {
                pos: pos2(10.0, 0.0),
                uv: pos2(0.0, 0.0),
                color: semi,
            },
            Vertex {
                pos: pos2(10.0, 10.0),
                uv: pos2(0.0, 0.0),
                color: semi,
            },
            Vertex {
                pos: pos2(0.0, 10.0),
                uv: pos2(0.0, 0.0),
                color: semi,
            },
        ];
        let mut m1 = Mesh::with_texture(TextureId::default());
        m1.vertices = mesh.vertices.clone();
        m1.indices = vec![0, 1, 3];
        let mut m2 = Mesh::with_texture(TextureId::default());
        m2.vertices = mesh.vertices;
        m2.indices = vec![1, 2, 3];

        let clip = Rect::from_min_max(pos2(0.0, 0.0), pos2(10.0, 10.0));
        let prims = [
            ClippedPrimitive {
                clip_rect: clip,
                primitive: Primitive::Mesh(m1),
            },
            ClippedPrimitive {
                clip_rect: clip,
                primitive: Primitive::Mesh(m2),
            },
        ];
        let mut fb = vec![0u32; 10 * 10];
        rast.render(&prims, 1.0, Color32::BLACK, &mut fb, 10, 10);

        let expected = blend_premul(0, semi);
        for (idx, &px) in fb.iter().enumerate() {
            assert_eq!(px, expected, "pixel {} double-blended or missed on shared edge", idx);
        }
    }

    #[test]
    fn texture_patch_and_sampling_work() {
        let mut rast = CpuRasterizer::new();
        let tid = TextureId::Managed(1);
        let base = ColorImage::filled([4, 4], Color32::TRANSPARENT);
        let mut delta = TexturesDelta::default();
        delta
            .set
            .entry(tid)
            .or_default()
            .push(ImageDelta::full(base, TextureOptions::NEAREST));
        rast.apply_textures_delta(&mut delta);

        // 局部更新右下角 2x2 为纯绿
        let patch = ColorImage::filled([2, 2], Color32::from_rgb(0, 200, 0));
        let mut delta2 = TexturesDelta::default();
        delta2
            .set
            .entry(tid)
            .or_default()
            .push(ImageDelta::partial([2, 2], patch, TextureOptions::NEAREST));
        rast.apply_textures_delta(&mut delta2);

        let mesh = make_rect_mesh(
            pos2(0.0, 0.0),
            pos2(4.0, 4.0),
            Color32::WHITE,
            tid,
            pos2(0.0, 0.0),
            pos2(1.0, 1.0),
        );
        let prim = ClippedPrimitive {
            clip_rect: Rect::from_min_max(pos2(0.0, 0.0), pos2(4.0, 4.0)),
            primitive: Primitive::Mesh(mesh),
        };
        let mut fb = vec![0u32; 4 * 4];
        rast.render(&[prim], 1.0, Color32::BLACK, &mut fb, 4, 4);

        assert_eq!(fb[0], pack_rgb(0, 0, 0), "top-left texel is transparent");
        assert_eq!(
            fb[3 * 4 + 3],
            pack_rgb(0, 200, 0),
            "bottom-right patched texel is green"
        );
    }

    #[test]
    fn textured_rect_fast_path_matches_triangle_linear_sampling() {
        // 验证轴对齐纹理矩形快路径（Linear 缩放）与通用三角形光栅化结果逐像素一致
        let mut rast = CpuRasterizer::new();
        let tid = TextureId::Managed(7);
        let mut img = ColorImage::filled([4, 4], Color32::TRANSPARENT);
        img.pixels[0] = Color32::from_rgba_unmultiplied(255, 0, 0, 255);
        img.pixels[3] = Color32::from_rgba_unmultiplied(0, 255, 0, 200);
        img.pixels[12] = Color32::from_rgba_unmultiplied(0, 0, 255, 180);
        img.pixels[15] = Color32::from_rgba_unmultiplied(255, 255, 255, 255);
        let mut delta = TexturesDelta::default();
        delta
            .set
            .entry(tid)
            .or_default()
            .push(ImageDelta::full(img, TextureOptions::LINEAR));
        rast.apply_textures_delta(&mut delta);

        let tint = Color32::from_rgb(200, 220, 255);
        let mesh = make_rect_mesh(
            pos2(1.0, 1.0),
            pos2(9.0, 7.0),
            tint,
            tid,
            pos2(0.0, 0.0),
            pos2(1.0, 1.0),
        );
        let clip = Rect::from_min_max(pos2(0.0, 0.0), pos2(12.0, 10.0));

        // 快路径（合并 6 索引）
        let mut fb_fast = vec![0u32; 12 * 10];
        rast.render(
            &[ClippedPrimitive {
                clip_rect: clip,
                primitive: Primitive::Mesh(mesh.clone()),
            }],
            1.15,
            Color32::from_rgb(244, 245, 247),
            &mut fb_fast,
            12,
            10,
        );

        // 拆成两个独立 Primitive 走通用三角形 Path B
        let mut m1 = Mesh::with_texture(tid);
        m1.vertices = mesh.vertices.clone();
        m1.indices = vec![0, 1, 2];
        let mut m2 = Mesh::with_texture(tid);
        m2.vertices = mesh.vertices;
        m2.indices = vec![0, 2, 3];
        let mut fb_tri = vec![0u32; 12 * 10];
        rast.render(
            &[
                ClippedPrimitive {
                    clip_rect: clip,
                    primitive: Primitive::Mesh(m1),
                },
                ClippedPrimitive {
                    clip_rect: clip,
                    primitive: Primitive::Mesh(m2),
                },
            ],
            1.15,
            Color32::from_rgb(244, 245, 247),
            &mut fb_tri,
            12,
            10,
        );

        assert_eq!(
            fb_fast, fb_tri,
            "axis-aligned textured rect fast path must match general triangle path"
        );
    }

    #[test]
    fn renders_real_egui_context_with_text_and_icons_on_cpu() {
        let ctx = egui::Context::default();
        crate::design::fonts::install_fonts(&ctx);
        let mut rast = CpuRasterizer::new();
        let (w, h) = (800usize, 500usize);
        let mut fb = vec![0u32; w * h];

        let raw_input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), egui::vec2(w as f32, h as f32))),
            ..Default::default()
        };

        // 跑 2 帧确保字体图集与 SVG 图标完成上传并实际光栅化
        for _ in 0..2 {
            let mut out = ctx.run_ui(raw_input.clone(), |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    ui.heading("IRtool 纯 CPU 兜底渲染验证");
                    ui.horizontal(|ui| {
                        let (rect, _) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::hover());
                        crate::design::icon::draw(
                            ui,
                            crate::design::icon::Icon::Shield,
                            rect.center(),
                            18.0,
                            Color32::from_rgb(0x3a, 0x7a, 0xf0),
                        );
                        ui.label("Network / 网络监控 192.168.1.1:443 ESTABLISHED");
                    });
                });
            });
            rast.apply_textures_delta(&mut out.textures_delta);
            let prims = ctx.tessellate(out.shapes, out.pixels_per_point);
            rast.render(&prims, out.pixels_per_point, Color32::BLACK, &mut fb, w, h);
        }

        // 验证画面存在多种颜色（非纯黑/纯白空屏）
        let distinct: std::collections::HashSet<u32> = fb.iter().copied().collect();
        assert!(
            distinct.len() > 10,
            "expected rich rendered UI colors (text/icons/bg), got only {} distinct colors",
            distinct.len()
        );
    }
}
