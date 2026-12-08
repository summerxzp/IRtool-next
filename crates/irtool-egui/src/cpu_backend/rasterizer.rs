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
//!    不透明时直接 slice `fill`，半透明时行循环定点数混合（覆盖 UI 80%+ 像素面积）。
//! 2. **常量 UV / 常量顶点色特化路径**：圆角边框跳过纹理插值，字形/SVG 图标跳过
//!    顶点色插值并在纹理 alpha=0 时直接跳过混合。
//! 3. **严格 top-left 填充规则**：相邻共享边三角形不重复混合、无半透明接缝。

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

        // 快速退出：四个邻域全透明（字形空白区极常见）
        if (c00.a() | c10.a() | c01.a() | c11.a()) == 0
            && (c00.r() | c10.r() | c01.r() | c11.r()) == 0
            && (c00.g() | c10.g() | c01.g() | c11.g()) == 0
            && (c00.b() | c10.b() | c01.b() | c11.b()) == 0
        {
            return Color32::TRANSPARENT;
        }

        let w00 = wx0 * wy0;
        let w10 = wx1 * wy0;
        let w01 = wx0 * wy1;
        let w11 = wx1 * wy1;

        let r = ((c00.r() as u32 * w00 + c10.r() as u32 * w10 + c01.r() as u32 * w01 + c11.r() as u32 * w11 + 32768)
            >> 16) as u8;
        let g = ((c00.g() as u32 * w00 + c10.g() as u32 * w10 + c01.g() as u32 * w01 + c11.g() as u32 * w11 + 32768)
            >> 16) as u8;
        let b = ((c00.b() as u32 * w00 + c10.b() as u32 * w10 + c01.b() as u32 * w01 + c11.b() as u32 * w11 + 32768)
            >> 16) as u8;
        let a = ((c00.a() as u32 * w00 + c10.a() as u32 * w10 + c01.a() as u32 * w01 + c11.a() as u32 * w11 + 32768)
            >> 16) as u8;
        Color32::from_rgba_premultiplied(r, g, b, a)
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
            // 尝试将连续两三角形合并为轴对齐单色矩形快速路径
            if i + 5 < indices.len() {
                if let Some((rx0, ry0, rx1, ry1, color)) =
                    detect_axis_aligned_solid_rect(verts, &indices[i..i + 6], ppp, tex)
                {
                    fill_rect_clipped(framebuffer, fb_w, clip, rx0, ry0, rx1, ry1, color);
                    i += 6;
                    continue;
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

    let mut min_x = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for vert in &v {
        min_x = min_x.min(vert.pos.x);
        max_x = max_x.max(vert.pos.x);
        min_y = min_y.min(vert.pos.y);
        max_y = max_y.max(vert.pos.y);
    }

    // 所有顶点必须严格落在轴对齐矩形四角上
    const EPS: f32 = 1e-4;
    for vert in &v {
        let on_x = (vert.pos.x - min_x).abs() <= EPS || (vert.pos.x - max_x).abs() <= EPS;
        let on_y = (vert.pos.y - min_y).abs() <= EPS || (vert.pos.y - max_y).abs() <= EPS;
        if !on_x || !on_y {
            return None;
        }
    }

    // 校验两三角形绝对面积之和等于整个矩形面积，排除退化/折返
    let area1 = edge_fn_xy(v[0].pos.x, v[0].pos.y, v[1].pos.x, v[1].pos.y, v[2].pos.x, v[2].pos.y).abs();
    let area2 = edge_fn_xy(v[3].pos.x, v[3].pos.y, v[4].pos.x, v[4].pos.y, v[5].pos.x, v[5].pos.y).abs();
    let rect_area2 = 2.0 * (max_x - min_x) * (max_y - min_y);
    if rect_area2 <= EPS || ((area1 + area2) - rect_area2).abs() > rect_area2 * 1e-3 + EPS {
        return None;
    }

    let tex_color = tex.map_or(Color32::WHITE, |t| t.sample(uv0.x, uv0.y));
    let final_color = mul_color32(c0, tex_color);
    Some((min_x * ppp, min_y * ppp, max_x * ppp, max_y * ppp, final_color))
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

    // 边方程增量（屏幕坐标 Y 向下，area > 0 时内侧 edge_fn >= 0）
    // w0 对应边 v1->v2（即顶点 v0 权重）
    // w1 对应边 v2->v0（即顶点 v1 权重）
    // w2 对应边 v0->v1（即顶点 v2 权重）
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

    // 特化路径 A：常量色 + 常量 UV（圆角/纯色三角形，最快）
    if const_color && const_uv {
        let tex_c = tex.map_or(Color32::WHITE, |t| t.sample(v0.uv.x, v0.uv.y));
        let final_c = mul_color32(v0.color, tex_c);
        if is_zero_color(final_c) {
            return;
        }
        let opaque_packed = (final_c.a() == 255).then(|| pack_rgb(final_c.r(), final_c.g(), final_c.b()));
        for y in by0..by1 {
            let mut w0 = w0_row;
            let mut w1 = w1_row;
            let mut w2 = w2_row;
            let row = y * fb_w;
            for x in bx0..bx1 {
                if inside_tri(w0, w1, w2, tl0, tl1, tl2) {
                    let dst = &mut framebuffer[row + x];
                    *dst = match opaque_packed {
                        Some(p) => p,
                        None => blend_premul(*dst, final_c),
                    };
                }
                w0 += dw0_dx;
                w1 += dw1_dx;
                w2 += dw2_dx;
            }
            w0_row += dw0_dy;
            w1_row += dw1_dy;
            w2_row += dw2_dy;
        }
        return;
    }

    // 特化路径 B：常量顶点色 + 纹理采样（所有文字字形、Lucide SVG 图标、进程图标）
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

        for y in by0..by1 {
            let mut w0 = w0_row;
            let mut w1 = w1_row;
            let mut w2 = w2_row;
            let row = y * fb_w;
            for x in bx0..bx1 {
                if inside_tri(w0, w1, w2, tl0, tl1, tl2) {
                    let b0 = w0 * inv_area;
                    let b1 = w1 * inv_area;
                    let b2 = w2 * inv_area;
                    let u = b0 * u0 + b1 * u1 + b2 * u2;
                    let v = b0 * tv0 + b1 * tv1 + b2 * tv2;
                    let tc = tex.sample(u, v);
                    if !is_zero_color(tc) {
                        let src = mul_color32(vc, tc);
                        if !is_zero_color(src) {
                            let dst = &mut framebuffer[row + x];
                            *dst = blend_premul(*dst, src);
                        }
                    }
                }
                w0 += dw0_dx;
                w1 += dw1_dx;
                w2 += dw2_dx;
            }
            w0_row += dw0_dy;
            w1_row += dw1_dy;
            w2_row += dw2_dy;
        }
        return;
    }

    // 通用路径 C：渐变顶点色（如抗锯齿羽化边缘、阴影渐变）+ 可选纹理
    let const_tex_color = if const_uv {
        Some(tex.map_or(Color32::WHITE, |t| t.sample(v0.uv.x, v0.uv.y)))
    } else {
        None
    };

    for y in by0..by1 {
        let mut w0 = w0_row;
        let mut w1 = w1_row;
        let mut w2 = w2_row;
        let row = y * fb_w;
        for x in bx0..bx1 {
            if inside_tri(w0, w1, w2, tl0, tl1, tl2) {
                let b0 = w0 * inv_area;
                let b1 = w1 * inv_area;
                let b2 = w2 * inv_area;

                let vr = (b0 * v0.color.r() as f32 + b1 * v1.color.r() as f32 + b2 * v2.color.r() as f32)
                    .clamp(0.0, 255.0) as u8;
                let vg = (b0 * v0.color.g() as f32 + b1 * v1.color.g() as f32 + b2 * v2.color.g() as f32)
                    .clamp(0.0, 255.0) as u8;
                let vb = (b0 * v0.color.b() as f32 + b1 * v1.color.b() as f32 + b2 * v2.color.b() as f32)
                    .clamp(0.0, 255.0) as u8;
                let va = (b0 * v0.color.a() as f32 + b1 * v1.color.a() as f32 + b2 * v2.color.a() as f32)
                    .clamp(0.0, 255.0) as u8;
                let vc = Color32::from_rgba_premultiplied(vr, vg, vb, va);

                if !is_zero_color(vc) {
                    let tc = match const_tex_color {
                        Some(c) => c,
                        None => match tex {
                            Some(t) => {
                                let u = b0 * v0.uv.x + b1 * v1.uv.x + b2 * v2.uv.x;
                                let v = b0 * v0.uv.y + b1 * v1.uv.y + b2 * v2.uv.y;
                                t.sample(u, v)
                            }
                            None => Color32::WHITE,
                        },
                    };
                    let src = mul_color32(vc, tc);
                    if !is_zero_color(src) {
                        let dst = &mut framebuffer[row + x];
                        *dst = blend_premul(*dst, src);
                    }
                }
            }
            w0 += dw0_dx;
            w1 += dw1_dx;
            w2 += dw2_dx;
        }
        w0_row += dw0_dy;
        w1_row += dw1_dy;
        w2_row += dw2_dy;
    }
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
fn inside_tri(w0: f32, w1: f32, w2: f32, tl0: bool, tl1: bool, tl2: bool) -> bool {
    (if tl0 { w0 >= 0.0 } else { w0 > 0.0 })
        && (if tl1 { w1 >= 0.0 } else { w1 > 0.0 })
        && (if tl2 { w2 >= 0.0 } else { w2 > 0.0 })
}

#[inline]
fn is_zero_color(c: Color32) -> bool {
    c.r() == 0 && c.g() == 0 && c.b() == 0 && c.a() == 0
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
        // 用渐变/非轴对齐方式测试两半透明三角形共享斜边不会重复混合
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
        // 拆成两个独立的单三角形 primitive 绕开轴对齐矩形合并，专测 top-left 共享斜边规则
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
