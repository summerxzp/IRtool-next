//! 纯 CPU 兜底光栅化 POC 压测与画质验收示例：
//! 离屏渲染 `design_board`（Light & Dark 双主题 + 中文雅黑 + Lucide SVG + Badge），
//! 导出 PNG 截图并报告每帧 CPU 光栅化耗时。
//!
//! 用法：`cargo run --release -p irtool-egui --example cpu_poc_bench -- [out_dir]`

use std::path::PathBuf;
use std::time::Instant;

use egui::{pos2, vec2, Rect};
use irtool_egui::cpu_backend::rasterizer::CpuRasterizer;
use irtool_egui::design::{fonts, preview, tokens::Palette};

fn render_and_save(dark: bool, out_path: &PathBuf) {
    let (w, h) = (1100usize, 820usize);
    let ctx = egui::Context::default();
    fonts::install_fonts(&ctx);
    fonts::apply_text_styles(&ctx, dark);
    let pal = if dark { Palette::dark() } else { Palette::light() };
    ctx.set_theme(if dark { egui::Theme::Dark } else { egui::Theme::Light });

    let mut rast = CpuRasterizer::new();
    let mut fb = vec![0u32; w * h];
    let raw_input = egui::RawInput {
        screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(w as f32, h as f32))),
        ..Default::default()
    };

    // 预热 2 帧完成字形与 SVG 纹理上传
    for _ in 0..2 {
        let mut out = ctx.run_ui(raw_input.clone(), |ui| {
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::new()
                        .fill(pal.bg_base)
                        .inner_margin(egui::Margin::symmetric(20, 0)),
                )
                .show(ui, |ui| {
                    preview::design_board(ui, &pal);
                });
        });
        rast.apply_textures_delta(&mut out.textures_delta);
        let prims = ctx.tessellate(out.shapes, out.pixels_per_point);
        rast.render(&prims, out.pixels_per_point, pal.bg_base, &mut fb, w, h);
    }

    // 统计 20 帧纯 CPU 光栅化耗时
    let mut out = ctx.run_ui(raw_input.clone(), |ui| {
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(pal.bg_base)
                    .inner_margin(egui::Margin::symmetric(20, 0)),
            )
            .show(ui, |ui| {
                preview::design_board(ui, &pal);
            });
    });
    rast.apply_textures_delta(&mut out.textures_delta);
    let prims = ctx.tessellate(out.shapes, out.pixels_per_point);

    let frames = 20u32;
    let t0 = Instant::now();
    for _ in 0..frames {
        rast.render(&prims, out.pixels_per_point, pal.bg_base, &mut fb, w, h);
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let avg_ms = elapsed_ms / frames as f64;
    let fps = 1000.0 / avg_ms;

    // 转为 RGB PNG 保存
    let mut rgb = Vec::with_capacity(w * h * 3);
    for &px in &fb {
        rgb.push(((px >> 16) & 0xFF) as u8);
        rgb.push(((px >> 8) & 0xFF) as u8);
        rgb.push((px & 0xFF) as u8);
    }
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent).expect("create output dir");
    }
    image::save_buffer(out_path, &rgb, w as u32, h as u32, image::ColorType::Rgb8).expect("save png");

    println!(
        "[cpu_poc_bench] theme={} size={}x{} prims={} avg_raster={:.2}ms ({:.1} FPS) -> {}",
        if dark { "dark" } else { "light" },
        w,
        h,
        prims.len(),
        avg_ms,
        fps,
        out_path.display()
    );
}

fn main() {
    let out_dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target/shots-cpu-poc"));
    render_and_save(false, &out_dir.join("cpu_design_board_light.png"));
    render_and_save(true, &out_dir.join("cpu_design_board_dark.png"));
}
