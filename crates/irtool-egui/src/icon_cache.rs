use std::collections::{HashMap, HashSet};
use std::sync::mpsc;

use eframe::egui;

use crate::design::icon::{self, Icon};
use crate::design::theme as dtheme;

/// 可执行文件图标缓存：路径 -> 已加载的 egui 纹理。
///
/// 与主 UI 的 `iconCache` 对应：异步批量提取图标（复用 `irtool_autoruns::batch_extract_icons`），
/// 在主线程解码为 egui TextureHandle 后缓存。
pub struct IconCache {
    textures: HashMap<String, Option<egui::TextureHandle>>,
    pending: HashSet<String>,
    tx: mpsc::Sender<Vec<(String, Option<String>)>>,
    rx: mpsc::Receiver<Vec<(String, Option<String>)>>,
}

impl Default for IconCache {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            textures: HashMap::new(),
            pending: HashSet::new(),
            tx,
            rx,
        }
    }
}

impl IconCache {
    /// 预加载指定路径的图标。跳过已缓存、正在加载或空路径；完成后自动请求重绘。
    pub fn preload(&mut self, ctx: &egui::Context, rt: &tokio::runtime::Handle, paths: Vec<String>) {
        let mut uncached = Vec::new();
        for p in paths {
            if p.is_empty() || self.textures.contains_key(&p) || self.pending.contains(&p) {
                continue;
            }
            if self.pending.insert(p.clone()) {
                uncached.push(p);
            }
        }

        if uncached.is_empty() {
            return;
        }

        let tx = self.tx.clone();
        let egui_ctx = ctx.clone();
        rt.spawn_blocking(move || {
            let results = irtool_autoruns::batch_extract_icons(&uncached);
            let _ = tx.send(results);
            egui_ctx.request_repaint();
        });
    }

    /// 轮询异步提取结果并生成纹理（必须在主线程调用，需要 egui::Context）。
    pub fn poll(&mut self, ctx: &egui::Context) {
        let mut all_results = Vec::new();
        while let Ok(results) = self.rx.try_recv() {
            all_results.extend(results);
        }

        if !all_results.is_empty() {
            self.apply_batch(ctx, all_results);
        }
    }

    fn apply_batch(&mut self, ctx: &egui::Context, results: Vec<(String, Option<String>)>) {
        for (path, maybe_b64) in results {
            self.pending.remove(&path);
            let texture = maybe_b64
                .as_deref()
                .and_then(|b64| decode_icon_texture(ctx, &path, b64));
            self.textures.insert(path, texture);
        }
    }

    /// 获取已缓存的图标纹理。
    pub fn get(&self, path: &str) -> Option<&egui::TextureHandle> {
        self.textures.get(path).and_then(|opt| opt.as_ref())
    }

    /// 路径是否仍在后台提取队列中。
    pub fn is_pending(&self, path: &str) -> bool {
        self.pending.contains(path)
    }

    /// 在指定矩形内绘制真实图标；加载中画柔和占位，无内嵌图标时绘制语义线性图标。
    pub fn paint_in_rect(
        &self,
        ui: &mut egui::Ui,
        rect: egui::Rect,
        path: Option<&str>,
        fallback: Icon,
        fallback_color: egui::Color32,
    ) {
        if let Some(p) = path {
            if let Some(tex) = self.get(p) {
                let uv = egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
                ui.painter().image(tex.id(), rect, uv, egui::Color32::WHITE);
                return;
            }
            if self.is_pending(p) {
                ui.painter().rect_filled(rect, 3.0, dtheme::palette().bg_elev2);
                return;
            }
        }
        let icon_size = (rect.width().min(rect.height()) - 1.0).max(12.0);
        icon::draw(ui, fallback, rect.center(), icon_size, fallback_color);
    }

    /// 分配正方形槽位并渲染真实图标或语义兜底线性图标。
    pub fn icon_or_fallback(
        &self,
        ui: &mut egui::Ui,
        path: Option<&str>,
        size: f32,
        fallback: Icon,
        fallback_color: egui::Color32,
    ) {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
        self.paint_in_rect(ui, rect, path, fallback, fallback_color);
    }

    /// 渲染图标；未加载或不存在时渲染通用应用线性图标。
    pub fn icon_or_placeholder(&self, ui: &mut egui::Ui, path: Option<&str>, size: f32) {
        self.icon_or_fallback(ui, path, size, Icon::AppWindow, dtheme::palette().fg_tertiary);
    }
}

fn decode_icon_texture(ctx: &egui::Context, debug_name: &str, data_url: &str) -> Option<egui::TextureHandle> {
    let b64 = data_url.strip_prefix("data:image/png;base64,")?;
    let png_bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64).ok()?;
    let img = image::load_from_memory_with_format(&png_bytes, image::ImageFormat::Png).ok()?;
    let rgba = img.to_rgba8();
    let size = [rgba.width() as _, rgba.height() as _];
    let image = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
    Some(ctx.load_texture(debug_name.to_string(), image, Default::default()))
}
