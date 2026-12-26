//! 纯 CPU 兜底运行壳：`winit 0.30` + `egui-winit 0.36` + `softbuffer 0.4`。
//!
//! 复用 `egui-winit` 官方窗口创建、输入转发、剪贴板、IME、无边框窗口拖拽/边缘缩放
//! (`ViewportCommand::StartDrag` / `BeginResize`) 能力，并针对无 GPU 虚拟机 / RDP /
//! Windows Server 场景做了四项流畅度专项优化：
//! 1. **窗口拖动零重绘**：屏蔽 `WindowEvent::Moved` 触发的整窗重绘，由 DWM 直接平移缓存表面；
//! 2. **静态帧指纹跳过**：当本帧 `ClippedPrimitive`、尺寸、缩放与纹理均无变化时跳过光栅化与上屏；
//! 3. **交互与缩放自适应节流**：避免高频 `CursorMoved` / `Resized` 堆积导致输入延迟；
//! 4. **局部脏矩形上屏**：逐行比对上一帧像素，仅对变更区域调用 `softbuffer::Buffer::present_with_damage`。

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::epaint::{ClippedPrimitive, Primitive};
use egui::{Color32, ViewportBuilder, ViewportCommand, ViewportEvent, ViewportId, ViewportInfo};
use softbuffer::{Context as SoftbufferContext, Rect as SoftRect, Surface as SoftbufferSurface};
use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::window::{Window, WindowId};

use super::rasterizer::CpuRasterizer;
use crate::app::IrtoolApp;
use crate::design::theme as dtheme;

/// 隐藏/最小化窗口的心跳重绘间隔（对齐 `eframe` 0.36 `INVISIBLE_WINDOW_REPAINT_INTERVAL`）。
const INVISIBLE_WINDOW_REPAINT_INTERVAL: Duration = Duration::from_millis(100);
/// 高频指针移动的最小帧间隔下限（~60fps）。
const MIN_POINTER_FRAME_INTERVAL: Duration = Duration::from_millis(16);
/// 窗口缩放拖拽的最小帧间隔下限（~40fps），防止低配 VM 堆积过期缩放帧。
const MIN_RESIZE_FRAME_INTERVAL: Duration = Duration::from_millis(25);
/// 自适应背压的最大帧间隔上限（至少维持 ~15fps 响应）。
const MAX_ADAPTIVE_FRAME_INTERVAL: Duration = Duration::from_millis(66);

#[derive(Debug)]
enum CpuUserEvent {
    Repaint(Duration),
}

struct CpuWindowState {
    window: Arc<Window>,
    // Surface 引用 Context 持有的底层句柄；保留 Context 生命周期不早于 Surface 释放
    _sb_ctx: SoftbufferContext<Arc<Window>>,
    surface: SoftbufferSurface<Arc<Window>, Arc<Window>>,
    egui_state: egui_winit::State,
    viewport_info: ViewportInfo,
    surface_size: (u32, u32),
    first_frame_shown: bool,
}

struct CpuAppRunner {
    app: IrtoolApp,
    egui_ctx: egui::Context,
    viewport_builder: ViewportBuilder,
    rasterizer: CpuRasterizer,
    win: Option<CpuWindowState>,
    next_repaint: Option<Instant>,
    shut_down: bool,

    // 帧跳过与局部脏矩形上屏状态
    last_frame_hash: Option<u64>,
    prev_fb: Vec<u32>,
    prev_fb_size: (u32, u32),
    force_full_present: bool,

    // 自适应帧率节流状态
    last_render_at: Instant,
    last_render_dur: Duration,
    pending_internal_redraw: bool,
}

impl CpuAppRunner {
    fn new(app: IrtoolApp, egui_ctx: egui::Context, viewport_builder: ViewportBuilder) -> Self {
        Self {
            app,
            egui_ctx,
            viewport_builder,
            rasterizer: CpuRasterizer::new(),
            win: None,
            next_repaint: Some(Instant::now()),
            shut_down: false,
            last_frame_hash: None,
            prev_fb: Vec::new(),
            prev_fb_size: (0, 0),
            force_full_present: true,
            last_render_at: Instant::now() - Duration::from_secs(1),
            last_render_dur: Duration::ZERO,
            pending_internal_redraw: false,
        }
    }

    fn schedule_repaint(&mut self, delay: Duration) {
        let target = Instant::now() + delay;
        self.next_repaint = Some(match self.next_repaint {
            Some(existing) => existing.min(target),
            None => target,
        });
    }

    /// 按上一帧实际耗时动态计算交互最小间隔：快机保持流畅，慢机自动背压不积压输入队列。
    fn adaptive_interval(&self, floor: Duration) -> Duration {
        let backed_off = self.last_render_dur.saturating_mul(2);
        floor.max(backed_off).min(MAX_ADAPTIVE_FRAME_INTERVAL)
    }

    fn shutdown_once(&mut self) {
        if !self.shut_down {
            self.shut_down = true;
            self.app.shutdown();
        }
    }

    fn render_frame(&mut self, event_loop: &ActiveEventLoop, os_expose: bool) {
        let Some(win) = self.win.as_mut() else {
            return;
        };

        let frame_start = Instant::now();
        egui_winit::update_viewport_info(&mut win.viewport_info, &self.egui_ctx, &win.window, false);

        let mut raw_input = win.egui_state.take_egui_input(&win.window);
        raw_input.viewports.insert(ViewportId::ROOT, win.viewport_info.clone());

        let mut full_output = self.egui_ctx.run_ui(raw_input, |ui| {
            self.app.render_ui(ui);
        });

        win.egui_state
            .handle_platform_output(&win.window, full_output.platform_output);

        // 处理根 viewport 命令（包括 Close / CancelClose / StartDrag / BeginResize / Visible 等）
        let mut should_close = false;
        let mut cancel_close = false;
        let mut repaint_delay = Duration::MAX;

        if let Some(vp_out) = full_output.viewport_output.get(&ViewportId::ROOT) {
            repaint_delay = vp_out.repaint_delay;
            let mut forward_cmds = Vec::with_capacity(vp_out.commands.len());
            for cmd in &vp_out.commands {
                match cmd {
                    ViewportCommand::Close => should_close = true,
                    ViewportCommand::CancelClose => cancel_close = true,
                    _ => forward_cmds.push(cmd.clone()),
                }
            }
            let mut actions_requested = Vec::new();
            egui_winit::process_viewport_commands(
                &self.egui_ctx,
                &mut win.viewport_info,
                forward_cmds,
                &win.window,
                &mut actions_requested,
            );
            for action in actions_requested {
                match action {
                    egui_winit::ActionRequested::Cut
                    | egui_winit::ActionRequested::Copy
                    | egui_winit::ActionRequested::Paste
                    | egui_winit::ActionRequested::Screenshot(_) => {}
                }
            }
        }

        // 若本帧收到 CloseRequested 且未被 app 取消，则关闭退出
        let close_requested = win
            .viewport_info
            .events
            .iter()
            .any(|e| matches!(e, ViewportEvent::Close));
        win.viewport_info.events.clear();

        if (close_requested || should_close) && !cancel_close {
            self.shutdown_once();
            event_loop.exit();
            return;
        }

        let textures_changed =
            !full_output.textures_delta.set.is_empty() || !full_output.textures_delta.free.is_empty();
        // 应用纹理增量
        self.rasterizer.apply_textures_delta(&mut full_output.textures_delta);

        // 光栅化并呈现（窗口最小化或尺寸为 0 时跳过呈现；首帧即使暂未显示也先完成光栅化再显窗防白闪）
        let size = win.window.inner_size();
        let can_draw =
            size.width > 0 && size.height > 0 && (!win.first_frame_shown || win.window.is_visible().unwrap_or(true));

        let mut did_rasterize = false;
        if can_draw {
            let clear_color = dtheme::palette().bg_base;
            let primitives = self
                .egui_ctx
                .tessellate(full_output.shapes, full_output.pixels_per_point);

            let resized = win.surface_size != (size.width, size.height);
            if resized {
                if let (Some(w), Some(h)) = (NonZeroU32::new(size.width), NonZeroU32::new(size.height)) {
                    if let Err(e) = win.surface.resize(w, h) {
                        tracing::warn!("cpu backend surface resize failed: {}", e);
                    } else {
                        win.surface_size = (size.width, size.height);
                        self.force_full_present = true;
                        self.last_frame_hash = None;
                    }
                }
            }

            let frame_hash = hash_frame(
                size.width,
                size.height,
                full_output.pixels_per_point,
                clear_color,
                &primitives,
            );
            let visual_unchanged =
                !textures_changed && !resized && !self.force_full_present && self.last_frame_hash == Some(frame_hash);

            if visual_unchanged {
                // 画面像素完全未变：若系 OS WM_PAINT 暴露则仅快速复用 DIB 上屏，否则彻底跳过（0ms）
                if os_expose {
                    if let Ok(buffer) = win.surface.buffer_mut() {
                        let _ = buffer.present();
                    }
                }
            } else {
                match win.surface.buffer_mut() {
                    Ok(mut buffer) => {
                        let w = size.width as usize;
                        let h = size.height as usize;
                        self.rasterizer.render(
                            &primitives,
                            full_output.pixels_per_point,
                            clear_color,
                            &mut buffer,
                            w,
                            h,
                        );
                        did_rasterize = true;

                        let present_res = if !self.force_full_present
                            && !os_expose
                            && self.prev_fb_size == (size.width, size.height)
                            && self.prev_fb.len() == w * h
                        {
                            if let Some(damage) = diff_and_sync_damage(&buffer[..w * h], &mut self.prev_fb, w, h) {
                                buffer.present_with_damage(&[damage])
                            } else {
                                // 像素级无差异，跳过 GDI BitBlt
                                Ok(())
                            }
                        } else {
                            self.prev_fb.resize(w * h, 0);
                            self.prev_fb.copy_from_slice(&buffer[..w * h]);
                            self.prev_fb_size = (size.width, size.height);
                            buffer.present()
                        };

                        if let Err(e) = present_res {
                            tracing::warn!("cpu backend present failed: {}", e);
                        } else {
                            self.last_frame_hash = Some(frame_hash);
                            self.force_full_present = false;
                        }
                    }
                    Err(e) => {
                        tracing::warn!("cpu backend buffer_mut failed: {}", e);
                    }
                }
            }

            // 首帧光栅化完成后立即显示窗口并触发一次快速上屏，避免白屏闪烁
            if !win.first_frame_shown {
                win.first_frame_shown = true;
                self.force_full_present = true;
                win.window.set_visible(true);
                win.window.request_redraw();
            }
        }

        let elapsed = frame_start.elapsed();
        self.last_render_at = Instant::now();
        // 未执行光栅化时记低耗时，保证空页移动鼠标保持高灵敏度而不被历史重绘拖慢
        self.last_render_dur = if did_rasterize {
            elapsed
        } else {
            elapsed.min(Duration::from_millis(2))
        };

        if repaint_delay < Duration::from_secs(3600) {
            self.schedule_repaint(repaint_delay);
        }
    }
}

impl ApplicationHandler<CpuUserEvent> for CpuAppRunner {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.win.is_some() {
            return;
        }

        // 在 EventLoop 建立 Per-Monitor V2 DPI 感知后再按主屏工作区自适应尺寸与居中
        let fitted = crate::fit_viewport_to_work_area(self.viewport_builder.clone()).with_visible(false);

        let window = match egui_winit::create_window(&self.egui_ctx, event_loop, &fitted) {
            Ok(w) => Arc::new(w),
            Err(e) => {
                tracing::error!("cpu backend failed to create window: {}", e);
                self.shutdown_once();
                event_loop.exit();
                return;
            }
        };

        let sb_ctx = match SoftbufferContext::new(window.clone()) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("cpu backend failed to create softbuffer context: {}", e);
                self.shutdown_once();
                event_loop.exit();
                return;
            }
        };

        let surface = match SoftbufferSurface::new(&sb_ctx, window.clone()) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("cpu backend failed to create softbuffer surface: {}", e);
                self.shutdown_once();
                event_loop.exit();
                return;
            }
        };

        let egui_state = egui_winit::State::new(
            self.egui_ctx.clone(),
            ViewportId::ROOT,
            event_loop,
            Some(window.scale_factor() as f32),
            window.theme(),
            Some(4096),
        );

        let mut viewport_info = ViewportInfo::default();
        egui_winit::update_viewport_info(&mut viewport_info, &self.egui_ctx, &window, true);

        tracing::info!(
            scale_factor = window.scale_factor(),
            inner_size = ?window.inner_size(),
            outer_pos = ?window.outer_position().ok(),
            "CPU softbuffer backend initialized (GDI/DIB, zero GPU dependency)"
        );

        self.win = Some(CpuWindowState {
            window,
            _sb_ctx: sb_ctx,
            surface,
            egui_state,
            viewport_info,
            surface_size: (0, 0),
            first_frame_shown: false,
        });

        // Windows 隐藏窗口不会收到 WM_PAINT，直接跑首帧并在画完后 show 窗口
        self.render_frame(event_loop, true);
    }

    fn user_event(&mut self, _event_loop: &ActiveEventLoop, event: CpuUserEvent) {
        let CpuUserEvent::Repaint(delay) = event;
        self.schedule_repaint(delay);
    }

    fn window_event(&mut self, event_loop: &ActiveEventLoop, _window_id: WindowId, event: WindowEvent) {
        match &event {
            WindowEvent::CloseRequested => {
                if let Some(win) = self.win.as_mut() {
                    win.viewport_info.events.push(ViewportEvent::Close);
                    self.pending_internal_redraw = true;
                    win.window.request_redraw();
                }
                return;
            }
            WindowEvent::RedrawRequested => {
                let os_expose = !std::mem::take(&mut self.pending_internal_redraw);
                self.render_frame(event_loop, os_expose);
                return;
            }
            WindowEvent::Moved(_) => {
                // 关键优化：拖动窗口平移时由 Windows DWM 直接平移缓存表面，内容像素未变，
                // 严禁在此触发整窗软件光栅化（否则与 eframe WARP 一样拖动卡死）。
                return;
            }
            WindowEvent::Resized(size) => {
                self.force_full_present = true;
                self.last_frame_hash = None;
                let gap = self.adaptive_interval(MIN_RESIZE_FRAME_INTERVAL);
                let elapsed = self.last_render_at.elapsed();
                if let Some(win) = self.win.as_mut() {
                    let _ = win.egui_state.on_window_event(&win.window, &event);
                    if size.width > 0 && size.height > 0 {
                        // Windows 模态缩放循环内 about_to_wait 不会运行，按节流间隔主动发 WM_PAINT 保持跟手
                        if elapsed >= gap {
                            self.pending_internal_redraw = true;
                            win.window.request_redraw();
                        }
                    }
                }
                // 始终预约一次尾帧，确保松开鼠标/退出模态缩放循环后必以最终尺寸重绘
                self.schedule_repaint(gap.saturating_sub(elapsed));
                return;
            }
            WindowEvent::CursorMoved { .. } => {
                let gap = self.adaptive_interval(MIN_POINTER_FRAME_INTERVAL);
                let remaining = gap.saturating_sub(self.last_render_at.elapsed());
                let should_repaint = if let Some(win) = self.win.as_mut() {
                    win.egui_state.on_window_event(&win.window, &event).repaint
                } else {
                    false
                };
                if should_repaint {
                    self.schedule_repaint(remaining);
                }
                return;
            }
            WindowEvent::Focused(true) | WindowEvent::Occluded(false) => {
                self.force_full_present = true;
            }
            _ => {}
        }

        if let Some(win) = self.win.as_mut() {
            let resp = win.egui_state.on_window_event(&win.window, &event);
            if resp.repaint {
                self.schedule_repaint(Duration::ZERO);
            }
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        let now = Instant::now();
        if let Some(target) = self.next_repaint {
            if now >= target {
                self.next_repaint = None;
                let invisible = self.win.as_ref().is_some_and(|w| {
                    !w.window.is_visible().unwrap_or(true) || w.window.is_minimized().unwrap_or(false)
                });
                if invisible {
                    // Windows 隐藏/最小化窗口不发 RedrawRequested，直接驱动一帧并低频节流
                    self.render_frame(event_loop, false);
                    self.schedule_repaint(INVISIBLE_WINDOW_REPAINT_INTERVAL);
                } else if let Some(win) = self.win.as_ref() {
                    self.pending_internal_redraw = true;
                    win.window.request_redraw();
                }
            }
        }

        match self.next_repaint {
            Some(t) => event_loop.set_control_flow(ControlFlow::WaitUntil(t)),
            None => event_loop.set_control_flow(ControlFlow::Wait),
        }
    }

    fn exiting(&mut self, _event_loop: &ActiveEventLoop) {
        self.shutdown_once();
    }
}

/// 快速 64 位 FNV-1a 指纹：用于判定两帧 `ClippedPrimitive` 是否视觉完全一致。
#[inline]
fn fnv_mix_u64(hash: &mut u64, v: u64) {
    *hash ^= v;
    *hash = hash.wrapping_mul(0x1000_0000_01b3);
}

#[inline]
fn fnv_mix_u32(hash: &mut u64, v: u32) {
    fnv_mix_u64(hash, v as u64);
}

fn hash_frame(w: u32, h: u32, ppp: f32, clear: Color32, primitives: &[ClippedPrimitive]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    fnv_mix_u32(&mut hash, w);
    fnv_mix_u32(&mut hash, h);
    fnv_mix_u32(&mut hash, ppp.to_bits());
    fnv_mix_u32(&mut hash, u32::from_le_bytes(clear.to_array()));
    fnv_mix_u64(&mut hash, primitives.len() as u64);

    for ClippedPrimitive { clip_rect, primitive } in primitives {
        fnv_mix_u32(&mut hash, clip_rect.min.x.to_bits());
        fnv_mix_u32(&mut hash, clip_rect.min.y.to_bits());
        fnv_mix_u32(&mut hash, clip_rect.max.x.to_bits());
        fnv_mix_u32(&mut hash, clip_rect.max.y.to_bits());

        match primitive {
            Primitive::Mesh(mesh) => {
                let tid = match mesh.texture_id {
                    egui::TextureId::Managed(id) => id << 1,
                    egui::TextureId::User(id) => (id << 1) | 1,
                };
                fnv_mix_u64(&mut hash, tid);
                fnv_mix_u64(&mut hash, mesh.indices.len() as u64);
                fnv_mix_u64(&mut hash, mesh.vertices.len() as u64);
                for &idx in &mesh.indices {
                    fnv_mix_u32(&mut hash, idx);
                }
                for v in &mesh.vertices {
                    let p = ((v.pos.x.to_bits() as u64) << 32) | (v.pos.y.to_bits() as u64);
                    let uv = ((v.uv.x.to_bits() as u64) << 32) | (v.uv.y.to_bits() as u64);
                    fnv_mix_u64(&mut hash, p);
                    fnv_mix_u64(&mut hash, uv);
                    fnv_mix_u32(&mut hash, u32::from_le_bytes(v.color.to_array()));
                }
            }
            Primitive::Callback(_) => {
                fnv_mix_u64(&mut hash, 0xFFFF_FFFF_FFFF_FFFF);
            }
        }
    }
    hash
}

/// 逐行比对新旧帧缓冲并同步 `prev`，返回包含所有差异像素的最小脏矩形；无差异则返回 `None`。
fn diff_and_sync_damage(curr: &[u32], prev: &mut [u32], w: usize, h: usize) -> Option<SoftRect> {
    let mut min_x = w;
    let mut max_x = 0usize;
    let mut min_y = h;
    let mut max_y = 0usize;

    for y in 0..h {
        let start = y * w;
        let end = start + w;
        let c_row = &curr[start..end];
        let p_row = &mut prev[start..end];
        if c_row == p_row {
            continue;
        }

        if y < min_y {
            min_y = y;
        }
        max_y = y;

        // 仅扫描该行实际发生变化的左右边界
        let left = c_row.iter().zip(p_row.iter()).position(|(a, b)| a != b).unwrap_or(0);
        let right = c_row
            .iter()
            .zip(p_row.iter())
            .rposition(|(a, b)| a != b)
            .unwrap_or(w - 1);
        if left < min_x {
            min_x = left;
        }
        if right > max_x {
            max_x = right;
        }
        p_row[left..=right].copy_from_slice(&c_row[left..=right]);
    }

    if min_y > max_y || min_x > max_x {
        return None;
    }

    Some(SoftRect {
        x: min_x as u32,
        y: min_y as u32,
        width: NonZeroU32::new((max_x - min_x + 1) as u32)?,
        height: NonZeroU32::new((max_y - min_y + 1) as u32)?,
    })
}

/// 启动纯 CPU 软件渲染后端（零 GPU / DirectX / OpenGL 依赖）。
pub fn run_cpu_backend(mut app: IrtoolApp, viewport_builder: ViewportBuilder) -> Result<(), String> {
    app.set_software_renderer(true);

    let event_loop = EventLoop::<CpuUserEvent>::with_user_event()
        .build()
        .map_err(|e| format!("failed to build winit event loop: {e}"))?;

    let proxy: EventLoopProxy<CpuUserEvent> = event_loop.create_proxy();
    let egui_ctx = egui::Context::default();
    egui_ctx.set_request_repaint_callback(move |info| {
        let _ = proxy.send_event(CpuUserEvent::Repaint(info.delay));
    });

    let mut runner = CpuAppRunner::new(app, egui_ctx, viewport_builder);
    event_loop
        .run_app(&mut runner)
        .map_err(|e| format!("cpu backend event loop error: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_and_sync_damage_finds_tight_dirty_rect() {
        let (w, h) = (16usize, 10usize);
        let mut prev = vec![0x00112233u32; w * h];
        let mut curr = prev.clone();

        // 无差异 → None
        assert!(diff_and_sync_damage(&curr, &mut prev, w, h).is_none());

        // 修改 (4, 3) 与 (9, 6) 两像素
        curr[3 * w + 4] = 0x00FF0000;
        curr[6 * w + 9] = 0x0000FF00;
        let rect = diff_and_sync_damage(&curr, &mut prev, w, h).expect("should report damage");
        assert_eq!(rect.x, 4);
        assert_eq!(rect.y, 3);
        assert_eq!(rect.width.get(), 6);
        assert_eq!(rect.height.get(), 4);
        assert_eq!(prev, curr);

        // 再次比对已同步 → None
        assert!(diff_and_sync_damage(&curr, &mut prev, w, h).is_none());
    }
}
