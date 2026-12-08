use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui;
use irtool_service::event_bus::AppEvent;
use irtool_service::AppContext;

/// 硬件渲染模式下高频事件合并重绘的最小间隔（~60fps）。
pub const HARDWARE_REPAINT_INTERVAL_MS: u64 = 16;

/// 软件渲染模式（WARP / 纯 CPU）下高频事件合并重绘的最小间隔（~15fps），
/// 避免实时采集流在无 GPU 服务器上触发过密 CPU 光栅化。
pub const SOFTWARE_REPAINT_INTERVAL_MS: u64 = 66;

/// Bridges `EventBus` (tokio broadcast) into egui's synchronous update loop.
///
/// Holds a lazily-attached `egui::Context` so the tokio background task
/// can call `request_repaint()` on event arrival instead of relying on
/// a fixed repaint interval, with configurable coalescing interval to keep
/// software rendering (WARP / CPU) lightweight under event bursts.
pub struct EventBridge {
    rx: std::sync::mpsc::Receiver<AppEvent>,
    egui_ctx: Arc<Mutex<Option<egui::Context>>>,
    min_repaint_interval_ms: Arc<AtomicU64>,
}

impl EventBridge {
    pub fn new(ctx: &AppContext, rt: &tokio::runtime::Handle) -> Self {
        let mut bus_rx = ctx.event_bus.subscribe();
        let (tx, rx) = std::sync::mpsc::channel::<AppEvent>();
        let egui_ctx = Arc::new(Mutex::new(None::<egui::Context>));
        let egui_ctx_clone = egui_ctx.clone();
        let min_repaint_interval_ms = Arc::new(AtomicU64::new(HARDWARE_REPAINT_INTERVAL_MS));
        let interval_clone = min_repaint_interval_ms.clone();

        rt.spawn(async move {
            let mut last_repaint: Option<Instant> = None;
            loop {
                match bus_rx.recv().await {
                    Ok(event) => {
                        if tx.send(event).is_err() {
                            break;
                        }
                        if let Ok(guard) = egui_ctx_clone.lock() {
                            if let Some(ctx) = guard.as_ref() {
                                let min_gap = Duration::from_millis(interval_clone.load(Ordering::Relaxed));
                                let now = Instant::now();
                                match last_repaint {
                                    Some(prev) if now.duration_since(prev) < min_gap => {
                                        let remaining = min_gap.saturating_sub(now.duration_since(prev));
                                        ctx.request_repaint_after(remaining);
                                    }
                                    _ => {
                                        last_repaint = Some(now);
                                        ctx.request_repaint();
                                    }
                                }
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!("egui event bridge lagged: {} events", n);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        Self {
            rx,
            egui_ctx,
            min_repaint_interval_ms,
        }
    }

    /// 调整高频事件触发重绘的最小合并间隔（毫秒）。
    pub fn set_min_repaint_interval_ms(&self, ms: u64) {
        self.min_repaint_interval_ms.store(ms, Ordering::Relaxed);
    }

    pub fn attach_context(&self, ctx: egui::Context) {
        if let Ok(mut guard) = self.egui_ctx.lock() {
            *guard = Some(ctx);
        }
    }

    pub fn drain(&self) -> Vec<AppEvent> {
        let mut events = Vec::new();
        while let Ok(event) = self.rx.try_recv() {
            events.push(event);
        }
        events
    }
}
