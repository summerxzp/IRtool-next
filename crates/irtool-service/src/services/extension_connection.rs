//! Helper Extension 连接状态追踪
//!
//! 通过 AtomicI64 无锁存储最后心跳/事件时间戳，
//! 供前端轮询判断扩展是否在线。

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};

/// 扩展心跳间隔（与 service_worker.js 的 HEARTBEAT_INTERVAL_MS 一致）
const HEARTBEAT_INTERVAL_MS: i64 = 30_000;

/// 连接超时阈值（心跳间隔的 2 倍，容错）
const CONNECTION_TIMEOUT_MS: i64 = HEARTBEAT_INTERVAL_MS * 2;

/// Helper Extension 连接状态（无锁，高频更新）
///
/// - Windows Named Pipe 模式下通过 `active_pipe_clients` 实时感知连接与断开（0ms 延迟）；
/// - 文件队列回退模式下通过 `max(last_heartbeat_ms, last_event_ms)` 在超时窗口内判定在线。
pub struct ExtensionConnectionState {
    last_heartbeat_ms: AtomicI64,
    last_event_ms: AtomicI64,
    active_pipe_clients: AtomicUsize,
    had_pipe_session: AtomicBool,
    /// 上一次 status() 调用时的 connected 状态，用于检测状态转换并打日志
    last_reported_connected: AtomicBool,
}

impl Default for ExtensionConnectionState {
    fn default() -> Self {
        Self {
            last_heartbeat_ms: AtomicI64::new(0),
            last_event_ms: AtomicI64::new(0),
            active_pipe_clients: AtomicUsize::new(0),
            had_pipe_session: AtomicBool::new(false),
            last_reported_connected: AtomicBool::new(false),
        }
    }
}

impl ExtensionConnectionState {
    pub fn new() -> Self {
        Self::default()
    }

    /// 记录 Named Pipe 客户端（NMH 宿主进程）已建立连接
    pub fn on_pipe_connected(&self, timestamp_ms: i64) {
        self.had_pipe_session.store(true, Ordering::Relaxed);
        self.active_pipe_clients.fetch_add(1, Ordering::AcqRel);
        self.last_heartbeat_ms.store(timestamp_ms, Ordering::Relaxed);
    }

    /// 记录 Named Pipe 客户端断开连接
    pub fn on_pipe_disconnected(&self) {
        let mut cur = self.active_pipe_clients.load(Ordering::Relaxed);
        while cur > 0 {
            match self
                .active_pipe_clients
                .compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    /// 当前活跃的 Named Pipe 客户端连接数
    pub fn active_pipes(&self) -> usize {
        self.active_pipe_clients.load(Ordering::Acquire)
    }

    /// 记录收到心跳
    pub fn record_heartbeat(&self, timestamp_ms: i64) {
        self.last_heartbeat_ms.store(timestamp_ms, Ordering::Relaxed);
    }

    /// 记录收到事件（network_batch / extension_list）
    pub fn record_event(&self, timestamp_ms: i64) {
        self.last_event_ms.store(timestamp_ms, Ordering::Relaxed);
    }

    /// 查询连接状态
    ///
    /// - 若已启用 Named Pipe 会话，以当前活跃管道连接数 `active_pipes > 0` 为准（毫秒级实时上下线）；
    /// - 否则（回退文件队列或单元测试）以最近一次心跳或事件在 `CONNECTION_TIMEOUT_MS` 内为准。
    pub fn status(&self, now_ms: i64) -> ExtensionConnectionStatus {
        let last_hb = self.last_heartbeat_ms.load(Ordering::Relaxed);
        let last_evt = self.last_event_ms.load(Ordering::Relaxed);
        let active_pipes = self.active_pipe_clients.load(Ordering::Acquire);
        let connected = if self.had_pipe_session.load(Ordering::Relaxed) {
            active_pipes > 0
        } else {
            let latest = last_hb.max(last_evt);
            latest > 0 && (now_ms - latest) < CONNECTION_TIMEOUT_MS
        };

        // 检测状态转换并打日志
        let prev_connected = self.last_reported_connected.swap(connected, Ordering::Relaxed);
        if prev_connected != connected {
            if connected {
                tracing::info!(
                    active_pipes = active_pipes,
                    last_heartbeat_ms = last_hb,
                    last_event_ms = last_evt,
                    "extension connection state: disconnected → connected"
                );
            } else {
                tracing::warn!(
                    active_pipes = active_pipes,
                    last_heartbeat_ms = last_hb,
                    last_event_ms = last_evt,
                    now_ms = now_ms,
                    "extension connection state: connected → disconnected"
                );
            }
        }

        ExtensionConnectionStatus {
            connected,
            last_heartbeat_ms: last_hb,
            last_event_ms: last_evt,
        }
    }
}

/// 扩展连接状态快照
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, specta::Type)]
pub struct ExtensionConnectionStatus {
    pub connected: bool,
    pub last_heartbeat_ms: i64,
    pub last_event_ms: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_disconnected_when_no_heartbeat() {
        let state = ExtensionConnectionState::new();
        let s = state.status(100_000);
        assert!(!s.connected);
        assert_eq!(s.last_heartbeat_ms, 0);
    }

    #[test]
    fn status_connected_when_heartbeat_recent() {
        let state = ExtensionConnectionState::new();
        state.record_heartbeat(100_000);
        let s = state.status(130_000); // 30s 后
        assert!(s.connected);
    }

    #[test]
    fn status_disconnected_when_heartbeat_stale() {
        let state = ExtensionConnectionState::new();
        state.record_heartbeat(100_000);
        let s = state.status(200_000); // 100s 后，超过 60s 超时
        assert!(!s.connected);
    }

    #[test]
    fn record_event_updates_timestamp_and_marks_connected() {
        let state = ExtensionConnectionState::new();
        state.record_event(150_000);
        let s = state.status(150_000);
        assert_eq!(s.last_event_ms, 150_000);
        assert!(s.connected);
    }

    #[test]
    fn pipe_connect_and_disconnect_tracks_live_state_immediately() {
        let state = ExtensionConnectionState::new();
        state.on_pipe_connected(200_000);
        assert_eq!(state.active_pipes(), 1);
        assert!(state.status(200_100).connected);

        // 即使心跳刚收到 100ms，只要全部管道断开，状态立即切回未连接
        state.on_pipe_disconnected();
        assert_eq!(state.active_pipes(), 0);
        assert!(!state.status(200_200).connected);
    }
}
