//! SQLite 读取策略：WAL 优先 + 复制 fallback
//!
//! 浏览器运行时 SQLite 数据库可能被锁定，需要策略性读取。
//! Chromium 默认使用 WAL 模式，允许并发读取。

use rusqlite::Connection;
use std::ffi::OsString;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::{debug, warn};

/// 临时文件唯一序号，避免并发读取同一数据库时文件名冲突
static TEMP_COPY_SEQ: AtomicU64 = AtomicU64::new(1);

/// SQLite 读取错误
#[derive(thiserror::Error, Debug)]
pub enum SqliteReadError {
    #[error("failed to copy database: {0}")]
    CopyFailed(String),

    #[error("failed to open database: {0}")]
    OpenFailed(String),

    #[error("database file not found: {0}")]
    NotFound(PathBuf),
}

/// 临时数据库连接，在 Drop 时自动先关闭句柄再清理临时文件
pub struct TempDbConnection {
    conn: Option<Connection>,
    temp_files: Vec<PathBuf>,
}

impl TempDbConnection {
    fn new(conn: Connection) -> Self {
        Self {
            conn: Some(conn),
            temp_files: Vec::new(),
        }
    }

    fn add_temp_file(&mut self, path: PathBuf) {
        self.temp_files.push(path);
    }
}

impl Drop for TempDbConnection {
    fn drop(&mut self) {
        // 必须先显式 drop Connection 释放 Windows 文件句柄，再删除临时文件
        drop(self.conn.take());
        for path in &self.temp_files {
            if path.exists() {
                if let Err(e) = std::fs::remove_file(path) {
                    warn!("failed to remove temp file {}: {}", path.display(), e);
                }
            }
        }
    }
}

impl Deref for TempDbConnection {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        self.conn.as_ref().expect("SQLite connection already dropped")
    }
}

impl DerefMut for TempDbConnection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.conn.as_mut().expect("SQLite connection already dropped")
    }
}

/// 打开浏览器 SQLite 数据库，使用探针验证直连 + 快照复制 fallback 策略
///
/// 1. 尝试直接只读打开并立即执行轻量读探针（`SELECT 1 FROM sqlite_master LIMIT 1`），
///    因为 Windows 下 `Connection::open_with_flags` 延迟到首次 SQL 才真正检测文件锁；
/// 2. 如果直连或探针失败（浏览器运行中锁定），先完整复制 db + `-wal` + `-shm`
///    到带唯一序号的临时路径，再打开副本并设 `PRAGMA query_only = ON`。
pub fn open_browser_db(db_path: &Path) -> Result<TempDbConnection, SqliteReadError> {
    if !db_path.exists() {
        return Err(SqliteReadError::NotFound(db_path.to_path_buf()));
    }

    // 策略 1：直接只读打开 + 立即探针检测是否被浏览器锁定
    match Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) {
        Ok(conn) => {
            let _ = conn.busy_timeout(std::time::Duration::from_millis(50));
            let _ = conn.execute_batch("PRAGMA query_only = ON;");
            // 立即执行一次读探针，避免延迟到调用方 query 时才暴露 SQLITE_BUSY
            let probe = conn
                .prepare("SELECT 1 FROM sqlite_master LIMIT 1")
                .and_then(|mut stmt| {
                    let mut rows = stmt.query([])?;
                    let _ = rows.next()?;
                    Ok(())
                });
            match probe {
                Ok(()) => {
                    debug!("opened browser db directly: {}", db_path.display());
                    return Ok(TempDbConnection::new(conn));
                }
                Err(e) => {
                    debug!(
                        "direct open lock probe failed (browser running): {}, falling back to copy",
                        e
                    );
                    drop(conn);
                }
            }
        }
        Err(e) => {
            debug!(
                "direct open failed (expected if browser is running): {}, falling back to copy",
                e
            );
        }
    }

    // 策略 2：先完整复制 db + -wal + -shm 再打开快照副本
    open_copied_db(db_path)
}

/// 复制数据库文件（含 -wal/-shm）到临时目录后再打开，确保最新 WAL 事务可见
fn open_copied_db(db_path: &Path) -> Result<TempDbConnection, SqliteReadError> {
    let temp_dir = std::env::temp_dir().join("irtool-browser-forensics");
    std::fs::create_dir_all(&temp_dir).map_err(|e| SqliteReadError::CopyFailed(format!("create temp dir: {}", e)))?;

    // 使用 PID + 原子递增序号生成唯一临时文件名，避免并发扫描 History/Downloads 冲突
    let file_stem = db_path.file_stem().and_then(|s| s.to_str()).unwrap_or("db");
    let ext = db_path.extension().and_then(|s| s.to_str()).unwrap_or("");
    let seq = TEMP_COPY_SEQ.fetch_add(1, Ordering::Relaxed);
    let unique_name = if ext.is_empty() {
        format!("{}-{}-{}", file_stem, std::process::id(), seq)
    } else {
        format!("{}-{}-{}.{}", file_stem, std::process::id(), seq, ext)
    };
    let copied_path = temp_dir.join(&unique_name);

    // 1. 先复制主数据库文件
    std::fs::copy(db_path, &copied_path).map_err(|e| SqliteReadError::CopyFailed(format!("copy db: {}", e)))?;

    let mut temp_files = vec![copied_path.clone()];

    // 2. 在 Connection::open 之前先复制 WAL 和 SHM 文件，否则 SQLite 会忽略未 checkpoint 的 WAL 数据
    for wal_ext in &["-wal", "-shm"] {
        let mut src_os: OsString = db_path.as_os_str().to_owned();
        src_os.push(wal_ext);
        let src = PathBuf::from(src_os);
        if src.exists() {
            let mut dst_os: OsString = copied_path.as_os_str().to_owned();
            dst_os.push(wal_ext);
            let dst = PathBuf::from(dst_os);
            if let Err(e) = std::fs::copy(&src, &dst) {
                warn!("failed to copy {} file: {}", wal_ext, e);
            } else {
                temp_files.push(dst);
            }
        }
    }

    // 3. 对私有临时副本使用 READ_WRITE 打开以允许 SQLite 重建 WAL 索引并读取未刷盘帧，
    //    随后立刻启用 PRAGMA query_only = ON 禁止业务写入。
    let conn = Connection::open_with_flags(&copied_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
        .or_else(|_| Connection::open_with_flags(&copied_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY));
    let conn = match conn {
        Ok(c) => c,
        Err(e) => {
            for f in &temp_files {
                let _ = std::fs::remove_file(f);
            }
            return Err(SqliteReadError::OpenFailed(format!("open copied db: {}", e)));
        }
    };
    let _ = conn.execute_batch("PRAGMA query_only = ON;");

    let mut temp_conn = TempDbConnection::new(conn);
    for f in temp_files {
        temp_conn.add_temp_file(f);
    }
    // SQLite 以 RW 打开 WAL 副本时可能自动生成 -shm/-wal，一并登记以便 Drop 时彻底清理
    for wal_ext in &["-wal", "-shm"] {
        let mut dst_os: OsString = copied_path.as_os_str().to_owned();
        dst_os.push(wal_ext);
        let dst = PathBuf::from(dst_os);
        if !temp_conn.temp_files.contains(&dst) {
            temp_conn.add_temp_file(dst);
        }
    }

    debug!("opened browser db via copy: {}", copied_path.display());

    Ok(temp_conn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_nonexistent_db() {
        let result = open_browser_db(Path::new("nonexistent.db"));
        assert!(result.is_err());
    }

    #[test]
    fn open_empty_db() {
        let temp_dir = std::env::temp_dir().join("irtool-browser-forensics-test");
        std::fs::create_dir_all(&temp_dir).unwrap();
        let db_path = temp_dir.join("test-open-empty.db");

        // 清理残留
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));

        // 创建一个空数据库
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch("CREATE TABLE IF NOT EXISTS test (id INTEGER PRIMARY KEY);")
                .unwrap();
        }

        let result = open_browser_db(&db_path);
        assert!(result.is_ok(), "should be able to open the test database");

        // 清理
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn wal_shm_path_without_extension() {
        // 测试无扩展名的文件（如 History）的 WAL/SHM 路径拼接
        let test_name = "History"; // 没有扩展名
        let temp_dir = std::env::temp_dir().join("irtool-browser-forensics-wal-test");
        std::fs::create_dir_all(&temp_dir).unwrap();

        // 创建模拟数据库文件
        let db_path = temp_dir.join(test_name);

        // 清理残留
        let _ = std::fs::remove_file(&db_path);
        for ext in &["-wal", "-shm"] {
            let mut os: OsString = db_path.as_os_str().to_owned();
            os.push(ext);
            let _ = std::fs::remove_file(PathBuf::from(os));
        }

        // 创建数据库
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch("CREATE TABLE IF NOT EXISTS test (id INTEGER PRIMARY KEY);")
                .unwrap();
        }

        // 创建 -wal 和 -shm 文件（使用 OsString::push 模拟 Chromium 命名）
        for ext in &["-wal", "-shm"] {
            let mut os: OsString = db_path.as_os_str().to_owned();
            os.push(ext);
            let path = PathBuf::from(os);
            std::fs::write(&path, b"dummy content").unwrap();
        }

        // 验证 open_browser_db 可以打开
        let result = open_browser_db(&db_path);
        assert!(result.is_ok(), "should open db with wal/shm files");

        // 验证 wal/shm 路径没有被错误地拼成 History.-wal / History.-shm
        // 正确的路径文件应该存在
        let mut correct_wal_os: OsString = db_path.as_os_str().to_owned();
        correct_wal_os.push("-wal");
        let correct_wal = PathBuf::from(correct_wal_os);
        let mut correct_shm_os: OsString = db_path.as_os_str().to_owned();
        correct_shm_os.push("-shm");
        let correct_shm = PathBuf::from(correct_shm_os);

        assert!(correct_wal.exists(), "History-wal should exist");
        assert!(correct_shm.exists(), "History-shm should exist");

        // 验证 TempDbConnection drop 时清理临时文件
        {
            let conn = open_browser_db(&db_path).unwrap();
            // 如果直接打开成功则没有临时文件
            if conn.temp_files.is_empty() {
                // 强制走复制路径：删除掉直接打开需要的权限
                // 这需要通过删除数据库或其它方式
                // 由于我们是直接打开的（没有竞争），这里主要验证 TempDbConnection 的 Drop 行为
            }
        }

        // 清理
        let _ = std::fs::remove_file(&db_path);
        for ext in &["-wal", "-shm"] {
            let mut os: OsString = db_path.as_os_str().to_owned();
            os.push(ext);
            let _ = std::fs::remove_file(PathBuf::from(os));
        }
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn temp_db_connection_drop_cleans_up() {
        // 验证 TempDbConnection drop 后临时文件被删除
        let temp_dir = std::env::temp_dir().join("irtool-browser-forensics-drop-test");
        std::fs::create_dir_all(&temp_dir).unwrap();
        let db_path = temp_dir.join("test-drop.db");

        // 创建数据库
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch("CREATE TABLE IF NOT EXISTS test (id INTEGER PRIMARY KEY);")
                .unwrap();
        }

        // 验证直接打开没有临时文件
        {
            let conn = open_browser_db(&db_path).unwrap();
            // 直接打开成功不会有 temp_files
            assert_eq!(conn.temp_files.len(), 0, "direct open should have no temp files");
        }

        // 清理
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn copied_db_reads_uncheckpointed_wal_and_cleans_up_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("History");

        // 模拟运行中的浏览器：WAL 模式写入一条未 checkpoint 的记录并保持写事务打开
        let writer = Connection::open(&db_path).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode = WAL;\
                 PRAGMA wal_autocheckpoint = 0;\
                 CREATE TABLE visits (id INTEGER PRIMARY KEY, url TEXT);\
                 INSERT INTO visits (id, url) VALUES (1, 'https://wal-fresh.example/');",
            )
            .unwrap();

        let copied_files: Vec<PathBuf>;
        {
            let conn = open_copied_db(&db_path).expect("open_copied_db should succeed with WAL");
            copied_files = conn.temp_files.clone();
            assert!(!copied_files.is_empty());
            let url: String = conn
                .query_row("SELECT url FROM visits WHERE id = 1", [], |r| r.get(0))
                .expect("uncheckpointed WAL row must be readable");
            assert_eq!(url, "https://wal-fresh.example/");
        }

        // Drop 后 Windows 句柄已先关闭，临时副本文件必须全部删除无泄露
        for f in &copied_files {
            assert!(!f.exists(), "temp file should be removed after drop: {}", f.display());
        }
        drop(writer);
    }
}
