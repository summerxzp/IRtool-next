use std::path::PathBuf;

/// Centralized application directory management.
///
/// Supports two modes:
/// - **Portable**: `portable.flag` exists next to the executable → all data under `<exe_dir>/`
/// - **Installed**: no `portable.flag` → data under `%APPDATA%/IRtool/`
///
/// Directory layout (portable mode):
/// ```text
/// <exe_dir>/
/// ├── IRtool.exe
/// ├── portable.flag          ← triggers portable mode
/// ├── bin/
/// │   └── irtool-native-messaging-host.exe
/// ├── resources/
/// │   └── helper-extension/
/// ├── config/
/// │   ├── monitor.toml
/// │   ├── settings.json
/// │   └── sysmon.xml
/// ├── data/
/// │   └── monitor.db
/// ├── logs/
/// │   ├── irtool-app.YYYY-MM-DD.log
/// │   └── nmh.YYYY-MM-DD.log
/// └── tools/
///     ├── manifest.json
///     ├── autoruns/
///     ├── sigcheck/
///     └── sysmon/
/// ```
#[derive(Debug, Clone)]
pub struct AppDirs {
    root: PathBuf,
}

impl AppDirs {
    /// Detect and create AppDirs based on portable.flag presence.
    ///
    /// Also checks the parent directory when the executable resides in a `bin/`
    /// subdirectory (e.g. `<portable_root>/bin/irtool-native-messaging-host.exe`)
    /// so helper binaries share the same portable root and `logs/` directory.
    pub fn detect() -> Self {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::path::PathBuf::from("."));

        let root = Self::resolve_root(&exe_dir);
        let dirs = Self { root };
        dirs.ensure_all();
        dirs
    }

    /// Resolve application root directory from an executable's parent directory.
    fn resolve_root(exe_dir: &std::path::Path) -> PathBuf {
        if exe_dir.join("portable.flag").exists() {
            return exe_dir.to_path_buf();
        }
        // Helper binaries deployed under `<portable_root>/bin/`
        if exe_dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("bin"))
        {
            if let Some(parent) = exe_dir.parent() {
                if parent.join("portable.flag").exists() {
                    return parent.to_path_buf();
                }
            }
        }
        // Installed mode: use AppData
        dirs::data_dir()
            .map(|d| d.join("IRtool"))
            .unwrap_or_else(|| exe_dir.to_path_buf())
    }

    /// Ensure all subdirectories exist.
    fn ensure_all(&self) {
        for dir in &[
            &self.config_dir(),
            &self.data_dir(),
            &self.logs_dir(),
            &self.tools_dir(),
        ] {
            if !dir.exists() {
                let _ = std::fs::create_dir_all(dir);
            }
        }
    }

    /// Root data directory.
    pub fn root(&self) -> &std::path::Path {
        &self.root
    }

    /// `<root>/config/`
    pub fn config_dir(&self) -> PathBuf {
        self.root.join("config")
    }

    /// `<root>/config/settings.json`
    pub fn settings_path(&self) -> PathBuf {
        self.config_dir().join("settings.json")
    }

    /// `<root>/config/monitor.toml`
    pub fn monitor_config_path(&self) -> PathBuf {
        self.config_dir().join("monitor.toml")
    }

    /// `<root>/config/sysmon.xml`
    pub fn sysmon_config_path(&self) -> PathBuf {
        self.config_dir().join("sysmon.xml")
    }

    /// `<root>/data/`
    pub fn data_dir(&self) -> PathBuf {
        self.root.join("data")
    }

    /// `<root>/data/monitor.db`
    pub fn monitor_db_path(&self) -> PathBuf {
        self.data_dir().join("monitor.db")
    }

    /// `<root>/logs/`
    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    /// `<root>/tools/`
    pub fn tools_dir(&self) -> PathBuf {
        self.root.join("tools")
    }

    /// Whether running in portable mode.
    pub fn is_portable(&self) -> bool {
        self.root.join("portable.flag").exists()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_root_direct_portable_flag() {
        let base = std::env::temp_dir().join(format!("irtool_appdirs_direct_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("portable.flag"), b"").unwrap();

        assert_eq!(AppDirs::resolve_root(&base), base);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_root_from_bin_subdir_finds_parent_portable_flag() {
        let base = std::env::temp_dir().join(format!("irtool_appdirs_bin_{}", std::process::id()));
        let bin_dir = base.join("bin");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::write(base.join("portable.flag"), b"").unwrap();

        assert_eq!(AppDirs::resolve_root(&bin_dir), base);

        let _ = std::fs::remove_dir_all(&base);
    }
}
