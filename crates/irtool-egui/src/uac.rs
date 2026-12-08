//! P7 Windows UAC 自提升（`asInvoker` manifest + `ShellExecuteW("runas")`）。
//!
//! 行为（对齐 P1 既定期望）：
//! - manifest 声明 `asInvoker`，用户可直接启动；
//! - 启动检测到当前非管理员时，通过 `ShellExecuteW` 的 `runas` 动词拉起自身并附加 `--elevated-retry`；
//!   - 用户同意 UAC（返回值 > 32）：返回 `true`，当前非提权进程立即退出交棒；
//!   - 用户拒绝 UAC（`ERROR_CANCELLED` / 返回值 ≤ 32）：返回 `false`，当前进程以普通权限继续运行；
//! - 支持 `--no-elevate` 参数或 `IRTOOL_NO_ELEVATE=1` 环境变量显式跳过（便于自动化测试/排查）。

const FLAG_NO_ELEVATE: &str = "--no-elevate";
const FLAG_ELEVATED_RETRY: &str = "--elevated-retry";

/// 检查是否应跳过 UAC 自提升（显式禁用或已尝试过一次）。
pub fn should_skip_elevation(args: &[String], env_no_elevate: bool) -> bool {
    if env_no_elevate {
        return true;
    }
    args.iter()
        .any(|a| a == FLAG_NO_ELEVATE || a == FLAG_ELEVATED_RETRY)
}

/// 构造传递给 `ShellExecuteW` 的命令行参数字符串，保留原始参数并追加 `--elevated-retry` 防死循环。
pub fn build_relaunch_params(args: &[String]) -> String {
    let mut parts: Vec<String> = args
        .iter()
        .filter(|a| a.as_str() != FLAG_ELEVATED_RETRY)
        .map(|a| quote_win_arg(a))
        .collect();
    parts.push(FLAG_ELEVATED_RETRY.to_string());
    parts.join(" ")
}

fn quote_win_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c.is_whitespace() || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// 若当前在 Windows 上以非管理员权限运行且未跳过提权，尝试通过 UAC 重新启动提权实例。
///
/// 返回 `true` 表示提权实例已成功拉起，调用方应立即退出当前进程；
/// 返回 `false` 表示已提权、被跳过或用户拒绝了 UAC，调用方应继续正常运行。
#[cfg(windows)]
pub fn maybe_relaunch_elevated() -> bool {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env_skip = std::env::var("IRTOOL_NO_ELEVATE")
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false);

    if should_skip_elevation(&args, env_skip) || is_elevated() {
        return false;
    }

    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let params = build_relaunch_params(&args);

    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{w, PCWSTR};
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe_wide: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let params_wide: Vec<u16> = OsStr::new(&params)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let hinst = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(exe_wide.as_ptr()),
            PCWSTR(params_wide.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecuteW 成功时返回值 > 32；用户取消 UAC 返回 ERROR_CANCELLED (<= 32)
    (hinst.0 as usize) > 32
}

#[cfg(not(windows))]
pub fn maybe_relaunch_elevated() -> bool {
    false
}

#[cfg(windows)]
fn is_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut size = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut std::ffi::c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        );
        let _ = CloseHandle(token);
        ok.is_ok() && elevation.TokenIsElevated != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skip_guards_prevent_relaunch_loops() {
        assert!(!should_skip_elevation(&[], false));
        assert!(should_skip_elevation(&[], true));
        assert!(should_skip_elevation(&["--no-elevate".into()], false));
        assert!(should_skip_elevation(&["--elevated-retry".into()], false));
    }

    #[test]
    fn relaunch_params_preserve_flags_and_quote_spaces() {
        let params = build_relaunch_params(&[
            "--renderer=cpu".into(),
            r"C:\Program Files\IRtool\test dir".into(),
        ]);
        assert_eq!(
            params,
            r#"--renderer=cpu "C:\Program Files\IRtool\test dir" --elevated-retry"#
        );
    }
}
