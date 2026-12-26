/// Cross-process single instance guard using a named Windows mutex.
///
/// Holds the mutex handle alive for the process lifetime. Drops when the
/// app exits (or explicitly before relaunch), releasing and closing the mutex handle.
#[cfg(windows)]
pub struct SingleInstanceGuard {
    handle: windows::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.0.is_null() {
            unsafe {
                let _ = windows::Win32::System::Threading::ReleaseMutex(self.handle);
                let _ = windows::Win32::Foundation::CloseHandle(self.handle);
            }
            self.handle = windows::Win32::Foundation::HANDLE(std::ptr::null_mut());
        }
    }
}

#[cfg(windows)]
pub fn check_and_acquire() -> Option<SingleInstanceGuard> {
    use windows::core::w;
    use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, HANDLE};
    use windows::Win32::System::Threading::CreateMutexW;

    let mutex_name = w!("Global\\IRtool-SingleInstance");
    let handle = match unsafe { CreateMutexW(None, true, mutex_name) } {
        Ok(h) => h,
        Err(_) => {
            tracing::warn!("failed to create single-instance mutex, proceeding anyway");
            return Some(SingleInstanceGuard {
                handle: HANDLE(std::ptr::null_mut()),
            });
        }
    };
    if handle.0.is_null() {
        tracing::warn!("failed to create single-instance mutex, proceeding anyway");
        return Some(SingleInstanceGuard { handle });
    }
    let err = unsafe { windows::Win32::Foundation::GetLastError() };
    if err == ERROR_ALREADY_EXISTS {
        unsafe {
            let _ = CloseHandle(handle);
        }
        tracing::error!("another IRtool instance is already running. Exiting.");
        eprintln!("错误：IRtool 已有实例在运行，请勿同时启动多个实例。");
        return None;
    }
    Some(SingleInstanceGuard { handle })
}

#[cfg(not(windows))]
pub struct SingleInstanceGuard;

#[cfg(not(windows))]
pub fn check_and_acquire() -> Option<SingleInstanceGuard> {
    Some(SingleInstanceGuard)
}
