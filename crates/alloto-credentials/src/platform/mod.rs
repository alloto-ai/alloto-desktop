#[cfg(target_os = "macos")]
mod macos;
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod unsupported;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "macos")]
pub(crate) use macos::NativeBackend;
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub(crate) use unsupported::NativeBackend;
#[cfg(target_os = "windows")]
pub(crate) use windows::NativeBackend;
