//! Closing and opening the desktop programs that read their settings only
//! while they start.
//!
//! Every program is asked to quit the way its own Quit does it, so it can save
//! what is open. One that stays is left alone: the person quits it, and the
//! window goes on by itself once it is gone.

use std::sync::Arc;

use super::contract::{AppControl, DesktopApp, Target};

impl DesktopApp {
    /// Its own name, which no language translates.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Claude => "Claude",
            Self::ChatGpt => "ChatGPT",
        }
    }
}

/// The programs of this computer.
pub fn platform_apps() -> Option<Arc<dyn AppControl>> {
    #[cfg(any(target_os = "macos", windows))]
    return Some(Arc::new(platform::Apps));
    #[cfg(not(any(target_os = "macos", windows)))]
    None
}

/// The program that has to start again before it reads what was written for
/// `target`. `codex_alone` is for a computer with Codex's command line only.
pub fn app_of(target: &Target, codex_alone: bool) -> Option<DesktopApp> {
    if !target.scope.is_native() {
        return None;
    }
    match target.client.as_str() {
        "claude-desktop" => Some(DesktopApp::Claude),
        "codex" if !codex_alone => Some(DesktopApp::ChatGpt),
        _ => None,
    }
}

/// Wait until `gone` says so, for as long as a person would.
#[cfg(any(target_os = "macos", windows))]
fn wait_until(gone: impl Fn() -> bool) -> bool {
    use std::time::{Duration, Instant};
    let started = Instant::now();
    loop {
        if gone() {
            return true;
        }
        if started.elapsed() > Duration::from_secs(15) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use objc2::rc::Retained;
    use objc2_app_kit::NSRunningApplication;
    use objc2_foundation::NSString;

    use super::{AppControl, DesktopApp, wait_until};

    const fn bundle(app: DesktopApp) -> &'static str {
        match app {
            DesktopApp::Claude => "com.anthropic.claudefordesktop",
            DesktopApp::ChatGpt => "com.openai.codex",
        }
    }

    fn running(bundle: &str) -> Vec<Retained<NSRunningApplication>> {
        NSRunningApplication::runningApplicationsWithBundleIdentifier(&NSString::from_str(bundle))
            .iter()
            .filter(|app| !app.isTerminated())
            .collect()
    }

    pub(super) fn quit(bundle: &str) -> bool {
        for app in running(bundle) {
            app.terminate();
        }
        wait_until(|| running(bundle).is_empty())
    }

    pub(super) fn open(bundle: &str) -> bool {
        std::process::Command::new("/usr/bin/open")
            .args(["-b", bundle])
            .status()
            .is_ok_and(|status| status.success())
    }

    pub struct Apps;

    impl AppControl for Apps {
        fn is_running(&self, app: DesktopApp) -> bool {
            !running(bundle(app)).is_empty()
        }

        fn running_ids(&self, app: DesktopApp) -> Option<Vec<u32>> {
            running(bundle(app))
                .iter()
                .map(|p| u32::try_from(p.processIdentifier()).ok())
                .collect()
        }

        fn quit(&self, app: DesktopApp) -> bool {
            quit(bundle(app))
        }

        fn open(&self, app: DesktopApp) -> bool {
            open(bundle(app))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Opens a program of the system, so it runs only where asked for.
        #[test]
        #[ignore = "opens and quits Chess on this Mac"]
        fn a_program_quits_and_opens_again() {
            let chess = "com.apple.Chess";
            assert!(running(chess).is_empty(), "quit Chess first");
            assert!(open(chess));
            assert!(wait_until(|| !running(chess).is_empty()));
            std::thread::sleep(std::time::Duration::from_secs(2));
            assert!(quit(chess));
            assert!(running(chess).is_empty());
        }
    }
}

#[cfg(windows)]
mod platform {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_NO_MORE_FILES, ERROR_SUCCESS, FILETIME, GetLastError, HANDLE,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::RestartManager::{
        CCH_RM_SESSION_KEY, RM_UNIQUE_PROCESS, RmEndSession, RmRegisterResources, RmShutdown,
        RmStartSession,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    use super::{AppControl, DesktopApp, is_program, main_processes, wait_until};

    /// Every version of a program answers to its own link.
    const fn link(app: DesktopApp) -> &'static str {
        match app {
            DesktopApp::Claude => "claude://",
            DesktopApp::ChatGpt => "codex://",
        }
    }

    struct Closed(HANDLE);

    impl Drop for Closed {
        fn drop(&mut self) {
            // SAFETY: the handle was opened here and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn open_process(id: u32) -> Option<Closed> {
        // SAFETY: takes no pointers; a null handle means it did not open.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id) };
        (!handle.is_null()).then_some(Closed(handle))
    }

    fn path_of(process: &Closed) -> Option<String> {
        let mut path = [0_u16; 1024];
        let mut length = path.len() as u32;
        // SAFETY: `length` is the size of the buffer, and the call writes the
        // length without the final zero back to it.
        let read = unsafe {
            QueryFullProcessImageNameW(
                process.0,
                PROCESS_NAME_WIN32,
                path.as_mut_ptr(),
                &raw mut length,
            )
        };
        (read != 0).then(|| {
            OsString::from_wide(&path[..length as usize])
                .to_string_lossy()
                .into_owned()
        })
    }

    fn session_of(id: u32) -> Option<u32> {
        let mut session = 0;
        // SAFETY: writes one number to a live variable.
        (unsafe { ProcessIdToSessionId(id, &raw mut session) } != 0).then_some(session)
    }

    /// The first process of a program that this person has open. It starts the
    /// others, and they go with it.
    fn running(app: DesktopApp) -> Option<Vec<u32>> {
        // SAFETY: takes no pointers.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot.is_null() || snapshot as isize == -1 {
            return None;
        }
        let snapshot = Closed(snapshot);
        // SAFETY: a structure of numbers, for which zero is valid.
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        // SAFETY: reads the process's own number.
        let own = session_of(unsafe { GetCurrentProcessId() })?;
        let mut found = Vec::new();
        // SAFETY: `entry` is live and carries its size.
        let mut more = unsafe { Process32FirstW(snapshot.0, &raw mut entry) } != 0;
        if !more {
            return None;
        }
        while more {
            let id = entry.th32ProcessID;
            if session_of(id) == Some(own)
                && open_process(id)
                    .and_then(|process| path_of(&process))
                    .is_some_and(|path| is_program(app, &path))
            {
                found.push((id, entry.th32ParentProcessID));
            }
            // SAFETY: as above.
            more = unsafe { Process32NextW(snapshot.0, &raw mut entry) } != 0;
        }
        // SAFETY: no intervening Windows call since Process32NextW returned 0.
        // A truncated snapshot cannot prove that a program exited.
        (unsafe { GetLastError() } == ERROR_NO_MORE_FILES).then(|| main_processes(&found))
    }

    /// Ask one process to quit the way Windows does before an update: it can
    /// save what is open, and it can say no.
    fn ask_to_quit(id: u32) {
        let Some(process) = open_process(id) else {
            return;
        };
        let zero = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut started, mut other) = (zero, [zero; 3]);
        let [exit, kernel, user] = &mut other;
        // SAFETY: writes four times to live variables.
        if unsafe { GetProcessTimes(process.0, &raw mut started, exit, kernel, user) } == 0 {
            return;
        }
        let unique = RM_UNIQUE_PROCESS {
            dwProcessId: id,
            ProcessStartTime: started,
        };
        let mut session = 0;
        let mut key = [0_u16; CCH_RM_SESSION_KEY as usize + 1];
        // SAFETY: the key buffer has the size the call asks for.
        if unsafe { RmStartSession(&raw mut session, 0, key.as_mut_ptr()) } != ERROR_SUCCESS {
            return;
        }
        // SAFETY: one process is registered, no files and no services.
        // No flag means that a program that does not answer is not killed.
        unsafe {
            if RmRegisterResources(session, 0, null(), 1, &raw const unique, 0, null())
                == ERROR_SUCCESS
            {
                RmShutdown(session, 0, None);
            }
            RmEndSession(session);
        }
    }

    pub struct Apps;

    impl AppControl for Apps {
        fn is_running(&self, app: DesktopApp) -> bool {
            running(app).is_none_or(|ids| !ids.is_empty())
        }

        fn running_ids(&self, app: DesktopApp) -> Option<Vec<u32>> {
            running(app)
        }

        fn quit(&self, app: DesktopApp) -> bool {
            let Some(ids) = running(app) else {
                return false;
            };
            for id in ids {
                ask_to_quit(id);
            }
            wait_until(|| running(app).is_some_and(|ids| ids.is_empty()))
        }

        fn open(&self, app: DesktopApp) -> bool {
            let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain([0]).collect() };
            let (verb, link) = (wide("open"), wide(link(app)));
            // SAFETY: both strings end in zero and outlive the call.
            let opened = unsafe {
                ShellExecuteW(
                    null_mut(),
                    verb.as_ptr(),
                    link.as_ptr(),
                    null(),
                    null(),
                    SW_SHOWNORMAL,
                )
            };
            opened as isize > 32
        }
    }
}

/// Whether the program file at `path` is the window of `app`. The command line
/// tools have the same names, so where it is installed decides.
#[cfg(any(windows, test))]
fn is_program(app: DesktopApp, path: &str) -> bool {
    let path = path.to_lowercase();
    match app {
        // From the website, then from the Store.
        DesktopApp::Claude => {
            path.ends_with("\\claude.exe")
                && [
                    "\\anthropicclaude\\app-",
                    "\\windowsapps\\claude_",
                    "\\windowsapps\\anthropicpbc.claude_",
                ]
                .iter()
                .any(|place| path.contains(place))
        }
        // Codex's own tools and service are below `resources`.
        DesktopApp::ChatGpt => {
            path.contains("\\windowsapps\\openai.codex_") && !path.contains("\\resources\\")
        }
    }
}

/// The processes, each with its parent, that no other one of them started.
#[cfg(any(windows, test))]
fn main_processes(found: &[(u32, u32)]) -> Vec<u32> {
    found
        .iter()
        .filter(|(_, parent)| !found.iter().any(|(id, _)| id == parent))
        .map(|(id, _)| *id)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The paths are the ones seen on Windows Server 2025 and Windows 11 with
    /// Claude 19.39161.7 and 20.3155.1, and ChatGPT 26.1218.6710.0.
    #[test]
    fn a_window_is_told_from_the_tools_with_the_same_name() {
        let is = |app, path| is_program(app, path);
        let claude = "C:\\Users\\Lin\\AppData\\Local\\AnthropicClaude\\app-19.39161.7\\claude.exe";
        let chatgpt = "C:\\Program Files\\WindowsApps\\OpenAI.Codex_26.1218.6710.0_x64__2p2nqsd0c76g0\\app\\ChatGPT.exe";
        let store = "C:\\Program Files\\WindowsApps\\Claude_20.3155.1.0_arm64__pzs8sxrjxfjjc\\app\\Claude.exe";
        assert!(is(DesktopApp::Claude, claude));
        assert!(is(DesktopApp::Claude, store));
        assert!(!is(DesktopApp::ChatGpt, store));
        assert!(is(DesktopApp::ChatGpt, chatgpt));
        assert!(!is(DesktopApp::ChatGpt, claude));
        assert!(!is(DesktopApp::Claude, chatgpt));
        for path in [
            "C:\\Users\\Lin\\.local\\bin\\claude.exe",
            "C:\\Users\\Lin\\AppData\\Local\\AnthropicClaude\\Update.exe",
            "C:\\Program Files\\WindowsApps\\Claude_20.3155.1.0_arm64__pzs8sxrjxfjjc\\app\\resources\\cowork-svc.exe",
            "C:\\Program Files\\WindowsApps\\OpenAI.Codex_26.1218.6710.0_x64__2p2nqsd0c76g0\\app\\resources\\codex.exe",
            "C:\\Program Files\\WindowsApps\\OpenAI.Codex_26.1218.6710.0_x64__2p2nqsd0c76g0\\app\\resources\\codex-windows-sandbox-service.exe",
        ] {
            assert!(!is(DesktopApp::Claude, path), "{path}");
            assert!(!is(DesktopApp::ChatGpt, path), "{path}");
        }
    }

    #[test]
    fn only_the_first_process_of_a_program_is_asked_to_quit() {
        assert_eq!(
            main_processes(&[(6100, 8524), (1248, 6100), (4484, 1248)]),
            [6100]
        );
        assert!(main_processes(&[]).is_empty());
    }
}
