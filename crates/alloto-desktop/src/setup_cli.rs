//! `alloto-desktop configure|undo`: the native setup CLI entry points.
//!
//! A parsed request maps onto the established setup-core types:
//!
//! * `configure --client ID [--wsl DISTRO] --key-stdin` checks the shared pure
//!   support policy and host rule for the requested scope, then reads the key
//!   from standard input (never from an argument), fetches the model catalog,
//!   and configures the one requested target.
//! * `undo --client ID [--wsl DISTRO]` selects that one target; `undo --all`
//!   selects every target Alloto recorded.
//!
//! A WSL target is only ever the named distribution: nothing here rebuilds it
//! as a native target, and `undo --all` stays one whole selection rather than
//! expanding into per-distribution targets. Target and scope preflight run
//! before standard input is read, so an unknown client, an unsupported client,
//! a host that cannot write WSL, or a distribution the core does not know
//! never receives a key. Earlier native Codex chats are synced only for a
//! native target (or an `--all` undo whose report is not WSL-only); a WSL-only
//! configure or undo never touches unrelated native Codex state.
//!
//! Two independent gates open setup writes together: the compile-time
//! constant below, and the matching gate inside `alloto_core::setup`. The
//! reviewed activation also lands the isolation and owner-only recovery
//! evidence. The production route keeps the immutable HTTPS model endpoint and
//! is read-only on a platform the Core executor cannot mutate.
//!
//! A build compiled with the explicit `test-endpoint` feature does not reach
//! production: `configure` and `undo` both require the four GitHub-hosted
//! macOS or Windows markers with the matching ARM64 or X64 architecture, a bare
//! nonzero `ALLOTO_TEST_ENDPOINT_PORT`, and the
//! shared Core proof of the disposable `RUNNER_TEMP/alloto-installed-smoke-*`
//! root. `configure` uses only the fixed literal loopback endpoint. A missing
//! or malformed marker, an unvalidated root, or an ambient client-directory
//! override closes the route before standard input is read, before a target is
//! resolved, and before any file or network access, so a test build never
//! falls back to production, the real home, or an arbitrary URL.
//!
//! The validated root is passed to the Core instead of being discarded. Every
//! client, store, and recovery path on the acceptance route comes from that
//! root's synthetic home and Core state, so a Windows acceptance process never
//! falls back to a Known Folder or the real profile.
//!
//! `--key-stdin` reads a non-interactive pipe or file only. A terminal is
//! rejected before the first byte is read or any request is made, so a typed
//! key is never left visible by terminal echo.

use std::ffi::OsString;
use std::io::{self, IsTerminal, Read};

use alloto_core::models::{self, MAX_KEY_BYTES};
use alloto_core::setup::{self, ApiKey, ErrorCode, Issue, Report, Selection, Target};
use zeroize::Zeroizing;

use crate::cli::{self, Command, ConfigureRequest, UndoRequest};

const WRITES_DISABLED: &str =
    "Setup writes are disabled in this build; no configuration was read or changed.";

/// The largest raw standard-input payload: the shared key limit plus the one
/// line ending (`"\n"` or `"\r\n"`) that a pipe or editor may add. A longer
/// payload is rejected, never truncated.
const RAW_KEY_LIMIT: usize = MAX_KEY_BYTES + 2;

/// Whether this build may perform setup writes.
///
/// A compile-time constant rather than a runtime setting: no argument,
/// environment variable or user preference can turn it on. The reviewed
/// activation opens this gate, the gate inside `alloto_core::setup`, and the
/// evidence together. A `test-endpoint` build additionally requires the
/// hosted loopback guard below.
const SETUP_WRITES_AVAILABLE: bool = true;

/// The closed test-build route reports the same unavailable posture as a
/// disabled build, but names the missing guard so an acceptance log is honest.
#[cfg(feature = "test-endpoint")]
const TEST_WRITES_CLOSED: &str = "Test-build setup writes require the GitHub-hosted macOS or Windows ARM64 or X64 markers and a nonzero \
     ALLOTO_TEST_ENDPOINT_PORT; no configuration was read or changed.";

/// Run `configure` or `undo` with the arguments after the executable name.
pub fn run(args: &[OsString]) -> i32 {
    emit(report(args))
}

fn report(args: &[OsString]) -> Report {
    match cli::parse(args) {
        Ok(command) => dispatch(&command),
        Err(error) => Report::failed(
            error.command(),
            Issue::new(ErrorCode::InvalidConfig, error.message()),
        ),
    }
}

/// The only route a parsed request takes: the disabled report, or the live
/// setup core after the build's one compile-time, platform, and test-endpoint
/// guard.
fn dispatch(command: &Command) -> Report {
    if !SETUP_WRITES_AVAILABLE {
        return unavailable(command);
    }
    // A `test-endpoint` build has no production write route. Selection proves
    // the hosted markers, port, and disposable root before any IO, and the
    // validated root is carried into the mutation. The production build keeps
    // the Core platform authority, which answers before target resolution.
    #[cfg(feature = "test-endpoint")]
    let selected = LiveSetup::select();
    #[cfg(not(feature = "test-endpoint"))]
    let selected = {
        if !setup::mutations_supported() {
            return Report::failed(command_name(command), platform_read_only());
        }
        LiveSetup::select()
    };
    match selected {
        Ok(backend) => perform(command, &backend),
        Err(issue) => Report::failed(command_name(command), issue),
    }
}

fn command_name(command: &Command) -> &'static str {
    match command {
        Command::Configure(_) => "configure",
        Command::Undo(_) => "undo",
    }
}

#[cfg(not(feature = "test-endpoint"))]
fn platform_read_only() -> Issue {
    Issue::new(
        ErrorCode::UnsupportedReplace,
        "Setup writes are not supported on this platform; no configuration was read or changed.",
    )
}

/// The live route to `alloto_core::setup::{configure, undo}`.
fn perform(command: &Command, backend: &dyn SetupBackend) -> Report {
    match command {
        Command::Configure(request) => {
            // A terminal would echo each typed byte. Refuse before the first
            // read and before any request; only a pipe or file is accepted.
            if let Err(issue) = require_noninteractive(io::stdin().is_terminal()) {
                return Report::failed("configure", issue);
            }
            let mut input = direct_stdin();
            configure_with(request, &mut input, backend)
        }
        Command::Undo(request) => undo_with(request, backend),
    }
}

/// Reject an interactive standard input before any byte is read or any request
/// is made. This is pure so it can be tested without a terminal.
fn require_noninteractive(is_terminal: bool) -> Result<(), Issue> {
    if is_terminal {
        Err(Issue::new(
            ErrorCode::PermissionDenied,
            "The API key must be piped to standard input; an interactive terminal is not read.",
        ))
    } else {
        Ok(())
    }
}

/// The model transport selected once per request before any file or standard
/// input access. Production keeps the immutable HTTPS route.
#[derive(Debug)]
enum ModelRoute {
    #[cfg(not(feature = "test-endpoint"))]
    Production,
    #[cfg(feature = "test-endpoint")]
    Loopback(models::Endpoint),
}

/// The setup operations the CLI can reach. Tests substitute a recording
/// backend so routing can be proven without a client file, credential, or
/// network write.
trait SetupBackend {
    /// Validate a named target before standard input is read or any request
    /// is made. The default is the shared pure support policy; the live route
    /// sends a WSL target through the core's public scoped preflight helper
    /// (host rule, registration identity, and hosted fixture proof where the
    /// build requires it). No implementation starts a distribution or reads a
    /// key here.
    fn preflight(&self, target: &Target) -> Result<(), Issue> {
        setup::supported(target)
    }

    fn fetch_models(&self, key: &setup::ApiKey) -> Result<setup::Catalog, Issue>;

    fn configure(
        &self,
        key: &setup::ApiKey,
        catalog: &setup::Catalog,
        targets: &[setup::Target],
    ) -> setup::Report;

    fn undo(&self, selection: setup::Selection) -> setup::Report;

    /// Sync earlier native Codex chats after a configure/undo that includes a
    /// native target. The default is a no-op so synthetic recording backends
    /// can prove the invocation route never performs an unrelated native
    /// Codex mutation for a WSL-only target.
    fn sync_native_codex_chats(&self) {}
}

struct LiveSetup {
    route: ModelRoute,
    #[cfg(feature = "test-endpoint")]
    root: alloto_core::setup::hosted::HostedRoot,
}

impl LiveSetup {
    /// Production selects HTTPS directly. The explicit test feature instead
    /// requires the one shared hosted guard, proves the disposable root, and
    /// keeps that exact root for the mutation. A closed guard returns before
    /// standard input, the network, or any setup IO.
    fn select() -> Result<Self, Issue> {
        #[cfg(feature = "test-endpoint")]
        {
            let (route, root) = guarded_route(
                alloto_desktop::ui::ordinary::hosted_test_endpoint_port(),
                alloto_core::setup::hosted::HostedRoot::validate,
            )?;
            Ok(Self { route, root })
        }
        #[cfg(not(feature = "test-endpoint"))]
        {
            Ok(Self {
                route: ModelRoute::Production,
            })
        }
    }
}

/// The compiled test build accepts only the shared hosted guard's port and a
/// validated Core root, and returns both. The root proof runs only after the
/// markers and port are present, so a closed guard touches no file. No
/// production route is a variant here, so a closed guard cannot fall back.
#[cfg(feature = "test-endpoint")]
fn guarded_route(
    port: Option<u16>,
    root: impl FnOnce() -> Result<alloto_core::setup::hosted::HostedRoot, Issue>,
) -> Result<(ModelRoute, alloto_core::setup::hosted::HostedRoot), Issue> {
    let port = port.ok_or_else(|| Issue::new(ErrorCode::PermissionDenied, TEST_WRITES_CLOSED))?;
    let root = root()?;
    let route = test_route(Some(port))?;
    Ok((route, root))
}

/// Build only the fixed literal loopback endpoint for a nonzero port. No
/// production route is a variant here.
#[cfg(feature = "test-endpoint")]
fn test_route(port: Option<u16>) -> Result<ModelRoute, Issue> {
    let port = port.ok_or_else(|| Issue::new(ErrorCode::PermissionDenied, TEST_WRITES_CLOSED))?;
    let endpoint = models::Endpoint::test_loopback(port).map_err(setup_issue)?;
    Ok(ModelRoute::Loopback(endpoint))
}

impl SetupBackend for LiveSetup {
    fn preflight(&self, target: &Target) -> Result<(), Issue> {
        match &target.scope {
            setup::Scope::Wsl { .. } => alloto_core::install::preflight_wsl_target(target),
            setup::Scope::Native => setup::supported(target),
        }
    }

    fn fetch_models(&self, key: &setup::ApiKey) -> Result<setup::Catalog, Issue> {
        let catalog = match &self.route {
            #[cfg(not(feature = "test-endpoint"))]
            ModelRoute::Production => setup::fetch_models(key),
            #[cfg(feature = "test-endpoint")]
            ModelRoute::Loopback(endpoint) => {
                models::fetch_models_at(key, endpoint).map_err(setup_issue)
            }
        }?;
        // Some clients get a list of their own; without it they keep working.
        Ok(models::with_client_lists(key, catalog))
    }

    fn configure(
        &self,
        key: &setup::ApiKey,
        catalog: &setup::Catalog,
        targets: &[setup::Target],
    ) -> setup::Report {
        // The acceptance route passes the exact validated root into the core;
        // production uses the immutable OS-home route.
        #[cfg(feature = "test-endpoint")]
        let report = setup::configure_hosted(&self.root, key, catalog, targets);
        #[cfg(not(feature = "test-endpoint"))]
        let report = setup::configure(key, catalog, targets);
        report
    }

    fn undo(&self, selection: setup::Selection) -> setup::Report {
        #[cfg(feature = "test-endpoint")]
        let report = setup::undo_hosted(&self.root, selection);
        #[cfg(not(feature = "test-endpoint"))]
        let report = setup::undo(selection);
        report
    }

    fn sync_native_codex_chats(&self) {
        sync_codex_chats();
    }
}

/// Earlier Codex chats follow the choice made in the window. One that cannot
/// change now is not a failed write: the window tries again when it opens.
fn sync_codex_chats() {
    let _ = setup::sync_codex_chats(None, None);
}

fn configure_with(
    request: &ConfigureRequest,
    input: &mut impl Read,
    backend: &dyn SetupBackend,
) -> Report {
    let (target, key) = match prepare_configure(request, input, backend) {
        Ok(prepared) => prepared,
        Err(issue) => return Report::failed("configure", issue),
    };
    let catalog = match backend.fetch_models(&key) {
        Ok(catalog) => catalog,
        Err(issue) => return Report::failed("configure", issue),
    };
    let native = matches!(target.scope, setup::Scope::Native);
    let report = backend.configure(&key, &catalog, std::slice::from_ref(&target));
    // Earlier Codex chats follow the choice made in the window. A WSL-only
    // target must not touch unrelated native Codex state.
    if native {
        backend.sync_native_codex_chats();
    }
    report
}

/// A stateless reader so constructing it before target preflight does no I/O.
#[cfg(not(windows))]
struct DirectStdin;

#[cfg(not(windows))]
fn direct_stdin() -> impl Read {
    DirectStdin
}

#[cfg(not(windows))]
impl Read for DirectStdin {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            use std::ffi::{c_int, c_void};

            const STDIN_FILENO: c_int = 0;
            unsafe extern "C" {
                fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
            }

            // Bypass Rust's shared stdin read-ahead buffer. SAFETY: the slice
            // is writable for its length; POSIX read retains neither the
            // pointer nor ownership of fd 0 and errors if the descriptor is invalid.
            let count = unsafe { read(STDIN_FILENO, buffer.as_mut_ptr().cast(), buffer.len()) };
            if count < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(count as usize)
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            // Other platforms keep their existing non-interactive standard
            // input behavior; `require_noninteractive` already refused a
            // terminal before this reader.
            io::stdin().read(buffer)
        }
    }
}

/// A direct source constructed only when the first read is requested, after
/// terminal and target preflights have passed. The source is opened once and
/// reused for the rest of the bounded read.
#[cfg(any(windows, test))]
struct DeferredReader<F, R> {
    open: F,
    source: Option<R>,
}

#[cfg(any(windows, test))]
impl<F, R> DeferredReader<F, R>
where
    F: FnMut() -> io::Result<R>,
    R: Read,
{
    fn new(open: F) -> Self {
        Self { open, source: None }
    }
}

#[cfg(any(windows, test))]
impl<F, R> Read for DeferredReader<F, R>
where
    F: FnMut() -> io::Result<R>,
    R: Read,
{
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let source = match &mut self.source {
            Some(source) => source,
            None => {
                let opened = (self.open)()?;
                self.source.insert(opened)
            }
        };
        source.read(buffer)
    }
}

/// Windows reads from a private duplicate of the standard-input handle instead
/// of `io::Stdin`, whose shared read-ahead buffer could retain key bytes. The
/// handle is duplicated only on the first read, converted to `std::fs::File`,
/// and read directly into the caller's bounded `Zeroizing` slice. A duplication
/// or read error is returned to the bounded reader; there is no fallback.
#[cfg(windows)]
fn direct_stdin() -> impl Read {
    use std::os::windows::io::AsHandle;

    DeferredReader::new(|| {
        let stdin = io::stdin();
        let handle = stdin.as_handle().try_clone_to_owned()?;
        Ok(std::fs::File::from(handle))
    })
}

/// Validate the request against the shared preflight, then read the key from
/// the bounded reader. An unsupported client, a host that cannot write the
/// named WSL distribution, an unknown distribution, or an invalid target is
/// rejected before any standard input is consumed, so a secret is never read
/// for a request the core cannot apply. The target is never widened or
/// rewritten as native.
fn prepare_configure(
    request: &ConfigureRequest,
    input: &mut impl Read,
    backend: &dyn SetupBackend,
) -> Result<(Target, ApiKey), Issue> {
    let target = target(&request.client, request.wsl.as_deref())?;
    backend.preflight(&target)?;
    let key = read_key_from(input)?;
    Ok((target, key))
}

fn undo_with(request: &UndoRequest, backend: &dyn SetupBackend) -> Report {
    let selection = match selection(request) {
        Ok(selection) => selection,
        Err(issue) => return Report::failed("undo", issue),
    };
    if let Err(issue) = check_selection(&selection, backend) {
        return Report::failed("undo", issue);
    }
    let all = matches!(selection, setup::Selection::All);
    let native_targets = match &selection {
        setup::Selection::All => false,
        setup::Selection::Targets(targets) => targets
            .iter()
            .any(|target| matches!(target.scope, setup::Scope::Native)),
    };
    let report = backend.undo(selection);
    // Preserve the existing native Codex chat sync for a native target and for
    // an `--all` undo that may include native records, but a WSL-only target or
    // an `--all` report that names only WSL rows never touches native Codex
    // state.
    let sync_native = if all {
        !report_has_only_wsl_rows(&report)
    } else {
        native_targets
    };
    if sync_native {
        backend.sync_native_codex_chats();
    }
    report
}

/// Whether an undo report names at least one row and every row is a WSL
/// scope. An empty report (nothing named) keeps the existing sync behavior.
fn report_has_only_wsl_rows(report: &setup::Report) -> bool {
    !report.results.is_empty()
        && report
            .results
            .iter()
            .all(|row| row.scope.starts_with("wsl:"))
}

/// Apply the shared preflight to a selection of user-named targets before the
/// core resolves a home directory. `--all` discovers its own recorded targets,
/// so it has nothing to check here and stays one whole selection; it never
/// expands into per-distribution targets that could start a stopped one.
fn check_selection(selection: &Selection, backend: &dyn SetupBackend) -> Result<(), Issue> {
    match selection {
        Selection::All => Ok(()),
        Selection::Targets(targets) => targets
            .iter()
            .try_for_each(|target| backend.preflight(target)),
    }
}

/// Read the key from standard input, the only acquisition path the CLI
/// contract offers. The buffer is bounded before anything is allocated to
/// end-of-file, and it is cleared on every outcome: a short or failed read, an
/// over-long payload, invalid text, or a rejected key.
fn read_key_from(input: &mut impl Read) -> Result<ApiKey, Issue> {
    // One extra byte detects overflow. Every read writes into this allocation.
    let mut raw = Zeroizing::new(vec![0; RAW_KEY_LIMIT + 1]);
    let mut used = 0;
    while used < raw.len() {
        match input.read(&mut raw[used..]) {
            Ok(0) => break,
            Ok(count) => used += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                return Err(Issue::new(
                    ErrorCode::PermissionDenied,
                    "The API key could not be read from standard input.",
                ));
            }
        }
    }
    if used > RAW_KEY_LIMIT {
        return Err(too_long());
    }
    let text = std::str::from_utf8(&raw[..used])
        .map_err(|_| Issue::new(ErrorCode::InvalidKey, "The API key is not valid text."))?;
    ApiKey::parse(text.to_owned()).map_err(setup_issue)
}

/// The same rejection `ApiKey::parse` applies to a key over the shared limit,
/// used when the raw payload itself is over the allowance. A test compares it
/// with the core message so the two cannot drift.
fn too_long() -> Issue {
    Issue::new(ErrorCode::InvalidKey, "The API key is too long.")
}

/// Widen a fixed, redacted model-client error onto the setup report's code
/// set, matching the mapping the setup core applies to `fetch_models`. The
/// message is already free of the key and transport bytes, so it is carried
/// as-is.
fn setup_issue(issue: models::Issue) -> Issue {
    let code = match issue.code {
        models::ErrorCode::InvalidKey => ErrorCode::InvalidKey,
        models::ErrorCode::Network => ErrorCode::Network,
        models::ErrorCode::NoModels => ErrorCode::NoModels,
        models::ErrorCode::InvalidConfig => ErrorCode::InvalidConfig,
    };
    Issue::new(code, issue.message)
}

/// Map one parsed request onto a core target. The core validates the client id
/// and the WSL distribution before any filesystem access and never echoes a
/// rejected value.
fn target(client: &str, wsl: Option<&str>) -> Result<Target, Issue> {
    match wsl {
        Some(distro) => Target::wsl(client, distro),
        None => Target::native(client),
    }
}

/// `undo --all` stays one whole selection; `undo --client` is exactly one
/// explicit target, the same scope shape `status` reports rows in.
fn selection(request: &UndoRequest) -> Result<Selection, Issue> {
    match request {
        UndoRequest::All => Ok(Selection::All),
        UndoRequest::Client { client, wsl } => {
            Ok(Selection::Targets(vec![target(client, wsl.as_deref())?]))
        }
    }
}

/// The only route a parsed write request can take while writes are disabled.
fn unavailable(command: &Command) -> Report {
    let command = match command {
        Command::Configure(_) => "configure",
        Command::Undo(_) => "undo",
    };
    Report::failed(
        command,
        Issue::new(ErrorCode::PermissionDenied, WRITES_DISABLED),
    )
}

fn emit(report: Report) -> i32 {
    let code = report.exit_code();
    match serde_json::to_string(&report) {
        Ok(json) => {
            println!("{json}");
            code
        }
        Err(_) => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        SetupBackend, check_selection, configure_with, prepare_configure, read_key_from, report,
        require_noninteractive, selection, target, undo_with,
    };
    use crate::cli::{ConfigureRequest, UndoRequest};
    use alloto_core::models::{ApiKey, MAX_KEY_BYTES};
    use alloto_core::setup::{self, ErrorCode, Selection, Target};
    use std::ffi::OsString;
    use std::io::{self, Read};
    use std::sync::Mutex;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn the_second_gate_is_open_in_this_build() {
        assert!(
            super::SETUP_WRITES_AVAILABLE,
            "the reviewed activation opens the CLI gate with the core gate"
        );
    }

    #[test]
    fn a_terminal_stdin_is_rejected_before_any_read() {
        // A terminal would echo a typed key; only a non-interactive pipe or
        // file is accepted. The refusal happens before `read_key_from`.
        assert!(require_noninteractive(false).is_ok());
        let issue = require_noninteractive(true).expect_err("a terminal is refused");
        assert_eq!(issue.code, ErrorCode::PermissionDenied);
        assert!(issue.message.contains("piped"));
        assert!(!issue.message.contains("sk-"));
    }

    /// A backend that records every preflight and route step. It accepts the
    /// pure policy only when no preflight issue is set, so the CLI's own
    /// ordering and exact-target routing can be proven without a real client
    /// file, credential, or network request.
    struct WslRouteBackend {
        preflight_issue: Option<setup::Issue>,
        undo_all_wsl_rows: bool,
        calls: Mutex<Vec<String>>,
        selections: Mutex<Vec<setup::Selection>>,
    }

    impl WslRouteBackend {
        fn accepting() -> Self {
            Self {
                preflight_issue: None,
                undo_all_wsl_rows: false,
                calls: Mutex::new(Vec::new()),
                selections: Mutex::new(Vec::new()),
            }
        }

        fn accepting_all_wsl() -> Self {
            Self {
                undo_all_wsl_rows: true,
                ..Self::accepting()
            }
        }

        fn rejecting(issue: setup::Issue) -> Self {
            Self {
                preflight_issue: Some(issue),
                undo_all_wsl_rows: false,
                calls: Mutex::new(Vec::new()),
                selections: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("route log").clone()
        }
    }

    fn target_name(target: &setup::Target) -> String {
        format!("{}@{}", target.client.as_str(), target.scope.as_string())
    }

    impl SetupBackend for WslRouteBackend {
        fn preflight(&self, target: &setup::Target) -> Result<(), setup::Issue> {
            self.calls
                .lock()
                .expect("route log")
                .push(format!("preflight:{}", target_name(target)));
            if let Some(issue) = &self.preflight_issue {
                return Err(issue.clone());
            }
            // Stand in for the core's scoped support policy: a WSL target is
            // allowed only for a client that has a command-line adapter. The
            // desktop, extension and manual-step clients stay unsupported.
            if matches!(&target.scope, setup::Scope::Wsl { .. }) {
                let native = setup::Target::new(target.client.clone(), setup::Scope::Native);
                setup::supported(&native)?;
            }
            Ok(())
        }

        fn fetch_models(&self, key: &setup::ApiKey) -> Result<setup::Catalog, setup::Issue> {
            self.calls
                .lock()
                .expect("route log")
                .push("fetch".to_owned());
            // A catalog can only be built by the shared read-only model client;
            // this test uses the fixed literal loopback server, never production.
            let (port, server) = serve_models(r#"{"data":[{"id":"alpha","name":"Alpha"}]}"#);
            let endpoint =
                alloto_core::models::Endpoint::test_loopback(port).map_err(super::setup_issue)?;
            let catalog =
                alloto_core::models::fetch_models_at(key, &endpoint).map_err(super::setup_issue)?;
            server.join().expect("loopback server");
            Ok(catalog)
        }

        fn configure(
            &self,
            _key: &setup::ApiKey,
            _catalog: &setup::Catalog,
            targets: &[setup::Target],
        ) -> setup::Report {
            let names: Vec<String> = targets.iter().map(target_name).collect();
            self.calls
                .lock()
                .expect("route log")
                .push(format!("configure:{}", names.join(",")));
            setup::Report::with_results(
                "configure",
                targets
                    .iter()
                    .map(|target| {
                        setup::Row::new(&target.client, &target.scope, setup::RowState::Configured)
                            .with_undo(true)
                    })
                    .collect(),
            )
        }

        fn undo(&self, selection: setup::Selection) -> setup::Report {
            let all = matches!(selection, setup::Selection::All);
            let call = match &selection {
                setup::Selection::All => "undo:all".to_owned(),
                setup::Selection::Targets(targets) => {
                    let names: Vec<String> = targets.iter().map(target_name).collect();
                    format!("undo:targets:{}", names.join(","))
                }
            };
            self.calls.lock().expect("route log").push(call);
            let wsl_only = all && self.undo_all_wsl_rows;
            self.selections
                .lock()
                .expect("selection log")
                .push(selection);
            if wsl_only {
                let codex = setup::ClientId::parse("codex").expect("registered");
                let scope = setup::Scope::wsl("Ubuntu-22.04").expect("valid scope");
                return setup::Report::with_results(
                    "undo",
                    vec![setup::Row::new(
                        &codex,
                        &scope,
                        setup::RowState::NotConfigured,
                    )],
                );
            }
            setup::Report::new("undo")
        }

        fn sync_native_codex_chats(&self) {
            self.calls
                .lock()
                .expect("route log")
                .push("sync-native-codex-chats".to_owned());
        }
    }

    /// Records the route arguments and never touches a client file, credential,
    /// or network.
    struct RecordingBackend {
        calls: Mutex<Vec<String>>,
        fetch_issue: setup::Issue,
    }

    impl RecordingBackend {
        fn rejecting_fetch() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                fetch_issue: setup::Issue::new(
                    setup::ErrorCode::NoModels,
                    "synthetic fetch failure",
                ),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("route log").clone()
        }
    }

    impl SetupBackend for RecordingBackend {
        fn fetch_models(&self, _key: &setup::ApiKey) -> Result<setup::Catalog, setup::Issue> {
            self.calls
                .lock()
                .expect("route log")
                .push("fetch".to_owned());
            Err(self.fetch_issue.clone())
        }

        fn configure(
            &self,
            _key: &setup::ApiKey,
            _catalog: &setup::Catalog,
            targets: &[setup::Target],
        ) -> setup::Report {
            self.calls
                .lock()
                .expect("route log")
                .push(format!("configure:{}", targets.len()));
            setup::Report::new("configure")
        }

        fn undo(&self, selection: setup::Selection) -> setup::Report {
            let call = match &selection {
                setup::Selection::All => "undo:all".to_owned(),
                setup::Selection::Targets(targets) => {
                    format!("undo:targets:{}", targets.len())
                }
            };
            self.calls.lock().expect("route log").push(call);
            setup::Report::new("undo")
        }
    }

    #[test]
    fn configure_preflights_then_fetches_the_bounded_key_before_routing() {
        let backend = RecordingBackend::rejecting_fetch();
        let mut input = io::Cursor::new(b"sk-test\n".to_vec());
        let report = configure_with(
            &ConfigureRequest {
                client: "claude-code".to_owned(),
                wsl: None,
            },
            &mut input,
            &backend,
        );

        assert_eq!(report.command, "configure");
        assert_eq!(report.exit_code(), 1);
        assert!(report.results.is_empty());
        assert_eq!(
            report.error.expect("fetch failure is reported").code,
            ErrorCode::NoModels
        );
        assert_eq!(
            backend.calls(),
            vec!["fetch"],
            "the fetch runs once and configure is not called without a catalog"
        );
    }

    #[test]
    fn configure_rejects_an_unsupported_target_before_reading_or_fetching() {
        struct NoRead;
        impl Read for NoRead {
            fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
                panic!("standard input must not be read");
            }
        }

        let backend = WslRouteBackend::rejecting(setup::Issue::new(
            ErrorCode::UnsupportedReplace,
            "WSL setup is not available in this build; the native target was not changed.",
        ));
        let report = configure_with(
            &ConfigureRequest {
                client: "codex".to_owned(),
                wsl: Some("Ubuntu".to_owned()),
            },
            &mut NoRead,
            &backend,
        );
        assert_eq!(
            report.error.as_ref().expect("unsupported WSL").code,
            ErrorCode::UnsupportedReplace
        );
        assert_eq!(
            backend.calls(),
            vec!["preflight:codex@wsl:Ubuntu"],
            "no fetch or configure ran"
        );
    }

    #[test]
    fn undo_all_routes_the_whole_selection_without_rebuilding_rows() {
        let backend = RecordingBackend::rejecting_fetch();
        let report = undo_with(&UndoRequest::All, &backend);

        assert_eq!(report.command, "undo");
        assert_eq!(report.exit_code(), 0);
        assert!(report.results.is_empty());
        assert_eq!(backend.calls(), vec!["undo:all"]);
    }

    #[test]
    fn undo_one_routes_only_the_validated_target() {
        let backend = RecordingBackend::rejecting_fetch();
        let report = undo_with(
            &UndoRequest::Client {
                client: "codex".to_owned(),
                wsl: None,
            },
            &backend,
        );

        assert_eq!(report.command, "undo");
        assert_eq!(backend.calls(), vec!["undo:targets:1"]);
    }

    #[test]
    fn undo_rejects_an_unsupported_target_before_reaching_the_route() {
        let backend = WslRouteBackend::rejecting(setup::Issue::new(
            ErrorCode::UnsupportedReplace,
            "WSL setup is not available in this build; the native target was not changed.",
        ));
        let report = undo_with(
            &UndoRequest::Client {
                client: "codex".to_owned(),
                wsl: Some("Ubuntu".to_owned()),
            },
            &backend,
        );
        assert_eq!(
            report.error.as_ref().expect("unsupported WSL").code,
            ErrorCode::UnsupportedReplace
        );
        assert_eq!(
            backend.calls(),
            vec!["preflight:codex@wsl:Ubuntu"],
            "the route must not be reached"
        );
    }

    #[test]
    fn an_invalid_request_also_produces_one_redacted_failure() {
        let secret = "sk-not-a-real-key";
        let report = report(&args(&[
            "configure",
            "--client",
            "claude-code",
            "--key",
            secret,
            "--key-stdin",
        ]));

        assert_eq!(report.schema_version, 1);
        assert_eq!(report.command, "configure");
        assert!(report.results.is_empty());
        assert_eq!(report.exit_code(), 1);
        assert_eq!(
            report
                .error
                .as_ref()
                .expect("a parser issue is reported")
                .code,
            ErrorCode::InvalidConfig
        );

        let json = serde_json::to_string(&report).expect("report serializes");
        assert!(!json.contains(secret));
        assert!(!json.contains("claude-code"));
    }

    #[test]
    fn a_non_unicode_argument_cannot_be_echoed() {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;

            let report = report(&[
                OsString::from("configure"),
                OsString::from("--client"),
                OsString::from_vec(vec![b'x', 0xff, b'y']),
                OsString::from("--key-stdin"),
            ]);

            assert_eq!(report.command, "configure");
            assert_eq!(report.exit_code(), 1);
            let json = serde_json::to_string(&report).expect("report serializes");
            assert!(!json.contains('\u{FFFD}'));
        }
    }

    #[test]
    fn configure_routes_to_one_native_target() {
        assert_eq!(
            target("claude-code", None).expect("valid target"),
            Target::native("claude-code").expect("registered client")
        );
        assert_eq!(
            target("codex", None).expect("valid target"),
            Target::native("codex").expect("registered client")
        );
    }

    #[test]
    fn configure_routes_to_one_wsl_target() {
        assert_eq!(
            target("codex", Some("Ubuntu")).expect("valid target"),
            Target::wsl("codex", "Ubuntu").expect("valid target")
        );
    }

    #[test]
    fn undo_all_routes_to_the_whole_selection() {
        assert_eq!(
            selection(&UndoRequest::All).expect("valid selection"),
            Selection::All
        );
    }

    #[test]
    fn undo_one_routes_to_exactly_one_target() {
        assert_eq!(
            selection(&UndoRequest::Client {
                client: "claude-code".to_owned(),
                wsl: None,
            })
            .expect("valid selection"),
            Selection::Targets(vec![
                Target::native("claude-code").expect("registered client")
            ])
        );
        assert_eq!(
            selection(&UndoRequest::Client {
                client: "codex".to_owned(),
                wsl: Some("Ubuntu".to_owned()),
            })
            .expect("valid selection"),
            Selection::Targets(vec![Target::wsl("codex", "Ubuntu").expect("valid target")])
        );
    }

    #[test]
    fn an_unknown_client_is_rejected_without_echo() {
        let issue = target("not-a-client", None).expect_err("client must be registered");
        assert_eq!(issue.code, ErrorCode::InvalidConfig);
        assert_eq!(issue.message, "Unknown client id.");
        assert!(!format!("{issue:?}").contains("not-a-client"));
    }

    #[test]
    fn an_unsafe_wsl_distribution_is_rejected_without_echo() {
        let issue = target("codex", Some("../escape")).expect_err("distro must be one component");
        assert_eq!(issue.code, ErrorCode::UnsafePath);
        assert!(!format!("{issue:?}").contains("../escape"));
    }

    #[test]
    fn an_unknown_client_is_rejected_before_standard_input_is_read() {
        // Target preflight rejects an unregistered client before the reader or
        // the model route is constructed, so the value is never echoed.
        let backend = RecordingBackend::rejecting_fetch();
        let report = configure_with(
            &ConfigureRequest {
                client: "not-a-client".to_owned(),
                wsl: None,
            },
            &mut io::empty(),
            &backend,
        );

        let issue = report
            .error
            .as_ref()
            .expect("the target preflight reports an issue");
        assert_eq!(issue.code, ErrorCode::InvalidConfig);
        assert_eq!(issue.message, "Unknown client id.");
        assert!(backend.calls().is_empty());
        let json = serde_json::to_string(&report).expect("report serializes");
        assert!(!json.contains("not-a-client"));
    }

    /// A reader that fails the test if a disabled or unsupported request
    /// reaches standard input.
    struct NoRead;

    impl Read for NoRead {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            panic!("standard input must not be read");
        }
    }

    /// A pipe that yields bytes and then closes mid-key.
    struct PartialThenFail {
        bytes: Vec<u8>,
        sent: bool,
    }

    impl Read for PartialThenFail {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.sent {
                return Err(io::Error::other("pipe closed"));
            }
            self.sent = true;
            let count = buffer.len().min(self.bytes.len());
            buffer[..count].copy_from_slice(&self.bytes[..count]);
            Ok(count)
        }
    }

    fn configure_request(client: &str, wsl: Option<&str>) -> ConfigureRequest {
        ConfigureRequest {
            client: client.to_owned(),
            wsl: wsl.map(str::to_owned),
        }
    }

    #[test]
    fn a_key_with_one_line_ending_is_accepted() {
        for ending in ["\n", "\r\n"] {
            let mut input = io::Cursor::new(format!("sk-test{ending}").into_bytes());
            let key = read_key_from(&mut input).expect("a piped key is accepted");
            assert_eq!(format!("{key:?}"), "ApiKey(<redacted>)");
        }
    }

    #[test]
    fn the_longest_key_plus_a_line_ending_fits_the_bound() {
        let payload = format!("{}{}", "a".repeat(MAX_KEY_BYTES), "\r\n");
        let mut input = io::Cursor::new(payload.into_bytes());
        assert!(read_key_from(&mut input).is_ok());
    }

    #[test]
    fn input_over_the_allowance_is_rejected_not_truncated() {
        let payload = "a".repeat(MAX_KEY_BYTES + 16);
        let mut input = io::Cursor::new(payload.into_bytes());
        let error = read_key_from(&mut input).expect_err("over-long input is rejected");
        assert_eq!(input.position(), (MAX_KEY_BYTES + 3) as u64);
        assert_eq!(error.code, ErrorCode::InvalidKey);
        let canonical = ApiKey::parse("a".repeat(MAX_KEY_BYTES + 1)).expect_err("core rejects");
        assert_eq!(error.message, canonical.message);
    }

    #[test]
    fn a_failed_read_after_partial_input_does_not_echo_it() {
        let mut input = PartialThenFail {
            bytes: b"sk-partial-secret".to_vec(),
            sent: false,
        };
        let error = read_key_from(&mut input).expect_err("a failed read is reported");
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert!(!error.message.contains("sk-partial"));
        assert!(!format!("{error:?}").contains("sk-partial"));
    }

    #[test]
    fn a_deferred_direct_reader_opens_only_on_first_read_and_reads_into_the_caller_buffer() {
        let opens = std::rc::Rc::new(std::cell::Cell::new(0));
        let counted = std::rc::Rc::clone(&opens);
        let mut input = super::DeferredReader::new(move || {
            counted.set(counted.get() + 1);
            Ok::<_, io::Error>(io::Cursor::new(b"sk-test\n".to_vec()))
        });

        assert_eq!(
            opens.get(),
            0,
            "construction must not access standard input before preflight"
        );
        let mut first = [0u8; 3];
        assert_eq!(input.read(&mut first).expect("first read"), 3);
        assert_eq!(&first, b"sk-");
        let mut rest = [0u8; 16];
        let count = input.read(&mut rest).expect("second read");
        assert_eq!(&rest[..count], b"test\n");
        assert_eq!(opens.get(), 1, "the direct source opens once and is reused");
    }

    #[test]
    fn a_deferred_open_failure_keeps_the_redacted_read_error() {
        let secret = "fixture-secret-material";
        let opens = std::rc::Rc::new(std::cell::Cell::new(0));
        let counted = std::rc::Rc::clone(&opens);
        let mut input = super::DeferredReader::new(move || -> io::Result<io::Cursor<Vec<u8>>> {
            counted.set(counted.get() + 1);
            Err(io::Error::other(format!("synthetic open failure {secret}")))
        });

        let error = read_key_from(&mut input).expect_err("open failure is reported");
        assert_eq!(opens.get(), 1, "there is no fallback to a second source");
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert_eq!(
            error.message,
            "The API key could not be read from standard input."
        );
        assert!(!format!("{error:?}").contains(secret));
    }

    #[test]
    fn non_utf8_input_is_rejected_without_echo() {
        let mut input = io::Cursor::new(vec![b's', b'k', b'-', 0xff, 0xfe]);
        let error = read_key_from(&mut input).expect_err("invalid text is rejected");
        assert_eq!(error.code, ErrorCode::InvalidKey);
        assert_eq!(error.message, "The API key is not valid text.");
        assert!(!format!("{error:?}").contains('\u{FFFD}'));
    }

    #[test]
    fn wsl_is_rejected_before_standard_input_is_read() {
        // A route that cannot write WSL refuses the named target before a key
        // is consumed, and never falls back to the native client.
        let backend = WslRouteBackend::rejecting(setup::Issue::new(
            ErrorCode::UnsupportedReplace,
            "WSL setup is not available in this build; the native target was not changed.",
        ));
        let error = prepare_configure(
            &configure_request("codex", Some("Ubuntu")),
            &mut NoRead,
            &backend,
        )
        .expect_err("WSL has no native fallback");
        assert_eq!(error.code, ErrorCode::UnsupportedReplace);
        assert!(
            error.message.contains("native target was not changed"),
            "{:?}",
            error.message
        );
        assert_eq!(
            backend.calls(),
            vec!["preflight:codex@wsl:Ubuntu"],
            "only preflight ran; no key, fetch, or write was reached"
        );
    }

    #[test]
    fn a_registered_but_unimplemented_client_is_rejected_before_standard_input_is_read() {
        let backend = RecordingBackend::rejecting_fetch();
        let error = prepare_configure(&configure_request("cursor", None), &mut NoRead, &backend)
            .expect_err("no adapter");
        assert_eq!(error.code, ErrorCode::InvalidConfig);
        assert_eq!(error.message, "This client is not supported yet.");
        assert!(backend.calls().is_empty());
    }

    #[test]
    fn a_supported_native_request_reads_the_bounded_key() {
        let backend = RecordingBackend::rejecting_fetch();
        let mut input = io::Cursor::new(b"sk-test\n".to_vec());
        let (target, _key) = prepare_configure(
            &configure_request("claude-code", None),
            &mut input,
            &backend,
        )
        .expect("supported native request");
        assert_eq!(
            target,
            Target::native("claude-code").expect("registered client")
        );
    }

    #[test]
    fn an_unknown_wsl_distribution_is_rejected_before_the_key_or_fetch() {
        let backend = WslRouteBackend::rejecting(setup::Issue::new(
            ErrorCode::UnsupportedReplace,
            "The WSL distribution is not registered.",
        ));
        let report = configure_with(
            &configure_request("claude-code", Some("Missing-Distro")),
            &mut NoRead,
            &backend,
        );
        assert_eq!(
            report
                .error
                .as_ref()
                .expect("preflight issue is reported")
                .code,
            ErrorCode::UnsupportedReplace
        );
        assert_eq!(
            backend.calls(),
            vec!["preflight:claude-code@wsl:Missing-Distro"],
            "the rejection precedes the key read, fetch, and configure"
        );
        let json = serde_json::to_string(&report).expect("report serializes");
        assert!(!json.contains("Missing-Distro"));
    }

    #[test]
    fn an_unsupported_wsl_client_is_rejected_before_the_key_or_fetch() {
        let backend = WslRouteBackend::accepting();
        let report = configure_with(
            &configure_request("cursor", Some("Ubuntu-22.04")),
            &mut NoRead,
            &backend,
        );
        let issue = report
            .error
            .as_ref()
            .expect("unsupported client is reported");
        assert_eq!(issue.code, ErrorCode::InvalidConfig);
        assert_eq!(issue.message, "This client is not supported yet.");
        assert_eq!(
            backend.calls(),
            vec!["preflight:cursor@wsl:Ubuntu-22.04"],
            "the scoped support policy rejects before key read, fetch, or write"
        );
        for forbidden in ["cursor", "Ubuntu-22.04"] {
            let json = serde_json::to_string(&report).expect("report serializes");
            assert!(!json.contains(forbidden));
        }
    }

    #[test]
    fn configure_wsl_routes_only_the_named_distribution_target() {
        let backend = WslRouteBackend::accepting();
        let mut input = io::Cursor::new(b"sk-test\n".to_vec());
        let report = configure_with(
            &configure_request("claude-code", Some("Ubuntu-22.04")),
            &mut input,
            &backend,
        );
        assert_eq!(report.command, "configure");
        assert_eq!(report.exit_code(), 0);
        assert_eq!(
            backend.calls(),
            vec![
                "preflight:claude-code@wsl:Ubuntu-22.04",
                "fetch",
                "configure:claude-code@wsl:Ubuntu-22.04",
            ],
            "one named WSL target is configured; native is never substituted"
        );
        assert_eq!(
            report.results[0].scope, "wsl:Ubuntu-22.04",
            "the result keeps the distribution scope"
        );
        assert!(!backend.calls().iter().any(|call| call.contains("native")));
    }

    #[test]
    fn undo_wsl_routes_only_the_named_target_and_never_native() {
        let backend = WslRouteBackend::accepting();
        let report = undo_with(
            &UndoRequest::Client {
                client: "codex".to_owned(),
                wsl: Some("Ubuntu-22.04".to_owned()),
            },
            &backend,
        );
        assert_eq!(report.command, "undo");
        assert_eq!(
            backend.calls(),
            vec![
                "preflight:codex@wsl:Ubuntu-22.04",
                "undo:targets:codex@wsl:Ubuntu-22.04",
            ],
            "only the named WSL target is selected"
        );
        let selections = backend.selections.lock().expect("selection log").clone();
        assert_eq!(
            selections,
            vec![Selection::Targets(vec![
                Target::wsl("codex", "Ubuntu-22.04").expect("valid target")
            ])]
        );
    }

    #[test]
    fn undo_all_stays_one_whole_selection_without_expanding_wsl_targets() {
        let backend = WslRouteBackend::accepting();
        let report = undo_with(&UndoRequest::All, &backend);
        assert_eq!(report.command, "undo");
        assert_eq!(
            backend.calls(),
            vec!["undo:all", "sync-native-codex-chats"],
            "bulk undo keeps its existing native chat sync and names no WSL target"
        );
        let selections = backend.selections.lock().expect("selection log").clone();
        assert_eq!(
            selections,
            vec![Selection::All],
            "bulk undo names no per-distribution target, so it cannot start a stopped one"
        );
    }

    #[test]
    fn undo_all_with_only_wsl_rows_never_syncs_native_codex_chats() {
        let backend = WslRouteBackend::accepting_all_wsl();
        let report = undo_with(&UndoRequest::All, &backend);
        assert_eq!(report.command, "undo");
        assert_eq!(report.results.len(), 1);
        assert_eq!(report.results[0].scope, "wsl:Ubuntu-22.04");
        assert_eq!(
            backend.calls(),
            vec!["undo:all"],
            "a bulk undo whose report names only WSL rows keeps its hands off native Codex"
        );
    }

    #[test]
    fn wsl_only_configure_and_undo_never_sync_native_codex_chats() {
        let backend = WslRouteBackend::accepting();
        let mut input = io::Cursor::new(b"sk-test\n".to_vec());
        let report = configure_with(
            &configure_request("codex", Some("Ubuntu-22.04")),
            &mut input,
            &backend,
        );
        assert_eq!(report.exit_code(), 0);
        assert!(
            !backend
                .calls()
                .iter()
                .any(|call| call == "sync-native-codex-chats"),
            "a WSL-only configure must not touch native Codex chats"
        );

        let backend = WslRouteBackend::accepting();
        let report = undo_with(
            &UndoRequest::Client {
                client: "codex".to_owned(),
                wsl: Some("Ubuntu-22.04".to_owned()),
            },
            &backend,
        );
        assert_eq!(report.exit_code(), 0);
        assert!(
            !backend
                .calls()
                .iter()
                .any(|call| call == "sync-native-codex-chats"),
            "a specific WSL undo must not touch native Codex chats"
        );
    }

    #[test]
    fn native_configure_and_undo_preserve_the_native_codex_chat_sync() {
        let backend = WslRouteBackend::accepting();
        let mut input = io::Cursor::new(b"sk-test\n".to_vec());
        let report = configure_with(
            &configure_request("claude-code", None),
            &mut input,
            &backend,
        );
        assert_eq!(report.exit_code(), 0);
        assert_eq!(
            backend.calls(),
            vec![
                "preflight:claude-code@native",
                "fetch",
                "configure:claude-code@native",
                "sync-native-codex-chats",
            ]
        );

        let backend = WslRouteBackend::accepting();
        let report = undo_with(
            &UndoRequest::Client {
                client: "codex".to_owned(),
                wsl: None,
            },
            &backend,
        );
        assert_eq!(report.exit_code(), 0);
        assert_eq!(
            backend.calls(),
            vec![
                "preflight:codex@native",
                "undo:targets:codex@native",
                "sync-native-codex-chats",
            ]
        );
    }

    #[test]
    #[cfg(not(feature = "test-endpoint"))]
    fn live_wsl_preflight_uses_the_core_registration_helper_before_key_or_fetch() {
        let setup = super::LiveSetup {
            route: super::ModelRoute::Production,
        };
        // No hosted fixture/registration exists in this test process, so the
        // core's scoped preflight refuses the WSL target before NoRead is
        // touched (and before fetch/configure could run). The fixed core
        // message never echoes the distribution name.
        let error = prepare_configure(
            &configure_request("codex", Some("Ubuntu-22.04")),
            &mut NoRead,
            &setup,
        )
        .expect_err("an unproven WSL target is refused before standard input");
        assert!(!error.message.contains("Ubuntu-22.04"));

        // The core helper is WSL-scope only; a native target is never accepted
        // as a WSL preflight or redirected.
        let native = setup::Target::native("codex").expect("registered");
        let issue = alloto_core::install::preflight_wsl_target(&native)
            .expect_err("a native target is not a WSL preflight");
        assert_eq!(issue.code, ErrorCode::InvalidConfig);
        assert!(issue.message.contains("WSL scope"));
    }

    #[test]
    #[cfg(not(feature = "test-endpoint"))]
    fn undo_wsl_preflight_uses_the_core_registration_helper_before_routing() {
        let setup = super::LiveSetup {
            route: super::ModelRoute::Production,
        };
        let report = undo_with(
            &UndoRequest::Client {
                client: "codex".to_owned(),
                wsl: Some("Ubuntu-22.04".to_owned()),
            },
            &setup,
        );
        let issue = report
            .error
            .as_ref()
            .expect("an unproven WSL target is refused before the route");
        assert!(!issue.message.contains("Ubuntu-22.04"));
        assert!(report.results.is_empty());
    }

    #[test]
    fn undo_checks_the_pure_policy_before_the_route() {
        let backend = WslRouteBackend::rejecting(setup::Issue::new(
            ErrorCode::UnsupportedReplace,
            "WSL setup is not available in this build; the native target was not changed.",
        ));
        let report = undo_with(
            &UndoRequest::Client {
                client: "codex".to_owned(),
                wsl: Some("Ubuntu".to_owned()),
            },
            &backend,
        );
        assert_eq!(report.command, "undo");
        assert!(report.results.is_empty());
        assert_eq!(
            report
                .error
                .as_ref()
                .expect("policy issue is reported")
                .code,
            ErrorCode::UnsupportedReplace
        );
        assert_eq!(
            backend.calls(),
            vec!["preflight:codex@wsl:Ubuntu"],
            "the refusal precedes the undo route"
        );
    }

    #[test]
    fn undo_all_has_no_user_named_target_to_check() {
        let backend = RecordingBackend::rejecting_fetch();
        assert!(check_selection(&Selection::All, &backend).is_ok());
        let unimplemented = check_selection(
            &Selection::Targets(vec![Target::native("cursor").expect("registered client")]),
            &backend,
        )
        .expect_err("no adapter");
        assert_eq!(unimplemented.code, ErrorCode::InvalidConfig);
    }

    // --- Compiled test-endpoint guard and loopback route -------------------

    #[cfg(feature = "test-endpoint")]
    #[test]
    fn test_route_requires_the_shared_root_proof_before_a_port() {
        // A closed marker/port fails before the root proof runs, so no ambient
        // file or client override is consulted.
        let mut proofed = false;
        let issue = super::guarded_route(None, || {
            proofed = true;
            Err(setup::Issue::new(ErrorCode::UnsafePath, "synthetic root"))
        })
        .expect_err("a closed guard has no route");
        assert_eq!(issue.code, ErrorCode::PermissionDenied);
        assert!(!proofed, "a closed guard touches no root proof");

        // A valid port still fails closed when the root proof fails, and the
        // root is never discarded on the way to the mutation.
        let issue = super::guarded_route(Some(47831), || {
            Err(setup::Issue::new(
                ErrorCode::UnsafePath,
                "synthetic root refusal",
            ))
        })
        .expect_err("an invalid root closes the route");
        assert_eq!(issue.code, ErrorCode::UnsafePath);
    }

    #[cfg(feature = "test-endpoint")]
    #[test]
    fn test_feature_guard_fails_closed_without_a_hosted_port() {
        let issue = super::test_route(None).expect_err("a closed guard has no route");
        assert_eq!(issue.code, ErrorCode::PermissionDenied);
        assert_eq!(issue.message, super::TEST_WRITES_CLOSED);

        assert!(matches!(
            super::test_route(Some(47831)),
            Ok(super::ModelRoute::Loopback(_))
        ));
        assert_eq!(
            super::test_route(Some(0))
                .expect_err("zero is never a loopback port")
                .code,
            ErrorCode::InvalidConfig
        );
    }

    /// A recording backend whose fetch really goes to the fixed literal
    /// loopback server, so the CLI route is exercised without production.
    #[cfg(feature = "test-endpoint")]
    struct LoopbackBackend {
        endpoint: alloto_core::models::Endpoint,
        calls: Mutex<Vec<String>>,
        bound: std::sync::atomic::AtomicBool,
    }

    #[cfg(feature = "test-endpoint")]
    impl LoopbackBackend {
        fn new(endpoint: alloto_core::models::Endpoint) -> Self {
            Self {
                endpoint,
                calls: Mutex::new(Vec::new()),
                bound: std::sync::atomic::AtomicBool::new(false),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("route log").clone()
        }
    }

    #[cfg(feature = "test-endpoint")]
    impl SetupBackend for LoopbackBackend {
        fn fetch_models(&self, key: &setup::ApiKey) -> Result<setup::Catalog, setup::Issue> {
            let catalog = alloto_core::models::fetch_models_at(key, &self.endpoint)
                .map_err(super::setup_issue)?;
            self.bound
                .store(catalog.belongs_to(key), std::sync::atomic::Ordering::SeqCst);
            self.calls
                .lock()
                .expect("route log")
                .push("fetch".to_owned());
            Ok(catalog)
        }

        fn configure(
            &self,
            key: &setup::ApiKey,
            catalog: &setup::Catalog,
            targets: &[setup::Target],
        ) -> setup::Report {
            assert!(catalog.belongs_to(key), "the routed catalog stays bound");
            self.calls
                .lock()
                .expect("route log")
                .push(format!("configure:{}", targets.len()));
            setup::Report::new("configure")
        }

        fn undo(&self, _selection: setup::Selection) -> setup::Report {
            setup::Report::new("undo")
        }
    }

    fn serve_models(body: &'static str) -> (u16, std::thread::JoinHandle<()>) {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").expect("reserve loopback");
        let port = listener.local_addr().expect("loopback address").port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("one request");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("read timeout");
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = stream.read(&mut chunk).expect("request head");
                if count == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..count]);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).expect("one response");
        });
        (port, handle)
    }

    #[cfg(feature = "test-endpoint")]
    #[test]
    fn test_feature_configure_uses_only_the_literal_loopback_catalog() {
        let (port, server) = serve_models(r#"{"data":[{"id":"alpha","name":"Alpha"}]}"#);
        let endpoint =
            alloto_core::models::Endpoint::test_loopback(port).expect("literal loopback");
        let backend = LoopbackBackend::new(endpoint);
        let mut input = io::Cursor::new(b"sk-test\n".to_vec());

        let report = configure_with(
            &ConfigureRequest {
                client: "claude-code".to_owned(),
                wsl: None,
            },
            &mut input,
            &backend,
        );
        server.join().expect("loopback server");

        assert_eq!(report.command, "configure");
        assert_eq!(report.exit_code(), 0);
        assert!(report.results.is_empty());
        assert!(
            backend.bound.load(std::sync::atomic::Ordering::SeqCst),
            "the fetched catalog belongs to the bounded key"
        );
        assert_eq!(backend.calls(), vec!["fetch", "configure:1"]);
    }
}
