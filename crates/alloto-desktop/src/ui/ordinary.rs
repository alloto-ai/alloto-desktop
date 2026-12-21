//! The ordinary launch: real install evidence and nothing invented.
//!
//! This core is what `alloto-desktop` uses when a user starts the app. It reads
//! the same read-only install inventory as `alloto-desktop status` and reports
//! everything it cannot do as unavailable, so the window never shows a fabricated
//! installed list, backup, sync time, update state, or write result. The preview
//! example and the tests keep using the explicit fake in [`super::mock`].
//!
//! Nothing in this core's status path reads client configuration, opens a
//! credential store, reaches the network, or writes to disk. The ordinary
//! session separately attaches the explicit Key lifecycle in
//! [`super::credentials`]; after a user saves or loads a key, the session runs
//! exactly one read-only model-list request through
//! [`KeyValidator`] to validate that key. An explicit Settings sync reuses the
//! same transport and the active key, one request at a time, and never reads
//! the store by itself. That module touches the platform store only after a
//! user reads or saves the key.

use std::sync::Arc;

use alloto_core::install::{self, Detection, Platform, SCOPE_NATIVE};
use alloto_core::models as model_api;

use super::contract::{
    ApiKey, Capabilities, Catalog, ClientStatus, CoreApi, ErrorCode, InstallDetection, Issue,
    KeyValidation, KeyValidator, Model, NetworkState, Report, Scope, Selection, Target,
    ValidatedEndpoint, configure_method,
};
use super::copy::{Language, detect_system_language};
use super::model::UiSession;

/// Where the ordinary model check may go.
///
/// `new()` (the real app) always uses the immutable #35 HTTPS route. An
/// injected detection/library fixture is `Disabled` unless it was built with
/// the explicit literal loopback address, so it can never make live I/O.
enum ModelRoute {
    Production,
    Disabled,
    #[cfg(any(test, feature = "test-endpoint"))]
    Loopback(model_api::Endpoint),
}

/// The single read-only model request used by the ordinary launch.
struct ModelValidator {
    route: ModelRoute,
}

impl ModelValidator {
    fn production() -> Self {
        Self {
            route: ModelRoute::Production,
        }
    }

    fn disabled() -> Self {
        Self {
            route: ModelRoute::Disabled,
        }
    }

    #[cfg(any(test, feature = "test-endpoint"))]
    fn loopback(endpoint: model_api::Endpoint) -> Self {
        Self {
            route: ModelRoute::Loopback(endpoint),
        }
    }

    fn fetch(&self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        let key = model_api::ApiKey::parse(key.expose()).map_err(map_models_issue)?;
        let catalog = match &self.route {
            ModelRoute::Production => model_api::fetch_models(&key).map_err(map_models_issue),
            ModelRoute::Disabled => Err(not_wired()),
            #[cfg(any(test, feature = "test-endpoint"))]
            ModelRoute::Loopback(endpoint) => {
                model_api::fetch_models_at(&key, endpoint).map_err(map_models_issue)
            }
        };

        let catalog = catalog?;
        // Keep the transport's actual catalog, which is bound to this key, for
        // the no-write configuration handoff. The presentation list below is
        // display-only and is never rebuilt into a catalog later.
        let models = catalog
            .models()
            .iter()
            .map(|model| Model {
                id: model.id.clone(),
                display_name: model.name.clone().unwrap_or_else(|| model.id.clone()),
            })
            .collect();
        let endpoint = Some(ValidatedEndpoint {
            base_url: catalog.endpoint().v1(),
            network: NetworkState::Online,
        });
        Ok(KeyValidation {
            catalog: Catalog { models },
            shared_catalog: Some(catalog),
            // The successful request is the only source of the service address
            // and online proof. Neither comes from a status report or a cache.
            endpoint,
        })
    }
}

impl KeyValidator for ModelValidator {
    fn validate(&self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        self.fetch(key)
    }
}

/// Map the transport's stable codes onto the UI contract. No message, endpoint,
/// response byte, or key is copied into the UI error.
fn map_models_issue(issue: model_api::Issue) -> Issue {
    let code = match issue.code {
        model_api::ErrorCode::InvalidKey => ErrorCode::InvalidKey,
        model_api::ErrorCode::Network => ErrorCode::Network,
        model_api::ErrorCode::NoModels => ErrorCode::NoModels,
        model_api::ErrorCode::InvalidConfig => ErrorCode::InvalidConfig,
    };
    Issue::new(code)
}

/// A core whose credential and setup work is not wired yet.
pub struct OrdinaryCore {
    /// A supplied read-only detection result, used by tests so they never probe
    /// this host. `None` means the real inventory is read on each status call.
    detection: Option<Detection>,
    validator: Arc<dyn KeyValidator>,
}

impl OrdinaryCore {
    pub fn new() -> Self {
        Self {
            detection: None,
            validator: Arc::new(ModelValidator::production()),
        }
    }

    /// Build a core from a supplied detection result. Tests use this to exercise
    /// partial, WSL and undetermined inventories without reading host state.
    /// The model route is Disabled unless the caller also supplies the literal
    /// test endpoint, so an injected fixture never performs live I/O.
    pub fn with_detection(detection: Detection) -> Self {
        Self {
            detection: Some(detection),
            validator: Arc::new(ModelValidator::disabled()),
        }
    }

    /// The test-only literal loopback endpoint. This constructor is compiled
    /// only for tests and the explicit `test-endpoint` feature; production has
    /// no endpoint override at all.
    #[cfg(any(test, feature = "test-endpoint"))]
    pub fn with_test_endpoint(detection: Detection, port: u16) -> Result<Self, Issue> {
        let endpoint = model_api::Endpoint::test_loopback(port).map_err(map_models_issue)?;
        Ok(Self {
            detection: Some(detection),
            validator: Arc::new(ModelValidator::loopback(endpoint)),
        })
    }
}

impl Default for OrdinaryCore {
    fn default() -> Self {
        Self::new()
    }
}

fn current_detection() -> Detection {
    let platform = Platform::current();
    install::detect(platform, &install::NativeHost::new(platform))
}

/// Build the honest starting report: one row per client with the evidence the
/// read-only detector found. `installed: false` means "no supported evidence",
/// not a confirmed absence. Native and WSL2 rows are grouped so a client appears
/// once, with every scope that has evidence.
pub fn status_report() -> Report {
    status_report_from(current_detection())
}

/// Map one detection result onto the window report.
///
/// Detection covers application bundles on macOS, `PATH` command shims and VS
/// Code family extension directories everywhere, and the Windows uninstall
/// registry plus WSL2 registrations on Windows. WSL2 distribution interiors are
/// deliberately not read (opening a share can start a stopped distribution), so
/// a registered WSL2 distribution leaves its scope undetermined instead of
/// claiming absence. `Partial` means at least one source could not be read:
/// affected clients or WSL2 scopes are omitted from the rows.
///
/// A client whose native row was omitted because a source could not be read is
/// omitted here too rather than shown as uninstalled; [`Report::install_detection`]
/// is [`InstallDetection::Partial`] instead. If a detection result includes WSL
/// rows, they keep the distribution scope, so a client with only that evidence
/// is shown with the WSL scope and no fabricated native scope. The current
/// detector defers distribution interiors, so on Windows a registered WSL2
/// distribution contributes a partial result rather than rows.
pub fn status_report_from(detection: Detection) -> Report {
    let mut clients = Vec::with_capacity(alloto_core::CLIENTS.len());
    for spec in alloto_core::CLIENTS {
        let mut installed = false;
        let mut native_seen = false;
        let mut scopes = Vec::new();
        for row in detection.rows.iter().filter(|row| row.client_id == spec.id) {
            let Some(scope) = install_scope(&row.scope) else {
                continue;
            };
            if scope.is_native() {
                native_seen = true;
            }
            if row.installed && !scopes.contains(&scope) {
                installed = true;
                scopes.push(scope);
            }
        }
        if !installed {
            if !native_seen {
                // The detector omitted this client because its only applicable
                // source was unreadable. Do not claim it is absent.
                continue;
            }
            scopes.push(Scope::Native);
        }
        let Some(client) = super::contract::ClientId::from_stable_id(spec.id) else {
            continue;
        };
        clients.push(ClientStatus {
            client,
            installed,
            method: configure_method(client),
            scopes,
            configured: false,
        });
    }
    Report {
        key_present: false,
        network: NetworkState::Unknown,
        clients,
        outcomes: Vec::new(),
        backups: Vec::new(),
        issue: None,
        install_detection: if detection.complete() {
            InstallDetection::Supported
        } else {
            InstallDetection::Partial
        },
    }
}

fn install_scope(scope: &str) -> Option<Scope> {
    if scope == SCOPE_NATIVE {
        return Some(Scope::Native);
    }
    scope
        .strip_prefix("wsl:")
        .filter(|distribution| !distribution.is_empty())
        .map(Scope::wsl)
}

fn not_wired() -> Issue {
    Issue::new(super::contract::ErrorCode::UnsupportedReplace)
}

impl CoreApi for OrdinaryCore {
    fn status(&self) -> Report {
        self.detection
            .clone()
            .map(status_report_from)
            .unwrap_or_else(status_report)
    }

    fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        self.validator.validate(key)
    }

    fn configure(&mut self, _key: &ApiKey, _catalog: &Catalog, _targets: &[Target]) -> Report {
        // No rows: nothing was written. The report says so once at the top.
        Report {
            issue: Some(not_wired()),
            ..self.status()
        }
    }

    fn undo(&mut self, _selection: Selection) -> Report {
        Report {
            issue: Some(not_wired()),
            ..self.status()
        }
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::ORDINARY
    }

    fn key_validator(&self) -> Option<Arc<dyn KeyValidator>> {
        Some(Arc::clone(&self.validator))
    }
}

/// Build the session the ordinary window starts on.
///
/// This zero-argument production start is the only caller that binds the
/// platform preferences store: on macOS it resolves the effective account's
/// `Library/Application Support/Alloto/desktop/preferences`. The builders below
/// are explicit test/acceptance entry points and never resolve that path; a
/// caller that needs persisted values injects its own temporary store with
/// [`UiSession::with_preferences`].
pub fn ordinary_session() -> UiSession {
    attach_platform_preferences(
        UiSession::new(Box::new(OrdinaryCore::new()), detect_system_language())
            .with_key_entry(super::credentials::platform_credentials()),
    )
}

/// Same as [`ordinary_session`] with an explicit UI language, for tests. It
/// uses an injected detection snapshot and the Disabled model route, so a test
/// cannot reach the production endpoint by accident. It does not bind the
/// platform preferences path.
pub fn ordinary_session_with_language(language: Language) -> UiSession {
    UiSession::new(
        Box::new(OrdinaryCore::with_detection(current_detection())),
        language,
    )
    .with_key_entry(super::credentials::platform_credentials())
}

/// Same as [`ordinary_session_with_language`] with an injected detection result.
/// It does not bind the platform preferences path.
pub fn ordinary_session_with_detection(detection: Detection, language: Language) -> UiSession {
    UiSession::new(Box::new(OrdinaryCore::with_detection(detection)), language)
        .with_key_entry(super::credentials::platform_credentials())
}

/// The single production wiring point for the durable preferences provider.
/// The test/acceptance builders deliberately do not call it.
fn attach_platform_preferences(session: UiSession) -> UiSession {
    match super::preferences::platform_preferences() {
        Some(api) => session.with_preferences(api),
        None => session,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::model::{KeyState, UpdateState};
    use alloto_core::install::{ClientInstall, Issue as InstallIssue};

    fn native_rows(installed: &[&str]) -> Vec<ClientInstall> {
        alloto_core::CLIENTS
            .iter()
            .map(|client| ClientInstall {
                client_id: client.id.to_owned(),
                scope: SCOPE_NATIVE.to_owned(),
                installed: installed.contains(&client.id),
            })
            .collect()
    }

    #[test]
    fn ordinary_status_maps_native_and_wsl_rows_once_per_client() {
        // The current detector defers WSL2 interiors, but a detection result may
        // later carry per-distribution rows; map them without duplicating the
        // client or inventing a native scope.
        let mut rows = native_rows(&["claude-code", "codex"]);
        rows.push(ClientInstall {
            client_id: "claude-code".to_owned(),
            scope: install::wsl_scope("Ubuntu-22.04"),
            installed: true,
        });
        rows.push(ClientInstall {
            client_id: "codex".to_owned(),
            scope: install::wsl_scope("Ubuntu-22.04"),
            installed: false,
        });
        rows.push(ClientInstall {
            client_id: "opencode".to_owned(),
            scope: install::wsl_scope("Debian"),
            installed: true,
        });

        let report = status_report_from(Detection {
            rows,
            issues: Vec::new(),
        });

        assert_eq!(report.clients.len(), alloto_core::CLIENTS.len());
        assert_eq!(report.install_detection, InstallDetection::Supported);
        let claude_code = &report.clients[0];
        assert_eq!(claude_code.client.as_str(), "claude-code");
        assert!(claude_code.installed);
        assert_eq!(
            claude_code.scopes,
            vec![Scope::Native, Scope::wsl("Ubuntu-22.04")]
        );

        let opencode = report
            .clients
            .iter()
            .find(|status| status.client.as_str() == "opencode")
            .expect("opencode row");
        assert!(opencode.installed);
        assert_eq!(
            opencode.scopes,
            vec![Scope::wsl("Debian")],
            "a WSL-only client must not gain a fabricated native scope"
        );

        let codex = report
            .clients
            .iter()
            .find(|status| status.client.as_str() == "codex")
            .expect("codex row");
        assert!(codex.installed);
        assert_eq!(
            codex.scopes,
            vec![Scope::Native],
            "a distribution without evidence is not a configure scope"
        );
    }

    #[test]
    fn ordinary_status_omits_undetermined_clients_and_marks_the_run_partial() {
        let mut rows = native_rows(&["claude-code"]);
        rows.retain(|row| row.client_id != "cursor");
        let report = status_report_from(Detection {
            rows,
            issues: vec![InstallIssue::new(
                install::ErrorCode::Unavailable,
                "VS Code extension locations could not be read (unavailable); affected clients are omitted.",
            )],
        });

        assert_eq!(report.install_detection, InstallDetection::Partial);
        assert_eq!(report.clients.len(), alloto_core::CLIENTS.len() - 1);
        assert!(
            report
                .clients
                .iter()
                .all(|status| status.client.as_str() != "cursor"),
            "an unreadable source must not turn into an uninstalled row"
        );
    }

    #[test]
    fn wsl_registration_only_is_partial_and_adds_no_wsl_scope() {
        let report = status_report_from(Detection {
            rows: native_rows(&["claude-code"]),
            issues: vec![InstallIssue::new(
                install::ErrorCode::Unavailable,
                "WSL2 distribution Ubuntu could not be read (unavailable); its rows are omitted.",
            )],
        });

        assert_eq!(report.install_detection, InstallDetection::Partial);
        assert!(
            report
                .clients
                .iter()
                .all(|status| { status.scopes.iter().all(|scope| scope.is_native()) })
        );
        assert!(
            report.clients.iter().all(|status| !status
                .scopes
                .iter()
                .any(|scope| matches!(scope, Scope::Wsl { .. }))),
            "a registration-only result must not claim a distribution interior was read"
        );
    }

    fn assert_native_status_rows(report: &Report, installed: &[&str]) {
        assert_eq!(report.install_detection, InstallDetection::Supported);
        assert_eq!(report.clients.len(), alloto_core::CLIENTS.len());
        for (status, client) in report.clients.iter().zip(alloto_core::CLIENTS) {
            assert_eq!(status.client.as_str(), client.id);
            assert_eq!(
                status.installed,
                installed.contains(&client.id),
                "{} must keep the detection row's installed flag",
                client.id
            );
            assert_eq!(status.scopes, vec![Scope::Native]);
            assert!(!status.configured);
            assert_eq!(status.method, configure_method(status.client));
        }
        assert!(!report.key_present);
        assert_eq!(report.network, NetworkState::Unknown);
        assert!(report.outcomes.is_empty());
        assert!(report.backups.is_empty());
        assert!(report.issue.is_none());
    }

    #[test]
    fn ordinary_status_maps_a_partial_install_row_for_row() {
        // A machine with some clients present and others absent must show one
        // row per registered client with the detector's flag, never a
        // fabricated WSL scope, key, write outcome or backup.
        let report = status_report_from(Detection {
            rows: native_rows(&["cursor", "codebuddy"]),
            issues: Vec::new(),
        });

        assert_native_status_rows(&report, &["cursor", "codebuddy"]);
    }

    #[test]
    fn ordinary_status_with_no_install_evidence_keeps_every_row() {
        // "No evidence" is not "missing": every client still gets a row with
        // installed false and only the native scope, and the rest of the
        // report stays unknown.
        let report = status_report_from(Detection {
            rows: native_rows(&[]),
            issues: Vec::new(),
        });

        assert_native_status_rows(&report, &[]);
        assert!(report.clients.iter().all(|status| !status.installed));
    }

    #[test]
    fn ordinary_launch_has_no_fake_success_surface() {
        let mut session = ordinary_session_with_language(Language::Chinese);
        assert!(!session.state.simulated);
        assert!(session.state.key_state == KeyState::Missing);
        assert!(session.masked_key().is_none());
        assert!(session.state.results.is_none());
        assert!(session.state.settings.last_sync.is_none());
        assert_eq!(session.state.settings.update, UpdateState::Idle);
        assert_eq!(
            session.capabilities(),
            Capabilities::ORDINARY,
            "the ordinary launch may only add the read-only model sync"
        );

        // Neither the demo token nor a write/undo/restore can run.
        assert!(session.use_demo_token().is_err());
        assert!(session.masked_key().is_none());
        assert!(session.configure().is_none());
        assert!(session.state.results.is_none());
        session.undo_all();
        assert!(session.state.results.is_none());

        // Sync exists only behind the explicit active-Key authority. Without a
        // loaded/saved key it starts no request and records no time.
        assert!(session.sync_models_now().is_none());
        assert!(session.state.settings.last_sync.is_none());
        assert!(
            session
                .state
                .settings
                .notice
                .as_deref()
                .is_some_and(|notice| notice.contains("载入或保存 Key"))
        );
    }
}
