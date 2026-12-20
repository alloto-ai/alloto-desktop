//! The ordinary launch: real install evidence and nothing invented.
//!
//! This core is what `alloto-desktop` uses when a user starts the app. It reads
//! the same read-only install inventory as `alloto-desktop status` and reports
//! everything it cannot do as unavailable, so the window never shows a fabricated
//! installed list, backup, sync time, update state, or write result. The preview
//! example and the tests keep using the explicit fake in [`super::mock`].
//!
//! Nothing here reads client configuration, opens a credential store, reaches
//! the network, or writes to disk.

use alloto_core::install::{self, ClientInstall, Platform};

use super::contract::{
    ApiKey, Capabilities, Catalog, ClientStatus, CoreApi, InstallDetection, Issue, NetworkState,
    Report, Scope, Selection, Target, configure_method,
};
use super::copy::{Language, detect_system_language};
use super::model::UiSession;

/// A core whose credential and setup work is not wired yet.
pub struct OrdinaryCore;

impl OrdinaryCore {
    pub fn new() -> Self {
        Self
    }
}

impl Default for OrdinaryCore {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether this build has any supported install evidence source here. The
/// install-only milestone reads only the Windows uninstall registry.
pub fn install_detection() -> InstallDetection {
    if Platform::current() == Platform::Windows {
        InstallDetection::Supported
    } else {
        InstallDetection::Unsupported
    }
}

/// The honest starting report: one row per registered client with the
/// `installed` flag from the read-only inventory. `false` means "no supported
/// evidence", not a confirmed absence.
pub fn status_report() -> Report {
    status_report_from(install::status().results, install_detection())
}

/// Map the rows `alloto-desktop status` would print onto the window report.
///
/// Split from [`status_report`] so tests can drive a partial install (some
/// clients present, others not) without depending on what this host happens to
/// have installed. The window must agree with the CLI row for row.
fn status_report_from(
    rows: impl IntoIterator<Item = ClientInstall>,
    detection: InstallDetection,
) -> Report {
    let clients = rows
        .into_iter()
        .filter_map(|row| {
            let client = super::contract::ClientId::from_stable_id(&row.client_id)?;
            Some(ClientStatus {
                client,
                installed: row.installed,
                method: configure_method(client),
                scopes: vec![Scope::Native],
                configured: false,
            })
        })
        .collect();
    Report {
        key_present: false,
        network: NetworkState::Unknown,
        clients,
        outcomes: Vec::new(),
        backups: Vec::new(),
        issue: None,
        install_detection: detection,
    }
}

fn not_wired() -> Issue {
    Issue::new(super::contract::ErrorCode::UnsupportedReplace)
}

impl CoreApi for OrdinaryCore {
    fn status(&self) -> Report {
        status_report()
    }

    fn fetch_models(&mut self, _key: &ApiKey) -> Result<Catalog, Issue> {
        Err(not_wired())
    }

    fn configure(&mut self, _key: &ApiKey, _catalog: &Catalog, _targets: &[Target]) -> Report {
        // No rows: nothing was written. The report says so once at the top.
        Report {
            issue: Some(not_wired()),
            ..status_report()
        }
    }

    fn undo(&mut self, _selection: Selection) -> Report {
        Report {
            issue: Some(not_wired()),
            ..status_report()
        }
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::UNWIRED
    }
}

/// Build the session the ordinary window starts on.
pub fn ordinary_session() -> UiSession {
    UiSession::new(Box::new(OrdinaryCore::new()), detect_system_language())
}

/// Same as [`ordinary_session`] with an explicit UI language, for tests.
pub fn ordinary_session_with_language(language: Language) -> UiSession {
    UiSession::new(Box::new(OrdinaryCore::new()), language)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::model::{KeyState, UpdateState};

    #[test]
    fn ordinary_status_matches_the_read_only_inventory() {
        let session = ordinary_session_with_language(Language::Chinese);
        let inventory = install::status();
        assert_eq!(session.state.status.clients.len(), inventory.results.len());
        for (status, row) in session.state.status.clients.iter().zip(&inventory.results) {
            assert_eq!(status.client.as_str(), row.client_id);
            assert_eq!(status.installed, row.installed);
            assert_eq!(status.scopes, vec![Scope::Native]);
            assert!(!status.configured);
        }
        assert!(session.state.status.backups.is_empty());
        assert!(session.state.status.outcomes.is_empty());
        assert_eq!(session.state.status.network, NetworkState::Unknown);
        assert_eq!(
            session.state.status.install_detection,
            install_detection(),
            "the report says whether this platform has any supported evidence"
        );
    }

    #[test]
    fn ordinary_status_maps_a_partial_install_row_for_row() {
        // The provider's row type and the registered client list supply the
        // fixture; only the installed flags are chosen here. A real machine can
        // have some clients present and others absent, and the window must
        // agree with `alloto-desktop status` row for row.
        let installed = ["cursor", "codebuddy"];
        let rows: Vec<ClientInstall> = alloto_core::CLIENTS
            .iter()
            .map(|client| ClientInstall {
                client_id: client.id.to_owned(),
                scope: install::SCOPE_NATIVE.to_owned(),
                installed: installed.contains(&client.id),
            })
            .collect();

        let report = status_report_from(rows, InstallDetection::Supported);

        assert_eq!(report.clients.len(), alloto_core::CLIENTS.len());
        for (status, client) in report.clients.iter().zip(alloto_core::CLIENTS) {
            assert_eq!(status.client.as_str(), client.id);
            assert_eq!(
                status.installed,
                installed.contains(&client.id),
                "{} must keep the status row's installed flag",
                client.id
            );
            assert_eq!(status.scopes, vec![Scope::Native]);
            assert!(!status.configured);
            assert_eq!(status.method, configure_method(status.client));
        }
        assert!(report.outcomes.is_empty());
        assert!(report.backups.is_empty());
        assert_eq!(report.install_detection, InstallDetection::Supported);
        assert!(!report.key_present);
        assert_eq!(report.network, NetworkState::Unknown);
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
            Capabilities::UNWIRED,
            "the ordinary launch must not inherit the preview seams"
        );

        // Neither the demo token nor a write/undo/restore can run.
        assert!(session.use_demo_token().is_err());
        assert!(session.masked_key().is_none());
        assert!(session.configure().is_none());
        assert!(session.state.results.is_none());
        session.undo_all();
        assert!(session.state.results.is_none());
    }
}
