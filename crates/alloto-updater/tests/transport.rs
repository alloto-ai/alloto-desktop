//! Inert transport integration tests.
//!
//! Every request is served by an injected in-memory transport. No test opens a
//! socket, resolves a real host, reads a key file, writes user state, or calls
//! a production or GitHub release URL.

mod support;

use std::{
    collections::HashMap,
    io::{self, Cursor, Read},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

#[cfg(unix)]
use alloto_updater::CheckStatus;
use alloto_updater::{
    AcceptanceError, Arch, Artifact, ArtifactProgress, ArtifactProgressObserver, CATALOG_URL,
    CatalogStateStore, CheckError, CheckOutcome, DownloadError, DownloadSource,
    Error as VerifyError, HttpRequest, HttpResponse, HttpTransport, LastAcceptedCatalog,
    MACOS_MINIMUM, MAX_ENVELOPE_BYTES, MAX_REDIRECTS, Os, OsVersion, Release, ReleaseSources,
    Sha256Digest, StateError, TRIAL_MAX_IN_MEMORY_BYTES, Target, TransportConfig, TransportFailure,
    UpdatePlan, UpdateTrust, check_and_download_update, check_and_download_update_persisted,
    check_and_download_update_persisted_with_progress, check_and_download_update_with_progress,
    check_update_persisted, fetch_verified_artifact_with_progress, fetch_verified_catalog,
    select_update, verify_catalog,
};
use support::{
    ARTIFACT_BYTES, TempRoot, artifact_signed_with, envelope, other_signing_key, payload, release,
    signing_key, update_key, version,
};

const REPO_OWNER: &str = "alloto-labs";
const REPO_NAME: &str = "alloto-desktop";
const ARTIFACT_NAME: &str = "Alloto-0.3.0.dmg";

#[derive(Clone)]
enum Reply {
    Response {
        status: u16,
        location: Option<String>,
        body: Vec<u8>,
    },
    CountingResponse {
        body: Vec<u8>,
        consumed: Arc<AtomicUsize>,
    },
    PartialThenFailure {
        body: Vec<u8>,
        fail_after: usize,
    },
    Failure,
}

fn ok(body: impl Into<Vec<u8>>) -> Reply {
    Reply::Response {
        status: 200,
        location: None,
        body: body.into(),
    }
}

fn counting_ok(body: impl Into<Vec<u8>>, consumed: Arc<AtomicUsize>) -> Reply {
    Reply::CountingResponse {
        body: body.into(),
        consumed,
    }
}

fn partial_then_failure(body: impl Into<Vec<u8>>, fail_after: usize) -> Reply {
    Reply::PartialThenFailure {
        body: body.into(),
        fail_after,
    }
}

fn status(status: u16) -> Reply {
    Reply::Response {
        status,
        location: None,
        body: Vec::new(),
    }
}

fn redirect(location: &str) -> Reply {
    Reply::Response {
        status: 302,
        location: Some(location.to_owned()),
        body: Vec::new(),
    }
}

fn redirect_without_location() -> Reply {
    Reply::Response {
        status: 302,
        location: None,
        body: Vec::new(),
    }
}

fn failure() -> Reply {
    Reply::Failure
}

/// Counts bytes actually handed to the transport reader, so a test can prove
/// an oversize body was not consumed past the cap plus one probe byte.
struct CountingReader {
    inner: Cursor<Vec<u8>>,
    consumed: Arc<AtomicUsize>,
}

impl Read for CountingReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.consumed.fetch_add(read, Ordering::SeqCst);
        Ok(read)
    }
}

/// Yields `fail_after` body bytes and then a body-read error, so a test can
/// prove partial progress and an availability retry without a socket.
struct PartialThenFailureReader {
    inner: Cursor<Vec<u8>>,
    fail_after: usize,
    delivered: usize,
}

impl Read for PartialThenFailureReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.delivered >= self.fail_after {
            return Err(io::Error::other("injected body read failure"));
        }
        let remaining = self.fail_after - self.delivered;
        let limit = buffer.len().min(remaining);
        let read = self.inner.read(&mut buffer[..limit])?;
        self.delivered += read;
        Ok(read)
    }
}

#[derive(Default)]
struct FakeTransport {
    replies: Mutex<HashMap<String, Reply>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl FakeTransport {
    fn reply(&self, url: &str, reply: Reply) {
        self.replies
            .lock()
            .expect("reply map mutex")
            .insert(url.to_owned(), reply);
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().expect("request mutex").clone()
    }

    fn urls(&self) -> Vec<String> {
        self.requests()
            .into_iter()
            .map(|request| request.url)
            .collect()
    }
}

impl HttpTransport for FakeTransport {
    fn get(&self, request: HttpRequest) -> Result<HttpResponse, TransportFailure> {
        self.requests
            .lock()
            .expect("request mutex")
            .push(request.clone());

        match self
            .replies
            .lock()
            .expect("reply map mutex")
            .remove(&request.url)
        {
            Some(Reply::Response {
                status,
                location,
                body,
            }) => Ok(HttpResponse {
                status,
                location,
                body: Box::new(Cursor::new(body)),
            }),
            Some(Reply::CountingResponse { body, consumed }) => Ok(HttpResponse {
                status: 200,
                location: None,
                body: Box::new(CountingReader {
                    inner: Cursor::new(body),
                    consumed,
                }),
            }),
            Some(Reply::PartialThenFailure { body, fail_after }) => Ok(HttpResponse {
                status: 200,
                location: None,
                body: Box::new(PartialThenFailureReader {
                    inner: Cursor::new(body),
                    fail_after,
                    delivered: 0,
                }),
            }),
            Some(Reply::Failure) => Err(TransportFailure::new("inert transport unavailable")),
            None => panic!("unexpected request in inert transport: {}", request.url),
        }
    }
}

fn assert_inert_headers(requests: &[HttpRequest]) {
    for request in requests {
        let mut names: Vec<String> = request
            .headers
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec!["accept".to_owned(), "user-agent".to_owned()],
            "a request carried an unexpected header: {:?}",
            request.headers
        );
    }
}

fn target() -> Target {
    Target::new(Os::Macos, Arch::Aarch64, MACOS_MINIMUM)
}

fn trust() -> UpdateTrust {
    UpdateTrust::new(version("0.1.0"), None)
}

fn sources() -> ReleaseSources {
    ReleaseSources::new(REPO_OWNER, REPO_NAME).expect("valid inert repository")
}

fn release_for(
    version_text: &str,
    minimum_os: OsVersion,
    bytes: &[u8],
    key: &ed25519_dalek::SigningKey,
) -> Release {
    let release_version = version(version_text);
    let artifact: Artifact = artifact_signed_with(
        Os::Macos,
        Arch::Aarch64,
        minimum_os,
        &release_version,
        &format!("Alloto-{version_text}.dmg"),
        bytes,
        key,
    );
    release(release_version, vec![artifact])
}

fn catalog_envelope(releases: Vec<Release>) -> Vec<u8> {
    envelope(&payload(7, releases))
}

fn default_catalog() -> Vec<u8> {
    catalog_envelope(vec![release_for(
        "0.3.0",
        MACOS_MINIMUM,
        ARTIFACT_BYTES,
        &signing_key(),
    )])
}

fn catalog_verified(envelope: &[u8]) -> alloto_updater::VerifiedCatalog {
    verify_catalog(envelope, &update_key()).expect("valid inert catalog")
}

fn plan_for(catalog: &[u8]) -> UpdatePlan {
    select_update(&catalog_verified(catalog), target(), &trust())
        .expect("selection succeeds")
        .expect("an update exists")
}

#[derive(Default)]
struct RecordedAcceptance {
    values: Mutex<Vec<LastAcceptedCatalog>>,
}

impl RecordedAcceptance {
    fn callback(&self) -> impl FnOnce(LastAcceptedCatalog) -> Result<(), AcceptanceError> + '_ {
        |acceptance| {
            self.values
                .lock()
                .expect("acceptance mutex")
                .push(acceptance);
            Ok(())
        }
    }

    fn values(&self) -> Vec<LastAcceptedCatalog> {
        self.values.lock().expect("acceptance mutex").clone()
    }
}

fn artifact_urls(plan: &UpdatePlan) -> (String, String) {
    let [primary, fallback] = sources().download_targets(plan);
    (primary.url, fallback.url)
}

#[derive(Debug, PartialEq, Eq)]
enum ProgressEvent {
    Attempt {
        source: DownloadSource,
        downloaded: u64,
        total: u64,
    },
    Bytes {
        source: DownloadSource,
        downloaded: u64,
        total: u64,
    },
    Verified {
        version: String,
    },
}

#[derive(Default)]
struct ProgressLog {
    events: Vec<ProgressEvent>,
}

impl ArtifactProgressObserver for ProgressLog {
    fn attempt_started(&mut self, progress: ArtifactProgress) {
        self.events.push(ProgressEvent::Attempt {
            source: progress.source(),
            downloaded: progress.downloaded(),
            total: progress.total(),
        });
    }

    fn bytes_downloaded(&mut self, progress: ArtifactProgress) {
        self.events.push(ProgressEvent::Bytes {
            source: progress.source(),
            downloaded: progress.downloaded(),
            total: progress.total(),
        });
    }

    fn verified(&mut self, plan: &UpdatePlan) {
        self.events.push(ProgressEvent::Verified {
            version: plan.version().to_string(),
        });
    }
}

fn attempt(source: DownloadSource, total: u64) -> ProgressEvent {
    ProgressEvent::Attempt {
        source,
        downloaded: 0,
        total,
    }
}

fn bytes(source: DownloadSource, downloaded: u64, total: u64) -> ProgressEvent {
    ProgressEvent::Bytes {
        source,
        downloaded,
        total,
    }
}

#[test]
fn catalog_body_cap_is_enforced_on_actual_bytes() {
    let transport = FakeTransport::default();
    transport.reply(
        CATALOG_URL,
        ok(vec![b'{'; MAX_ENVELOPE_BYTES.saturating_add(1)]),
    );

    let error = fetch_verified_catalog(&transport, &TransportConfig::default(), &update_key())
        .expect_err("oversized catalog body must fail");
    assert!(
        matches!(
            error,
            CheckError::Download(DownloadError::BodyTooLarge { limit })
                if limit == MAX_ENVELOPE_BYTES as u64
        ),
        "{error:?}"
    );
}

#[test]
fn verifies_the_catalog_over_the_injected_transport() {
    let transport = FakeTransport::default();
    transport.reply(CATALOG_URL, ok(default_catalog()));

    let catalog = fetch_verified_catalog(&transport, &TransportConfig::default(), &update_key())
        .expect("catalog verifies");

    assert_eq!(catalog.generation(), 7);
    assert_eq!(catalog.releases().len(), 1);
    assert_eq!(catalog.releases()[0].version, version("0.3.0"));
    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned()]);
    assert_inert_headers(&transport.requests());
}

#[test]
fn downloads_the_selected_artifact_from_the_primary() {
    let transport = FakeTransport::default();
    let acceptance = RecordedAcceptance::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, _) = artifact_urls(&plan);

    transport.reply(CATALOG_URL, ok(catalog.clone()));
    transport.reply(&primary_url, ok(ARTIFACT_BYTES));

    let outcome = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        acceptance.callback(),
    )
    .expect("read-only check succeeds");

    match outcome {
        CheckOutcome::ArtifactReady { plan, bytes } => {
            assert_eq!(plan.version(), &version("0.3.0"));
            assert_eq!(bytes, ARTIFACT_BYTES);
        }
        other => panic!("expected verified artifact, got {other:?}"),
    }

    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned(), primary_url]);
    assert_eq!(acceptance.values().len(), 1);
    assert_inert_headers(&transport.requests());
}

#[test]
fn artifact_progress_reports_actual_bytes_and_verifies_last() {
    let transport = FakeTransport::default();
    let acceptance = RecordedAcceptance::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, _) = artifact_urls(&plan);
    let total = ARTIFACT_BYTES.len() as u64;

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, ok(ARTIFACT_BYTES));

    let mut progress = ProgressLog::default();
    let outcome = check_and_download_update_with_progress(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        acceptance.callback(),
        &mut progress,
    )
    .expect("progress-aware check succeeds");

    assert!(matches!(outcome, CheckOutcome::ArtifactReady { .. }));
    assert_eq!(
        progress.events,
        vec![
            attempt(DownloadSource::Primary, total),
            bytes(DownloadSource::Primary, total, total),
            ProgressEvent::Verified {
                version: "0.3.0".to_owned()
            },
        ],
        "progress must describe only actual artifact reads and verify last"
    );
    assert_eq!(acceptance.values().len(), 1);
    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned(), primary_url]);
    assert_inert_headers(&transport.requests());
}

#[test]
fn artifact_progress_resets_on_a_mirror_retry() {
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);
    let total = ARTIFACT_BYTES.len() as u64;

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, partial_then_failure(ARTIFACT_BYTES, 10));
    transport.reply(&fallback_url, ok(ARTIFACT_BYTES));

    let mut progress = ProgressLog::default();
    let download = fetch_verified_artifact_with_progress(
        &plan,
        &sources(),
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &mut progress,
    )
    .expect("a partial primary body is an availability failure and the mirror verifies");

    assert!(matches!(
        download,
        alloto_updater::ArtifactDownload::Verified(ref bytes) if bytes == ARTIFACT_BYTES
    ));
    assert_eq!(
        progress.events,
        vec![
            attempt(DownloadSource::Primary, total),
            bytes(DownloadSource::Primary, 10, total),
            attempt(DownloadSource::GitHubFallback, total),
            bytes(DownloadSource::GitHubFallback, total, total),
            ProgressEvent::Verified {
                version: "0.3.0".to_owned()
            },
        ],
        "the mirror attempt must restart at zero without carrying primary bytes forward"
    );
}

#[test]
fn artifact_progress_never_reports_past_the_selected_size() {
    let transport = FakeTransport::default();
    let acceptance = RecordedAcceptance::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);
    let total = ARTIFACT_BYTES.len() as u64;

    let mut oversized = ARTIFACT_BYTES.to_vec();
    oversized.push(0);

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, ok(oversized));
    transport.reply(&fallback_url, ok(ARTIFACT_BYTES));

    let mut progress = ProgressLog::default();
    let error = check_and_download_update_with_progress(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        acceptance.callback(),
        &mut progress,
    )
    .expect_err("an oversized body is terminal");

    assert!(
        matches!(
            error,
            CheckError::Download(DownloadError::BodyTooLarge { limit }) if limit == total
        ),
        "{error:?}"
    );
    assert_eq!(
        progress.events.last(),
        Some(&bytes(DownloadSource::Primary, total, total)),
        "the bounded prefix must be reported before BodyTooLarge"
    );
    assert!(
        progress.events.iter().all(|event| match event {
            ProgressEvent::Attempt {
                downloaded, total, ..
            }
            | ProgressEvent::Bytes {
                downloaded, total, ..
            } => *downloaded <= *total,
            ProgressEvent::Verified { .. } => false,
        }),
        "progress must stay bounded and must not claim verification: {:?}",
        progress.events
    );
    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned(), primary_url]);
}

#[test]
fn artifact_progress_does_not_claim_verification_for_tampered_bytes() {
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);
    let total = ARTIFACT_BYTES.len() as u64;

    let mut tampered = ARTIFACT_BYTES.to_vec();
    tampered[0] ^= 0x01;

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, ok(tampered));
    transport.reply(&fallback_url, ok(ARTIFACT_BYTES));

    let mut progress = ProgressLog::default();
    let error = fetch_verified_artifact_with_progress(
        &plan,
        &sources(),
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &mut progress,
    )
    .expect_err("tampered bytes must fail verification");

    assert!(
        matches!(
            error,
            CheckError::Verify(VerifyError::ArtifactDigestMismatch)
        ),
        "{error:?}"
    );
    assert_eq!(
        progress.events,
        vec![
            attempt(DownloadSource::Primary, total),
            bytes(DownloadSource::Primary, total, total),
        ],
        "a complete byte count must not be reported as verified"
    );
    assert_eq!(transport.urls(), vec![primary_url]);
}

#[test]
fn artifact_progress_is_silent_when_no_artifact_is_requested() {
    let transport = FakeTransport::default();
    let acceptance = RecordedAcceptance::default();

    transport.reply(CATALOG_URL, ok(default_catalog()));

    let mut progress = ProgressLog::default();
    let outcome = check_and_download_update_with_progress(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &UpdateTrust::new(version("0.3.0"), None),
        acceptance.callback(),
        &mut progress,
    )
    .expect("a current install is a completed check");

    assert!(matches!(outcome, CheckOutcome::UpToDate), "{outcome:?}");
    assert!(
        progress.events.is_empty(),
        "check-only must not report artifact progress: {:?}",
        progress.events
    );
    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned()]);
    assert_eq!(acceptance.values().len(), 1);
}

#[test]
fn artifact_progress_works_for_the_app_tar_gz_catalog_shape() {
    let transport = FakeTransport::default();
    let release_version = version("0.3.0");
    let bytes = b"inert .app.tar.gz artifact bytes";
    let artifact = artifact_signed_with(
        Os::Macos,
        Arch::Aarch64,
        MACOS_MINIMUM,
        &release_version,
        "Alloto-0.3.0.app.tar.gz",
        bytes,
        &signing_key(),
    );
    let catalog = catalog_envelope(vec![release(release_version, vec![artifact])]);
    let plan = plan_for(&catalog);
    let (primary_url, _) = artifact_urls(&plan);
    let total = bytes.len() as u64;

    assert_eq!(plan.artifact().file_name, "Alloto-0.3.0.app.tar.gz");

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, ok(bytes));

    let mut progress = ProgressLog::default();
    let download = fetch_verified_artifact_with_progress(
        &plan,
        &sources(),
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &mut progress,
    )
    .expect("the existing catalog shape still verifies");

    assert!(matches!(
        download,
        alloto_updater::ArtifactDownload::Verified(ref delivered) if delivered == bytes
    ));
    assert_eq!(
        progress.events.last(),
        Some(&ProgressEvent::Verified {
            version: "0.3.0".to_owned()
        })
    );
    assert_eq!(
        progress.events.first(),
        Some(&attempt(DownloadSource::Primary, total))
    );
}

#[test]
fn primary_404_retries_only_the_same_artifact_on_the_mirror() {
    let transport = FakeTransport::default();
    let acceptance = RecordedAcceptance::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);

    assert!(fallback_url.contains(plan.artifact().file_name.as_str()));
    assert_eq!(
        plan.artifact().path,
        format!(
            "v0.3.0/{}/aarch64/{}",
            plan.artifact().os.as_str(),
            ARTIFACT_NAME
        )
    );

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, status(404));
    transport.reply(&fallback_url, ok(ARTIFACT_BYTES));

    let outcome = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        acceptance.callback(),
    )
    .expect("mirror retry succeeds");

    match outcome {
        CheckOutcome::ArtifactReady { plan, bytes } => {
            assert_eq!(plan.version(), &version("0.3.0"));
            assert_eq!(bytes, ARTIFACT_BYTES);
        }
        other => panic!("expected verified artifact, got {other:?}"),
    }

    assert_eq!(
        transport.urls(),
        vec![CATALOG_URL.to_owned(), primary_url, fallback_url]
    );
    assert_inert_headers(&transport.requests());
}

#[test]
fn primary_transport_failure_retries_the_mirror() {
    let transport = FakeTransport::default();
    let acceptance = RecordedAcceptance::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, failure());
    transport.reply(&fallback_url, ok(ARTIFACT_BYTES));

    check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        acceptance.callback(),
    )
    .expect("availability fallback succeeds");

    assert_eq!(
        transport.urls(),
        vec![CATALOG_URL.to_owned(), primary_url, fallback_url]
    );
}

#[test]
fn retryable_primary_status_retries_the_mirror() {
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, status(503));
    transport.reply(&fallback_url, ok(ARTIFACT_BYTES));

    check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        |_| Ok(()),
    )
    .expect("503 is an availability failure");
}

#[test]
fn non_availability_primary_status_does_not_retry() {
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, status(403));
    transport.reply(&fallback_url, ok(ARTIFACT_BYTES));

    let error = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        |_| Ok(()),
    )
    .expect_err("403 is terminal");

    assert!(
        matches!(
            error,
            CheckError::Download(DownloadError::UnexpectedStatus { status: 403 })
        ),
        "{error:?}"
    );
    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned(), primary_url]);
}

#[test]
fn both_hosts_missing_reports_the_missing_artifact_distinctly() {
    let transport = FakeTransport::default();
    let acceptance = RecordedAcceptance::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, status(404));
    transport.reply(&fallback_url, status(404));

    let outcome = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        acceptance.callback(),
    )
    .expect("both 404 is a completed check, not an error");

    match outcome {
        CheckOutcome::ArtifactUnavailable { plan } => {
            assert_eq!(
                plan.version(),
                &version("0.3.0"),
                "the missing artifact keeps the selected plan"
            );
        }
        other => panic!("both hosts missing must not be reported as {other:?}"),
    }
    assert_eq!(
        transport.urls(),
        vec![CATALOG_URL.to_owned(), primary_url, fallback_url]
    );
    assert_eq!(acceptance.values().len(), 1);
}

#[test]
fn a_mirror_404_after_a_primary_outage_reports_the_outage_not_missing_bytes() {
    let transport = FakeTransport::default();
    let acceptance = RecordedAcceptance::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, failure());
    transport.reply(&fallback_url, status(404));

    let error = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        acceptance.callback(),
    )
    .expect_err("an unreachable primary plus a mirror 404 is not 'missing from both'");

    assert!(
        matches!(
            error,
            CheckError::Download(DownloadError::Transport(ref failure))
                if failure.message().contains("inert transport unavailable")
        ),
        "{error:?}"
    );
    assert_eq!(
        transport.urls(),
        vec![CATALOG_URL.to_owned(), primary_url, fallback_url]
    );
}

#[test]
fn an_installed_current_version_is_reported_up_to_date_without_an_artifact_request() {
    let transport = FakeTransport::default();
    let acceptance = RecordedAcceptance::default();

    transport.reply(CATALOG_URL, ok(default_catalog()));

    let outcome = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &UpdateTrust::new(version("0.3.0"), None),
        acceptance.callback(),
    )
    .expect("a current install is a completed check");

    assert!(matches!(outcome, CheckOutcome::UpToDate), "{outcome:?}");
    assert_eq!(
        transport.urls(),
        vec![CATALOG_URL.to_owned()],
        "a current install must not request an artifact"
    );
    assert_eq!(acceptance.values().len(), 1);
}

#[test]
fn artifact_body_cap_uses_the_selected_size_and_does_not_retry() {
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);

    let mut oversized = ARTIFACT_BYTES.to_vec();
    oversized.push(0);

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, ok(oversized));
    transport.reply(&fallback_url, ok(ARTIFACT_BYTES));

    let error = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        |_| Ok(()),
    )
    .expect_err("oversized artifact must fail");

    assert!(
        matches!(
            error,
            CheckError::Download(DownloadError::BodyTooLarge { limit })
                if limit == ARTIFACT_BYTES.len() as u64
        ),
        "{error:?}"
    );
    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned(), primary_url]);
}

#[test]
fn oversize_body_is_not_consumed_past_the_one_byte_probe() {
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, _) = artifact_urls(&plan);
    let consumed = Arc::new(AtomicUsize::new(0));

    let mut oversized = ARTIFACT_BYTES.to_vec();
    oversized.resize(ARTIFACT_BYTES.len() + 1024 * 1024, 0x7f);

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, counting_ok(oversized, Arc::clone(&consumed)));

    let error = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        |_| Ok(()),
    )
    .expect_err("oversized artifact must fail");

    assert!(
        matches!(
            error,
            CheckError::Download(DownloadError::BodyTooLarge { limit })
                if limit == ARTIFACT_BYTES.len() as u64
        ),
        "{error:?}"
    );
    assert_eq!(
        consumed.load(Ordering::SeqCst),
        ARTIFACT_BYTES.len() + 1,
        "the oversize probe must read at most one byte past the cap"
    );
    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned(), primary_url]);
}

#[test]
fn trial_in_memory_budget_is_terminal_before_any_artifact_request() {
    let transport = FakeTransport::default();
    let acceptance = RecordedAcceptance::default();
    let release_version = version("0.3.0");
    let mut artifact = artifact_signed_with(
        Os::Macos,
        Arch::Aarch64,
        MACOS_MINIMUM,
        &release_version,
        ARTIFACT_NAME,
        ARTIFACT_BYTES,
        &signing_key(),
    );
    artifact.size = TRIAL_MAX_IN_MEMORY_BYTES + 1;
    let catalog = catalog_envelope(vec![release(release_version, vec![artifact])]);

    transport.reply(CATALOG_URL, ok(catalog));

    let mut progress = ProgressLog::default();
    let error = check_and_download_update_with_progress(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        acceptance.callback(),
        &mut progress,
    )
    .expect_err("an artifact above the trial in-memory budget must fail");

    assert!(
        matches!(
            error,
            CheckError::Download(DownloadError::InMemoryBudgetExceeded { requested, limit })
                if requested == TRIAL_MAX_IN_MEMORY_BYTES + 1
                    && limit == TRIAL_MAX_IN_MEMORY_BYTES
        ),
        "{error:?}"
    );
    assert_eq!(
        transport.urls(),
        vec![CATALOG_URL.to_owned()],
        "no artifact request may be issued for an over-budget artifact"
    );
    assert!(
        progress.events.is_empty(),
        "a terminal budget rejection must not report artifact progress: {:?}",
        progress.events
    );
    assert_eq!(
        acceptance.values().len(),
        1,
        "the accepted catalog is still persisted before the terminal budget check"
    );
}

#[test]
fn truncated_artifact_is_terminal_and_does_not_retry() {
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);
    let truncated = &ARTIFACT_BYTES[..ARTIFACT_BYTES.len() - 1];

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, ok(truncated));
    transport.reply(&fallback_url, ok(ARTIFACT_BYTES));

    let error = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        |_| Ok(()),
    )
    .expect_err("truncated artifact must be rejected");

    assert!(
        matches!(
            error,
            CheckError::Verify(VerifyError::ArtifactSizeMismatch { expected, actual })
                if expected == ARTIFACT_BYTES.len() as u64 && actual == expected - 1
        ),
        "{error:?}"
    );
    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned(), primary_url]);
}

#[test]
fn primary_redirect_within_the_primary_origin_is_followed_with_fresh_headers() {
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, _) = artifact_urls(&plan);
    let redirected = "https://dl.alloto.ai/desktop/redirected/Alloto-0.3.0.dmg";

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, redirect(redirected));
    transport.reply(redirected, ok(ARTIFACT_BYTES));

    check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        |_| Ok(()),
    )
    .expect("same-origin redirect succeeds");

    assert_eq!(
        transport.urls(),
        vec![CATALOG_URL.to_owned(), primary_url, redirected.to_owned()]
    );
    assert_inert_headers(&transport.requests());
}

#[test]
fn primary_redirect_off_the_origin_is_terminal_and_not_requested() {
    for (location, reason) in [
        (
            "https://evil.example/Alloto-0.3.0.dmg",
            "host is not on the permitted allowlist",
        ),
        ("http://dl.alloto.ai/desktop/x", "scheme must be https"),
        (
            "https://user@dl.alloto.ai/desktop/x",
            "userinfo is not permitted",
        ),
        (
            "https://dl.alloto.ai:8443/desktop/x",
            "only the default HTTPS port is permitted",
        ),
    ] {
        let transport = FakeTransport::default();
        let catalog = default_catalog();
        let plan = plan_for(&catalog);
        let (primary_url, fallback_url) = artifact_urls(&plan);

        transport.reply(CATALOG_URL, ok(catalog));
        transport.reply(&primary_url, redirect(location));
        transport.reply(&fallback_url, ok(ARTIFACT_BYTES));

        let error = check_and_download_update(
            &transport,
            &TransportConfig::default(),
            &update_key(),
            &sources(),
            target(),
            &trust(),
            |_| Ok(()),
        )
        .expect_err("rejected redirect must fail the attempt");

        assert!(
            matches!(
                error,
                CheckError::Download(DownloadError::Redirect { reason: actual }) if actual == reason
            ),
            "{location}: {error:?}"
        );
        assert_eq!(
            transport.urls(),
            vec![CATALOG_URL.to_owned(), primary_url.clone()],
            "{location} must not be requested and the mirror must not run"
        );
    }
}

#[test]
fn redirect_without_a_usable_location_is_terminal() {
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, _) = artifact_urls(&plan);

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, redirect_without_location());

    let error = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        |_| Ok(()),
    )
    .expect_err("missing Location must fail");

    assert!(
        matches!(
            error,
            CheckError::Download(DownloadError::Redirect {
                reason: "redirect response has no usable Location header"
            })
        ),
        "{error:?}"
    );
}

#[test]
fn github_redirect_chain_is_host_allowlisted_and_bounded() {
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);

    let hops = [
        "https://github.com/alloto-labs/alloto-desktop/releases/download-asset/one",
        "https://objects.githubusercontent.com/two",
        "https://release-assets.githubusercontent.com/three",
        "https://github.com/four",
        "https://objects.githubusercontent.com/five",
    ];

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, status(404));
    transport.reply(&fallback_url, redirect(hops[0]));
    for pair in hops.windows(2) {
        transport.reply(pair[0], redirect(pair[1]));
    }
    transport.reply(hops[4], ok(ARTIFACT_BYTES));

    let outcome = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        |_| Ok(()),
    )
    .expect("five allowed redirects succeed");

    assert!(matches!(outcome, CheckOutcome::ArtifactReady { .. }));
    assert_inert_headers(&transport.requests());
}

#[test]
fn a_sixth_github_redirect_is_rejected() {
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);

    let hops: Vec<String> = (0..MAX_REDIRECTS)
        .map(|index| format!("https://objects.githubusercontent.com/step-{index}"))
        .collect();

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, status(404));
    transport.reply(&fallback_url, redirect(&hops[0]));
    for pair in hops.windows(2) {
        transport.reply(&pair[0], redirect(&pair[1]));
    }
    // The final hop answers with one more redirect. Following it would exceed
    // the bound, so it must never be requested.
    transport.reply(
        &hops[hops.len() - 1],
        redirect("https://github.com/too-far"),
    );
    transport.reply("https://github.com/too-far", ok(ARTIFACT_BYTES));

    let error = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        |_| Ok(()),
    )
    .expect_err("redirect bound must be enforced");

    assert!(
        matches!(
            error,
            CheckError::Download(DownloadError::TooManyRedirects { max }) if max == MAX_REDIRECTS
        ),
        "{error:?}"
    );
    assert!(
        !transport
            .urls()
            .iter()
            .any(|url| url == "https://github.com/too-far")
    );
}

#[test]
fn mirror_redirect_to_a_non_github_host_is_terminal() {
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, status(404));
    transport.reply(
        &fallback_url,
        redirect("https://release-assets.githubusercontent.com.evil.example/x"),
    );

    let error = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        |_| Ok(()),
    )
    .expect_err("lookalike host must be rejected");

    assert!(
        matches!(
            error,
            CheckError::Download(DownloadError::Redirect {
                reason: "host is not on the permitted allowlist"
            })
        ),
        "{error:?}"
    );
}

#[test]
fn same_length_tamper_is_terminal_and_never_tries_the_mirror() {
    let transport = FakeTransport::default();
    let acceptance = RecordedAcceptance::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);

    let mut tampered = ARTIFACT_BYTES.to_vec();
    tampered[0] ^= 0x01;

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, ok(tampered));
    transport.reply(&fallback_url, ok(ARTIFACT_BYTES));

    let error = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        acceptance.callback(),
    )
    .expect_err("tampered bytes must be rejected");

    assert!(
        matches!(
            error,
            CheckError::Verify(VerifyError::ArtifactDigestMismatch)
        ),
        "{error:?}"
    );
    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned(), primary_url]);
    assert_eq!(
        acceptance.values().len(),
        1,
        "the accepted catalog is persisted before the artifact attempt"
    );
}

#[test]
fn a_bad_artifact_signature_is_terminal_and_never_tries_the_mirror() {
    let transport = FakeTransport::default();
    let release = release_for("0.3.0", MACOS_MINIMUM, ARTIFACT_BYTES, &other_signing_key());
    let catalog = catalog_envelope(vec![release]);

    // The plan's size and SHA-256 describe the correct bytes; only the key is
    // wrong, so this reaches signature verification.
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, ok(ARTIFACT_BYTES));
    transport.reply(&fallback_url, ok(ARTIFACT_BYTES));

    let error = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        |_| Ok(()),
    )
    .expect_err("wrong signature must be rejected");

    assert!(
        matches!(
            error,
            CheckError::Verify(VerifyError::ArtifactSignatureInvalid)
        ),
        "{error:?}"
    );
    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned(), primary_url]);
}

#[test]
fn a_bad_catalog_signature_is_terminal_before_persistence_or_download() {
    let transport = FakeTransport::default();
    let acceptance = RecordedAcceptance::default();
    let envelope = support::envelope_signed_by(
        &support::payload_bytes(&payload(
            7,
            vec![release_for(
                "0.3.0",
                MACOS_MINIMUM,
                ARTIFACT_BYTES,
                &signing_key(),
            )],
        )),
        &other_signing_key(),
    );

    transport.reply(CATALOG_URL, ok(envelope));

    let error = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        acceptance.callback(),
    )
    .expect_err("wrong catalog key must be rejected");

    assert!(
        matches!(error, CheckError::Verify(VerifyError::SignatureInvalid)),
        "{error:?}"
    );
    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned()]);
    assert!(acceptance.values().is_empty());
}

#[test]
fn persistence_failure_aborts_before_any_artifact_request() {
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let (primary_url, _) = artifact_urls(&plan_for(&catalog));

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, ok(ARTIFACT_BYTES));

    let mut progress = ProgressLog::default();
    let error = check_and_download_update_with_progress(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        |_: LastAcceptedCatalog| -> Result<(), AcceptanceError> {
            Err(Box::new(std::io::Error::other(
                "injected persistence failure",
            )))
        },
        &mut progress,
    )
    .expect_err("persistence failure must abort");

    assert!(matches!(error, CheckError::Persist(_)), "{error:?}");
    assert!(
        progress.events.is_empty(),
        "no artifact progress may precede the consent/persistence boundary: {:?}",
        progress.events
    );
    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned()]);
}

#[test]
fn minimum_os_selects_the_newest_compatible_release() {
    let transport = FakeTransport::default();
    let acceptance = RecordedAcceptance::default();
    let compatible_bytes = b"inert macOS 12 compatible release";
    let too_new_bytes = b"inert macOS 13 only release";
    let catalog = catalog_envelope(vec![
        release_for("0.2.0", MACOS_MINIMUM, compatible_bytes, &signing_key()),
        release_for(
            "0.3.0",
            OsVersion::new(13, 0, 0, 0),
            too_new_bytes,
            &signing_key(),
        ),
    ]);
    let plan = plan_for(&catalog);
    let (primary_url, _) = artifact_urls(&plan);

    assert_eq!(plan.version(), &version("0.2.0"));

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, ok(compatible_bytes));

    let outcome = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        acceptance.callback(),
    )
    .expect("compatible release downloads");

    match outcome {
        CheckOutcome::ArtifactReady { plan, bytes } => {
            assert_eq!(plan.version(), &version("0.2.0"));
            assert_eq!(bytes, compatible_bytes);
        }
        other => panic!("expected compatible artifact, got {other:?}"),
    }

    assert!(transport.urls().iter().all(|url| !url.contains("v0.3.0")));
}

#[test]
fn minimum_os_reports_no_compatible_release_distinctly_from_current() {
    let transport = FakeTransport::default();
    let acceptance = RecordedAcceptance::default();
    let catalog = catalog_envelope(vec![release_for(
        "0.3.0",
        OsVersion::new(13, 0, 0, 0),
        ARTIFACT_BYTES,
        &signing_key(),
    )]);

    transport.reply(CATALOG_URL, ok(catalog));

    let outcome = check_and_download_update(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        &trust(),
        acceptance.callback(),
    )
    .expect("an incompatible release is not an error");

    assert!(
        matches!(outcome, CheckOutcome::NoCompatibleRelease),
        "a newer but incompatible release must not be reported as {outcome:?}"
    );
    assert_eq!(
        transport.urls(),
        vec![CATALOG_URL.to_owned()],
        "no artifact is requested when nothing is compatible"
    );
    assert_eq!(acceptance.values().len(), 1);
}

#[test]
fn catalog_redirect_off_the_primary_origin_is_terminal() {
    let transport = FakeTransport::default();
    transport.reply(CATALOG_URL, redirect("https://evil.example/latest.json"));

    let error = fetch_verified_catalog(&transport, &TransportConfig::default(), &update_key())
        .expect_err("catalog redirect must stay on dl.alloto.ai");

    assert!(
        matches!(
            error,
            CheckError::Download(DownloadError::Redirect {
                reason: "host is not on the permitted allowlist"
            })
        ),
        "{error:?}"
    );
    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned()]);
}

#[cfg(unix)]
#[test]
fn a_stale_catalog_is_rejected_before_any_artifact_request() {
    let root = TempRoot::new("transport-stale");
    let store = CatalogStateStore::new(root.join("state.json"));
    store
        .record(LastAcceptedCatalog::new(
            8,
            Sha256Digest::of(b"previously accepted newer catalog"),
        ))
        .expect("seed the durable state");

    let transport = FakeTransport::default();
    transport.reply(CATALOG_URL, ok(default_catalog()));

    let error = check_and_download_update_persisted(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        version("0.1.0"),
        &store,
    )
    .expect_err("a stale manifest must be rejected");

    assert!(
        matches!(
            error,
            CheckError::Verify(VerifyError::Replay {
                generation: 7,
                last_accepted: 8
            })
        ),
        "{error:?}"
    );
    assert_eq!(
        transport.urls(),
        vec![CATALOG_URL.to_owned()],
        "a stale manifest must be rejected before any artifact request"
    );
    assert_eq!(
        store.load().expect("load").expect("state").generation(),
        8,
        "a rejected stale manifest must not change the recorded identity"
    );
}

#[cfg(unix)]
#[test]
fn a_same_generation_conflict_is_rejected_before_any_artifact_request() {
    let root = TempRoot::new("transport-conflict");
    let store = CatalogStateStore::new(root.join("state.json"));
    store
        .record(LastAcceptedCatalog::new(
            7,
            Sha256Digest::of(b"a different catalog under generation seven"),
        ))
        .expect("seed the durable state");

    let transport = FakeTransport::default();
    transport.reply(CATALOG_URL, ok(default_catalog()));

    let error = check_and_download_update_persisted(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        version("0.1.0"),
        &store,
    )
    .expect_err("a same-generation conflict must be rejected");

    assert!(
        matches!(
            error,
            CheckError::Verify(VerifyError::ReplayConflict { generation: 7 })
        ),
        "{error:?}"
    );
    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned()]);
}

#[cfg(unix)]
#[test]
fn the_persisted_check_records_the_manifest_identity_and_allows_the_exact_same_retry() {
    use std::fs;

    let root = TempRoot::new("transport-persisted");
    let store = CatalogStateStore::new(root.join("state.json"));
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, _) = artifact_urls(&plan);

    transport.reply(CATALOG_URL, ok(catalog.clone()));
    transport.reply(&primary_url, ok(ARTIFACT_BYTES));

    let outcome = check_and_download_update_persisted(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        version("0.1.0"),
        &store,
    )
    .expect("the first persisted check succeeds");
    match &outcome {
        CheckOutcome::ArtifactReady { plan, bytes } => {
            assert_eq!(plan.version(), &version("0.3.0"));
            assert_eq!(bytes, ARTIFACT_BYTES);
        }
        other => panic!("expected a verified artifact, got {other:?}"),
    }

    let recorded = store.load().expect("load").expect("state");
    let expected_identity = catalog_verified(&catalog).acceptance();
    assert_eq!(recorded.generation(), 7);
    assert_eq!(recorded.payload_sha256(), expected_identity.payload_sha256);
    let before = fs::read(store.path()).expect("read state");

    // The exact same manifest and identity is not a replay.
    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, ok(ARTIFACT_BYTES));
    let retried = check_and_download_update_persisted(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        version("0.1.0"),
        &store,
    )
    .expect("an exact retry is accepted");
    assert!(matches!(retried, CheckOutcome::ArtifactReady { .. }));
    assert_eq!(
        fs::read(store.path()).expect("read state"),
        before,
        "an exact retry re-writes the same durable identity value"
    );
}

#[cfg(unix)]
#[test]
fn persisted_download_progress_observes_the_same_verified_artifact_path() {
    let root = TempRoot::new("transport-persisted-progress");
    let store = CatalogStateStore::new(root.join("state.json"));
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, _) = artifact_urls(&plan);
    let total = ARTIFACT_BYTES.len() as u64;

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, ok(ARTIFACT_BYTES));

    let mut progress = ProgressLog::default();
    let outcome = check_and_download_update_persisted_with_progress(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        version("0.1.0"),
        &store,
        &mut progress,
    )
    .expect("the persisted progress check succeeds");

    assert!(matches!(outcome, CheckOutcome::ArtifactReady { .. }));
    assert_eq!(
        progress.events,
        vec![
            attempt(DownloadSource::Primary, total),
            bytes(DownloadSource::Primary, total, total),
            ProgressEvent::Verified {
                version: "0.3.0".to_owned()
            },
        ]
    );
    assert_eq!(
        store.load().expect("load").expect("state").generation(),
        7,
        "the durable acceptance record is unchanged by progress reporting"
    );
}

#[cfg(unix)]
#[test]
fn check_only_reports_current_and_records_acceptance_without_artifact_request() {
    let root = TempRoot::new("transport-check-current");
    let store = CatalogStateStore::new(root.join("state.json"));
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    transport.reply(CATALOG_URL, ok(catalog.clone()));

    let status = check_update_persisted(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        target(),
        version("0.3.0"),
        &store,
    )
    .expect("the check-only path succeeds");

    assert!(
        matches!(status, CheckStatus::UpToDate),
        "the installed version is current, got {status:?}"
    );
    assert_eq!(
        transport.urls(),
        vec![CATALOG_URL.to_owned()],
        "check-only must not request an artifact"
    );
    let recorded = store.load().expect("load").expect("state");
    let expected = catalog_verified(&catalog).acceptance();
    assert_eq!(recorded.generation(), expected.generation);
    assert_eq!(recorded.payload_sha256(), expected.payload_sha256);
}

#[cfg(unix)]
#[test]
fn check_only_reports_no_compatible_release_distinctly_from_current() {
    let root = TempRoot::new("transport-check-incompatible");
    let store = CatalogStateStore::new(root.join("state.json"));
    let transport = FakeTransport::default();
    let catalog = catalog_envelope(vec![release_for(
        "0.3.0",
        OsVersion::new(13, 0, 0, 0),
        ARTIFACT_BYTES,
        &signing_key(),
    )]);
    transport.reply(CATALOG_URL, ok(catalog.clone()));

    let status = check_update_persisted(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        target(),
        version("0.1.0"),
        &store,
    )
    .expect("a newer but incompatible release is a completed check");

    assert!(
        matches!(status, CheckStatus::NoCompatibleRelease),
        "a newer but incompatible release must not be reported as {status:?}"
    );
    assert_eq!(
        transport.urls(),
        vec![CATALOG_URL.to_owned()],
        "check-only must not request an artifact"
    );
    let recorded = store.load().expect("load").expect("state");
    let expected = catalog_verified(&catalog).acceptance();
    assert_eq!(recorded.generation(), expected.generation);
    assert_eq!(recorded.payload_sha256(), expected.payload_sha256);
}

#[cfg(unix)]
#[test]
fn check_only_reports_available_and_records_acceptance_without_artifact_request() {
    let root = TempRoot::new("transport-check-available");
    let store = CatalogStateStore::new(root.join("state.json"));
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    transport.reply(CATALOG_URL, ok(catalog.clone()));

    let status = check_update_persisted(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        target(),
        version("0.1.0"),
        &store,
    )
    .expect("the check-only path succeeds");
    let CheckStatus::Available(plan) = status else {
        panic!("a newer compatible release must be available, got {status:?}");
    };

    assert_eq!(plan.generation(), 7);
    assert_eq!(plan.version(), &version("0.3.0"));
    assert_eq!(plan.target(), target());
    assert_eq!(plan.artifact().size, ARTIFACT_BYTES.len() as u64);
    assert_eq!(
        transport.urls(),
        vec![CATALOG_URL.to_owned()],
        "check-only must not request an artifact"
    );
    let recorded = store.load().expect("load").expect("state");
    let expected = catalog_verified(&catalog).acceptance();
    assert_eq!(recorded.generation(), expected.generation);
    assert_eq!(recorded.payload_sha256(), expected.payload_sha256);
}

#[cfg(unix)]
#[test]
fn check_only_failure_leaves_the_record_unaccepted_and_requests_no_artifact() {
    let root = TempRoot::new("transport-check-failure");
    let store = CatalogStateStore::new(root.join("missing-directory/state.json"));
    let transport = FakeTransport::default();
    transport.reply(CATALOG_URL, ok(default_catalog()));

    let error = check_update_persisted(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        target(),
        version("0.1.0"),
        &store,
    )
    .expect_err("a failed durable write must abort the check");

    assert!(
        matches!(error, CheckError::State(StateError::Io(_))),
        "{error:?}"
    );
    assert_eq!(
        transport.urls(),
        vec![CATALOG_URL.to_owned()],
        "a durability failure must not fall through to an artifact request"
    );
    assert!(!root.join("missing-directory").exists());
}

#[cfg(unix)]
#[test]
fn check_only_rejects_a_stale_catalog_before_recording_or_requesting_an_artifact() {
    let root = TempRoot::new("transport-check-stale");
    let store = CatalogStateStore::new(root.join("state.json"));
    let accepted = LastAcceptedCatalog::new(8, Sha256Digest::of(b"previously accepted catalog"));
    store.record(accepted).expect("seed the durable state");
    let transport = FakeTransport::default();
    transport.reply(CATALOG_URL, ok(default_catalog()));

    let error = check_update_persisted(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        target(),
        version("0.1.0"),
        &store,
    )
    .expect_err("a stale manifest must be rejected");

    assert!(
        matches!(
            error,
            CheckError::Verify(VerifyError::Replay {
                generation: 7,
                last_accepted: 8
            })
        ),
        "{error:?}"
    );
    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned()]);
    assert_eq!(
        store.load().expect("load").expect("state"),
        alloto_updater::CatalogState::from(accepted),
        "a rejected stale manifest must not change the recorded identity"
    );
}

#[cfg(unix)]
#[test]
fn check_only_rejects_a_same_generation_conflict_before_recording_or_requesting_an_artifact() {
    let root = TempRoot::new("transport-check-conflict");
    let store = CatalogStateStore::new(root.join("state.json"));
    let accepted = LastAcceptedCatalog::new(
        7,
        Sha256Digest::of(b"a different catalog under generation seven"),
    );
    store.record(accepted).expect("seed the durable state");
    let transport = FakeTransport::default();
    transport.reply(CATALOG_URL, ok(default_catalog()));

    let error = check_update_persisted(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        target(),
        version("0.1.0"),
        &store,
    )
    .expect_err("a same-generation conflict must be rejected");

    assert!(
        matches!(
            error,
            CheckError::Verify(VerifyError::ReplayConflict { generation: 7 })
        ),
        "{error:?}"
    );
    assert_eq!(transport.urls(), vec![CATALOG_URL.to_owned()]);
    assert_eq!(
        store.load().expect("load").expect("state"),
        alloto_updater::CatalogState::from(accepted),
        "a rejected conflicting manifest must not change the recorded identity"
    );
}

#[cfg(unix)]
#[test]
fn an_accepted_manifest_survives_an_artifact_failure_and_the_same_retry_works() {
    let root = TempRoot::new("transport-retry");
    let store = CatalogStateStore::new(root.join("state.json"));
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, fallback_url) = artifact_urls(&plan);

    transport.reply(CATALOG_URL, ok(catalog.clone()));
    transport.reply(&primary_url, status(404));
    transport.reply(&fallback_url, status(404));

    let outcome = check_and_download_update_persisted(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        version("0.1.0"),
        &store,
    )
    .expect("both hosts missing is a completed check, not an error");
    match outcome {
        CheckOutcome::ArtifactUnavailable { plan } => {
            assert_eq!(
                plan.version(),
                &version("0.3.0"),
                "the accepted manifest still names the selected release"
            );
        }
        other => panic!("both hosts missing must not be reported as {other:?}"),
    }
    assert_eq!(
        store.load().expect("load").expect("state").generation(),
        7,
        "the accepted manifest identity is durable even without an artifact"
    );

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, ok(ARTIFACT_BYTES));
    let retried = check_and_download_update_persisted(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        version("0.1.0"),
        &store,
    )
    .expect("the exact same manifest can be retried");
    assert!(matches!(retried, CheckOutcome::ArtifactReady { .. }));
}

#[cfg(unix)]
#[test]
fn a_state_write_failure_aborts_before_any_artifact_request() {
    let root = TempRoot::new("transport-state-failure");
    let store = CatalogStateStore::new(root.join("missing-directory/state.json"));
    let transport = FakeTransport::default();
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, _) = artifact_urls(&plan);

    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, ok(ARTIFACT_BYTES));

    let error = check_and_download_update_persisted(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources(),
        target(),
        version("0.1.0"),
        &store,
    )
    .expect_err("a failed durable write must abort the check");

    assert!(
        matches!(error, CheckError::State(StateError::Io(_))),
        "{error:?}"
    );
    assert_eq!(
        transport.urls(),
        vec![CATALOG_URL.to_owned()],
        "no artifact may be fetched before the accepted identity is durable"
    );
}

#[cfg(not(unix))]
#[test]
fn unproven_disk_storage_is_refused_before_any_update_request() {
    use alloto_updater::{InstallTrial, TrialError};

    let root = TempRoot::new("unsupported-storage");
    let store = CatalogStateStore::new(root.join("state.json"));
    let transport = FakeTransport::default();
    // Script the catalog and artifact replies so a regression that fetches the
    // catalog before the unsupported write gate is reported as an unexpected
    // request instead of panicking as an unscripted transport call.
    let catalog = default_catalog();
    let plan = plan_for(&catalog);
    let (primary_url, _) = artifact_urls(&plan);
    transport.reply(CATALOG_URL, ok(catalog));
    transport.reply(&primary_url, ok(ARTIFACT_BYTES));

    // Scoped reads still work on this host; only durable writes are gated.
    assert_eq!(store.load().expect("missing state loads as None"), None);
    store
        .ensure_record_supported()
        .expect_err("durable storage must report Unsupported before any request");

    let target = Target::new(Os::Macos, Arch::Aarch64, MACOS_MINIMUM);
    let sources = ReleaseSources::new(REPO_OWNER, REPO_NAME).unwrap();

    // Check-only, persisted check, persisted download, and progress variants
    // must all fail closed before the catalog is requested.
    let error = check_update_persisted(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        target,
        version("0.1.0"),
        &store,
    )
    .expect_err("check-only must fail closed before fetching the catalog");
    assert!(
        matches!(error, CheckError::State(StateError::Io(ref source)) if source.kind() == io::ErrorKind::Unsupported),
        "{error:?}"
    );
    assert!(
        transport.urls().is_empty(),
        "no catalog request may be made"
    );

    let error = check_and_download_update_persisted(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources,
        target,
        version("0.1.0"),
        &store,
    )
    .expect_err("persisted download must fail closed before fetching the catalog");
    assert!(
        matches!(error, CheckError::State(StateError::Io(ref source)) if source.kind() == io::ErrorKind::Unsupported),
        "{error:?}"
    );
    assert!(
        transport.urls().is_empty(),
        "no catalog request may be made"
    );

    let mut progress = ProgressLog::default();
    let error = check_and_download_update_persisted_with_progress(
        &transport,
        &TransportConfig::default(),
        &update_key(),
        &sources,
        target,
        version("0.1.0"),
        &store,
        &mut progress,
    )
    .expect_err("persisted progress download must fail closed before fetching");
    assert!(
        matches!(error, CheckError::State(StateError::Io(ref source)) if source.kind() == io::ErrorKind::Unsupported),
        "{error:?}"
    );
    assert!(
        transport.urls().is_empty(),
        "no catalog request may be made"
    );
    assert!(progress.events.is_empty(), "no progress may be observed");

    assert!(
        matches!(store.record(LastAcceptedCatalog::new(1, Sha256Digest::of(b"synthetic"))), Err(StateError::Io(ref source)) if source.kind() == io::ErrorKind::Unsupported)
    );
    let path = root.join("trial");
    assert!(
        matches!(InstallTrial::create(&path), Err(TrialError::Io(ref source)) if source.kind() == io::ErrorKind::Unsupported)
    );
    assert!(
        matches!(InstallTrial::open(&path), Err(TrialError::Io(ref source)) if source.kind() == io::ErrorKind::Unsupported)
    );
    assert!(
        std::fs::read_dir(root.path()).unwrap().next().is_none(),
        "no staging, state, or lock side effect may be created"
    );
}
