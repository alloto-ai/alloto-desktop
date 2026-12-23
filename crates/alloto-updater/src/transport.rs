//! Bounded HTTPS transport for the signed catalog and one selected artifact.
//!
//! This is the trial/inactive D3 transport slice. It never checks for updates
//! on its own, never installs, never elevates privileges, and never persists
//! anything itself. The caller supplies the trust inputs and, for the catalog
//! acceptance record, an injectable persistence callback. Tests use an inert
//! [`HttpTransport`] implementation and never open a socket.
//!
//! The transport contract is the one in `WIRE_FORMAT.md`:
//!
//! * HTTPS only, the default port, and no userinfo;
//! * the primary request stays on `dl.alloto.ai`;
//! * the GitHub fallback may follow at most [`MAX_REDIRECTS`] redirects, and
//!   only to the official GitHub release-asset hosts;
//! * every redirect is rebuilt from scratch with inert headers, so no
//!   `Authorization`, `Cookie`, `Proxy-Authorization`, or other credential is
//!   ever forwarded;
//! * timeouts and a hard cap on the bytes actually read from the body;
//! * `Content-Length` is never trusted or used to size a buffer.
//!
//! A transport availability failure or a `404` from the primary may retry the
//! GitHub mirror for the *same* [`UpdatePlan`]. No other failure retries:
//! status errors, rejected redirects, oversized bodies, catalog/trust failures,
//! size or SHA-256 mismatches, and signature failures are terminal.

use std::{
    error::Error as StdError,
    fmt,
    io::{self, Read},
    sync::Arc,
    time::Duration,
};

use rustls::{
    DigitallySignedStruct, DistinguishedName, Error as TlsError, SignatureScheme,
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_name,
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
};
use rustls_platform_verifier::Verifier;
use semver::Version;
use thiserror::Error;
use url::Url;

use crate::{
    CATALOG_URL, CatalogState, CatalogStateStore, Error as VerifyError, LastAcceptedCatalog,
    MAX_ENVELOPE_BYTES, ReleaseSources, StateError, Target, UpdateKey, UpdatePlan, UpdateTrust,
    VerifiedCatalog, select_update, sources::DownloadSource, verify_artifact, verify_catalog,
};

/// Maximum redirects per download for both the primary and the GitHub fallback.
pub const MAX_REDIRECTS: usize = 5;

/// Conservative in-memory budget for this trial transport (128 MiB).
///
/// The signed wire format permits artifacts up to 4 GiB, but this slice buffers
/// a whole body in memory. Artifacts larger than this budget are rejected as a
/// terminal error before any artifact request is made, until a disk-streaming
/// transport exists. This limit is independent of the wire maximum.
pub const TRIAL_MAX_IN_MEMORY_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum bytes read from a response body at once while enforcing a cap.
const READ_CHUNK_BYTES: usize = 16 * 1024;

/// One bounded progress observation for an artifact download attempt.
///
/// Every observation belongs to exactly one trusted source attempt. `downloaded`
/// counts only bytes actually read from that attempt's body and never exceeds
/// `total`, which is the exact signed artifact size. A mirror retry starts a new
/// attempt at zero, so callers must not add counts across attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtifactProgress {
    source: DownloadSource,
    downloaded: u64,
    total: u64,
}

impl ArtifactProgress {
    /// The trusted host this attempt is using.
    pub const fn source(self) -> DownloadSource {
        self.source
    }

    /// Bytes actually read in this attempt so far.
    pub const fn downloaded(self) -> u64 {
        self.downloaded
    }

    /// Exact artifact size from the selected signed plan.
    pub const fn total(self) -> u64 {
        self.total
    }

    /// Bytes still needed to reach `total` in this attempt.
    pub const fn remaining(self) -> u64 {
        self.total.saturating_sub(self.downloaded)
    }

    /// Whether this attempt has read exactly the selected artifact size.
    ///
    /// This says nothing about verification. Only
    /// [`ArtifactProgressObserver::verified`] follows the exact-size, SHA-256,
    /// and detached-signature checks.
    pub const fn is_complete(self) -> bool {
        self.downloaded == self.total
    }
}

/// Observes bounded progress for the actual verified-artifact download path.
///
/// The transport calls these methods synchronously on its own thread. Default
/// implementations do nothing, so an observer can implement only the events it
/// needs; `()` is the no-progress observer.
///
/// [`Self::attempt_started`] and [`Self::bytes_downloaded`] report only body
/// bytes actually read for the selected artifact. The catalog fetch never
/// reports progress. A mirror retry starts a fresh attempt with
/// `downloaded == 0`.
///
/// [`Self::verified`] is called only after the crate's independent exact-size,
/// SHA-256, and detached-signature checks succeed for the final bytes. A
/// completed byte count is not a verification claim.
pub trait ArtifactProgressObserver {
    /// A source attempt is about to request the artifact.
    ///
    /// This fires before the request, so an attempt that is missing or
    /// unavailable still reports `downloaded == 0` rather than looking like a
    /// successful empty download.
    fn attempt_started(&mut self, _progress: ArtifactProgress) {}

    /// More actual artifact body bytes were read in this attempt.
    ///
    /// `downloaded` counts accepted bytes only and is capped by the plan's exact
    /// size. The extra one-byte oversize probe is never reported.
    fn bytes_downloaded(&mut self, _progress: ArtifactProgress) {}

    /// The final artifact bytes passed independent size, SHA-256, and signature
    /// verification for this exact plan.
    fn verified(&mut self, _plan: &UpdatePlan) {}
}

impl ArtifactProgressObserver for () {}

/// Reports one source attempt's actual reads without changing the transport.
struct AttemptProgress<'a> {
    observer: &'a mut dyn ArtifactProgressObserver,
    source: DownloadSource,
    total: u64,
}

impl<'a> AttemptProgress<'a> {
    fn start(
        observer: &'a mut dyn ArtifactProgressObserver,
        source: DownloadSource,
        total: u64,
    ) -> Self {
        observer.attempt_started(ArtifactProgress {
            source,
            downloaded: 0,
            total,
        });
        Self {
            observer,
            source,
            total,
        }
    }

    fn recorded(&mut self, downloaded: u64) {
        debug_assert!(downloaded <= self.total);
        self.observer.bytes_downloaded(ArtifactProgress {
            source: self.source,
            downloaded,
            total: self.total,
        });
    }
}

/// Timeouts and request identity for the real HTTP client.
///
/// The catalog and artifact paths use the same configuration. The body cap is
/// not configurable: the catalog uses [`MAX_ENVELOPE_BYTES`] and an artifact
/// uses the size from the selected plan.
#[derive(Clone, Debug)]
pub struct TransportConfig {
    /// TCP/TLS connection timeout.
    pub connect_timeout: Duration,
    /// Connect/read/write operation timeout for the blocking client.
    ///
    /// The blocking client applies it to each read, so it bounds a stalled
    /// connection rather than the aggregate duration of a transfer. See the
    /// README for the explicit limitation.
    pub request_timeout: Duration,
    /// User-Agent sent on every hop. It contains no credentials.
    pub user_agent: String,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(60),
            user_agent: format!("alloto-desktop/{}", env!("CARGO_PKG_VERSION")),
        }
    }
}

/// One HTTP GET request built by the transport.
///
/// `headers` is deliberately small and inert. The transport never reads
/// credentials from the environment or from a previous response, and rebuilds
/// this request for every redirect hop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
}

/// One HTTP response, before redirect handling.
///
/// Returning the body as a stream lets the caller enforce the cap on the bytes
/// actually read. `status` is the raw status code; a `3xx` response is not
/// followed by an [`HttpTransport`] implementation.
pub struct HttpResponse {
    pub status: u16,
    /// The raw `Location` header, when it is valid text.
    pub location: Option<String>,
    pub body: Box<dyn Read + Send>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("location", &self.location)
            .field("body", &"<stream>")
            .finish()
    }
}

/// A failure to complete one HTTP request.
///
/// Any value of this type is an availability failure: the mirror may be tried
/// for the same selected artifact. It is not used for status codes, redirect
/// policy, body caps, or cryptographic verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportFailure {
    message: String,
}

impl TransportFailure {
    /// Record an availability failure. Do not include URLs with signed query
    /// strings or other secrets in `message`.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for TransportFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl StdError for TransportFailure {}

/// A failure while constructing the real transport.
///
/// A selected proxy that cannot be parsed is a terminal configuration error,
/// not an availability failure: the client is never built with a silent direct
/// fallback. The message is deliberately generic and never contains a proxy
/// URL, host, username, password, or origin.
#[derive(Debug, Error)]
pub enum TransportSetupError {
    #[error("proxy configuration is invalid")]
    Proxy,

    #[error("could not initialize system TLS trust")]
    Trust,

    #[error(transparent)]
    Transport(#[from] TransportFailure),
}

/// A single-hop HTTP client.
///
/// Implementations must not follow redirects. [`ReqwestTransport`] creates a
/// client with redirects disabled; an injected test implementation returns
/// scripted responses. The transport above this trait owns redirect policy,
/// header rebuilding, timeouts at the client level, and body caps.
pub trait HttpTransport {
    fn get(&self, request: HttpRequest) -> Result<HttpResponse, TransportFailure>;
}

/// Platform chain trust with rustls's independent hostname verification.
///
/// Apple's platform verifier can accept a chain because an explicit Keychain
/// trust exception was configured for the certificate; that exception is not
/// guaranteed to include the DNS-name policy. Rustls's own webpki name check
/// is therefore applied unconditionally after the platform verifier accepts the
/// chain. Signature verification, schemes, raw-key requirements, and root hints
/// are forwarded so the platform verifier keeps its own non-default behavior.
#[derive(Debug)]
struct PlatformTrustWithHostname<V> {
    inner: Arc<V>,
}

impl<V> ServerCertVerifier for PlatformTrustWithHostname<V>
where
    V: ServerCertVerifier + 'static,
{
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let parsed = ParsedCertificate::try_from(end_entity)?;
        verify_server_name(&parsed, server_name)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

/// The real blocking HTTPS transport.
///
/// Uses the project's established `reqwest` dependency, configured without
/// automatic redirects and without compression, with HTTPS-only enforcement,
/// and with the configured connect and request timeouts. Certificate and
/// hostname trust is delegated to the operating system through
/// `rustls-platform-verifier` on the same rustls/ring stack reqwest resolves;
/// there is no bundled root snapshot or verifier bypass on this path. Proxy
/// selection is the narrow resolver in [`crate::proxy`]: standard proxy environment variables
/// first, then the native macOS/Windows setting for each scheme, with
/// `NO_PROXY` always directing. Both environment and platform values are fed to
/// reqwest's own `Proxy`/`NoProxy` handling, so Basic credentials in a
/// configured value become proxy `CONNECT` authentication, never an origin
/// `Authorization` header. Only an explicitly supplied value can carry a
/// credential; no keychain or OS secret store is read.
pub struct ReqwestTransport {
    client: reqwest::blocking::Client,
}

impl ReqwestTransport {
    pub fn new(config: &TransportConfig) -> Result<Self, TransportSetupError> {
        Self::build(
            config,
            None,
            crate::proxy::resolve_proxy(crate::proxy::discover_platform_settings()),
            None,
        )
    }

    /// Test-only constructor that keeps the production platform verifier but
    /// adds one ephemeral loopback fixture CA and injects native-shaped
    /// platform proxy values. It also denies every DNS name so a direct
    /// connection cannot leave loopback.
    ///
    /// Production [`ReqwestTransport::new`] never adds a root and never
    /// disables certificate or hostname checks. This constructor exists only
    /// for the loopback proxy tests, which need the local `CONNECT` proxy and
    /// origin. It is not compiled outside tests.
    #[cfg(test)]
    pub(crate) fn new_with_extra_root_and_platform(
        config: &TransportConfig,
        root_der: &[u8],
        platform: crate::proxy::PlatformProxySettings,
    ) -> Result<Self, TransportSetupError> {
        Self::build(
            config,
            Some(root_der),
            crate::proxy::resolve_proxy(platform),
            Some(Arc::new(DnsOverride(Arc::new(DenyAllDns)))),
        )
    }

    /// Test-only constructor for the loopback routing check: the production
    /// verifier plus an ephemeral fixture CA, injected native-shaped settings,
    /// and an explicit allowlisted loopback resolver.
    #[cfg(test)]
    pub(crate) fn new_with_extra_root_platform_and_dns(
        config: &TransportConfig,
        root_der: &[u8],
        platform: crate::proxy::PlatformProxySettings,
        resolver: Arc<dyn reqwest::dns::Resolve>,
    ) -> Result<Self, TransportSetupError> {
        Self::build(
            config,
            Some(root_der),
            crate::proxy::resolve_platform_only(platform),
            Some(Arc::new(DnsOverride(resolver))),
        )
    }

    /// Test-only constructor for the native platform harness.
    ///
    /// `resolved` must come from `resolve_proxy(discover_platform_settings())`
    /// in the calling process; the caller validates it before this point. The
    /// only additional seam is DNS: the supplied resolver maps a fixed fixture
    /// host to loopback and denies every other name. No native proxy value,
    /// PAC/WPAD script, credential-store entry, or extra trust root is
    /// injected.
    #[cfg(test)]
    pub(crate) fn new_with_resolved_proxy_and_loopback(
        config: &TransportConfig,
        resolved: crate::proxy::ResolvedProxy,
        resolver: Arc<dyn reqwest::dns::Resolve>,
    ) -> Result<Self, TransportSetupError> {
        Self::build(
            config,
            None,
            resolved,
            Some(Arc::new(DnsOverride(resolver))),
        )
    }

    fn builder(
        config: &TransportConfig,
        extra_root: Option<&[u8]>,
        resolved: crate::proxy::ResolvedProxy,
        resolver: Option<Arc<DnsOverride>>,
    ) -> Result<reqwest::blocking::ClientBuilder, TransportSetupError> {
        let tls = Self::tls_config(extra_root)?;
        let mut builder = reqwest::blocking::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            // Disable reqwest's own automatic system-proxy work: the resolver
            // below is the single source of truth for environment and platform
            // settings, and every redirect hop remains a fresh request built
            // by this module.
            .no_proxy()
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout);
        if let Some(resolver) = resolver {
            builder = builder.dns_resolver(resolver);
        }
        crate::proxy::apply_proxies(builder, &resolved)
    }

    /// Build the rustls configuration used for every request and redirect hop.
    ///
    /// The ring provider is explicit and is the same provider reqwest resolves
    /// for this build. Without a test root, validation is entirely delegated to
    /// the operating system through `rustls-platform-verifier`, which honors macOS
    /// keychain trust settings and Windows certificate stores. Only the
    /// test-only loopback proxy constructor adds a fixture root.
    #[allow(deprecated)] // ring is the provider reqwest selects for this build.
    fn tls_config(extra_root: Option<&[u8]>) -> Result<rustls::ClientConfig, TransportSetupError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|_| TransportSetupError::Trust)?;
        let platform = match extra_root {
            Some(root) => {
                Verifier::new_with_extra_roots([CertificateDer::from(root.to_vec())], provider)
                    .map_err(|_| TransportSetupError::Trust)?
            }
            None => Verifier::new(provider).map_err(|_| TransportSetupError::Trust)?,
        };
        let verifier = Arc::new(PlatformTrustWithHostname {
            inner: Arc::new(platform),
        });
        let mut tls = builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(tls)
    }

    fn build(
        config: &TransportConfig,
        extra_root: Option<&[u8]>,
        resolved: crate::proxy::ResolvedProxy,
        resolver: Option<Arc<DnsOverride>>,
    ) -> Result<Self, TransportSetupError> {
        let client = Self::builder(config, extra_root, resolved, resolver)?
            .build()
            .map_err(reqwest_failure)?;
        Ok(Self { client })
    }

    fn send(&self, request: HttpRequest) -> Result<HttpResponse, reqwest::Error> {
        let mut builder = self.client.get(&request.url);
        for (name, value) in &request.headers {
            builder = builder.header(name, value);
        }

        let response = builder.send()?;
        let status = response.status().as_u16();
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);

        Ok(HttpResponse {
            status,
            location,
            body: Box::new(response),
        })
    }

    /// Test-only diagnostic path for the native trust harness. The production
    /// [`HttpTransport::get`] still returns the redacted [`TransportFailure`].
    #[cfg(test)]
    pub(crate) fn get_with_error_chain(
        &self,
        request: HttpRequest,
    ) -> Result<HttpResponse, reqwest::Error> {
        self.send(request).map_err(reqwest::Error::without_url)
    }
}

/// A concrete resolver wrapper so production and test code can share the same
/// client builder signature without naming a test-only DNS type.
struct DnsOverride(Arc<dyn reqwest::dns::Resolve>);

impl reqwest::dns::Resolve for DnsOverride {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        self.0.resolve(name)
    }
}

/// Test-only resolver that refuses every DNS name.
///
/// The loopback proxy and the direct fixture probe are IP literals, so they do
/// not use DNS. Any fixed hostname that bypasses the proxy fails before a
/// public address can be used.
#[cfg(test)]
#[derive(Debug)]
struct DenyAllDns;

#[cfg(test)]
impl reqwest::dns::Resolve for DenyAllDns {
    fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let error: Box<dyn StdError + Send + Sync> =
            Box::new(io::Error::other("test DNS disabled"));
        Box::pin(std::future::ready(Err(error)))
    }
}

impl HttpTransport for ReqwestTransport {
    fn get(&self, request: HttpRequest) -> Result<HttpResponse, TransportFailure> {
        self.send(request).map_err(reqwest_failure)
    }
}

fn reqwest_failure(error: reqwest::Error) -> TransportFailure {
    // `without_url` keeps signed query strings out of logs and error text.
    TransportFailure::new(error.without_url().to_string())
}

/// A failure while downloading catalog or artifact bytes.
#[derive(Debug, Error)]
pub enum DownloadError {
    #[error("transport unavailable: {0}")]
    Transport(#[from] TransportFailure),

    #[error("resource was not found (HTTP 404)")]
    NotFound,

    #[error("remote host reported a retryable HTTP {status}")]
    UnavailableStatus { status: u16 },

    #[error("unexpected HTTP status {status}")]
    UnexpectedStatus { status: u16 },

    #[error("redirect rejected: {reason}")]
    Redirect { reason: &'static str },

    #[error("too many redirects (maximum {max})")]
    TooManyRedirects { max: usize },

    #[error("response body exceeds the {limit}-byte limit")]
    BodyTooLarge { limit: u64 },

    #[error(
        "download requires a {requested}-byte in-memory buffer, above the {limit}-byte trial limit"
    )]
    InMemoryBudgetExceeded { requested: u64, limit: u64 },

    #[error("could not reserve {requested} bytes for the response body")]
    BufferAllocation { requested: u64 },

    #[error("invalid download URL: {reason}")]
    InvalidUrl { reason: &'static str },

    #[error("failed to read the response body")]
    BodyRead(#[source] io::Error),
}

impl DownloadError {
    /// Whether the GitHub mirror may be tried for the same selected artifact.
    ///
    /// `NotFound` is handled separately by [`fetch_verified_artifact`] because
    /// a missing primary is eligible, while both hosts missing is reported as
    /// [`ArtifactDownload::MissingFromBoth`], not as an error.
    pub fn is_availability_failure(&self) -> bool {
        matches!(
            self,
            Self::Transport(_) | Self::UnavailableStatus { .. } | Self::BodyRead(_)
        )
    }
}

/// A verified-catalog or verified-artifact fetch failed.
#[derive(Debug, Error)]
pub enum CheckError {
    #[error(transparent)]
    Download(#[from] DownloadError),

    #[error(transparent)]
    Verify(#[from] VerifyError),

    #[error("failed to persist catalog acceptance: {0}")]
    Persist(#[source] Box<dyn StdError + Send + Sync>),

    #[error(transparent)]
    State(#[from] StateError),
}

/// Error type returned by the injectable acceptance callback.
pub type AcceptanceError = Box<dyn StdError + Send + Sync>;

/// Result of fetching one selected artifact after checking every downloaded
/// body against the plan.
#[derive(Debug)]
pub enum ArtifactDownload {
    /// Exact, verified bytes for the selected plan.
    Verified(Vec<u8>),
    /// Both trusted hosts returned 404 for the exact artifact. The caller keeps
    /// the installed version and reports this as distinct from "current" and
    /// "no compatible release".
    MissingFromBoth,
}

/// The answer to a check that requests no artifact: is a newer compatible
/// release available?
///
/// The two "nothing to do" cases are deliberately separate. `UpToDate` means
/// the verified catalog has no release newer than the installed version;
/// `NoCompatibleRelease` means a newer release exists but none of its artifacts
/// matches this host's OS, architecture, or minimum OS. An offline or otherwise
/// failed check is not represented here at all: it is a [`CheckError`].
#[derive(Debug)]
pub enum CheckStatus {
    /// The verified catalog has no release newer than the installed version.
    UpToDate,
    /// At least one release is newer, but no newer release has a compatible
    /// artifact for this host target.
    NoCompatibleRelease,
    /// A newer compatible release was selected. No artifact was requested.
    Available(Box<UpdatePlan>),
}

/// A check result paired with the exact catalog identity that was recorded for
/// that same verified catalog.
///
/// The acceptance is taken from the catalog that produced [`Self::status`], not
/// re-loaded from the store afterwards. A caller can therefore keep the exact
/// immutable plan together with the identity it must re-check before staging,
/// without a second unrelated read that a concurrent writer could advance.
#[derive(Debug)]
pub struct PersistedCheck {
    /// The selection outcome of this catalog.
    pub status: CheckStatus,
    /// The `(generation, authenticated payload SHA-256)` recorded for the same
    /// catalog.
    pub acceptance: CatalogState,
}

/// A completed update check that may have requested an artifact.
///
/// Every non-product outcome is distinct: the installed version is current
/// ([`Self::UpToDate`]), newer releases exist but none runs here
/// ([`Self::NoCompatibleRelease`]), a compatible release was selected and both
/// trusted download hosts returned 404 for its artifact
/// ([`Self::ArtifactUnavailable`]), or the artifact bytes verified
/// ([`Self::ArtifactReady`]). An offline or otherwise failed download is a
/// [`CheckError`], never an outcome. In every outcome the accepted catalog
/// identity has already been recorded (once verification succeeded).
#[derive(Debug)]
pub enum CheckOutcome {
    /// The verified catalog has no release newer than the installed version.
    UpToDate,
    /// At least one release is newer, but no newer release has a compatible
    /// artifact for this host target.
    NoCompatibleRelease,
    /// A newer compatible release was selected, but both `dl.alloto.ai` and the
    /// GitHub fallback returned 404 for the exact artifact. Keep the installed
    /// version; the plan is carried so the caller can report which release is
    /// missing without reselecting or requesting another artifact.
    ArtifactUnavailable { plan: Box<UpdatePlan> },
    /// The selected artifact bytes passed size, SHA-256, and signature checks.
    /// No installer has run.
    ArtifactReady {
        plan: Box<UpdatePlan>,
        bytes: Vec<u8>,
    },
}

/// Classify a selection without conflating "nothing newer" with "nothing
/// compatible". Selection itself is unchanged and still never falls back to an
/// older release.
fn classify_selection(
    catalog: &VerifiedCatalog,
    installed_version: &Version,
    selection: Option<UpdatePlan>,
) -> CheckStatus {
    match selection {
        Some(plan) => CheckStatus::Available(Box::new(plan)),
        None if catalog
            .releases()
            .iter()
            .any(|release| release.version > *installed_version) =>
        {
            // A newer release exists, so the absence of a plan means every
            // newer release lacked a compatible artifact for this target.
            CheckStatus::NoCompatibleRelease
        }
        None => CheckStatus::UpToDate,
    }
}

/// Download the catalog envelope with the fixed catalog URL and byte cap.
pub fn download_catalog_bytes<T: HttpTransport + ?Sized>(
    transport: &T,
    config: &TransportConfig,
) -> Result<Vec<u8>, DownloadError> {
    fetch_bounded(
        transport,
        config,
        CATALOG_URL,
        Route::Primary,
        "application/json",
        MAX_ENVELOPE_BYTES as u64,
        None,
    )
}

/// Download and verify the signed catalog. Persistence is the caller's job;
/// use [`check_and_download_update`] when the acceptance record must be written
/// before any artifact is fetched.
pub fn fetch_verified_catalog<T: HttpTransport + ?Sized>(
    transport: &T,
    config: &TransportConfig,
    key: &UpdateKey,
) -> Result<VerifiedCatalog, CheckError> {
    let bytes = download_catalog_bytes(transport, config)?;
    Ok(verify_catalog(&bytes, key)?)
}

/// Fetch the selected artifact, retrying only the same plan on the GitHub
/// mirror, then verify its exact bytes.
///
/// Fallback eligibility is exact:
///
/// * a transport availability failure from the primary, or a `404` from the
///   primary;
/// * a non-default port, non-HTTPS scheme, userinfo, missing `Location`,
///   disallowed host, unexpected status, oversized body, or any verification
///   failure is terminal and never rerouted.
///
/// A `404` from both hosts is [`ArtifactDownload::MissingFromBoth`]: keep the
/// installed version. A `404` from the mirror after the primary failed for a
/// non-404 reason (for example it was unreachable) reports the primary failure:
/// the mirror alone cannot prove the artifact is missing from both hosts. The
/// mirror always uses the same version, path, size, SHA-256, and signature as
/// the primary plan.
pub fn fetch_verified_artifact<T: HttpTransport + ?Sized>(
    plan: &UpdatePlan,
    sources: &ReleaseSources,
    transport: &T,
    config: &TransportConfig,
    key: &UpdateKey,
) -> Result<ArtifactDownload, CheckError> {
    fetch_verified_artifact_with_progress(plan, sources, transport, config, key, &mut ())
}

/// Fetch and verify the selected artifact while reporting bounded byte
/// progress for each actual attempt.
///
/// The behavior is identical to [`fetch_verified_artifact`]: the same plan,
/// byte cap, source order, fallback eligibility, and independent verification.
/// The observer only observes. It is not called for the catalog or for a
/// check-only request, and it cannot change the selected source or plan.
///
/// Each primary or mirror attempt starts with `downloaded == 0`. Actual body
/// reads are reported with the plan's exact size as `total`, and the one-byte
/// oversize probe is never reported. [`ArtifactProgressObserver::verified`]
/// fires only after the final bytes pass exact-size, SHA-256, and signature
/// verification; a completed count or a successful HTTP status is not a
/// verification claim.
pub fn fetch_verified_artifact_with_progress<T, P>(
    plan: &UpdatePlan,
    sources: &ReleaseSources,
    transport: &T,
    config: &TransportConfig,
    key: &UpdateKey,
    progress: &mut P,
) -> Result<ArtifactDownload, CheckError>
where
    T: HttpTransport + ?Sized,
    P: ArtifactProgressObserver,
{
    let limit = plan.artifact().size;
    if limit > TRIAL_MAX_IN_MEMORY_BYTES {
        // Terminal before any artifact request: this is a trial in-memory
        // transport, not a signed-wire size rejection. Never fall back.
        return Err(DownloadError::InMemoryBudgetExceeded {
            requested: limit,
            limit: TRIAL_MAX_IN_MEMORY_BYTES,
        }
        .into());
    }
    let [primary, fallback] = sources.download_targets(plan);

    let primary_result = {
        let mut attempt = AttemptProgress::start(&mut *progress, primary.source, limit);
        fetch_bounded(
            transport,
            config,
            &primary.url,
            route_for(primary.source),
            "application/octet-stream",
            limit,
            Some(&mut attempt),
        )
    };

    let primary_error = match primary_result {
        Ok(bytes) => return verify(plan, bytes, key, &mut *progress),
        Err(error)
            if error.is_availability_failure() || matches!(error, DownloadError::NotFound) =>
        {
            error
        }
        Err(error) => return Err(error.into()),
    };

    let fallback_result = {
        let mut attempt = AttemptProgress::start(&mut *progress, fallback.source, limit);
        fetch_bounded(
            transport,
            config,
            &fallback.url,
            route_for(fallback.source),
            "application/octet-stream",
            limit,
            Some(&mut attempt),
        )
    };

    match fallback_result {
        Ok(bytes) => verify(plan, bytes, key, &mut *progress),
        Err(DownloadError::NotFound) if matches!(primary_error, DownloadError::NotFound) => {
            Ok(ArtifactDownload::MissingFromBoth)
        }
        // The primary did not answer with 404 (it was unreachable, timed out, or
        // returned a retryable status), so a mirror 404 cannot prove the
        // artifact is missing from both hosts. Report the primary's
        // availability failure instead of a misleading "not found".
        Err(DownloadError::NotFound) => Err(primary_error.into()),
        Err(error) => Err(error.into()),
    }
}

/// Fetch the catalog, select an update, persist the accepted catalog identity,
/// then download and verify the selected artifact.
///
/// Ordering matters: the catalog is verified and replay-checked first, then
/// `persist_acceptance` is called before any artifact request. A persistence
/// failure aborts the check without downloading anything, so the rollback floor
/// is never silently advanced. The callback is the only place this slice
/// touches durable state, and it must report real write success or failure.
///
/// No installer, activation, or automatic scheduler is involved. The returned
/// bytes are inert until the caller decides to install them. The result keeps
/// current, no-compatible-release, and artifact-missing separate; an offline
/// failure is a [`CheckError`], never an outcome.
pub fn check_and_download_update<T, P>(
    transport: &T,
    config: &TransportConfig,
    key: &UpdateKey,
    sources: &ReleaseSources,
    target: Target,
    trust: &UpdateTrust,
    persist_acceptance: P,
) -> Result<CheckOutcome, CheckError>
where
    T: HttpTransport + ?Sized,
    P: FnOnce(LastAcceptedCatalog) -> Result<(), AcceptanceError>,
{
    check_and_download_update_with_progress(
        transport,
        config,
        key,
        sources,
        target,
        trust,
        persist_acceptance,
        &mut (),
    )
}

/// [`check_and_download_update`] with bounded progress for the actual artifact
/// download.
///
/// The accepted catalog identity is still persisted before any artifact
/// request, and a check that is current, incompatible, or check-only never
/// calls the observer. Progress begins only when a selected artifact is
/// actually requested after that consent boundary.
// Keep the existing check call shape and append the observer, rather than
// replacing the long-standing argument list with a new request type.
#[allow(clippy::too_many_arguments)]
pub fn check_and_download_update_with_progress<T, P, O>(
    transport: &T,
    config: &TransportConfig,
    key: &UpdateKey,
    sources: &ReleaseSources,
    target: Target,
    trust: &UpdateTrust,
    persist_acceptance: P,
    progress: &mut O,
) -> Result<CheckOutcome, CheckError>
where
    T: HttpTransport + ?Sized,
    P: FnOnce(LastAcceptedCatalog) -> Result<(), AcceptanceError>,
    O: ArtifactProgressObserver,
{
    let catalog = fetch_verified_catalog(transport, config, key)?;
    let selection = select_update(&catalog, target, trust)?;

    persist_acceptance(catalog.acceptance()).map_err(CheckError::Persist)?;

    match classify_selection(&catalog, &trust.current_version, selection) {
        CheckStatus::UpToDate => Ok(CheckOutcome::UpToDate),
        CheckStatus::NoCompatibleRelease => Ok(CheckOutcome::NoCompatibleRelease),
        CheckStatus::Available(plan) => {
            match fetch_verified_artifact_with_progress(
                &plan, sources, transport, config, key, progress,
            )? {
                ArtifactDownload::Verified(bytes) => {
                    Ok(CheckOutcome::ArtifactReady { plan, bytes })
                }
                ArtifactDownload::MissingFromBoth => Ok(CheckOutcome::ArtifactUnavailable { plan }),
            }
        }
    }
}

/// Check for an update and persist the accepted catalog identity in a durable
/// monotonic record, without requesting an artifact.
///
/// This is the check-only counterpart to
/// [`check_and_download_update_persisted`]. It performs the same ordering:
///
/// 1. refuse a host whose durable write path is unavailable before any
///    catalog request (`ensure_record_supported`);
/// 2. load the last accepted `(generation, manifest identity)`;
/// 3. fetch and verify the catalog;
/// 4. select an update; an older generation or a same-generation conflict is
///    [`VerifyError::Replay`]/[`VerifyError::ReplayConflict`] here, before any
///    artifact request;
/// 5. record the accepted identity; an exact same-generation retry is
///    idempotent and re-writes the record so durability is re-established.
///
/// [`CheckStatus::UpToDate`] means the verified catalog has no release newer
/// than the installed version; [`CheckStatus::NoCompatibleRelease`] means newer
/// releases exist but none has a compatible artifact for this host. The accepted
/// catalog is still recorded, exactly as in the download path, so replay
/// protection advances even when only availability is checked.
/// A state load or write failure aborts the check with [`CheckError::State`].
/// A failed write is reported, never treated as success, but it does not
/// guarantee the previous record is unchanged: when the directory sync fails
/// after the atomic replace, the just-written record can already be visible
/// with uncertain durability.
///
/// This function never requests an artifact, installs anything, or activates a
/// release. The record is independent of the installed application version, so
/// an application rollback does not erase it and cannot re-accept a stale
/// manifest.
///
/// V1 has no expiry field and this function makes no wall-clock expiry
/// promise; staleness is decided by the recorded generation and identity.
pub fn check_update_persisted<T: HttpTransport + ?Sized>(
    transport: &T,
    config: &TransportConfig,
    key: &UpdateKey,
    target: Target,
    installed_version: Version,
    store: &CatalogStateStore,
) -> Result<CheckStatus, CheckError> {
    check_update_persisted_with_acceptance(transport, config, key, target, installed_version, store)
        .map(|check| check.status)
}

/// [`check_update_persisted`] that also returns the exact accepted catalog
/// identity that was recorded for the verified catalog.
///
/// Before any catalog request, the store's write support is checked with
/// [`CatalogStateStore::ensure_record_supported`], so a host whose durable
/// writes are unavailable (for example Windows before the native
/// directory-entry durability proof) fails closed with `Unsupported` before
/// any fetch, staging, or handoff.
///
/// The acceptance is derived from the same verified catalog that produced the
/// selection and is written by the same durable record operation. It is never a
/// later, unrelated store read: a concurrent writer may already have advanced
/// the durable generation by the time the caller continues, and pairing that
/// later identity with this plan would be wrong. Use this when the caller keeps
/// an immutable plan and must re-check the exact identity before using it.
pub fn check_update_persisted_with_acceptance<T: HttpTransport + ?Sized>(
    transport: &T,
    config: &TransportConfig,
    key: &UpdateKey,
    target: Target,
    installed_version: Version,
    store: &CatalogStateStore,
) -> Result<PersistedCheck, CheckError> {
    // Refuse a host whose durable write path is unavailable before any
    // catalog request, staging, or handoff. Windows scoped reads succeed, so
    // without this preflight the catalog would be fetched before `record`
    // reported `Unsupported`.
    store.ensure_record_supported()?;
    let last_accepted = store.load()?.map(LastAcceptedCatalog::from);
    let trust = UpdateTrust::new(installed_version.clone(), last_accepted);

    let catalog = fetch_verified_catalog(transport, config, key)?;
    // Replay and compatibility are decided before the record is advanced.
    let selection = select_update(&catalog, target, &trust)?;

    let recorded = catalog.acceptance();
    store.record(recorded)?;
    Ok(PersistedCheck {
        status: classify_selection(&catalog, &installed_version, selection),
        acceptance: recorded.into(),
    })
}

/// Check for an update, persist the accepted catalog identity, then download
/// and verify the selected artifact.
///
/// The catalog verification, replay check, compatibility selection, and durable
/// acceptance are the same steps as [`check_update_persisted`]. The selected
/// artifact is requested only after that function returns a plan.
///
/// A state load or write failure aborts the check with [`CheckError::State`].
/// The record is independent of the installed application version, so a
/// rollback of the application does not erase it and cannot re-accept a stale
/// manifest.
///
/// V1 has no expiry field and this function makes no wall-clock expiry
/// promise; staleness is decided by the recorded generation and identity.
pub fn check_and_download_update_persisted<T: HttpTransport + ?Sized>(
    transport: &T,
    config: &TransportConfig,
    key: &UpdateKey,
    sources: &ReleaseSources,
    target: Target,
    installed_version: Version,
    store: &CatalogStateStore,
) -> Result<CheckOutcome, CheckError> {
    check_and_download_update_persisted_with_progress(
        transport,
        config,
        key,
        sources,
        target,
        installed_version,
        store,
        &mut (),
    )
}

/// [`check_and_download_update_persisted`] with bounded progress for the actual
/// artifact download.
///
/// The catalog verification, replay check, compatibility selection, and durable
/// acceptance are unchanged and complete before the observer can see any
/// artifact progress. A check that is current, incompatible, or check-only never
/// calls the observer.
// Keep the existing persisted-check call shape and append the observer, rather
// than replacing the long-standing argument list with a new request type.
#[allow(clippy::too_many_arguments)]
pub fn check_and_download_update_persisted_with_progress<T, O>(
    transport: &T,
    config: &TransportConfig,
    key: &UpdateKey,
    sources: &ReleaseSources,
    target: Target,
    installed_version: Version,
    store: &CatalogStateStore,
    progress: &mut O,
) -> Result<CheckOutcome, CheckError>
where
    T: HttpTransport + ?Sized,
    O: ArtifactProgressObserver,
{
    let selection =
        check_update_persisted(transport, config, key, target, installed_version, store)?;

    match selection {
        CheckStatus::UpToDate => Ok(CheckOutcome::UpToDate),
        CheckStatus::NoCompatibleRelease => Ok(CheckOutcome::NoCompatibleRelease),
        CheckStatus::Available(plan) => {
            match fetch_verified_artifact_with_progress(
                &plan, sources, transport, config, key, progress,
            )? {
                ArtifactDownload::Verified(bytes) => {
                    Ok(CheckOutcome::ArtifactReady { plan, bytes })
                }
                ArtifactDownload::MissingFromBoth => Ok(CheckOutcome::ArtifactUnavailable { plan }),
            }
        }
    }
}

fn verify(
    plan: &UpdatePlan,
    bytes: Vec<u8>,
    key: &UpdateKey,
    progress: &mut dyn ArtifactProgressObserver,
) -> Result<ArtifactDownload, CheckError> {
    verify_artifact(plan, &bytes, key)?;
    progress.verified(plan);
    Ok(ArtifactDownload::Verified(bytes))
}

fn route_for(source: DownloadSource) -> Route {
    match source {
        DownloadSource::Primary => Route::Primary,
        DownloadSource::GitHubFallback => Route::GitHub,
    }
}

#[derive(Clone, Copy)]
enum Route {
    Primary,
    GitHub,
}

impl Route {
    fn rejects(self, url: &Url) -> Option<&'static str> {
        if url.scheme() != "https" {
            return Some("scheme must be https");
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Some("userinfo is not permitted");
        }
        if url.port().is_some() {
            return Some("only the default HTTPS port is permitted");
        }

        let Some(host) = url.host_str() else {
            return Some("URL has no host");
        };

        let allowed = match self {
            Self::Primary => host.eq_ignore_ascii_case("dl.alloto.ai"),
            Self::GitHub => {
                host.eq_ignore_ascii_case("github.com")
                    || host.eq_ignore_ascii_case("objects.githubusercontent.com")
                    || host.eq_ignore_ascii_case("release-assets.githubusercontent.com")
            }
        };

        if allowed {
            None
        } else {
            Some("host is not on the permitted allowlist")
        }
    }
}

fn fetch_bounded<T: HttpTransport + ?Sized>(
    transport: &T,
    config: &TransportConfig,
    initial_url: &str,
    route: Route,
    accept: &'static str,
    limit: u64,
    progress: Option<&mut AttemptProgress<'_>>,
) -> Result<Vec<u8>, DownloadError> {
    let mut url = Url::parse(initial_url).map_err(|_| DownloadError::InvalidUrl {
        reason: "URL could not be parsed",
    })?;

    if let Some(reason) = route.rejects(&url) {
        return Err(DownloadError::InvalidUrl { reason });
    }

    let mut redirects = 0_usize;
    loop {
        // Re-validate before sending, even though every URL was checked when it
        // was accepted. The request is freshly built from this exact URL.
        if let Some(reason) = route.rejects(&url) {
            return Err(redirect_or_invalid(reason, redirects));
        }

        let request = build_request(&url, accept, &config.user_agent);
        let response = transport.get(request)?;
        let status = response.status;

        if is_redirect(status) {
            if redirects >= MAX_REDIRECTS {
                return Err(DownloadError::TooManyRedirects { max: MAX_REDIRECTS });
            }

            let location = response.location.ok_or(DownloadError::Redirect {
                reason: "redirect response has no usable Location header",
            })?;
            let next = url.join(&location).map_err(|_| DownloadError::Redirect {
                reason: "redirect Location could not be resolved",
            })?;
            if let Some(reason) = route.rejects(&next) {
                return Err(DownloadError::Redirect { reason });
            }

            // The previous body is dropped unread. Every redirect hop gets a
            // fresh no-auth header set and no response data is reused.
            url = next;
            redirects += 1;
            continue;
        }

        if status == 404 {
            return Err(DownloadError::NotFound);
        }
        if status == 408 || status == 429 || (500..=599).contains(&status) {
            return Err(DownloadError::UnavailableStatus { status });
        }
        if !(200..=299).contains(&status) {
            return Err(DownloadError::UnexpectedStatus { status });
        }

        // WIRE_FORMAT.md: re-check the final host against the allowlist before
        // reading the body.
        if let Some(reason) = route.rejects(&url) {
            return Err(redirect_or_invalid(reason, redirects));
        }

        let mut body = response.body;
        return read_capped(&mut *body, limit, progress);
    }
}

fn redirect_or_invalid(reason: &'static str, redirects: usize) -> DownloadError {
    if redirects == 0 {
        DownloadError::InvalidUrl { reason }
    } else {
        DownloadError::Redirect { reason }
    }
}

fn build_request(url: &Url, accept: &'static str, user_agent: &str) -> HttpRequest {
    HttpRequest {
        url: url.to_string(),
        headers: vec![
            ("Accept".to_owned(), accept.to_owned()),
            ("User-Agent".to_owned(), user_agent.to_owned()),
        ],
    }
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Read at most `limit` actual bytes from `reader`.
///
/// The read size is clamped to the remaining budget plus one byte, so an
/// oversized response is rejected after buffering at most one byte beyond the
/// cap. The extra probe byte is read into the fixed stack buffer only; it is
/// never appended. A final read that includes the probe byte still reports the
/// in-bounds prefix it carried before [`DownloadError::BodyTooLarge`], so the
/// reported count is the same however the reader splits that chunk. No content
/// length is read or trusted.
///
/// All buffer reservation is fallible and bounded by [`TRIAL_MAX_IN_MEMORY_BYTES`].
/// There is no `read_to_end`, no infallible capacity growth, and no disk
/// streaming in this trial slice.
fn read_capped(
    reader: &mut dyn Read,
    limit: u64,
    mut progress: Option<&mut AttemptProgress<'_>>,
) -> Result<Vec<u8>, DownloadError> {
    if limit > TRIAL_MAX_IN_MEMORY_BYTES {
        return Err(DownloadError::InMemoryBudgetExceeded {
            requested: limit,
            limit: TRIAL_MAX_IN_MEMORY_BYTES,
        });
    }

    // Reserve the whole cap fallibly up front. The cap comes from the signed
    // plan (or the fixed catalog limit), never from Content-Length. This keeps
    // the buffer bounded by the trial budget and means the copy below cannot
    // grow the allocation.
    let limit_usize =
        usize::try_from(limit).map_err(|_| DownloadError::BufferAllocation { requested: limit })?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(limit_usize)
        .map_err(|_| DownloadError::BufferAllocation { requested: limit })?;
    let mut buffer = [0_u8; READ_CHUNK_BYTES];

    loop {
        let remaining = limit.saturating_sub(bytes.len() as u64);
        let budget = remaining.saturating_add(1);
        let read_len = buffer
            .len()
            .min(usize::try_from(budget).unwrap_or(usize::MAX));
        if read_len == 0 {
            return Err(DownloadError::BodyTooLarge { limit });
        }

        match reader.read(&mut buffer[..read_len]) {
            Ok(0) => return Ok(bytes),
            Ok(read) => {
                let read = read as u64;
                if read > remaining {
                    // This final read included the one-byte oversize probe.
                    // Report only its in-bounds prefix before rejecting, so the
                    // reported count reaches the cap regardless of where the
                    // reader split the chunk.
                    let in_bounds = remaining as usize;
                    if in_bounds > 0 {
                        bytes.extend_from_slice(&buffer[..in_bounds]);
                        if let Some(progress) = progress.as_deref_mut() {
                            progress.recorded(bytes.len() as u64);
                        }
                    }
                    return Err(DownloadError::BodyTooLarge { limit });
                }
                // Capacity was reserved above, so this copy cannot allocate.
                bytes.extend_from_slice(&buffer[..read as usize]);
                if let Some(progress) = progress.as_deref_mut() {
                    progress.recorded(bytes.len() as u64);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(DownloadError::BodyRead(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    /// Delivers a fixed body in pieces no larger than `chunk`, so a test can
    /// vary where a final oversized read is split.
    struct ChunkedReader {
        body: Vec<u8>,
        position: usize,
        chunk: usize,
    }

    impl Read for ChunkedReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let available = self.body.len() - self.position;
            let len = buffer.len().min(self.chunk).min(available);
            buffer[..len].copy_from_slice(&self.body[self.position..self.position + len]);
            self.position += len;
            Ok(len)
        }
    }

    #[derive(Default)]
    struct ProgressSink {
        reported: Vec<u64>,
    }

    impl ArtifactProgressObserver for ProgressSink {
        fn bytes_downloaded(&mut self, progress: ArtifactProgress) {
            self.reported.push(progress.downloaded());
        }
    }

    #[test]
    fn read_capped_reports_the_in_bounds_prefix_before_body_too_large() {
        let limit = 10_u64;
        let body: Vec<u8> = (0..=limit).map(|byte| byte as u8).collect();

        for chunk in [1, 3, 9, 10, 11, READ_CHUNK_BYTES] {
            let mut reader = ChunkedReader {
                body: body.clone(),
                position: 0,
                chunk,
            };
            let mut sink = ProgressSink::default();
            let mut attempt = AttemptProgress::start(&mut sink, DownloadSource::Primary, limit);

            let error = read_capped(&mut reader, limit, Some(&mut attempt))
                .expect_err("a body one byte over the cap must be rejected");
            // End the mutable borrow of `sink` before reading its observations.
            let _ = attempt;

            assert!(
                matches!(
                    error,
                    DownloadError::BodyTooLarge { limit: rejected } if rejected == limit
                ),
                "chunk {chunk}: {error:?}"
            );
            assert_eq!(
                sink.reported.last(),
                Some(&limit),
                "chunk {chunk} must report the whole in-bounds prefix: {:?}",
                sink.reported
            );
            assert!(
                sink.reported.iter().all(|reported| *reported <= limit),
                "chunk {chunk} must never report the probe byte: {:?}",
                sink.reported
            );
            assert!(
                sink.reported.windows(2).all(|pair| pair[0] <= pair[1]),
                "chunk {chunk} progress must not go backwards: {:?}",
                sink.reported
            );
        }
    }

    #[test]
    fn read_capped_rejects_a_cap_above_the_trial_budget_without_reading() {
        let mut body = Cursor::new(vec![0_u8; 32]);

        let error = read_capped(&mut body, TRIAL_MAX_IN_MEMORY_BYTES + 1, None)
            .expect_err("an over-budget cap must be rejected");

        assert!(
            matches!(
                error,
                DownloadError::InMemoryBudgetExceeded { requested, limit }
                    if requested == TRIAL_MAX_IN_MEMORY_BYTES + 1
                        && limit == TRIAL_MAX_IN_MEMORY_BYTES
            ),
            "{error:?}"
        );
        assert_eq!(
            body.position(),
            0,
            "the budget must be checked before consuming body bytes"
        );
    }
}

#[cfg(test)]
mod hostname_tests {
    use super::*;
    use rustls::{CertificateError, pki_types::ServerName};
    use std::time::Duration;

    #[derive(Debug)]
    struct AcceptChain;

    impl ServerCertVerifier for AcceptChain {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, TlsError> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::RSA_PKCS1_SHA256]
        }
    }

    #[test]
    fn hostname_is_checked_even_when_platform_trust_accepts_the_chain() {
        let params = rcgen::CertificateParams::new(vec!["dl.alloto.ai".to_owned()])
            .expect("leaf subject alternative name");
        let key = rcgen::KeyPair::generate().expect("leaf key");
        let cert = params
            .self_signed(&key)
            .expect("self-sign leaf")
            .der()
            .clone();
        let verifier = PlatformTrustWithHostname {
            inner: Arc::new(AcceptChain),
        };
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1_800_000_000));
        assert_eq!(
            verifier.supported_verify_schemes(),
            vec![SignatureScheme::RSA_PKCS1_SHA256]
        );
        assert!(!verifier.requires_raw_public_keys());
        assert!(verifier.root_hint_subjects().is_none());

        let accepted = verifier.verify_server_cert(
            &cert,
            &[],
            &ServerName::try_from("dl.alloto.ai").expect("valid dns name"),
            &[],
            now,
        );
        assert!(accepted.is_ok());

        let rejected = verifier.verify_server_cert(
            &cert,
            &[],
            &ServerName::try_from("wrong.example").expect("valid dns name"),
            &[],
            now,
        );
        assert!(
            matches!(
                rejected,
                Err(TlsError::InvalidCertificate(
                    CertificateError::NotValidForName
                        | CertificateError::NotValidForNameContext { .. }
                ))
            ),
            "unexpected wrong-hostname error: {rejected:?}"
        );
    }
}
