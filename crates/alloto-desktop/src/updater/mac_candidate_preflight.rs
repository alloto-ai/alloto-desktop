//! Read-only pre-activation validation for an already prepared macOS candidate.
//!
//! This module is an independent core that can be compiled and tested before it
//! is wired into the updater. It inspects a prepared (not launched)
//! `Alloto.app` beside the current installed app and answers one question: is
//! this exact candidate safe for a future launcher to continue with?
//!
//! # Trusted-caller boundary
//!
//! A future launcher must establish the inputs before calling
//! [`verify_prepared_candidate`]:
//!
//! * `current_app` is the exact installed `Alloto.app` the launcher is running
//!   from or has otherwise authenticated;
//! * `allowed_candidate_base` is the updater-owned staging root the launcher
//!   created and keeps private;
//! * `candidate_app` is the staged bundle that a future reviewed stage contract
//!   handed to the launcher;
//! * `offered` is the exact version, native architecture and platform from the
//!   already accepted update offer.
//!
//! This module re-validates the canonical path shape and every expected bundle
//! fact, but it does not discover the roots, authenticate the offer, extract an
//! archive, stage bytes, install, replace, restart, activate or launch
//! anything. It never writes state.
//!
//! # Verification
//!
//! The current and candidate bundles must both pass strict Developer ID
//! Application verification through a [`PlatformVerifier`]. The shipped
//! [`ApplePlatformVerifier`] uses the established release-verification
//! approach: `/usr/bin/codesign --verify --strict` with the exact product
//! `identifier "ai.alloto.desktop"`, Apple's anchor, the two Developer ID
//! certificate markers and the leaf organizational unit (Team ID), then reads
//! the exact actual signature identity. The candidate is verified with the
//! current app's actual Team, and both identities must agree. A self-reported
//! team, authority, trimmed display text or catalog fact is never accepted. No
//! raw certificate subject, tool output or Team ID is returned or logged;
//! errors carry only fixed categories.
//!
//! The candidate must be a canonical `Alloto.app` strictly below the canonical
//! allowed base, with canonical `Contents/MacOS/alloto-desktop` and
//! `Contents/Info.plist` members. Its identifier, executable name, package
//! type, exact offered version and minimum macOS version must match the product
//! contract. Both the host and candidate executables must be thin, little
//! endian, 64-bit native `MH_EXECUTE` Mach-O files with the generic CPU subtype
//! for their architecture and an unambiguous macOS platform command whose
//! deployment target is exactly the product baseline macOS 12.0.0. A plist
//! alone cannot satisfy the executable or host contract.
//!
//! # Explicit limits
//!
//! This slice covers the macOS Developer ID signature/team and package metadata
//! only. It does not check notarization, Gatekeeper assessment, code-signing
//! resources beyond `codesign --verify --strict`, the update archive, or the
//! reviewed stage contract. The Apple verifier shells out to the fixed system
//! tools with a cleared environment; the standard library has no process
//! timeout, so the caller must keep the candidate tree immutable and bounded
//! until activation. There is no Windows support and no activation here.

use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use object::Endianness;
use object::macho::{
    self, CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_X86_64_ALL, CPU_TYPE_ARM64, CPU_TYPE_X86_64,
    LC_BUILD_VERSION, LC_VERSION_MIN_IPHONEOS, LC_VERSION_MIN_MACOSX, LC_VERSION_MIN_TVOS,
    LC_VERSION_MIN_WATCHOS, MH_EXECUTE, PLATFORM_MACOS,
};
use object::read::macho::MachHeader as _;

/// The product bundle identifier used by every signed Alloto app.
pub const APP_IDENTIFIER: &str = "ai.alloto.desktop";
/// The expected bundle directory name.
pub const APP_BUNDLE_NAME: &str = "Alloto.app";
/// The expected main executable name.
pub const EXECUTABLE_NAME: &str = "alloto-desktop";
/// The exact minimum macOS version recorded in a supported app bundle.
pub const MINIMUM_MACOS_VERSION: &str = "12.0";

const CONTENTS_DIR: &str = "Contents";
const MACOS_DIR: &str = "MacOS";
const INFO_PLIST: &str = "Info.plist";
const PACKAGE_TYPE: &str = "APPL";
const TEAM_LENGTH: usize = 10;
const MAX_PLIST_BYTES: u64 = 1024 * 1024;
const MAX_IDENTITY_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_METADATA_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_LOAD_COMMAND_BYTES: u32 = 1024 * 1024;
const MACH_HEADER_BYTES: usize = std::mem::size_of::<macho::MachHeader64<Endianness>>();
// The Mach-O encoding of MINIMUM_MACOS_VERSION, matching
// scripts/check-macos-minimum.sh and the locked deployment target.
const MINIMUM_MACOS_MACHO_VERSION: (u16, u8, u8) = (12, 0, 0);
const CODESIGN_TOOL: &str = "/usr/bin/codesign";
const PLUTIL_TOOL: &str = "/usr/bin/plutil";

/// Apple's canonical Developer ID Application certificate requirement, before
/// the exact product identifier and Team are bound.
const DEVELOPER_ID_REQUIREMENT: &str = "anchor apple generic and \
certificate 1[field.1.2.840.113635.100.6.2.6] exists and \
certificate leaf[field.1.2.840.113635.100.6.1.13] exists";

/// The operating systems an offer can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Macos,
    // Kept in the closed platform vocabulary for explicit non-macOS refusal;
    // the reviewed in-place path only ever constructs Macos.
    #[allow(dead_code)]
    Windows,
}

/// The native CPU architectures an offer can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Architecture {
    X86_64,
    Aarch64,
}

/// The exact release facts the trusted launcher received from the offer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferedRelease {
    /// Exact stable `major.minor.patch` version.
    pub version: String,
    /// Exact native architecture of the candidate.
    pub architecture: Architecture,
    /// Exact platform of the offer.
    pub platform: Platform,
}

/// An actual 10-character Team ID returned by a successful platform check.
///
/// The debug representation is redacted. Only a [`PlatformVerifier`]
/// implementation should construct this from a signature it verified; a value
/// copied from catalog or bundle metadata is not evidence.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerifiedTeam([u8; TEAM_LENGTH]);

impl VerifiedTeam {
    /// Build a team value from the exact uppercase alphanumeric signature field.
    ///
    /// This validates shape only. It proves nothing unless the caller obtained
    /// the value from a verified code signature.
    pub fn from_verified_text(value: &str) -> Option<Self> {
        let bytes = value.as_bytes();
        if bytes.len() != TEAM_LENGTH {
            return None;
        }
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        {
            return None;
        }
        let mut team = [0; TEAM_LENGTH];
        team.copy_from_slice(bytes);
        Some(Self(team))
    }

    fn as_ascii(self) -> [u8; TEAM_LENGTH] {
        self.0
    }
}

impl fmt::Debug for VerifiedTeam {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VerifiedTeam(..)")
    }
}

/// The verified signature identity of one bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedIdentity {
    /// `Identifier=` reported by the verified code signature.
    pub identifier: String,
    /// Actual Team ID the verifier verified.
    pub team: VerifiedTeam,
}

/// The bundle metadata read from a verified `Info.plist`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleMetadata {
    /// `CFBundleIdentifier`.
    pub identifier: String,
    /// `CFBundleExecutable`.
    pub executable: String,
    /// `CFBundlePackageType`.
    pub package_type: String,
    /// `CFBundleShortVersionString`.
    pub short_version: String,
    /// `LSMinimumSystemVersion`.
    pub minimum_os: String,
}

/// A fixed-category failure from the native platform boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeVerificationError {
    /// The fixed platform tool could not be started.
    Unavailable,
    /// The signature did not satisfy the Developer ID requirement.
    Rejected,
    /// The signature identity could not be read unambiguously.
    IdentityUnreadable,
    /// No actual Team ID was present.
    TeamMissing,
    /// The actual Team ID did not equal the required Team.
    TeamMismatch,
    /// The bundle metadata could not be read.
    MetadataUnreadable,
    /// The bundle metadata was malformed or missing a required fact.
    MetadataInvalid,
}

impl fmt::Display for NativeVerificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unavailable => "the platform verifier is unavailable",
            Self::Rejected => "the Developer ID signature was rejected",
            Self::IdentityUnreadable => "the signature identity was unreadable",
            Self::TeamMissing => "the verified signature has no Team ID",
            Self::TeamMismatch => "the verified signature Team does not match",
            Self::MetadataUnreadable => "the bundle metadata was unreadable",
            Self::MetadataInvalid => "the bundle metadata is invalid",
        })
    }
}

impl std::error::Error for NativeVerificationError {}

/// The injectable native boundary used by [`verify_prepared_candidate`].
///
/// The production implementation is [`ApplePlatformVerifier`]. Tests use a
/// fully fake verifier so they never execute Apple tools.
pub trait PlatformVerifier {
    /// Verify strict Developer ID Application for `bundle`.
    ///
    /// The strict requirement must bind the exact product identifier
    /// `ai.alloto.desktop` and Apple's Developer ID certificate markers. When
    /// `expected_team` is present, the implementation must require the
    /// verified leaf Team to equal it and return [`NativeVerificationError::TeamMismatch`]
    /// otherwise. The returned identity must reflect the actual verified
    /// signature, not catalog, bundle metadata or trimmed display output.
    fn verify_developer_id(
        &self,
        bundle: &Path,
        expected_team: Option<VerifiedTeam>,
    ) -> Result<VerifiedIdentity, NativeVerificationError>;

    /// Read the exact bundle facts from the already verified `Info.plist`.
    fn read_metadata(&self, info_plist: &Path) -> Result<BundleMetadata, NativeVerificationError>;
}

/// A fixed-category preflight refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreflightError {
    /// The offer is not for macOS.
    UnsupportedPlatform,
    /// The offered version is not an exact stable `major.minor.patch` value.
    InvalidOfferedVersion,
    /// A supplied path is not the canonical expected product path.
    UnsafePath,
    /// A native verification step failed.
    Signature(NativeVerificationError),
    /// The candidate's actual verified Team is not the current app's Team.
    TeamMismatch,
    /// A verified signature or bundle identifier is not the product identifier.
    WrongIdentifier,
    /// `CFBundleExecutable` is not the product executable.
    WrongExecutable,
    /// `CFBundlePackageType` is not `APPL`.
    WrongPackageType,
    /// A bundle version is not stable, or the candidate is not the exact offer.
    WrongVersion,
    /// `LSMinimumSystemVersion` is not the supported macOS baseline.
    UnsupportedMinimumOs,
    /// An executable is not the supported native macOS Mach-O at the product
    /// baseline and exact offered architecture.
    ArchitectureMismatch,
}

impl fmt::Display for PreflightError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform => {
                formatter.write_str("the offered platform is not supported")
            }
            Self::InvalidOfferedVersion => {
                formatter.write_str("the offered version is not a stable release")
            }
            Self::UnsafePath => {
                formatter.write_str("a bundle path is not the expected canonical product path")
            }
            Self::Signature(error) => write!(formatter, "{error}"),
            Self::TeamMismatch => {
                formatter.write_str("the candidate signature Team differs from the current app")
            }
            Self::WrongIdentifier => {
                formatter.write_str("the bundle identifier is not the product identifier")
            }
            Self::WrongExecutable => {
                formatter.write_str("the bundle executable is not the product executable")
            }
            Self::WrongPackageType => {
                formatter.write_str("the bundle is not an application package")
            }
            Self::WrongVersion => {
                formatter.write_str("the bundle version is invalid or is not the exact offer")
            }
            Self::UnsupportedMinimumOs => {
                formatter.write_str("the bundle minimum macOS version is not supported")
            }
            Self::ArchitectureMismatch => {
                formatter.write_str("an executable is not the supported native macOS Mach-O")
            }
        }
    }
}

impl std::error::Error for PreflightError {}

/// The read-only result of a successful preflight.
///
/// The verified Team is deliberately not returned. Only the canonical paths and
/// facts a future launcher may continue with are exposed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCandidate {
    app: PathBuf,
    executable: PathBuf,
    info_plist: PathBuf,
    version: String,
    architecture: Architecture,
}

impl VerifiedCandidate {
    /// Canonical candidate bundle path.
    pub fn app(&self) -> &Path {
        &self.app
    }

    /// Canonical candidate executable path.
    pub fn executable(&self) -> &Path {
        &self.executable
    }

    /// Canonical candidate `Info.plist` path.
    pub fn info_plist(&self) -> &Path {
        &self.info_plist
    }

    /// Exact offered version confirmed in the candidate metadata.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Offered native architecture confirmed in the executable header.
    pub fn architecture(&self) -> Architecture {
        self.architecture
    }
}

/// Validate one already prepared macOS candidate without launching or changing
/// it.
///
/// The caller must establish the trusted roots and exact offer described in the
/// module documentation. This function only reads paths and metadata and calls
/// the injected verifier; it never writes a file and never starts the app.
///
/// On success the returned paths are the canonical paths that were checked. The
/// caller must still keep the tree immutable until any later activation step.
pub fn verify_prepared_candidate(
    current_app: &Path,
    allowed_candidate_base: &Path,
    candidate_app: &Path,
    offered: &OfferedRelease,
    verifier: &dyn PlatformVerifier,
) -> Result<VerifiedCandidate, PreflightError> {
    if offered.platform != Platform::Macos {
        return Err(PreflightError::UnsupportedPlatform);
    }
    if !is_stable_version(&offered.version) {
        return Err(PreflightError::InvalidOfferedVersion);
    }

    let current = canonical_bundle(current_app, None)?;
    let base = canonical_base(allowed_candidate_base)?;
    let candidate = canonical_bundle(candidate_app, Some(&base))?;

    let current_identity = verifier
        .verify_developer_id(&current.app, None)
        .map_err(map_native_error)?;
    if current_identity.identifier != APP_IDENTIFIER {
        return Err(PreflightError::WrongIdentifier);
    }

    let candidate_identity = verifier
        .verify_developer_id(&candidate.app, Some(current_identity.team))
        .map_err(map_native_error)?;
    if candidate_identity.identifier != APP_IDENTIFIER {
        return Err(PreflightError::WrongIdentifier);
    }
    if candidate_identity.team != current_identity.team {
        return Err(PreflightError::TeamMismatch);
    }

    let current_metadata = verifier
        .read_metadata(&current.info_plist)
        .map_err(map_native_error)?;
    validate_metadata(&current_metadata, None)?;

    let candidate_metadata = verifier
        .read_metadata(&candidate.info_plist)
        .map_err(map_native_error)?;
    validate_metadata(&candidate_metadata, Some(&offered.version))?;

    let current_architecture = native_architecture(&current.executable)?;
    if current_architecture != offered.architecture {
        return Err(PreflightError::ArchitectureMismatch);
    }
    let architecture = native_architecture(&candidate.executable)?;
    if architecture != offered.architecture {
        return Err(PreflightError::ArchitectureMismatch);
    }

    Ok(VerifiedCandidate {
        app: candidate.app,
        executable: candidate.executable,
        info_plist: candidate.info_plist,
        version: offered.version.clone(),
        architecture,
    })
}

fn map_native_error(error: NativeVerificationError) -> PreflightError {
    match error {
        NativeVerificationError::TeamMismatch => PreflightError::TeamMismatch,
        other => PreflightError::Signature(other),
    }
}

#[derive(Debug)]
struct CanonicalBundle {
    app: PathBuf,
    executable: PathBuf,
    info_plist: PathBuf,
}

fn same_spelling(left: &Path, right: &Path) -> bool {
    left.as_os_str() == right.as_os_str()
}

fn canonical_base(base: &Path) -> Result<PathBuf, PreflightError> {
    if !is_canonical_shape(base) || base.parent().is_none() {
        return Err(PreflightError::UnsafePath);
    }
    let canonical = fs::canonicalize(base).map_err(|_| PreflightError::UnsafePath)?;
    if !same_spelling(&canonical, base) {
        return Err(PreflightError::UnsafePath);
    }
    match fs::symlink_metadata(&canonical) {
        Ok(metadata) if metadata.file_type().is_dir() => Ok(canonical),
        _ => Err(PreflightError::UnsafePath),
    }
}

fn canonical_bundle(
    app: &Path,
    allowed_base: Option<&Path>,
) -> Result<CanonicalBundle, PreflightError> {
    if !is_canonical_shape(app) || app.file_name().is_none_or(|name| name != APP_BUNDLE_NAME) {
        return Err(PreflightError::UnsafePath);
    }
    let canonical = fs::canonicalize(app).map_err(|_| PreflightError::UnsafePath)?;
    if !same_spelling(&canonical, app) {
        return Err(PreflightError::UnsafePath);
    }
    if let Some(base) = allowed_base {
        let relative = canonical
            .strip_prefix(base)
            .map_err(|_| PreflightError::UnsafePath)?;
        if relative.as_os_str().is_empty() {
            return Err(PreflightError::UnsafePath);
        }
    }
    match fs::symlink_metadata(&canonical) {
        Ok(metadata) if metadata.file_type().is_dir() => {}
        _ => return Err(PreflightError::UnsafePath),
    }

    let contents = canonical_directory(&canonical.join(CONTENTS_DIR))?;
    let macos = canonical_directory(&contents.join(MACOS_DIR))?;
    let executable = canonical_file(&macos.join(EXECUTABLE_NAME))?;
    let info_plist = canonical_file(&contents.join(INFO_PLIST))?;

    let executable_metadata = fs::metadata(&executable).map_err(|_| PreflightError::UnsafePath)?;
    if executable_metadata.len() == 0 {
        return Err(PreflightError::UnsafePath);
    }
    let plist_metadata = fs::metadata(&info_plist).map_err(|_| PreflightError::UnsafePath)?;
    if plist_metadata.len() == 0 || plist_metadata.len() > MAX_PLIST_BYTES {
        return Err(PreflightError::UnsafePath);
    }

    Ok(CanonicalBundle {
        app: canonical,
        executable,
        info_plist,
    })
}

fn is_canonical_shape(path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
}

fn canonical_directory(path: &Path) -> Result<PathBuf, PreflightError> {
    let canonical = fs::canonicalize(path).map_err(|_| PreflightError::UnsafePath)?;
    if !same_spelling(&canonical, path) {
        return Err(PreflightError::UnsafePath);
    }
    match fs::symlink_metadata(&canonical) {
        Ok(metadata) if metadata.file_type().is_dir() => Ok(canonical),
        _ => Err(PreflightError::UnsafePath),
    }
}

fn canonical_file(path: &Path) -> Result<PathBuf, PreflightError> {
    let canonical = fs::canonicalize(path).map_err(|_| PreflightError::UnsafePath)?;
    if !same_spelling(&canonical, path) {
        return Err(PreflightError::UnsafePath);
    }
    match fs::symlink_metadata(&canonical) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(canonical),
        _ => Err(PreflightError::UnsafePath),
    }
}

fn validate_metadata(
    metadata: &BundleMetadata,
    expected_version: Option<&str>,
) -> Result<(), PreflightError> {
    if metadata.identifier != APP_IDENTIFIER {
        return Err(PreflightError::WrongIdentifier);
    }
    if metadata.executable != EXECUTABLE_NAME {
        return Err(PreflightError::WrongExecutable);
    }
    if metadata.package_type != PACKAGE_TYPE {
        return Err(PreflightError::WrongPackageType);
    }
    if !is_stable_version(&metadata.short_version) {
        return Err(PreflightError::WrongVersion);
    }
    if metadata.minimum_os != MINIMUM_MACOS_VERSION {
        return Err(PreflightError::UnsupportedMinimumOs);
    }
    if let Some(expected) = expected_version
        && metadata.short_version != expected
    {
        return Err(PreflightError::WrongVersion);
    }
    Ok(())
}

fn is_stable_version(value: &str) -> bool {
    let mut parts = value.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    [major, minor, patch].into_iter().all(is_canonical_number)
}

fn is_canonical_number(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
}

/// Verify a single executable's native Mach-O architecture against the exact
/// expected value. Used by the in-place helper to bind its own running image to
/// the same architecture contract as the current and candidate bundles.
pub(crate) fn verify_native_architecture(
    executable: &Path,
    expected: Architecture,
) -> Result<(), PreflightError> {
    if native_architecture(executable)? == expected {
        Ok(())
    } else {
        Err(PreflightError::ArchitectureMismatch)
    }
}

fn native_architecture(executable: &Path) -> Result<Architecture, PreflightError> {
    let mismatch = || PreflightError::ArchitectureMismatch;
    let mut file = File::open(executable).map_err(|_| mismatch())?;
    let mut header_bytes = [0; MACH_HEADER_BYTES];
    file.read_exact(&mut header_bytes).map_err(|_| mismatch())?;
    let header =
        macho::MachHeader64::<Endianness>::parse(&header_bytes[..], 0).map_err(|_| mismatch())?;
    let endian = header.endian().map_err(|_| mismatch())?;
    if !header.is_little_endian() || !header.is_type_64() || header.filetype(endian) != MH_EXECUTE {
        return Err(mismatch());
    }
    let architecture = match (header.cputype(endian), header.cpusubtype(endian)) {
        (CPU_TYPE_ARM64, subtype) if subtype == CPU_SUBTYPE_ARM64_ALL.into() => {
            Architecture::Aarch64
        }
        (CPU_TYPE_X86_64, subtype) if subtype == CPU_SUBTYPE_X86_64_ALL.into() => {
            Architecture::X86_64
        }
        _ => return Err(mismatch()),
    };

    let command_count = header.ncmds(endian);
    let command_bytes = header.sizeofcmds(endian);
    if command_count == 0
        || command_bytes == 0
        || command_bytes > MAX_LOAD_COMMAND_BYTES
        || u64::from(command_count) * 8 > u64::from(command_bytes)
    {
        return Err(mismatch());
    }
    let mut bytes = Vec::with_capacity(MACH_HEADER_BYTES + command_bytes as usize);
    bytes.extend_from_slice(&header_bytes);
    bytes.resize(MACH_HEADER_BYTES + command_bytes as usize, 0);
    file.read_exact(&mut bytes[MACH_HEADER_BYTES..])
        .map_err(|_| mismatch())?;

    let header =
        macho::MachHeader64::<Endianness>::parse(bytes.as_slice(), 0).map_err(|_| mismatch())?;
    let endian = header.endian().map_err(|_| mismatch())?;
    let mut commands = header
        .load_commands(endian, bytes.as_slice(), 0)
        .map_err(|_| mismatch())?;
    let mut consumed = 0_u64;
    let mut platform_seen = false;
    for _ in 0..command_count {
        let command = commands
            .next()
            .map_err(|_| mismatch())?
            .ok_or_else(mismatch)?;
        consumed += u64::from(command.cmdsize());
        let is_platform_command = match command.cmd() {
            LC_BUILD_VERSION => {
                let (build, tools) = command
                    .build_version(endian)
                    .map_err(|_| mismatch())?
                    .ok_or_else(mismatch)?;
                let expected_size = std::mem::size_of::<macho::BuildVersionCommand<Endianness>>()
                    + std::mem::size_of_val(tools);
                if command.cmdsize() as usize != expected_size
                    || build.platform.get(endian) != PLATFORM_MACOS
                    || !is_minimum_macos_version(build.minos.get(endian))
                {
                    return Err(mismatch());
                }
                true
            }
            LC_VERSION_MIN_MACOSX => {
                let version = command
                    .data::<macho::VersionMinCommand<Endianness>>()
                    .map_err(|_| mismatch())?;
                if command.cmdsize() as usize
                    != std::mem::size_of::<macho::VersionMinCommand<Endianness>>()
                    || !is_minimum_macos_version(version.version.get(endian))
                {
                    return Err(mismatch());
                }
                true
            }
            LC_VERSION_MIN_IPHONEOS | LC_VERSION_MIN_TVOS | LC_VERSION_MIN_WATCHOS => {
                return Err(mismatch());
            }
            _ => false,
        };
        if is_platform_command {
            if platform_seen {
                return Err(mismatch());
            }
            platform_seen = true;
        }
    }
    if consumed != u64::from(command_bytes) || !platform_seen {
        return Err(mismatch());
    }
    Ok(architecture)
}

fn is_minimum_macos_version(version: macho::Version) -> bool {
    (version.major(), version.minor(), version.update()) == MINIMUM_MACOS_MACHO_VERSION
}

/// The production Apple verifier, available only on macOS.
///
/// It runs the fixed `/usr/bin/codesign` and `/usr/bin/plutil` tools with a
/// cleared environment containing only a fixed PATH, `LC_ALL=C`, and the
/// caller's `HOME`/`TMPDIR` when present. It never signs, notarizes or opens a
/// Keychain, and it never returns raw tool output, a certificate subject or a
/// Team ID in an error. Test builds may inject inert fake tool paths; the
/// production build has no such constructor and always uses the fixed paths.
#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Debug)]
pub struct ApplePlatformVerifier {
    codesign: PathBuf,
    plutil: PathBuf,
}

#[cfg(any(target_os = "macos", test))]
impl Default for ApplePlatformVerifier {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(target_os = "macos", test))]
impl ApplePlatformVerifier {
    /// Construct the native verifier using the fixed system tools.
    pub fn new() -> Self {
        Self {
            codesign: PathBuf::from(CODESIGN_TOOL),
            plutil: PathBuf::from(PLUTIL_TOOL),
        }
    }

    /// Construct a verifier over inert fake tools for offline tests.
    #[cfg(test)]
    #[allow(dead_code)]
    pub fn with_tool_paths(codesign: PathBuf, plutil: PathBuf) -> Self {
        Self { codesign, plutil }
    }

    fn read_identity(&self, bundle: &Path) -> Result<VerifiedIdentity, NativeVerificationError> {
        let output = fixed_command(&self.codesign)
            .args(["-d", "--verbose=4"])
            .arg(bundle)
            .output()
            .map_err(|_| NativeVerificationError::Unavailable)?;
        if output.stdout.len() + output.stderr.len() > MAX_IDENTITY_OUTPUT_BYTES {
            return Err(NativeVerificationError::IdentityUnreadable);
        }
        if !output.status.success() {
            return Err(NativeVerificationError::IdentityUnreadable);
        }

        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.push('\n');
        text.push_str(&String::from_utf8_lossy(&output.stderr));

        let mut identifier = None;
        let mut team = None;
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("Identifier=")
                && identifier.replace(value).is_some()
            {
                return Err(NativeVerificationError::IdentityUnreadable);
            } else if let Some(value) = line.strip_prefix("TeamIdentifier=")
                && team.replace(value).is_some()
            {
                return Err(NativeVerificationError::IdentityUnreadable);
            }
        }

        let identifier = identifier
            .filter(|value| !value.is_empty())
            .ok_or(NativeVerificationError::IdentityUnreadable)?;
        let team = team.ok_or(NativeVerificationError::TeamMissing)?;
        if team.is_empty() || team == "not set" {
            return Err(NativeVerificationError::TeamMissing);
        }
        let team = VerifiedTeam::from_verified_text(team)
            .ok_or(NativeVerificationError::IdentityUnreadable)?;
        Ok(VerifiedIdentity {
            identifier: identifier.to_owned(),
            team,
        })
    }

    fn verify_requirement(
        &self,
        bundle: &Path,
        team: VerifiedTeam,
    ) -> Result<(), NativeVerificationError> {
        let requirement = developer_id_requirement(team)?;
        let output = fixed_command(&self.codesign)
            .args(["--verify", "--strict"])
            .arg(format!("-R={requirement}"))
            .arg(bundle)
            .output()
            .map_err(|_| NativeVerificationError::Unavailable)?;
        if output.stdout.len() + output.stderr.len() > MAX_IDENTITY_OUTPUT_BYTES {
            return Err(NativeVerificationError::Rejected);
        }
        if output.status.success() {
            Ok(())
        } else {
            Err(NativeVerificationError::Rejected)
        }
    }
}

#[cfg(any(target_os = "macos", test))]
impl PlatformVerifier for ApplePlatformVerifier {
    fn verify_developer_id(
        &self,
        bundle: &Path,
        expected_team: Option<VerifiedTeam>,
    ) -> Result<VerifiedIdentity, NativeVerificationError> {
        let identity = self.read_identity(bundle)?;
        if let Some(expected) = expected_team
            && identity.team != expected
        {
            return Err(NativeVerificationError::TeamMismatch);
        }
        self.verify_requirement(bundle, identity.team)?;
        if identity.identifier != APP_IDENTIFIER {
            return Err(NativeVerificationError::Rejected);
        }
        Ok(identity)
    }

    fn read_metadata(&self, info_plist: &Path) -> Result<BundleMetadata, NativeVerificationError> {
        let output = fixed_command(&self.plutil)
            .args(["-convert", "json", "-o", "-"])
            .arg(info_plist)
            .output()
            .map_err(|_| NativeVerificationError::Unavailable)?;
        if !output.status.success() {
            return Err(NativeVerificationError::MetadataUnreadable);
        }
        if output.stdout.len() > MAX_METADATA_OUTPUT_BYTES {
            return Err(NativeVerificationError::MetadataInvalid);
        }
        let value: serde_json::Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| NativeVerificationError::MetadataInvalid)?;
        let object = value
            .as_object()
            .ok_or(NativeVerificationError::MetadataInvalid)?;
        let field = |name: &str| {
            object
                .get(name)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .ok_or(NativeVerificationError::MetadataInvalid)
        };
        Ok(BundleMetadata {
            identifier: field("CFBundleIdentifier")?,
            executable: field("CFBundleExecutable")?,
            package_type: field("CFBundlePackageType")?,
            short_version: field("CFBundleShortVersionString")?,
            minimum_os: field("LSMinimumSystemVersion")?,
        })
    }
}

#[cfg(any(target_os = "macos", test))]
fn developer_id_requirement(team: VerifiedTeam) -> Result<String, NativeVerificationError> {
    let team_bytes = team.as_ascii();
    let team = std::str::from_utf8(&team_bytes)
        .map_err(|_| NativeVerificationError::IdentityUnreadable)?;
    Ok(format!(
        "identifier \"{APP_IDENTIFIER}\" and {DEVELOPER_ID_REQUIREMENT} and certificate leaf[subject.OU] = \"{team}\""
    ))
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn fixed_command(program: &Path) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    command.env_clear();
    command
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C");
    for name in ["HOME", "TMPDIR"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
}
