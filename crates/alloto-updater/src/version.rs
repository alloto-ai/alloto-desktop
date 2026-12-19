//! Operating-system and architecture targets, plus the numeric OS version
//! encoding used in the signed catalog.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::Error;

/// Lowest macOS version Alloto Desktop can run on (D0 baseline).
pub const MACOS_MINIMUM: OsVersion = OsVersion::new(12, 0, 0, 0);

/// Lowest Windows version Alloto Desktop can run on: Windows 10 1903.
pub const WINDOWS_MINIMUM: OsVersion = OsVersion::new(10, 0, 18362, 0);

/// A numeric OS version.
///
/// The wire form is `{ "major": u32, "minor": u32, "patch": u32, "build": u32 }`.
/// Internally the components are packed as
/// `major * 1_000_000_000_000 + minor * 1_000_000_000 + patch * 1_000 + build`,
/// so the value is a single totally ordered integer and no string parsing is
/// needed during selection. `patch` may hold a Windows build number (for example
/// 18362); `build` is the optional fourth component (0 means absent).
///
/// Examples:
/// * macOS 12.0 -> `{ "major": 12, "minor": 0, "patch": 0, "build": 0 }`
/// * Windows 10.0.18362 -> `{ "major": 10, "minor": 0, "patch": 18362, "build": 0 }`
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsVersion(u64);

impl OsVersion {
    /// Build a version from numeric components.
    ///
    /// # Panics
    ///
    /// Panics when a component cannot be represented unambiguously:
    /// `major > 999`, `minor > 999`, `patch > 999_999`, or `build > 999`.
    /// Catalog input is checked and returns [`Error::OsVersionRange`] instead.
    pub const fn new(major: u32, minor: u32, patch: u32, build: u32) -> Self {
        assert!(major <= 999, "OS major version out of range");
        assert!(minor <= 999, "OS minor version out of range");
        assert!(patch <= 999_999, "OS patch/build version out of range");
        assert!(build <= 999, "OS build version out of range");
        Self(pack(major, minor, patch, build))
    }

    /// The packed numeric value.
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Unpack into `(major, minor, patch, build)`.
    pub const fn parts(self) -> (u32, u32, u32, u32) {
        let major = (self.0 / 1_000_000_000_000) as u32;
        let minor = ((self.0 % 1_000_000_000_000) / 1_000_000_000) as u32;
        let patch = ((self.0 % 1_000_000_000) / 1_000) as u32;
        let build = (self.0 % 1_000) as u32;
        (major, minor, patch, build)
    }

    fn checked(major: u32, minor: u32, patch: u32, build: u32) -> Result<Self, Error> {
        if major > 999 || minor > 999 || patch > 999_999 || build > 999 {
            return Err(Error::OsVersionRange);
        }
        Ok(Self(pack(major, minor, patch, build)))
    }
}

const fn pack(major: u32, minor: u32, patch: u32, build: u32) -> u64 {
    major as u64 * 1_000_000_000_000
        + minor as u64 * 1_000_000_000
        + patch as u64 * 1_000
        + build as u64
}

impl fmt::Display for OsVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (major, minor, patch, build) = self.parts();
        if build == 0 {
            write!(formatter, "{major}.{minor}.{patch}")
        } else {
            write!(formatter, "{major}.{minor}.{patch}.{build}")
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OsVersionWire {
    major: u32,
    minor: u32,
    patch: u32,
    build: u32,
}

impl Serialize for OsVersion {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let (major, minor, patch, build) = self.parts();
        OsVersionWire {
            major,
            minor,
            patch,
            build,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for OsVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = OsVersionWire::deserialize(deserializer)?;
        Self::checked(wire.major, wire.minor, wire.patch, wire.build).map_err(de::Error::custom)
    }
}

/// The operating systems Alloto Desktop ships installers for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Os {
    Macos,
    Windows,
}

impl Os {
    /// The baseline this project supports for this OS.
    pub const fn minimum_supported(self) -> OsVersion {
        match self {
            Self::Macos => MACOS_MINIMUM,
            Self::Windows => WINDOWS_MINIMUM,
        }
    }

    /// Lowercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Macos => "macos",
            Self::Windows => "windows",
        }
    }
}

impl fmt::Display for Os {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The CPU architectures Alloto Desktop ships installers for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    /// Lowercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The host an update is being selected for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub os: Os,
    pub arch: Arch,
    /// The host OS version, not the app's minimum.
    pub os_version: OsVersion,
}

impl Target {
    pub const fn new(os: Os, arch: Arch, os_version: OsVersion) -> Self {
        Self {
            os,
            arch,
            os_version,
        }
    }
}
