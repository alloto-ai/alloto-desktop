//! Operating-system and architecture targets, plus the numeric OS version
//! components used in the signed catalog.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::wire::deserialize_object;

/// Lowest macOS version Alloto Desktop can run on (D0 baseline).
pub const MACOS_MINIMUM: OsVersion = OsVersion::new(12, 0, 0, 0);

/// Lowest Windows version Alloto Desktop can run on: Windows 10 1903.
pub const WINDOWS_MINIMUM: OsVersion = OsVersion::new(10, 0, 18362, 0);

/// A numeric OS version.
///
/// The wire form is an object with four numeric fields:
/// `{ "major": u32, "minor": u32, "patch": u32, "build": u32 }`. The value is
/// stored and compared as the tuple `(major, minor, patch, build)` in ordinary
/// lexicographic order. No decimal packing is involved, so normal Windows build
/// revisions such as `10.0.19045.4046` are valid, comparable, and never panic a
/// constructor.
///
/// `build` is the fourth Windows component (0 when absent). `patch` is the
/// third component, which on Windows is the build number (for example 18362).
///
/// Examples:
/// * macOS 12.0 -> `{ "major": 12, "minor": 0, "patch": 0, "build": 0 }`
/// * Windows 10.0.18362 -> `{ "major": 10, "minor": 0, "patch": 18362, "build": 0 }`
/// * Windows 10.0.19045.4046 -> `{ "major": 10, "minor": 0, "patch": 19045, "build": 4046 }`
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsVersion {
    major: u32,
    minor: u32,
    patch: u32,
    build: u32,
}

impl OsVersion {
    /// Build a version from numeric components.
    ///
    /// Every `u32` component is accepted; this function cannot panic.
    pub const fn new(major: u32, minor: u32, patch: u32, build: u32) -> Self {
        Self {
            major,
            minor,
            patch,
            build,
        }
    }

    /// Return `(major, minor, patch, build)`.
    pub const fn parts(self) -> (u32, u32, u32, u32) {
        (self.major, self.minor, self.patch, self.build)
    }
}

impl fmt::Display for OsVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            major,
            minor,
            patch,
            build,
        } = self;
        if *build == 0 {
            write!(formatter, "{major}.{minor}.{patch}")
        } else {
            write!(formatter, "{major}.{minor}.{patch}.{build}")
        }
    }
}

#[derive(Serialize)]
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
        OsVersionWire {
            major: self.major,
            minor: self.minor,
            patch: self.patch,
            build: self.build,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for OsVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            major: u32,
            minor: u32,
            patch: u32,
            build: u32,
        }

        let Wire {
            major,
            minor,
            patch,
            build,
        } = deserialize_object(deserializer)?;
        Ok(Self::new(major, minor, patch, build))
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
