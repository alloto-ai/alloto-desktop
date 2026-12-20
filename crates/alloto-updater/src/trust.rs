//! Production update trust availability.
//!
//! The trusted Ed25519 public key is a build-time constant. This trial ships no
//! production key, so update checking is explicitly *unavailable* rather than
//! falling back to some other trust source. There is deliberately no runtime
//! override: no environment variable, user file, command-line argument, catalog
//! field, or network response can supply or replace the key.
//!
//! The packaging/integration slice fills [`PRODUCTION_UPDATE_PUBLIC_KEY`] with
//! the released public key and must keep that the only source. The crate also
//! never activates a release or launches an installer by itself.

use crate::UpdateKey;

/// The released update public key, injected at build time.
///
/// `None` until the packaging/integration slice provisions it. Do not replace
/// this with an environment or file lookup: the key must not be runtime
/// swappable.
pub const PRODUCTION_UPDATE_PUBLIC_KEY: Option<&str> = None;

/// Why update checking is unavailable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnavailableReason {
    /// No production public key was provisioned for this build.
    ProductionKeyMissing,
    /// A key was provisioned but is not a valid Ed25519 public key.
    ProductionKeyInvalid,
}

/// Whether this build can verify update manifests and artifacts.
#[derive(Clone, Debug)]
pub enum UpdateAvailability {
    Available(UpdateKey),
    Unavailable(UnavailableReason),
}

impl UpdateAvailability {
    /// The trusted key, if this build has one.
    pub fn key(&self) -> Option<&UpdateKey> {
        match self {
            Self::Available(key) => Some(key),
            Self::Unavailable(_) => None,
        }
    }

    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available(_))
    }

    /// The unavailability reason, if update checking is unavailable.
    pub fn reason(&self) -> Option<UnavailableReason> {
        match self {
            Self::Available(_) => None,
            Self::Unavailable(reason) => Some(*reason),
        }
    }
}

/// Load the build's production trust key.
///
/// This is the only trust entry point. It takes no arguments by design.
pub fn trusted_update_key() -> UpdateAvailability {
    match PRODUCTION_UPDATE_PUBLIC_KEY {
        None => UpdateAvailability::Unavailable(UnavailableReason::ProductionKeyMissing),
        Some(text) => match UpdateKey::from_base64(text) {
            Ok(key) => UpdateAvailability::Available(key),
            Err(_) => UpdateAvailability::Unavailable(UnavailableReason::ProductionKeyInvalid),
        },
    }
}
