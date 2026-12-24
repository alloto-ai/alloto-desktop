//! Production update trust availability.
//!
//! The trusted Ed25519 public key is a build-time constant and the only trust
//! source. There is deliberately no runtime override: no environment variable,
//! user file, command-line argument, catalog field, or network response can
//! supply or replace the key. The crate also never activates a release or
//! launches an installer by itself.

use crate::UpdateKey;

/// The released update public key.
///
/// Installed apps accept updates signed by this key only, so changing it cuts
/// them off from every later release. Its private half is the `release`
/// environment's `UPDATE_SIGNING_KEY`; publishing refuses any other key. Do not
/// replace this with an environment or file lookup: the key must not be runtime
/// swappable.
pub const PRODUCTION_UPDATE_PUBLIC_KEY: Option<&str> =
    Some("wIlZ5LR0SPbRP+A8hgoiuseMl5qpvLeI21zkfbUmJLQ=");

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
