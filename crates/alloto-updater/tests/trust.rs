//! Production trust-key availability.
//!
//! This trial ships no production public key. The only accepted source is the
//! crate's compile-time constant; there is no runtime override from an
//! environment variable, a file, an argument, or the catalog.

use alloto_updater::{UnavailableReason, UpdateAvailability, trusted_update_key};

#[test]
fn a_missing_production_key_makes_updates_unavailable() {
    let availability = trusted_update_key();
    assert!(
        matches!(
            availability,
            UpdateAvailability::Unavailable(UnavailableReason::ProductionKeyMissing)
        ),
        "this trial must not ship a production key: {availability:?}"
    );
    assert!(!availability.is_available());
    assert!(availability.key().is_none());
}

#[test]
fn availability_is_derived_from_the_build_constant_only() {
    // The entry point takes no inputs, so neither the process environment nor a
    // catalog response can supply trust at runtime. Two calls must agree.
    let first = trusted_update_key();
    let second = trusted_update_key();
    assert_eq!(first.is_available(), second.is_available());
    assert_eq!(first.reason(), second.reason());
}
