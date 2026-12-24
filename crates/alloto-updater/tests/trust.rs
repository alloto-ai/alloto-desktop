//! Production trust-key availability.
//!
//! The only accepted source is the crate's compile-time constant; there is no
//! runtime override from an environment variable, a file, an argument, or the
//! catalog.

use alloto_updater::trusted_update_key;

#[test]
fn installed_apps_keep_trusting_the_released_key() {
    // Changing this key cuts every installed app off from later updates.
    let availability = trusted_update_key();
    assert_eq!(
        availability.key().map(|key| key.to_base64()).as_deref(),
        Some("wIlZ5LR0SPbRP+A8hgoiuseMl5qpvLeI21zkfbUmJLQ=")
    );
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
