//! Separate in-place update helper.
//!
//! It is packaged inside the signed app bundle and copied out to one private
//! transaction root for an activation. It only talks over inherited descriptors
//! and the durable record; it never reads user preferences or credentials.

fn main() {
    std::process::exit(alloto_desktop::updater::helper_main());
}
