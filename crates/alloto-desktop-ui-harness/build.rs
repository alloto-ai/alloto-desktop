//! Use the exact same locale registry as the shipping binary.
#[path = "../alloto-desktop/locales.rs"]
mod locales;

fn main() {
    println!("cargo:rerun-if-changed=../alloto-desktop/locales.rs");
    locales::generate();
}
