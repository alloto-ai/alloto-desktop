//! Embeds the app icon in the Windows executable. Other platforms take the
//! icon from the app bundle, so this does nothing there.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let icons = std::path::Path::new("../../packaging/icons");
    let resource = icons.join("alloto.rc");
    println!("cargo:rerun-if-changed={}", resource.display());
    println!(
        "cargo:rerun-if-changed={}",
        icons.join("Alloto.ico").display()
    );
    embed_resource::compile_for(
        resource,
        ["alloto-desktop"],
        embed_resource::ParamsIncludeDirs([icons]),
    )
    .manifest_required()
    .expect("embed the Windows app icon");
}
