fn main() {
    if std::env::consts::ARCH != "aarch64" {
        eprintln!("unexpected target architecture: {}", std::env::consts::ARCH);
        std::process::exit(2);
    }
    println!("toolchain-preflight-example-ok");
}
