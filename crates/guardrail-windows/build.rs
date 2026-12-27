fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // Windows takes a program for an installer that has "setup" in its name
        // and no manifest, and starts it for nobody but an administrator.
        println!("cargo:rustc-link-arg-bin=guardrail-host-setup=/MANIFEST:EMBED");
    }
}
