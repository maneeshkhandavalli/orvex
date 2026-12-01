fn main() {
    // tauri-build compiles icons/icon.ico into the exe's resources, but does not
    // register the icon files with Cargo. Without this, replacing the icons leaves
    // incremental builds linking the stale icon resource until `cargo clean`.
    println!("cargo:rerun-if-changed=icons");
    tauri_build::build()
}
