fn main() {
    println!("cargo:rerun-if-changed=app-manifest.xml");
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=assets/icon.ico");

    #[cfg(windows)]
    {
        let _ = embed_resource::compile_for("app.rc", ["irtool-egui"], embed_resource::NONE);
    }

    #[cfg(target_env = "msvc")]
    {
        let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("app-manifest.xml");
        let manifest_str = manifest.to_str().expect("manifest path UTF-8");
        println!("cargo:rustc-link-arg-bin=irtool-egui=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin=irtool-egui=/MANIFESTINPUT:{}", manifest_str);
    }
}
