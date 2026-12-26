fn main() {
    println!("cargo:rustc-check-cfg=cfg(has_crypt1)");
    println!("cargo:rerun-if-changed=src");
    if std::path::Path::new("src/crypt1.bin").is_file() {
        assert_eq!(std::fs::metadata("src/crypt1.bin").unwrap().len(), 32, "invalid crypt1 material");
        println!("cargo:rustc-cfg=has_crypt1");
    } else {
        println!("cargo:warning=Building without optional INCY crypt1 support");
    }
    if std::env::var_os("CARGO_CFG_WINDOWS").is_none() { return; }
    println!("cargo:rerun-if-changed=kitsune.rc");
    println!("cargo:rerun-if-changed=src/art");
    use std::{env, fs, path::PathBuf, process::Command};
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
        let resource = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("kitsune.o");
        println!("cargo:rerun-if-env-changed=WINDRES");
        let tool = env::var_os("WINDRES").unwrap_or_else(|| {
            if cfg!(windows) { "windres".into() } else { "x86_64-w64-mingw32-windres".into() }
        });
        let status = Command::new(tool)
            .args(["-O", "coff", "-i", "kitsune.rc", "-o"])
            .arg(&resource)
            .status()
            .expect("MinGW resource compiler");
        assert!(status.success(), "Windows application icons");
        println!("cargo:rustc-link-arg={}", resource.display());
        return;
    }
    let sdk = env::var_os("WindowsSdkDir")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env::var_os("ProgramFiles(x86)").expect("Windows SDK"))
                .join("Windows Kits/10")
        });
    let rc = fs::read_dir(sdk.join("bin"))
        .expect("Windows SDK bin")
        .flatten()
        .map(|entry| entry.path().join("x64/rc.exe"))
        .filter(|p| p.is_file())
        .max()
        .expect("Windows SDK rc.exe");
    let resource = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output")).join("kitsune.res");
    let status = Command::new(rc)
        .args(["/nologo", "/fo"])
        .arg(&resource)
        .arg("kitsune.rc")
        .status()
        .expect("Windows resource compiler");
    assert!(status.success(), "Windows application icon");
    println!("cargo:rustc-link-arg={}", resource.display());
}
