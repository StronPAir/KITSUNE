fn main() -> std::io::Result<()> {
    let exe = std::env::current_exe()?;
    let script = include_str!("install.ps1")
        .replace("__KITSUNE_RELEASE_FILES__", include_str!("release-files.ps1"));
    // This digest is compiled into the stub before the ZIP is appended.
    let result = std::process::Command::new(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    )
    .env("KITSUNE_INSTALLER", exe)
    .env("KITSUNE_PAYLOAD_SHA256", env!("KITSUNE_PAYLOAD_SHA256"))
    .args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        &script,
    ])
    .status()?;
    if !result.success() {
        eprintln!("Setup failed. Press Enter.");
        let _ = std::io::stdin().read_line(&mut String::new());
        std::process::exit(1)
    }
    Ok(())
}
