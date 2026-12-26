use super::*;
fn file() -> R<PathBuf> {
    Ok(native::home()?.join(".config/autostart/kitsune.desktop"))
}
fn entry() -> R<String> {
    let exe = std::env::current_exe()?;
    let path = exe.to_str().ok_or("path")?;
    if path.contains(['"', '\n', '\r', '`', '$', '%', '\\']) {
        return Err("desktop path".into());
    }
    Ok(format!(
        "[Desktop Entry]\nType=Application\nName=KITSUNE\nExec=\"{path}\" --startup\nTerminal=false\n"
    ))
}
pub fn current() -> R<bool> {
    let path = file()?;
    if path.is_symlink() {
        return Err("foreign entry".into());
    }
    if !path.try_exists()? {
        return Ok(false);
    }
    if fs::read_to_string(path)? != entry()? {
        return Err("foreign entry".into());
    }
    Ok(true)
}
pub fn change(enable: bool) -> R<bool> {
    use std::io::Write;
    if current()? != enable {
        let path = file()?;
        if enable {
            fs::create_dir_all(path.parent().ok_or("autostart")?)?;
            fs::File::create_new(path)?.write_all(entry()?.as_bytes())?;
        } else {
            fs::remove_file(path)?
        }
    }
    current()
}

#[test]
#[ignore = "linux/isolate.sh with a private /run HOME"]
fn isolated_startup() -> R<()> {
    assert_eq!(
        fs::read_link("/proc/self/ns/mnt")?.into_os_string(),
        std::env::var_os("KITSUNE_TEST_MNTNS").ok_or("need mount namespace")?
    );
    let home = native::home()?.canonicalize()?;
    assert_eq!(home.parent(), Some(std::path::Path::new("/run")));
    assert!(!current()?);
    assert!(change(true)?);
    assert!(
        Command::new("desktop-file-validate")
            .arg(file()?)
            .status()?
            .success()
    );
    assert!(!change(false)?);
    fs::write(file()?, "unrelated")?;
    assert!(change(false).is_err());
    assert_eq!(fs::read_to_string(file()?)?, "unrelated");
    Ok(())
}
