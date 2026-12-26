//! A separate explicit action, never invoked by profile import or preview.
use super::*;
use windows_sys::Win32::{Foundation::ERROR_FILE_NOT_FOUND, System::Registry::*};

const KEY: windows_sys::core::PCWSTR = windows_sys::w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
const NAME: windows_sys::core::PCWSTR = windows_sys::w!("KitsuneDesktop04");

fn command(path: &std::path::Path) -> R<Vec<u16>> {
    let path = path.to_str().ok_or("startup path")?;
    if path.contains(['"', '\0']) || path.starts_with(r"\\") || !std::path::Path::new(path).is_absolute() {
        return Err("local path required".into());
    }
    let value = format!("\"{path}\" --startup").encode_utf16().chain([0]).collect::<Vec<_>>();
    if value.len() > 260 { return Err("startup command length".into()); }
    Ok(value)
}

fn owned(value: &[u16]) -> R<bool> {
    let mut buffer = [0u16; 261];
    let mut size = std::mem::size_of_val(&buffer) as u32;
    // RegGetValueW takes the size in bytes and reports the terminating NUL.
    let result = unsafe { RegGetValueW(HKEY_CURRENT_USER, KEY, NAME, RRF_RT_REG_SZ,
        std::ptr::null_mut(), buffer.as_mut_ptr().cast(), &mut size) };
    match result {
        ERROR_FILE_NOT_FOUND => Ok(false),
        0 if size as usize == std::mem::size_of_val(value) && &buffer[..value.len()] == value => Ok(true),
        _ => Err("different startup registration".into()),
    }
}

pub fn current() -> R<bool> {
    owned(&command(&std::env::current_exe()?)?)
}

pub fn change(enable: bool) -> R<bool> {
    if cfg!(test) { return Err("no registry changes in tests".into()); }
    let value = command(&std::env::current_exe()?)?;
    if owned(&value)? == enable { return Ok(enable); }
    // Only the dedicated value for this exact executable is eligible for removal.
    let result = unsafe {
        if enable {
            RegSetKeyValueW(HKEY_CURRENT_USER, KEY, NAME, REG_SZ, value.as_ptr().cast(),
                std::mem::size_of_val(value.as_slice()) as u32)
        } else {
            RegDeleteKeyValueW(HKEY_CURRENT_USER, KEY, NAME)
        }
    };
    if result != 0 || owned(&value)? != enable { return Err("startup registration".into()); }
    Ok(enable)
}

#[cfg(test)]
#[test]
fn command_is_quoted_and_local_only() {
    let cmd = command(std::path::Path::new(r"C:\Program Files\Kitsune\kitsune.exe")).unwrap();
    assert_eq!(String::from_utf16(&cmd).unwrap(), "\"C:\\Program Files\\Kitsune\\kitsune.exe\" --startup\0");
    assert!(command(std::path::Path::new(r"\\host\share\kitsune.exe")).is_err());
    assert!(command(std::path::Path::new("kitsune.exe")).is_err());
}
