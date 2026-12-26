//! Windows discovery runs on the worker thread only after an explicit user action.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HWND, LPARAM},
    Graphics::Gdi::*,
    Storage::FileSystem::GetDriveTypeW,
    System::{Registry::*, Threading::*},
    UI::{Shell::ExtractIconExW, WindowsAndMessaging::*},
};

pub(super) const SIDE: u32 = 20;
const MAX_APPS: usize = 1024;
type Entries = BTreeMap<String, Entry>;

pub(super) struct Entry {
    pub title: String,
    pub path: String,
    pub exe: String,
    pub folder: String,
    pub pixels: Vec<u8>,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn exe_path(s: &str) -> Option<&str> {
    let s = s.trim();
    let path = if let Some(rest) = s.strip_prefix('"') {
        rest.split_once('"')?.0
    } else if let Some((path, index)) = s.rsplit_once(',')
        && index.trim().parse::<i32>().is_ok()
    {
        path.trim_end()
    } else {
        s
    };
    let bytes = path.as_bytes();
    if bytes.len() < 7
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'/' | b'\\')
        || path.contains(char::is_control)
        || !Path::new(path)
            .extension()?
            .to_str()?
            .eq_ignore_ascii_case("exe")
    {
        return None;
    }
    Some(path)
}

fn add(entries: &mut Entries, raw: &str, display: Option<String>) {
    if entries.len() >= MAX_APPS {
        return;
    }
    let Some(path) = exe_path(raw) else {
        return;
    };
    let p = Path::new(path);
    let Some(exe) = p.file_name().and_then(|s| s.to_str()) else {
        return;
    };
    let lower = exe.to_ascii_lowercase();
    if lower.starts_with("unins") || lower == "setup.exe" || lower == "msiexec.exe" {
        return;
    }
    let key = path.replace('/', "\\").to_lowercase();
    if entries.contains_key(&key) {
        return;
    }
    let drive = wide(&format!("{}:\\", &path[..1]));
    // SAFETY: drive includes its trailing slash and UTF-16 terminator.
    if unsafe { GetDriveTypeW(drive.as_ptr()) } != 3 || !p.is_file() {
        return;
    }
    let folder = p
        .parent()
        .and_then(Path::file_name)
        .and_then(|s| s.to_str())
        .unwrap_or("—");
    entries.insert(
        key,
        Entry {
            title: display
                .filter(|s| !s.trim().is_empty() && !s.contains(char::is_control))
                .unwrap_or_else(|| exe.to_owned()),
            path: path.into(),
            exe: exe.into(),
            folder: folder.into(),
            pixels: Vec::new(),
        },
    );
}

fn reg_string(key: HKEY, sub: &[u16], name: &str) -> Option<String> {
    let mut buffer = [0u16; 2048];
    let mut bytes = std::mem::size_of_val(&buffer) as u32;
    // SAFETY: key is held for the enumeration, both names are terminated and
    // the output buffer length is passed to the registry in bytes.
    let status = unsafe {
        RegGetValueW(
            key,
            sub.as_ptr(),
            wide(name).as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != 0 {
        return None;
    }
    String::from_utf16(&buffer[..buffer.iter().position(|c| *c == 0)?]).ok()
}

fn installed(entries: &mut Entries, cancel: &AtomicBool) {
    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            for branch in ["Uninstall", "App Paths"] {
                if cancel.load(Ordering::Relaxed) || entries.len() >= MAX_APPS {
                    return;
                }
                let key_name = wide(&format!(
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\{branch}"
                ));
                let mut key = null_mut();
                // SAFETY: only read access is requested. No registry handles
                // escape this loop and no application command is executed.
                if unsafe { RegOpenKeyExW(root, key_name.as_ptr(), 0, KEY_READ | view, &mut key) }
                    != 0
                {
                    continue;
                }
                for index in 0..8192 {
                    let mut sub = [0u16; 256];
                    let mut len = sub.len() as u32;
                    // SAFETY: RegEnumKeyExW receives the size in characters.
                    let status = unsafe {
                        RegEnumKeyExW(
                            key,
                            index,
                            sub.as_mut_ptr(),
                            &mut len,
                            null(),
                            null_mut(),
                            null_mut(),
                            null_mut(),
                        )
                    };
                    if status != 0 || entries.len() >= MAX_APPS || cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let value = if branch == "Uninstall" {
                        "DisplayIcon"
                    } else {
                        ""
                    };
                    if let Some(path) = reg_string(key, &sub, value) {
                        add(entries, &path, reg_string(key, &sub, "DisplayName"));
                    }
                }
                // SAFETY: owned key handle from the successful open above.
                unsafe {
                    RegCloseKey(key);
                }
            }
        }
    }
}

unsafe extern "system" fn visible(hwnd: HWND, data: LPARAM) -> i32 {
    // SAFETY: EnumWindows runs this callback synchronously with a unique
    // pointer to a live set. We only request the PID, never window text.
    unsafe {
        if IsWindowVisible(hwnd) != 0 && GetWindowTextLengthW(hwnd) > 0 {
            let mut pid = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid != 0 && pid != std::process::id() {
                (*(data as *mut BTreeSet<u32>)).insert(pid);
            }
        }
    }
    1
}

fn running(entries: &mut Entries, cancel: &AtomicBool) {
    let mut pids = BTreeSet::<u32>::new();
    // SAFETY: EnumWindows completes synchronously. All process handles are
    // limited to querying the executable name and closed immediately.
    unsafe {
        EnumWindows(Some(visible), (&raw mut pids) as LPARAM);
        for pid in pids {
            if cancel.load(Ordering::Relaxed) || entries.len() >= MAX_APPS {
                break;
            }
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                continue;
            }
            let mut image = [0u16; 2048];
            let mut n = image.len() as u32;
            let ok = QueryFullProcessImageNameW(process, 0, image.as_mut_ptr(), &mut n);
            CloseHandle(process);
            if ok != 0
                && let Ok(path) = String::from_utf16(&image[..n as usize])
            {
                add(entries, &path, None);
            }
        }
    }
}

fn icon(path: &str) -> Vec<u8> {
    let side = SIDE as i32;
    let size = (side * side * 4) as usize;
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: side,
            biHeight: -side,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut pixels = Vec::new();
    // SAFETY: the icon comes from a local EXE resource. Copy the top-down
    // 32-bit DIB before deselecting it and releasing every owned handle.
    unsafe {
        let mut hicon = null_mut();
        if ExtractIconExW(wide(path).as_ptr(), 0, null_mut(), &mut hicon, 1) != 1 || hicon.is_null()
        {
            return pixels;
        }
        let dc = CreateCompatibleDC(null_mut());
        if !dc.is_null() {
            let mut data = null_mut();
            let bmp = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut data, null_mut(), 0);
            if !bmp.is_null() {
                let old = SelectObject(dc, bmp);
                if !old.is_null() && !data.is_null() {
                    let ptr = data.cast::<u8>();
                    ptr.write_bytes(0, size);
                    if DrawIconEx(dc, 0, 0, hicon, side, side, 0, null_mut(), DI_NORMAL) != 0
                        && GdiFlush() != 0
                    {
                        pixels = std::slice::from_raw_parts(ptr, size).to_vec();
                        for p in pixels.chunks_exact_mut(4) {
                            p.swap(0, 2);
                        }
                    }
                    SelectObject(dc, old);
                }
                DeleteObject(bmp);
            }
            DeleteDC(dc);
        }
        DestroyIcon(hicon);
    }
    pixels
}

pub(super) fn list(open: bool, cancel: &AtomicBool) -> Vec<Entry> {
    let mut entries = Entries::new();
    if open {
        running(&mut entries, cancel)
    } else {
        installed(&mut entries, cancel)
    }
    let mut entries = entries.into_values().collect::<Vec<_>>();
    entries.sort_by_cached_key(|a| a.title.to_lowercase());
    for app in &mut entries {
        if cancel.load(Ordering::Relaxed) {
            return Vec::new();
        }
        app.pixels = icon(&app.path);
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registry_strings_are_data_not_commands() {
        assert_eq!(
            exe_path(r#""C:\Demo App\test.exe",-1"#),
            Some(r"C:\Demo App\test.exe")
        );
        assert_eq!(exe_path(r"C:\Demo\test.exe,0"), Some(r"C:\Demo\test.exe"));
        assert_eq!(exe_path(r"C:\Demo\test.exe /uninstall"), None);
        assert_eq!(exe_path(r"\\other\demo.exe"), None);
        assert_eq!(exe_path(r"C:\Demo\icon.ico"), None);
    }
}
