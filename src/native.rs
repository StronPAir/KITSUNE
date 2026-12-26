use super::*;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use slint::winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStringExt;
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Dwm::*,
    System::{Diagnostics::ToolHelp::*, Power::*, Registry::*, Threading::*},
    UI::{Controls::Dialogs::*, Input::KeyboardAndMouse::GetActiveWindow, WindowsAndMessaging::*},
};
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetUserDefaultUILanguage() -> u16;
}
pub fn english() -> bool {
    unsafe { GetUserDefaultUILanguage() & 1023 != 25 }
}

struct Owned(HANDLE);
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
fn find(name: &str, parent: Option<u32>) -> R<Option<u32>> {
    // Toolhelp snapshots are closed on every return path, including early matches.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return Err("snapshot".into());
        }
        let _owned = Owned(snap);
        let mut row: PROCESSENTRY32W = zeroed();
        row.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut row) == 0 {
            return Err("list".into());
        }
        loop {
            let n = row
                .szExeFile
                .iter()
                .position(|v| *v == 0)
                .unwrap_or(row.szExeFile.len());
            if row.th32ProcessID != std::process::id()
                && parent.is_none_or(|p| p == row.th32ParentProcessID)
                && n == name.len()
                && row.szExeFile[..n]
                    .iter()
                    .zip(name.bytes())
                    .all(|(a, b)| *a <= 127 && (*a as u8).eq_ignore_ascii_case(&b))
            {
                return Ok(Some(row.th32ProcessID));
            }
            if Process32NextW(snap, &mut row) == 0 {
                break;
            }
        }
        Ok(None)
    }
}
pub fn incy() -> bool {
    find("incy.exe", None).map_or(true, |p| p.is_some())
}
pub fn child_pid(parent: u32) -> Option<u32> {
    find("xray.exe", Some(parent)).ok().flatten()
}

pub struct Instance {
    _mutex: Owned,
}
pub fn exclusive() -> R<Instance> {
    let handle = unsafe {
        CreateMutexW(
            std::ptr::null(),
            0,
            windows_sys::w!("Local\\KITSUNE.Desktop.v4"),
        )
    };
    if handle.is_null() {
        return Err("mutex".into());
    }
    let exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    let instance = Instance {
        _mutex: Owned(handle),
    };
    if exists || find("kitsune.exe", None)?.is_some() {
        return Err("another instance".into());
    }
    Ok(instance)
}
pub fn system_style() -> (bool, bool, bool) {
    unsafe {
        let mut animation = 1i32;
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            (&raw mut animation).cast(),
            0,
        );
        let mut state: SYSTEM_POWER_STATUS = zeroed();
        let battery = GetSystemPowerStatus(&mut state) != 0 && state.ACLineStatus == 0;
        let mut light = 0u32;
        let mut len = 4;
        RegGetValueW(
            HKEY_CURRENT_USER,
            windows_sys::w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
            windows_sys::w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&raw mut light).cast(),
            &mut len,
        );
        (battery, animation == 0, light != 0)
    }
}
pub fn chrome(u: &App) {
    let dark = i32::from(!u.global::<Art>().get_light());
    u.window().with_winit_window(|win| {
        if let Ok(handle) = win.window_handle()
            && let RawWindowHandle::Win32(h) = handle.as_raw()
        {
            // The native non-client area keeps snap layouts, keyboard and DPI behavior.
            unsafe {
                let material = if u.get_eco() || u.get_on_battery() || u.get_theme() == 8 {
                    DWMSBT_NONE
                } else { DWMSBT_MAINWINDOW };
                // Unsupported versions keep the native non-client fallback.
                let _ = DwmSetWindowAttribute(h.hwnd.get() as _, DWMWA_SYSTEMBACKDROP_TYPE as _,
                    (&raw const material).cast(), 4);
                DwmSetWindowAttribute(
                    h.hwnd.get() as _,
                    DWMWA_USE_IMMERSIVE_DARK_MODE as _,
                    (&raw const dark).cast(),
                    4,
                );
            }
        }
    });
}
include!("window.rs");
fn dialog(save: bool) -> Option<PathBuf> {
    let mut buffer = vec![0u16; 32768];
    unsafe {
        let mut dlg: OPENFILENAMEW = zeroed();
        dlg.lStructSize = size_of::<OPENFILENAMEW>() as u32;
        dlg.hwndOwner = GetActiveWindow();
        dlg.lpstrFile = buffer.as_mut_ptr();
        dlg.nMaxFile = buffer.len() as u32;
        dlg.Flags = OFN_EXPLORER | OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST;
        let accepted = if save {
            dlg.Flags |= OFN_OVERWRITEPROMPT;
            dlg.lpstrFilter = windows_sys::w!("JSON\0*.json\0");
            dlg.lpstrDefExt = windows_sys::w!("json");
            GetSaveFileNameW(&mut dlg)
        } else {
            dlg.Flags |= OFN_FILEMUSTEXIST;
            dlg.lpstrFilter = windows_sys::w!(
                "All files\0*.*\0JSON\0*.json\0Images\0*.jpg;*.jpeg;*.png;*.bmp\0Apps\0*.exe\0"
            );
            GetOpenFileNameW(&mut dlg)
        };
        if accepted == 0 {
            return None;
        }
    }
    let len = buffer.iter().position(|v| *v == 0)?;
    Some(PathBuf::from(std::ffi::OsString::from_wide(&buffer[..len])))
}
pub fn open_file() -> Option<PathBuf> {
    dialog(false)
}
pub fn save_file() -> Option<PathBuf> {
    dialog(true)
}
pub fn choose(color: slint::Color) -> Option<slint::Color> {
    let mut colors = [0u32; 16];
    unsafe {
        let mut d: CHOOSECOLORW = zeroed();
        d.lStructSize = size_of::<CHOOSECOLORW>() as u32;
        d.hwndOwner = GetActiveWindow();
        d.Flags = CC_RGBINIT | CC_FULLOPEN;
        d.lpCustColors = colors.as_mut_ptr();
        d.rgbResult = u32::from_le_bytes([color.red(), color.green(), color.blue(), 0]);
        if ChooseColorW(&mut d) == 0 {
            return None;
        }
        let [r, g, b, _] = d.rgbResult.to_le_bytes();
        Some(slint::Color::from_rgb_u8(r, g, b))
    }
}
