use super::*;
use slint::winit_030::{
    EventResult, WinitWindowAccessor,
    winit::{event::WindowEvent, window::Theme},
};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
pub fn home() -> R<PathBuf> {
    Ok(PathBuf::from(std::env::var_os("HOME").ok_or("HOME")?))
}
pub fn english() -> bool {
    false
}
pub fn incy() -> bool {
    Path::new("/sys/class/net/tun_incy").exists()
}
fn runtime() -> R<PathBuf> {
    Ok(PathBuf::from(
        std::env::var_os("XDG_RUNTIME_DIR").ok_or("runtime")?,
    ))
}
pub fn exclusive() -> R<fs::File> {
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(runtime()?.join("kitsune.lock"))?;
    file.try_lock()?;
    Ok(file)
}
fn send(op: &str) -> R<()> {
    UnixDatagram::unbound()?.send_to(op.as_bytes(), runtime()?.join("kitsune.sock"))?;
    Ok(())
}
pub fn signal() {
    let _ = send(if std::env::args().nth(1).as_deref() == Some("--toggle") {
        "connect"
    } else {
        "show"
    });
}
pub fn report_error() {
    if send("show").is_err() {
        let _=Command::new("/usr/bin/zenity").args(["--error","--title=KITSUNE","--text=Не удалось открыть профиль или окно. Проверьте разблокировку связки ключей и графическую сессию."]).status();
    }
}
fn text(cmd: &mut Command) -> Option<String> {
    let o = cmd.output().ok()?;
    if !o.status.success() {
        return None;
    }
    Some(String::from_utf8(o.stdout).ok()?.trim().to_owned())
}
pub fn display() -> Option<(i32, i32, f32)> {
    let monitors: V = serde_json::from_str(&text(
        Command::new("/usr/bin/hyprctl").args(["-j", "monitors"]),
    )?)
    .ok()?;
    let m = monitors.as_array()?.iter().find(|m| m["focused"] == true)?;
    Some((
        m["width"].as_i64()? as i32,
        m["height"].as_i64()? as i32,
        m["scale"].as_f64()? as f32,
    ))
}
pub fn system_style() -> (bool, bool, bool) {
    let battery = fs::read_dir("/sys/class/power_supply")
        .into_iter()
        .flatten()
        .flatten()
        .any(|d| {
            fs::read_to_string(d.path().join("status")).is_ok_and(|s| s.trim() == "Discharging")
        });
    let pref = |key| {
        text(Command::new("/usr/bin/gsettings").args(["get", "org.gnome.desktop.interface", key]))
            .unwrap_or_default()
    };
    (
        battery,
        pref("enable-animations") == "false",
        pref("color-scheme").contains("prefer-light"),
    )
}
pub fn chrome(u: &App) {
    u.window().with_winit_window(|w| {
        w.set_theme(Some(if u.global::<Art>().get_light() {
            Theme::Light
        } else {
            Theme::Dark
        }))
    });
}
fn listen(ui: &App) -> R<()> {
    let path = runtime()?.join("kitsune.sock");
    let _ = fs::remove_file(&path);
    let socket = UnixDatagram::bind(path)?;
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let mut bytes = [0; 64];
        while let Ok(n) = socket.recv(&mut bytes) {
            let op = match &bytes[..n] {
                b"show" => "show",
                b"connect" => "connect",
                _ => continue,
            };
            if weak
                .upgrade_in_event_loop(move |u| u.invoke_action(op.into(), 0))
                .is_err()
            {
                break;
            }
        }
    });
    Ok(())
}
include!("../window.rs");
fn dialog(save: bool) -> Option<PathBuf> {
    let mut c = Command::new("/usr/bin/zenity");
    c.args(["--file-selection", "--title=KITSUNE"]);
    if save {
        c.arg("--save");
    }
    text(&mut c).map(PathBuf::from)
}
pub fn open_file() -> Option<PathBuf> {
    dialog(false)
}
pub fn save_file() -> Option<PathBuf> {
    dialog(true)
}
pub fn choose(color: slint::Color) -> Option<slint::Color> {
    let value = text(Command::new("/usr/bin/zenity").args([
        "--color-selection",
        &format!(
            "--color=#{:02x}{:02x}{:02x}",
            color.red(),
            color.green(),
            color.blue()
        ),
    ]))?;
    appearance::parse_color(value.trim_start_matches("rgb(").trim_end_matches(')'))
}

// Only after releasing UI models and hiding the window, never on a timer.
#[cfg(target_env = "gnu")]
pub fn release_hidden_memory() {
    // SAFETY: glibc's thread-safe allocator takes a padding size, no pointers.
    unsafe { libc::malloc_trim(0); }
}
