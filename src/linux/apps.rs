use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};
pub(super) const SIDE: u32 = 20;
pub(super) struct Entry {
    pub title: String,
    pub path: String,
    pub exe: String,
    pub folder: String,
    pub pixels: Vec<u8>,
}
fn icon(name: &str) -> Vec<u8> {
    if name.is_empty() || name.contains('/') {
        return vec![];
    }
    for size in [24, 32, 48, 64, 128] {
        let path = format!("/usr/share/icons/hicolor/{size}x{size}/apps/{name}.png");
        if let Ok(img) = image::open(path) {
            let mut buf = img.thumbnail_exact(SIDE, SIDE).to_rgba8();
            for p in buf.pixels_mut() {
                for i in 0..3 {
                    p[i] = (p[i] as u16 * p[3] as u16 / 255) as u8
                }
            }
            return buf.into_raw();
        }
    }
    vec![]
}
pub(super) fn list(open: bool, cancel: &AtomicBool) -> Vec<Entry> {
    let mut result = BTreeMap::new();
    let mut add = |path: PathBuf, title: &str, img: &str| {
        let Ok(path) = path.canonicalize() else {
            return;
        };
        if !path.is_file() {
            return;
        }
        let Some(exe) = path.file_name().and_then(|x| x.to_str()) else {
            return;
        };
        let folder = path
            .parent()
            .unwrap_or(Path::new("/"))
            .display()
            .to_string();
        let path = path.display().to_string();
        if result.len() >= 1024 {
            return;
        }
        result.entry(path.clone()).or_insert_with(|| Entry {
            title: if title.is_empty() {
                exe.into()
            } else {
                title.into()
            },
            path,
            exe: exe.into(),
            folder,
            pixels: icon(img),
        });
    };
    if open {
        for d in fs::read_dir("/proc").into_iter().flatten().flatten() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            if d.file_name().to_string_lossy().parse::<u32>().is_ok() {
                add(d.path().join("exe"), "", "")
            }
        }
    } else {
        let local = crate::native::home()
            .unwrap_or_default()
            .join(".local/share/applications");
        for dir in [
            local,
            PathBuf::from("/usr/share/applications"),
            PathBuf::from("/usr/local/share/applications"),
        ] {
            for d in fs::read_dir(dir).into_iter().flatten().flatten() {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                if !d.path().extension().is_some_and(|s| s == "desktop") {
                    continue;
                }
                let Ok(data) = fs::read_to_string(d.path()) else {
                    continue;
                };
                let get = |field: &str| {
                    data.lines()
                        .find_map(|s| s.strip_prefix(field))
                        .unwrap_or("")
                };
                if get("NoDisplay=") == "true" || get("Hidden=") == "true" {
                    continue;
                }
                let exec = get("Exec=");
                let Some(bin) = exec
                    .strip_prefix('"')
                    .and_then(|s| s.split_once('"').map(|v| v.0))
                    .or_else(|| exec.split_whitespace().next())
                else {
                    continue;
                };
                if bin == "env" || bin == "/usr/bin/env" {
                    continue;
                }
                let file = if Path::new(bin).is_absolute() {
                    PathBuf::from(bin)
                } else {
                    Path::new("/usr/bin").join(bin)
                };
                add(file, get("Name="), get("Icon="));
            }
        }
    }
    let mut items: Vec<_> = result.into_values().collect();
    items.sort_by_cached_key(|e| e.title.to_lowercase());
    items
}
