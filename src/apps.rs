//! User-invoked application picker. No system enumeration on startup, preview,
//! page changes or periodic timers.
use super::*;
use slint::{ComponentHandle, Image, Model, Rgba8Pixel, SharedPixelBuffer};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg_attr(target_os="linux",path="linux/apps.rs")]
mod desktop;

fn model<T: 'static + Clone>(rows: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(rows))
}

fn profiles(ui: &App, items: &V, selected: &str) {
    let g = ui.global::<AppPicker>();
    let names = items
        .as_object()
        .into_iter()
        .flat_map(|m| m.keys())
        .map(|k| S::from(k.as_str()))
        .collect::<Vec<_>>();
    let index = names
        .iter()
        .position(|k| k.as_str() == selected)
        .unwrap_or(0);
    g.set_profiles(items.to_string().into());
    g.set_names(model(names));
    g.set_profile(index as i32);
    g.set_new_profile(S::default());
}

pub fn load(ui: &App, v: &V) {
    clear(ui);
    profiles(ui, &v["appProfiles"], "");
    let g = ui.global::<AppPicker>();
    g.set_status(S::default());
}

pub fn save(ui: &App, v: &mut V) {
    if let Ok(V::Object(m)) = serde_json::from_str::<V>(&ui.global::<AppPicker>().get_profiles()) {
        v["appProfiles"] = V::Object(m);
    }
}

fn contains(list: &str, s: &str) -> bool {
    let norm = |c| if c == '\\' { '/' } else { c };
    list.lines()
        .any(|entry| entry.trim().chars().map(norm).eq(s.chars().map(norm)))
}

fn toggle(list: &str, item: &str) -> String {
    let mut names = list
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    if contains(list, item) {
        names.retain(|entry| !contains(entry, item));
    } else {
        names.push(item);
    }
    names.join("\n")
}

fn label(ui: &App, en: &str, ru: &str) -> S {
    if ui.get_en() { en } else { ru }.into()
}

fn profile(ui: &App, op: i32) -> R<()> {
    let g = ui.global::<AppPicker>();
    let mut items: V = serde_json::from_str(&g.get_profiles())?;
    if items.is_null() {
        items = json!({});
    }
    let map = items.as_object_mut().ok_or("application profiles")?;
    if op == 5 {
        let name = g.get_new_profile();
        let name = name.trim();
        if name.is_empty()
            || name.len() > 96
            || name.contains(char::is_control)
            || map.len() >= 32
            || map.keys().any(|k| k.eq_ignore_ascii_case(name))
            || ui.get_processes().len() + ui.get_networks().len() > 65536
        {
            return Err("app profile".into());
        }
        map.insert(
            name.into(),
            json!({
                "processes": ui.get_processes().as_str(), "networks":ui.get_networks().as_str(),
                "enabled":ui.get_bypass(), "only":ui.get_only()
            }),
        );
        profiles(ui, &items, name);
    } else {
        let name = g
            .get_names()
            .row_data(g.get_profile() as usize)
            .ok_or("profile")?;
        if op == 6 {
            map.remove(name.as_str());
            profiles(ui, &items, "");
        } else {
            let item = &items[name.as_str()];
            let apps = item["processes"].as_str().ok_or("apps")?;
            let ips = item["networks"].as_str().ok_or("networks")?;
            ui.set_processes(apps.into());
            ui.set_networks(ips.into());
            ui.set_bypass(item["enabled"] == true);
            ui.set_only(item["only"] == true);
            clear(ui);
        }
    }
    g.set_status(label(
        ui,
        "Save settings to keep these changes.",
        "Для фиксации изменений сохраните настройки.",
    ));
    Ok(())
}

fn filter(ui: &App) {
    let g = ui.global::<AppPicker>();
    let search = g.get_search().trim().to_lowercase();
    let group = g.get_groups().row_data(g.get_group() as usize);
    let all = g.get_all();
    if search.is_empty() && g.get_group() == 0 {
        g.set_rows(all);
        return;
    }
    let rows = all
        .iter()
        .filter(|row| {
            (g.get_group() == 0 || group.as_ref() == Some(&row.group))
                && (row.title.to_lowercase().contains(&search)
                    || row.path.to_lowercase().contains(&search))
        })
        .collect();
    g.set_rows(model(rows));
}

fn clear(ui: &App) {
    let g = ui.global::<AppPicker>();
    g.set_epoch(g.get_epoch().wrapping_add(1));
    g.set_source(0);
    g.set_groups(ModelRc::default());
    g.set_rows(ModelRc::default());
    g.set_all(ModelRc::default());
    g.set_search(S::default());
}

fn install(ui: &App, source: i32, apps: Vec<desktop::Entry>) {
    clear(ui);
    let mut groups = BTreeSet::new();
    let mut rows = Vec::new();
    for app in apps {
        let icon = if app.pixels.is_empty() {
            Image::default()
        } else {
            let buffer = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
                &app.pixels,
                desktop::SIDE,
                desktop::SIDE,
            );
            Image::from_rgba8_premultiplied(buffer)
        };
        groups.insert(app.folder.clone());
        rows.push(AppEntry {
            title: app.title.into(),
            path: app.path.into(),
            exe: app.exe.into(),
            group: app.folder.into(),
            icon,
        });
    }
    let groups = std::iter::once(label(ui, "All folders", "Все папки"))
        .chain(groups.into_iter().map(S::from))
        .collect();
    let g = ui.global::<AppPicker>();
    g.set_groups(model(groups));
    g.set_group(0);
    g.set_all(model(rows));
    g.set_source(source);
    filter(ui);
}

fn scan(ui: &App, source: i32, cancel: Arc<AtomicBool>) {
    let g = ui.global::<AppPicker>();
    let epoch = g.get_epoch();
    let full = g.get_full_path();
    let weak = ui.as_weak();
    g.set_busy(true);
    let worker = std::thread::Builder::new().spawn(move || {
        if source == 3 {
            let choice = native::open_file().map(|p| {
                if (cfg!(windows) && p.extension().is_some_and(|x|x.eq_ignore_ascii_case("exe"))) || (cfg!(target_os="linux") && p.is_file()) {
                    return if full {
                        p.to_str()
                    } else {
                        p.file_name()?.to_str()
                    }
                    .map(str::to_owned);
                }
                None
            });
            let _ = weak.upgrade_in_event_loop(move |ui| {
                let g = ui.global::<AppPicker>();
                g.set_busy(false);
                if g.get_epoch() != epoch || ui.get_page() != 6 || ui.get_section() != 2 {
                    return;
                }
                match choice {
                    Some(Some(s)) => {
                        let old = ui.get_processes();
                        if !contains(&old, &s) {
                            ui.set_processes(toggle(&old, &s).into());
                        }
                        clear(&ui);
                    }
                    Some(None) => {
                        g.set_status(label(&ui, "Select an executable.", "Выберите исполняемый файл."))
                    }
                    None => (),
                }
            });
        } else {
            let entries = desktop::list(source == 1, &cancel);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                let g = ui.global::<AppPicker>();
                g.set_busy(false);
                if g.get_epoch() != epoch || ui.get_page() != 6 || ui.get_section() != 2 {
                    return;
                }
                install(&ui, source, entries);
            });
        }
    });
    if worker.is_err() {
        g.set_busy(false);
        g.set_status(label(
            ui,
            "Unable to start the picker.",
            "Не удалось загрузить список.",
        ));
    }
}

pub fn bind(ui: &App) {
    let g = ui.global::<AppPicker>();
    g.on_contains(|list, s| contains(&list, &s));
    let weak = ui.as_weak();
    g.on_toggle(move |item| {
        if let Some(ui) = weak.upgrade() {
            ui.set_processes(toggle(&ui.get_processes(), &item).into());
        }
    });
    let weak = ui.as_weak();
    let cancel = Arc::new(AtomicBool::new(false));
    g.on_command(move |op| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let g = ui.global::<AppPicker>();
        if g.get_busy() && op != 0 {
            return;
        }
        g.set_status(S::default());
        match op {
            0 => {
                cancel.store(true, Ordering::Relaxed);
                clear(&ui);
            }
            1..=3 => {
                cancel.store(false, Ordering::Relaxed);
                scan(&ui, op, Arc::clone(&cancel));
            }
            4..=6 => {
                if profile(&ui, op).is_err() {
                    g.set_status(label(
                        &ui,
                        "Choose an existing profile or enter a new name.",
                        "Выберите профиль или задайте новое уникальное имя.",
                    ));
                }
            }
            7 => filter(&ui),
            _ => (),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_process_name_and_windows_path() {
        assert!(!contains("App.exe", "app.exe"));
        assert!(contains(
            "C:/Program Files/Example/App.exe",
            r"C:\Program Files\Example\App.exe"
        ));
        assert_eq!(toggle("a.exe\nb.exe", "b.exe"), "a.exe");
        assert_eq!(toggle("a.exe", "b.exe"), "a.exe\nb.exe");
    }
}
