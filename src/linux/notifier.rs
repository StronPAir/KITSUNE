// StatusNotifierItem + DBusMenu in a separate, unprivileged process.
// Only the same presentation snapshot as the GTK fallback reaches this code.
use super::*;
use std::collections::HashMap;
use zbus::{
    blocking::{Connection, Proxy},
    zvariant::{ObjectPath, OwnedValue, Value},
};

const WATCHER: &str = "org.kde.StatusNotifierWatcher";
const MENU: &str = "com.canonical.dbusmenu";
type Props = HashMap<String, Value<'static>>;
type Layout = (i32, Props, Vec<Value<'static>>);
#[derive(Default)]
struct Row {
    parent: i32,
    label: String,
    action: String,
    submenu: bool,
}
impl Row {
    fn props(&self) -> Props {
        let mut p = Props::new();
        p.insert("label".into(), Value::from(self.label.clone()));
        p.insert(
            "enabled".into(),
            Value::from(self.submenu || !self.action.is_empty()),
        );
        if self.submenu {
            p.insert("children-display".into(), Value::from("submenu"));
        }
        p
    }
}
#[derive(Default)]
struct Model {
    revision: u32,
    rows: Vec<Row>,
}
impl Model {
    fn rebuild(&mut self, v: &V) {
        self.rows.clear();
        self.revision = self.revision.wrapping_add(1);
        let en = v["en"] == true;
        let tr = |ru: &'static str, us: &'static str| if en { us } else { ru };
        let mut add = |parent, label: String, action: String, submenu| {
            let id = self.rows.len() as i32;
            self.rows.push(Row {
                parent,
                label,
                action,
                submenu,
            });
            id
        };
        add(-1, String::new(), String::new(), true);
        add(
            0,
            tr("Открыть KITSUNE", "Open KITSUNE").into(),
            "show".into(),
            false,
        );
        add(
            0,
            tr("Скрыть окно", "Hide window").into(),
            "hide".into(),
            false,
        );
        for key in ["server", "speed"] {
            if let Some(text) = v[key].as_str().filter(|s| !s.is_empty()) {
                add(0, text.into(), String::new(), false);
            }
        }
        let label = match v["phase"].as_i64() {
            Some(0 | 5) => tr("Подключить", "Connect"),
            Some(1 | 2 | 4) => tr("Остановить", "Stop"),
            _ => tr("Отключить", "Disconnect"),
        };
        add(
            0,
            label.into(),
            if v["busy"] == true && v["phase"] != 1 {
                String::new()
            } else {
                "connect".into()
            },
            false,
        );
        if v["servers"].is_array() {
            if let Some(selected)=v["discord"].as_str() {
                let parent=add(0,"Discord / Vesktop".into(),String::new(),true);
                for (i,(mode,name)) in [
                    ("direct",tr("Напрямую · Zapret","Direct · Zapret")),
                    ("vpn",tr("Через VPN","Via VPN")),
                    ("provider",tr("Правила провайдера","Provider rules"))
                ].into_iter().enumerate() {
                    let mark=if mode==selected {"✓ "} else {""};
                    add(parent,format!("{mark}{name}"),format!("discord-mode {i}"),false);
                }
            }
            for (key, title, op, stars) in [
                ("servers", tr("Избранное", "Favorites"), "pick", true),
                ("servers", tr("Серверы", "Servers"), "pick", false),
                (
                    "profiles",
                    tr("Профиль маршрутизации", "Routing profile"),
                    "profile",
                    false,
                ),
            ] {
                let mut parent = None;
                for s in v[key]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|s| !stars || s[3] == true)
                {
                    let p =
                        *parent.get_or_insert_with(|| add(0, title.into(), String::new(), true));
                    let mark = if s[2] == true { "✓ " } else { "" };
                    add(
                        p,
                        format!(
                            "{mark}{}",
                            s[1].as_str().unwrap_or_default().replace('_', "__")
                        ),
                        format!("{op} {}", s[0]),
                        false,
                    );
                }
            }
            add(
                0,
                tr("Последний сеанс", "Last session").into(),
                "last-session".into(),
                false,
            );
        }
        add(
            0,
            tr("Настройки", "Settings").into(),
            "settings-page".into(),
            false,
        );
        add(0, tr("Выход", "Quit").into(), "exit".into(), false);
    }
    fn layout(&self, id: i32, depth: i32) -> Layout {
        let Some(row) = self.rows.get(id as usize) else {
            return (id, Props::new(), vec![]);
        };
        let children = if row.submenu && depth != 0 {
            self.rows
                .iter()
                .enumerate()
                .filter(|(_, r)| r.parent == id)
                .map(|(i, _)| Value::new(self.layout(i as i32, depth.saturating_sub(1))))
                .collect()
        } else {
            vec![]
        };
        (id, row.props(), children)
    }
}
struct Menu(Arc<Mutex<Model>>);
#[zbus::interface(name = "com.canonical.dbusmenu")]
impl Menu {
    #[zbus(property)]
    fn version(&self) -> u32 {
        3
    }
    #[zbus(property)]
    fn text_direction(&self) -> &str {
        "ltr"
    }
    #[zbus(property)]
    fn status(&self) -> &str {
        "normal"
    }
    #[zbus(out_args("revision", "layout"))]
    fn get_layout(&self, parent: i32, depth: i32, _names: Vec<String>) -> (u32, Layout) {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        (m.revision, m.layout(parent, depth))
    }
    fn get_group_properties(&self, ids: Vec<i32>, _names: Vec<String>) -> Vec<(i32, Props)> {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.rows
            .iter()
            .enumerate()
            .filter(|(i, _)| ids.is_empty() || ids.contains(&(*i as i32)))
            .map(|(i, r)| (i as i32, r.props()))
            .collect()
    }
    fn about_to_show(&self, _id: i32) -> bool {
        false
    }
    fn event(&self, id: i32, event: &str, _data: OwnedValue, _time: u32) {
        if event == "clicked" {
            let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(row) = m.rows.get(id as usize)
                && !row.action.is_empty()
            {
                println!("{}", row.action);
            }
        }
    }
}
struct Item(String);
#[zbus::interface(name = "org.kde.StatusNotifierItem")]
impl Item {
    #[zbus(property)]
    fn category(&self) -> &str {
        "ApplicationStatus"
    }
    #[zbus(property)]
    fn id(&self) -> &str {
        "kitsune"
    }
    #[zbus(property)]
    fn title(&self) -> &str {
        "KITSUNE"
    }
    #[zbus(property)]
    fn icon_name(&self) -> &str {
        &self.0
    }
    #[zbus(property)]
    fn status(&self) -> &str {
        "Active"
    }
    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        false
    }
    #[zbus(property)]
    fn menu(&self) -> ObjectPath<'static> {
        ObjectPath::from_static_str_unchecked("/Menu")
    }
    fn activate(&self, _x: i32, _y: i32) {
        println!("show")
    }
    fn secondary_activate(&self, _x: i32, _y: i32) {
        println!("show")
    }
}
fn watch(bus: Connection) -> R<()> {
    let dbus = Proxy::new(
        &bus,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    )?;
    let mut changes = dbus.receive_signal_with_args("NameOwnerChanged", &[(0, WATCHER)])?;
    loop {
        let present: bool = dbus.call("NameHasOwner", &(WATCHER,))?;
        if present {
            let host = Proxy::new(&bus, WATCHER, "/StatusNotifierWatcher", WATCHER)?;
            host.call::<_, _, ()>("RegisterStatusNotifierItem", &("/StatusNotifierItem",))?;
            println!("ready");
        } else {
            println!("unavailable");
        }
        if changes.next().is_none() {
            return Err("bus closed".into());
        }
    }
}
fn sleep_listener() -> R<()> {
    let bus = Connection::system()?;
    let p = Proxy::new(
        &bus,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )?;
    for signal in p.receive_signal("PrepareForSleep")? {
        if matches!(signal.body().deserialize::<bool>(), Ok(false)) {
            println!("resume");
        }
    }
    Ok(())
}
pub fn run() -> R<()> {
    let bus = Connection::session()?;
    let model = Arc::new(Mutex::new(Model::default()));
    let icon = std::env::current_exe()?.with_file_name("mark.svg");
    bus.object_server().at(
        "/StatusNotifierItem",
        Item(icon.to_string_lossy().into_owned()),
    )?;
    bus.object_server().at("/Menu", Menu(model.clone()))?;
    let monitor = bus.clone();
    std::thread::Builder::new().spawn(move || {
        if watch(monitor).is_err() {
            println!("unavailable");
            std::process::exit(1);
        }
    })?;
    std::thread::Builder::new().spawn(|| {
        let _ = sleep_listener();
    })?;
    for line in std::io::stdin().lock().lines() {
        let state: V = serde_json::from_str(&line?)?;
        let revision = {
            let mut m = model.lock().unwrap_or_else(|e| e.into_inner());
            m.rebuild(&state);
            m.revision
        };
        bus.emit_signal(
            None::<&str>,
            "/Menu",
            MENU,
            "LayoutUpdated",
            &(revision, 0i32),
        )?;
    }
    Ok(())
}

#[test]
fn menu_privacy_and_action_mapping() {
    let mut m = Model::default();
    m.rebuild(&json!({"phase":0,"servers":[[17,"#18",true,true]],"profiles":[[0,"Default",true]],"server":""}));
    assert_eq!(m.rows.iter().filter(|r| r.action=="pick 17").count(),2);
    assert!(m.rows.iter().any(|r|r.action=="profile 0"));
    assert!(m.rows.iter().any(|r|r.action=="exit"));
    assert_eq!(m.layout(0,0).2.len(),0);
    assert!(m.layout(0,-1).2.len()>3);
    m.rebuild(&json!({"busy":true,"phase":6,"server":""}));
    assert!(!m.rows.iter().any(|r|r.action.starts_with("pick") || r.action=="connect"));
    assert!(m.layout(-1,-1).2.is_empty());
}
