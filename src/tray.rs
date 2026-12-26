//! Windows shell integration. This thread owns all USER objects. Slint and
//! the subscription vault stay on their original threads. The shared state
//! contains presentation strings and indices only, never connection configs.
use crate::{App, V, index, routes, subscriptions};
use std::cell::Cell;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use windows_sys::Win32::{
    Foundation::*,
    System::LibraryLoader::GetModuleHandleW,
    UI::{Input::KeyboardAndMouse::*, Shell::*, WindowsAndMessaging::*},
};

const EVENT: u32 = WM_APP + 10;
const REFRESH: u32 = EVENT + 1;
const STOP: u32 = EVENT + 2;

struct Item {
    index: i32,
    title: String,
    favorite: bool,
    selected: bool,
}
#[derive(Clone, Default)]
struct Snapshot {
    en: bool,
    phase: i32,
    generation: u64,
    paused: bool,
    private: bool,
    server: String,
    speed: String,
    servers: Arc<Vec<Item>>,
    profiles: Arc<Vec<Item>>,
    notice: Option<String>,
}
impl Snapshot {
    fn switchable(&self) -> bool {
        matches!(self.phase, 0 | 5)
    }
    fn label(&self) -> &'static str {
        let i = self.phase.clamp(0, 6) as usize;
        if self.en {
            [
                "Disconnected",
                "Connecting",
                "Checking",
                "Connected",
                "Reconnecting",
                "Error",
                "Disconnecting",
            ][i]
        } else {
            [
                "Отключено",
                "Подключение",
                "Проверка",
                "Подключено",
                "Переподключение",
                "Ошибка",
                "Отключение",
            ][i]
        }
    }
    fn resource(&self) -> usize {
        match self.phase {
            0 => 1,
            3 => 2,
            5 => 3,
            _ => 4,
        }
    }
}
#[derive(Default)]
struct Shared {
    hwnd: AtomicIsize,
    ready: AtomicBool,
    stopping: AtomicBool,
    posted: AtomicBool,
    data: Mutex<Snapshot>,
}
impl Shared {
    fn post(&self, message: u32) -> bool {
        let hwnd = self.hwnd.load(Ordering::Acquire) as HWND;
        // SAFETY: HWND belongs to the tray thread. Messages carry no pointers.
        !hwnd.is_null() && unsafe { PostMessageW(hwnd, message, 0, 0) != 0 }
    }
    fn wake(&self) {
        if !self.posted.swap(true, Ordering::AcqRel) && !self.post(REFRESH) {
            self.posted.store(false, Ordering::Release);
        }
    }
}

pub struct Tray {
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
}

pub fn start(weak: slint::Weak<App>, hotkeys: bool, keys: [u8; 2]) -> Tray {
    let shared = Arc::new(Shared::default());
    let owner = shared.clone();
    let worker = std::thread::Builder::new()
        .name("kitsune-tray".into())
        .spawn(move || run(weak, owner, hotkeys, keys))
        .ok();
    Tray { shared, worker }
}

fn display(value: &str) -> String {
    if value.contains("://") || value.contains('@') {
        return "KITSUNE".into();
    }
    value.chars().filter(|c| !c.is_control()).take(72).collect()
}

impl Tray {
    pub fn invalidate(&self) {
        if let Ok(mut view) = self.shared.data.lock() {
            view.servers = Arc::default();
            view.profiles = Arc::default();
            view.generation = view.generation.wrapping_add(1);
        }
    }

    pub fn available(&self) -> bool {
        self.shared.ready.load(Ordering::Acquire)
    }

    pub fn update(&self, ui: &App, v: &V) {
        let en = ui.get_en();
        let phase = ui.get_phase();
        let private = v["privateTray"] == true;
        let server = if private { slint::SharedString::default() } else { ui.get_server() };
        let speed = ui.get_traffic();
        let paused = ui.get_paused();
        let Ok(mut view) = self.shared.data.lock() else {
            return;
        };
        let changed = view.private != private;
        view.private = private;
        let refresh = changed || view.phase != phase || view.en != en || view.server != server.as_str();
        view.en = en;
        view.phase = phase;
        view.paused = paused;
        if refresh {
            view.server = display(&server)
        }
        // Speed is read lazily when the menu opens. Do not send Shell a
        // NIM_MODIFY on every traffic sample.
        if view.speed != speed.as_str() {
            view.speed = speed.to_string()
        }
        if changed {
            view.servers = Arc::default();
            view.profiles = Arc::default();
        }
        if view.switchable() {
            let selected = index(v);
            let rows = v["servers"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
                .filter(|(_, r)| subscriptions::enabled(v, r));
            let unchanged = rows
                .clone()
                .map(|(i, r)| {
                    (
                        i as i32,
                        if private { "" } else { crate::editor::title(r) },
                        r["favorite"] == true,
                        i == selected,
                    )
                })
                .eq(view
                    .servers
                    .iter()
                    .map(|s| (s.index, if private { "" } else { s.title.as_str() }, s.favorite, s.selected)));
            if !unchanged {
                view.servers = Arc::new(
                    rows.map(|(i, r)| Item {
                        index: i as i32,
                        title: if private { format!("#{}", i + 1) } else { display(crate::editor::title(r)) },
                        favorite: r["favorite"] == true,
                        selected: i == selected,
                    })
                    .collect(),
                );
            }
            let active = routes::current(v, &v["servers"][selected]["subscriptionId"]);
            let profiles = routes::names(v);
            if !profiles
                .iter()
                .map(|s| (if private { "" } else { *s }, *s == active))
                .eq(view.profiles.iter().map(|s| (if private { "" } else { s.title.as_str() }, s.selected)))
            {
                view.profiles = Arc::new(
                    profiles
                        .into_iter()
                        .enumerate()
                        .map(|(i, s)| Item {
                            index: i as i32,
                            title: if private { format!("#{}", i + 1) } else { display(s) },
                            favorite: false,
                            selected: s == active,
                        })
                        .collect(),
                );
            }
        }
        drop(view);
        if refresh {
            self.shared.wake()
        }
    }

    pub fn notify(&self, text: &str) {
        if text.is_empty() || text.contains("://") || text.contains('@') {
            return;
        }
        if let Ok(mut view) = self.shared.data.lock() {
            view.notice = Some(text.chars().take(240).collect());
        }
        self.shared.wake()
    }
}
impl Drop for Tray {
    fn drop(&mut self) {
        self.shared.stopping.store(true, Ordering::Release);
        self.shared.post(STOP);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn wide(dst: &mut [u16], s: &str) {
    let mut i = 0;
    for c in s.chars() {
        if i + c.len_utf16() >= dst.len() {
            break;
        }
        i += c.encode_utf16(&mut dst[i..]).len()
    }
    dst[i] = 0;
}
fn icon(hwnd: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        ..Default::default()
    }
}

struct Owner {
    weak: slint::Weak<App>,
    shared: Arc<Shared>,
    taskbar: u32,
    menu_open: Cell<bool>,
    modern: Cell<bool>,
}
impl Owner {
    fn send(&self, action: &'static str, n: i32) {
        if self.shared.stopping.load(Ordering::Acquire) {
            return;
        }
        let _ = self
            .weak
            .upgrade_in_event_loop(move |ui| ui.invoke_action(action.into(), n));
    }
    fn refresh(&self, hwnd: HWND, add: bool) {
        let snapshot = {
            let Ok(mut state) = self.shared.data.lock() else {
                return;
            };
            let snapshot = state.clone();
            state.notice = None;
            snapshot
        };
        let mut data = icon(hwnd);
        data.uFlags = NIF_TIP | NIF_SHOWTIP | NIF_ICON | NIF_MESSAGE;
        data.uCallbackMessage = EVENT;
        let mut tip = format!("KITSUNE · {}", snapshot.label());
        if !snapshot.server.is_empty() {
            tip.push('\n');
            tip.push_str(&snapshot.server)
        }
        wide(&mut data.szTip, &tip);
        if let Some(text) = snapshot.notice.as_deref() {
            data.uFlags |= NIF_INFO;
            data.dwInfoFlags = NIIF_RESPECT_QUIET_TIME
                | if snapshot.phase == 5 {
                    NIIF_ERROR
                } else {
                    NIIF_INFO
                };
            wide(&mut data.szInfoTitle, "KITSUNE");
            wide(&mut data.szInfo, text);
        }
        // SAFETY: the module is loaded for the entire process lifetime.
        // LoadIconW returns shared resources which are not destroyed by us.
        let ok = unsafe {
            data.hIcon = LoadIconW(GetModuleHandleW(null()), snapshot.resource() as *const u16);
            if data.hIcon.is_null() {
                data.hIcon = LoadIconW(null_mut(), IDI_APPLICATION)
            }
            if !add
                && self.shared.ready.load(Ordering::Acquire)
                && Shell_NotifyIconW(NIM_MODIFY, &data) != 0
            {
                return;
            }
            let added = Shell_NotifyIconW(NIM_ADD, &data) != 0;
            if added {
                data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
                self.modern
                    .set(Shell_NotifyIconW(NIM_SETVERSION, &data) != 0);
            }
            added
        };
        self.shared.ready.store(ok, Ordering::Release);
        if !ok && snapshot.paused {
            self.send("show", 0)
        }
    }
    fn popup(&self, hwnd: HWND) {
        if self.menu_open.replace(true) {
            return;
        }
        let snapshot = self.shared.data.lock().ok().map(|s| s.clone());
        if let Some(state) = snapshot
            && let Some((action, n)) = popup(hwnd, &state)
        {
            // A refresh or a hotkey may have changed the menu while it was
            // open. Never reinterpret an old menu index as a different choice.
            let valid = self.shared.data.lock().is_ok_and(|now| match action {
                "pick" => now.switchable() && Arc::ptr_eq(&state.servers, &now.servers),
                "profile" => now.switchable() && Arc::ptr_eq(&state.profiles, &now.profiles),
                "connect" => state.phase == now.phase,
                _ => true,
            });
            if valid {
                let shared = Arc::clone(&self.shared);
                let generation = state.generation;
                let _ = self.weak.upgrade_in_event_loop(move |ui| {
                    let current = shared.data.lock().is_ok_and(|s| s.generation == generation);
                    if !matches!(action, "pick" | "profile") || current {
                        ui.invoke_action(action.into(), n);
                    }
                });
            }
        }
        self.menu_open.set(false);
    }
}

type Action = (&'static str, i32);
struct Menu(HMENU);
impl Menu {
    fn new() -> Option<Self> {
        // SAFETY: successful calls return an owned menu, released in Drop.
        let menu = unsafe { CreatePopupMenu() };
        (!menu.is_null()).then_some(Self(menu))
    }
    fn add(&self, label: &str, id: usize, flags: u32) -> bool {
        let wide: Vec<_> = label.replace('&', "&&").encode_utf16().chain([0]).collect();
        // SAFETY: AppendMenuW copies the NUL-terminated label.
        unsafe { AppendMenuW(self.0, flags, id, wide.as_ptr()) != 0 }
    }
    fn submenu(&self, label: &str, menu: Menu) {
        if self.add(label, menu.0 as usize, MF_POPUP) {
            // Ownership is transferred to the parent menu.
            std::mem::forget(menu)
        }
    }
    fn choices<'a>(
        &self,
        title: &str,
        items: impl Iterator<Item = &'a Item>,
        action: &'static str,
        actions: &mut Vec<Action>,
    ) {
        let items: Vec<_> = items.collect();
        if items.is_empty() {
            self.add(title, 0, MF_GRAYED);
            return;
        }
        let Some(list) = Menu::new() else { return };
        for (page, chunk) in items.chunks(18).enumerate() {
            let child = if items.len() > 18 { Menu::new() } else { None };
            let target = child.as_ref().unwrap_or(&list);
            for row in chunk {
                actions.push((action, row.index));
                target.add(
                    &row.title,
                    actions.len(),
                    if row.selected { MF_CHECKED } else { MF_STRING },
                );
            }
            if let Some(child) = child {
                list.submenu(
                    &format!("{} – {}", page * 18 + 1, page * 18 + chunk.len()),
                    child,
                );
            }
        }
        self.submenu(title, list);
    }
}
impl Drop for Menu {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this Menu still owns its handle and all attached children.
            unsafe {
                DestroyMenu(self.0);
            }
        }
    }
}
fn popup(hwnd: HWND, state: &Snapshot) -> Option<Action> {
    let menu = Menu::new()?;
    let tr = |en: &'static str, ru: &'static str| if state.en { en } else { ru };
    let mut actions = vec![
        ("show", 0),
        ("hide", 0),
        ("connect", 0),
        ("settings-page", 0),
        ("exit", 0),
    ];
    menu.add(&format!("KITSUNE  ·  {}", state.label()), 0, MF_GRAYED);
    if !state.server.is_empty() {
        menu.add(&state.server, 0, MF_GRAYED);
    }
    if state.phase == 3 {
        menu.add(&state.speed, 0, MF_GRAYED);
    }
    menu.add("", 0, MF_SEPARATOR);
    menu.add(tr("Open KITSUNE", "Открыть KITSUNE"), 1, MF_DEFAULT);
    if !state.paused {
        menu.add(tr("Hide to tray", "Скрыть в трей"), 2, MF_STRING);
    }
    let can_connect = state.servers.iter().any(|s| s.selected);
    if state.switchable() {
        menu.add(
            tr("Connect", "Подключить"),
            3,
            if can_connect { MF_STRING } else { MF_GRAYED },
        );
        menu.choices(
            tr("Favorites", "Избранное"),
            state.servers.iter().filter(|s| s.favorite),
            "pick",
            &mut actions,
        );
        menu.choices(
            tr("Servers", "Серверы"),
            state.servers.iter(),
            "pick",
            &mut actions,
        );
        menu.choices(
            tr("Routing profile", "Профиль маршрутизации"),
            state.profiles.iter(),
            "profile",
            &mut actions,
        );
    } else {
        menu.add(
            tr("Disconnect", "Отключить"),
            3,
            if matches!(state.phase, 2..=4) {
                MF_STRING
            } else {
                MF_GRAYED
            },
        );
    }
    menu.add("", 0, MF_SEPARATOR);
    menu.add(tr("Settings", "Настройки"), 4, MF_STRING);
    menu.add(tr("Exit", "Выйти"), 5, MF_STRING);
    let mut p = POINT::default();
    // SAFETY: owner and all menu handles outlive the nested popup loop.
    let id = unsafe {
        if GetCursorPos(&mut p) == 0 {
            return None;
        }
        SetForegroundWindow(hwnd);
        let id = TrackPopupMenuEx(
            menu.0,
            TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_RIGHTALIGN | TPM_BOTTOMALIGN,
            p.x,
            p.y,
            hwnd,
            null(),
        );
        PostMessageW(hwnd, WM_NULL, 0, 0);
        id
    };
    actions.get((id as usize).checked_sub(1)?).copied()
}

unsafe extern "system" fn callback(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
    _id: usize,
    data: usize,
) -> LRESULT {
    // SAFETY: installed and removed on the same thread while Owner is alive.
    // Reentrant callbacks hold no exclusive references to Owner.
    let owner = unsafe { &*(data as *const Owner) };
    match msg {
        EVENT => {
            let event = (lp as u32) & 0xffff;
            match event {
                WM_CONTEXTMENU => owner.popup(hwnd),
                WM_RBUTTONUP if !owner.modern.get() => owner.popup(hwnd),
                NIN_SELECT | NIN_BALLOONUSERCLICK => owner.send("show", 0),
                WM_LBUTTONUP if !owner.modern.get() => owner.send("show", 0),
                key if key == NIN_SELECT + 1 => owner.send("show", 0),
                _ => (),
            }
        }
        REFRESH => {
            owner.shared.posted.store(false, Ordering::Release);
            owner.refresh(hwnd, false);
        }
        WM_POWERBROADCAST if wp == PBT_APMRESUMEAUTOMATIC as usize => {
            owner.send("resume", 0);
            return 1;
        }
        WM_POWERBROADCAST | WM_SETTINGCHANGE => owner.send("system-style", 0),
        WM_HOTKEY if wp == 1 => owner.send("show", 0),
        WM_HOTKEY if wp == 2 => {
            if owner
                .shared
                .data
                .lock()
                .is_ok_and(|s| s.switchable() || matches!(s.phase, 2..=4))
            {
                owner.send("connect", 0)
            }
        }
        STOP if owner.shared.stopping.load(Ordering::Acquire) => {
            // SAFETY: stop only our own modal loop and message queue.
            unsafe {
                if owner.menu_open.get() {
                    EndMenu();
                }
                PostQuitMessage(0);
            }
        }
        WM_CLOSE => owner.send("show", 0),
        m if m != 0 && m == owner.taskbar => owner.refresh(hwnd, true),
        // SAFETY: pass all other window messages to the next subclass.
        _ => return unsafe { DefSubclassProc(hwnd, msg, wp, lp) },
    }
    0
}

fn run(weak: slint::Weak<App>, shared: Arc<Shared>, hotkeys: bool, keys: [u8; 2]) {
    // SAFETY: hidden top-level window receives TaskbarCreated after an
    // Explorer restart. Every handle and callback stays on this thread.
    unsafe {
        let nil = null_mut();
        let hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW,
            windows_sys::w!("STATIC"),
            windows_sys::w!("KitsuneTray"),
            WS_POPUP,
            0,
            0,
            0,
            0,
            nil,
            nil,
            nil,
            null(),
        );
        if hwnd.is_null() {
            return;
        }
        let owner = Box::new(Owner {
            weak,
            shared: shared.clone(),
            taskbar: RegisterWindowMessageW(windows_sys::w!("TaskbarCreated")),
            menu_open: Cell::new(false),
            modern: Cell::new(false),
        });
        if SetWindowSubclass(hwnd, Some(callback), 1, (&*owner as *const Owner) as usize) == 0 {
            DestroyWindow(hwnd);
            return;
        }
        shared.hwnd.store(hwnd as isize, Ordering::Release);
        owner.refresh(hwnd, true);
        let modifiers = MOD_CONTROL | MOD_ALT | MOD_NOREPEAT;
        let open = hotkeys && RegisterHotKey(hwnd, 1, modifiers, keys[0].into()) != 0;
        let connect = hotkeys && RegisterHotKey(hwnd, 2, modifiers, keys[1].into()) != 0;
        if hotkeys && (!open || !connect) {
            owner.send("hotkey-conflict", 0);
        }
        let mut msg = MSG::default();
        while !shared.stopping.load(Ordering::Acquire) && GetMessageW(&mut msg, nil, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        shared.ready.store(false, Ordering::Release);
        shared.hwnd.store(0, Ordering::Release);
        if open {
            UnregisterHotKey(hwnd, 1);
        }
        if connect {
            UnregisterHotKey(hwnd, 2);
        }
        Shell_NotifyIconW(NIM_DELETE, &icon(hwnd));
        RemoveWindowSubclass(hwnd, Some(callback), 1);
        DestroyWindow(hwnd);
    }
}
