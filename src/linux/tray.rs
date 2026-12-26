use super::*;
mod notifier;
pub use notifier::run as run_notifier;
use std::{
    cell::RefCell,
    io::{BufRead, BufReader, Write},
    process::{Child, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};
// A stalled GTK reader must not block the Slint event loop. Keep at most
// one pending snapshot, even for a very large catalog or a slow tray host.
#[derive(Default)]
struct Pending(Mutex<Option<Arc<str>>>);

impl Pending {
    fn replace(&self, line: Arc<str>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(line);
    }

    fn take(&self) -> Option<Arc<str>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

struct Writer {
    pending: Arc<Pending>,
    wake: mpsc::SyncSender<()>,
}

impl Writer {
    fn new(mut pipe: std::process::ChildStdin) -> std::io::Result<Self> {
        let pending = Arc::new(Pending::default());
        let queue = pending.clone();
        let (wake, rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("kitsune-tray".into())
            .spawn(move || {
                while rx.recv().is_ok() {
                    if let Some(line) = queue.take()
                        && writeln!(pipe, "{line}").is_err()
                    {
                        break;
                    }
                }
            })?;
        Ok(Self { pending, wake })
    }

    fn send(&self, line: Arc<str>) {
        self.pending.replace(line);
        // Full means a notification is already queued for the newest snapshot.
        let _ = self.wake.try_send(());
    }
}

// A bridge that crashes while the window is hidden must be reaped even
// if the client keeps its tunnel open for the rest of the day. EOF and
// Drop can race. Only one of them takes ownership of the child.
struct Bridge(Mutex<Option<Child>>);
impl Bridge {
    fn finish(&self) {
        let child = self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(mut child) = child {
            if !matches!(child.try_wait(), Ok(Some(_))) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

pub struct Tray {
    proc: Arc<Bridge>,
    writer: Option<Writer>,
    last: RefCell<Option<Arc<str>>>,
    ready: Arc<AtomicBool>,
    shortcuts: Vec<String>,
}
fn binds() -> Option<Vec<V>> {
    let out = Command::new("/usr/bin/hyprctl")
        .args(["-j", "binds"])
        .output()
        .ok()?;
    serde_json::from_slice(&out.stdout).ok()
}
fn register(keys: [u8; 2]) -> Vec<String> {
    let mut result = vec![];
    let Some(current) = binds() else {
        return result;
    };
    let Ok(path) = std::env::current_exe() else {
        return result;
    };
    let Some(path) = path.to_str().filter(|s| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
    }) else {
        return result;
    };
    for (key, op) in keys.into_iter().zip(["--show", "--toggle"]) {
        let letter = char::from(key).to_string();
        if current.iter().any(|b| {
            b["modmask"] == 12
                && b["key"]
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&letter))
        }) {
            continue;
        }
        let binding = format!("CTRL ALT,{letter},exec,{path} {op}");
        if Command::new("/usr/bin/hyprctl")
            .args(["keyword", "bind", &binding])
            .output()
            .is_ok_and(|o| o.status.success() && o.stdout.starts_with(b"ok"))
        {
            result.push(letter)
        }
    }
    result
}
pub fn start(weak: slint::Weak<App>, hotkeys: bool, keys: [u8; 2]) -> Tray {
    let shortcuts = if hotkeys { register(keys) } else { vec![] };
    if hotkeys && shortcuts.len() != 2 {
        let _ = weak.upgrade_in_event_loop(|u| u.invoke_action("hotkey-conflict".into(), 0));
    }
    let ready = Arc::new(AtomicBool::new(false));
    let mut command = if std::env::var_os("KITSUNE_GTK_TRAY").is_some() {
        let mut fallback = Command::new("/usr/bin/python3");
        fallback
            .args(["-I", "-u", "-c", include_str!("tray.py")])
            .arg(
                std::env::current_exe()
                    .unwrap_or_default()
                    .with_file_name("mark.svg"),
            );
        fallback
    } else {
        let mut native = Command::new(std::env::current_exe().unwrap_or_default());
        native.arg("--tray-bridge");
        native
    };
    let mut proc = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok();
    let writer = proc
        .as_mut()
        .and_then(|p| p.stdin.take())
        .and_then(|p| Writer::new(p).ok());
    if writer.is_none()
        && let Some(mut child) = proc.take()
    {
        let _ = child.kill();
        let _ = child.wait();
    }
    let pipe = proc.as_mut().and_then(|p| p.stdout.take());
    let proc = Arc::new(Bridge(Mutex::new(proc)));
    if let Some(pipe) = pipe {
        let bridge = proc.clone();
        let running = ready.clone();
        let listener = std::thread::Builder::new()
            .name("kitsune-tray-rx".into())
            .spawn(move || {
                for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                    if line == "ready" {
                        running.store(true, Ordering::Release);
                        continue;
                    }
                    if line == "unavailable" {
                        if running.swap(false, Ordering::AcqRel) {
                            let _ = weak.upgrade_in_event_loop(|u| {
                                if u.get_paused() {
                                    u.invoke_action("show".into(), 0)
                                }
                            });
                        }
                        continue;
                    }
                    let (op, arg) = line.split_once(' ').unwrap_or((&line, "0"));
                    if !matches!(
                        op,
                        "show"
                            | "hide"
                            | "exit"
                            | "settings-page"
                            | "connect"
                            | "discord-mode"
                            | "profile"
                            | "pick"
                            | "resume"
                            | "system-style"
                            | "last-session"
                    ) {
                        continue;
                    }
                    let op = op.to_owned();
                    let n = arg.parse().unwrap_or(0);
                    if weak
                        .upgrade_in_event_loop(move |u| u.invoke_action(op.into(), n))
                        .is_err()
                    {
                        break;
                    }
                }
                running.store(false, Ordering::Release);
                let _ = weak.upgrade_in_event_loop(|u| {
                    if u.get_paused() {
                        u.invoke_action("show".into(), 0)
                    }
                });
                bridge.finish();
            });
        if listener.is_err() {
            proc.finish();
        }
    } else {
        proc.finish();
    }
    Tray {
        proc,
        writer,
        ready,
        last: Default::default(),
        shortcuts,
    }
}
impl Tray {
    pub fn available(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }
    pub fn invalidate(&self) {
        self.last.borrow_mut().take();
    }
    pub fn notify(&self, text: &str) {
        let msg = text.to_owned();
        std::thread::spawn(move || {
            let _ = Command::new("/usr/bin/notify-send")
                .args(["-a", "KITSUNE", "--", "KITSUNE", &msg])
                .status();
        });
    }
    pub fn update(&self, ui: &App, v: &V) {
        let Some(writer) = &self.writer else { return };
        let private = v["privateTray"] == true;
        let mut data = json!({"en":ui.get_en(),"phase":ui.get_phase(),"busy":ui.get_busy(),"server":if private{String::new()}else{ui.get_server().to_string()},"speed":ui.get_traffic().as_str()});
        if !ui.get_busy() && matches!(ui.get_phase(), 0 | 5) {
            let label = |i: usize, s: &str| {
                if private {
                    format!("#{}", i + 1)
                } else {
                    s.chars()
                        .filter(|c| !c.is_control())
                        .take(72)
                        .collect::<String>()
                }
            };
            let servers = v["servers"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
                .filter(|(_, s)| subscriptions::enabled(v, s))
                .map(|(i, s)| {
                    json!([
                        i,
                        label(i, editor::title(s)),
                        i == index(v),
                        s["favorite"] == true
                    ])
                })
                .collect::<Vec<_>>();
            let active = routes::current(v, &v["servers"][index(v)]["subscriptionId"]);
            let profiles = routes::names(v)
                .into_iter()
                .enumerate()
                .map(|(i, s)| json!([i, label(i, s), s == active]))
                .collect::<Vec<_>>();
            data["servers"] = servers.into();
            data["profiles"] = profiles.into();
            if v["prefs"]["ruSplit"] == true {
                data["discord"] = engine::discord_mode(&v["prefs"]).into();
            }
        }
        let line = data.to_string();
        if self.last.borrow().as_deref() != Some(line.as_str()) {
            let snapshot: Arc<str> = line.into();
            writer.send(snapshot.clone());
            *self.last.borrow_mut() = Some(snapshot);
        }
    }
}
impl Drop for Tray {
    fn drop(&mut self) {
        self.proc.finish();
        if !self.shortcuts.is_empty()
            && let Some(list) = binds()
        {
            let exe = std::env::current_exe().unwrap_or_default();
            for k in &self.shortcuts {
                let mut matches = list.iter().filter(|v| {
                    v["modmask"] == 12
                        && v["key"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(k))
                });
                if let Some(row) = matches.next()
                    && matches.next().is_none()
                    && row["arg"]
                        .as_str()
                        .is_some_and(|s| s.starts_with(&format!("{} --", exe.display())))
                {
                    let _ = Command::new("/usr/bin/hyprctl")
                        .args(["keyword", "unbind", &format!("CTRL ALT,{k}")])
                        .output();
                }
            }
        }
    }
}

#[cfg(test)]
#[test]
fn stalled_reader_keeps_only_last_tray_snapshot() {
    let (wake, rx) = mpsc::sync_channel(1);
    let writer = Writer {
        pending: Arc::default(),
        wake,
    };
    for i in 0..1000 {
        writer.send(i.to_string().into());
    }
    assert!(rx.try_recv().is_ok());
    assert!(rx.try_recv().is_err());
    assert_eq!(writer.pending.take().as_deref(), Some("999"));
    assert!(writer.pending.take().is_none());
}
