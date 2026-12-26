use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
pub enum Preference {
    Language(bool),
    Rail(bool),
    Preset(&'static str, V),
}
pub enum Job {
    Preference(Preference),
    Save(V, &'static str),
    Favorite(usize),
    Select(usize),
    Connect(usize),
    Stop(service::Session, Option<std::thread::JoinHandle<bool>>),
    Record(V),
    Import(String),
    Replace(usize, String),
    Remote(String, i32, String),
    Refresh(Vec<usize>),
    Ping(bool, Arc<std::sync::atomic::AtomicBool>),
    File(PathBuf),
    Clipboard,
    Startup(bool),
    Backup,
    Restore,
    Update(String),
    ReadStyle(PathBuf),
    Picture(PathBuf),
    Export(PathBuf, V),
    Probe(bool),
    #[cfg(target_os="linux")]
    Https,
}
pub enum Done {
    Error,
    NeedAdmin,
    Failure(&'static str, &'static str),
    #[cfg(target_os="linux")]
    Https(bool),
    AdapterBusy,
    Registered(bool),
    Cancelled,
    Saved(V, &'static str),
    Connected(service::Session, usize),
    Stopped,
    Input(String),
    Notice(String),
    Art(V),
    Picture(PathBuf, appearance::Picture),
    Remote(Vec<V>, i32, String),
    Probe(String),
}
pub struct Queue(SyncSender<Done>, Receiver<Done>, Arc<AtomicBool>, Arc<AtomicBool>);
impl Queue {
    pub fn new() -> Self {
        let (tx, rx) = sync_channel(1);
        Self(tx, rx, Arc::default(), Arc::default())
    }
    pub fn cancel_start(&self) {
        self.3.store(true, Ordering::Release);
    }
    pub fn closing(&self) {
        self.cancel_start();
        self.2.store(true, Ordering::Release);
    }
    pub fn recv(&self) -> R<Done> {
        Ok(self.1.try_recv()?)
    }
    pub fn send(&self, u: &App, job: Job, data: Arc<V>) -> R<()> {
        let weak = u.as_weak();
        let tx = self.0.clone();
        let closing = if matches!(&job,Job::Connect(_)) {
            self.3.store(false,Ordering::Release);
            Arc::clone(&self.3)
        } else { Arc::clone(&self.2) };
        std::thread::Builder::new()
            .name("kitsune-work".into())
            .spawn(move || {
                let result = run(job, data, &closing, &weak).unwrap_or(Done::Error);
                if tx.try_send(result).is_ok() {
                    let _ = weak.upgrade_in_event_loop(|ui| ui.invoke_action("done".into(), 0));
                }
            })?;
        Ok(())
    }
}
#[cfg(test)]
#[test]
fn jobs_and_results_can_cross_threads() {
    fn transferable<T: Send>() {}
    transferable::<Job>();
    transferable::<Done>();
}

fn merge(v: &mut V, request: (String, String, String), closing: &AtomicBool) -> R<()> {
    if closing.load(Ordering::Acquire) { return Err("closing".into()); }
    let (src, hwid, agent) = request;
    let (mut nodes, meta) = import::fetch(&src, &hwid, &agent)?;
    import::tag_for_validation(v, &mut nodes, &meta);
    import::validate(v, &nodes, closing)?;
    subscriptions::merge(v, nodes, meta)
}
fn run(job: Job, data: Arc<V>, closing: &AtomicBool, ui: &slint::Weak<App>) -> R<Done> {
    let (mut next, kind) = match job {
        Job::Preference(change) => {
            let mut v = (*data).clone();
            let kind = match change {
                Preference::Language(en) => {
                    v["en"] = en.into();
                    "language"
                }
                Preference::Rail(rail) => {
                    if !v["appearance"].is_object() { v["appearance"] = json!({}); }
                    v["appearance"]["rail"] = rail.into();
                    "layout"
                }
                Preference::Preset(slot, style) => {
                    v[slot] = style;
                    "preset"
                }
            };
            (v, kind)
        }
        Job::Favorite(id) => {
            if !data["servers"][id].is_object() {
                return Err("server".into());
            }
            let mut v = (*data).clone();
            v["servers"][id]["favorite"] = (data["servers"][id]["favorite"] != true).into();
            (v, "star")
        }
        Job::Select(id) => {
            if !subscriptions::enabled(&data, &data["servers"][id]) {
                return Err("server".into());
            }
            let mut v = (*data).clone();
            v["selected"] = id.into();
            (v, "pick")
        }
        Job::Save(v, kind) => {
            if matches!(kind, "rules" | "profile") {
                let batch = engine::Batch::new(&v);
                for i in routes::validation_indices(&data, &v) {
                    if closing.load(Ordering::Acquire) { return Ok(Done::Cancelled); }
                    engine::check(&batch.config(&v, &v["servers"][i])?)?;
                }
            }
            if matches!(kind,"settings"|"discord") && (data["localProxiesV4"] != v["localProxiesV4"]
                || data["kill"] != v["kill"]
                || ["ruSplit","serviceRoutesV6","shortDirectUdpV6","discordRoute","discordUdp","vpnDns","xrayDohV4","captureDnsV4","fakeDnsV4","tunMtu","enableSniffing",
                    "bypassLanV4","blockIpv6V4","perAppProxyEnabled","perAppProxyMode","perAppProxyApps",
                    "excludedRoutes"].iter().any(|&key| data["prefs"][key] != v["prefs"][key]))
                && v["servers"][index(&v)].is_object()
            {
                engine::check(&engine::config(&v, index(&v))?)?;
            }
            (v, kind)
        }
        Job::Connect(id) => {
            if !service::elevated() { return Ok(Done::NeedAdmin); }
            if service::adapter_exists()? { return Ok(Done::AdapterBusy); }
            if !subscriptions::enabled(&data, &data["servers"][id]) {
                return Err("unavailable".into());
            }
            let Ok(config) = engine::config(&data, id) else {
                return Ok(Done::Failure("Проверьте профиль сервера, DNS и правила", "Check the server profile, DNS and rules"));
            };
            #[cfg(target_os="linux")]
            let validation = engine::preflight(&config,closing);
            #[cfg(windows)]
            let validation = engine::check(&config);
            if closing.load(Ordering::Acquire) { return Ok(Done::Cancelled); }
            if validation.is_err() {
                return Ok(Done::Failure("Xray не прошёл проверку. Проверьте конфигурацию и базы Geo", "Xray validation failed. Check the configuration and Geo files"));
            }
            if closing.load(Ordering::Acquire) { return Ok(Done::Cancelled); }
            let Ok(session) = service::Session::new(&config) else {
                return Ok(Done::Failure("Не удалось запустить Xray. Проверьте права и другие VPN", "Xray could not start. Check permissions and other VPNs"));
            };
            if closing.load(Ordering::Acquire) { return Ok(Done::Cancelled); }
            return Ok(Done::Connected(session, id));
        }
        Job::Record(row) => {
            let mut v = (*data).clone();
            stats::insert(&mut v, row);
            if let Err(e) = store::finish_session(&v) {
                // Preserve the best available totals if the full revision failed.
                let _ = store::checkpoint(&v["sessions"][0]);
                return Err(e);
            }
            return Ok(Done::Saved(v, "stats"));
        }
        Job::Stop(s, writer) => {
            drop(s);
            if let Some(writer) = writer { let _ = writer.join(); }
            return Ok(Done::Stopped);
        }
        Job::Replace(id, src) => {
            let node = import::manual(&src)?;
            let mut v = (*data).clone();
            manual::replace(&mut v, id, node)?;
            engine::check(&engine::config(&v, id)?)?;
            (v, "replace")
        }
        Job::Import(src) => {
            let mut v = (*data).clone();
            let agent = data["agent"].as_str().unwrap_or("INCY/1.0/Windows");
            merge(&mut v, (src, String::new(), agent.into()), closing)?;
            (v, "import")
        }
        Job::Remote(url, profile, key) => {
            let rules = routes::parse(&import::route_text(&url)?)?;
            if rules.is_empty() { return Err("empty rules".into()); }
            return Ok(Done::Remote(rules, profile, key));
        }
        Job::Refresh(ids) => {
            if ids.is_empty() {
                return Err("empty".into());
            }
            let mut v = (*data).clone();
            for id in ids {
                let req = subscriptions::request(&data, id)?;
                merge(&mut v, req, closing)?;
                // Keep one atomic batch, but cap the inline payload awaiting encryption.
                let pending = v["servers"].as_array().ok_or("servers")?.iter()
                    .filter_map(|s| s["fullConfigJson"].as_str())
                    .try_fold(0usize, |n, s| n.checked_add(s.len())).ok_or("batch")?;
                if pending > 32 * 1024 * 1024 {
                    return Err("batch too large".into());
                }
            }
            (v, "subs")
        }
        Job::Ping(best, cancel) => {
            let mut v = (*data).clone();
            ping::run(&mut v, best, &cancel)?;
            if cancel.load(std::sync::atomic::Ordering::Acquire) {
                return Ok(Done::Cancelled);
            }
            (v, "ping")
        }
        Job::Startup(on) => return Ok(Done::Registered(startup::change(on)?)),
        Job::Backup => {
            store::backup()?;
            return Ok(Done::Notice(String::new()));
        }
        Job::Restore => return Ok(Done::Saved(store::restore()?, "restore")),
        Job::Update(what) => return match service::update(&what, ui.clone()) {
            #[cfg(target_os = "linux")]
            Err(e) if e.to_string() == "incompatible-xray" => Ok(Done::Failure(
                "Новый Xray не принял формат профилей. Сохранено прежнее ядро",
                "New Xray rejected the profile format. Previous core kept",
            )),
            result => result.map(Done::Notice),
        },
        Job::File(path) => return Ok(Done::Input(intake::from_file(&path)?)),
        Job::Clipboard => return Ok(Done::Input(intake::from_clipboard()?)),
        Job::Picture(path) => {
            let img = appearance::Picture::read(&path)?;
            return Ok(Done::Picture(path, img));
        }
        Job::ReadStyle(path) => {
            use std::io::Read;
            let file = fs::File::open(path)?;
            let mut bytes = Vec::new();
            file.take(65537).read_to_end(&mut bytes)?;
            if bytes.len() > 65536 {
                return Err("style size".into());
            }
            let a: V = serde_json::from_slice(&bytes)?;
            if !a.is_object() || a["version"] != 4 {
                return Err("style".into());
            }
            return Ok(Done::Art(a));
        }
        Job::Export(path, v) => {
            use std::io::Write;
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(path)?;
            file.write_all(&serde_json::to_vec_pretty(&v)?)?;
            file.sync_all()?;
            return Ok(Done::Notice(String::new()));
        }
        #[cfg(target_os="linux")]
        Job::Https => return Ok(Done::Https(service::https())),
        Job::Probe(dns) => {
            let start = Instant::now();
            let result = if dns {
                use std::net::ToSocketAddrs;
                ("example.org", 443)
                    .to_socket_addrs()?
                    .next()
                    .ok_or("dns")?;
                "DNS".to_string()
            } else {
                let out = engine::cmd(r"C:\Windows\System32\curl.exe")
                    .args([
                        "-q",
                        "--noproxy",
                        "*",
                        "-fsS",
                        "--max-time",
                        "8",
                        "--max-filesize",
                        "16384",
                        "https://www.cloudflare.com/cdn-cgi/trace",
                    ])
                    .output()?;
                if !out.status.success() {
                    return Err("https".into());
                }
                let text = String::from_utf8(out.stdout)?;
                text.lines()
                    .find_map(|s| s.strip_prefix("ip=")?.parse::<std::net::IpAddr>().ok())
                    .ok_or("ip")?
                    .to_string()
            };
            return Ok(Done::Probe(format!(
                "{result} · {} ms",
                start.elapsed().as_millis()
            )));
        }
    };
    if matches!(kind, "import" | "subs" | "replace") {
        store::save_compact(&mut next)?
    } else {
        store::save(&next)?
    }
    Ok(Done::Saved(next, kind))
}
