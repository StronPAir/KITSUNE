//! Lifetime of the Windows UI. All mutable UI state stays on the event loop.
use super::*;

#[path = "actions.rs"]
mod actions;

struct State {
    data: Arc<V>,
    loopback: worker::Queue,
    session: Option<service::Session>,
    tray: tray::Tray,
    meter: stats::Meter,
    events: std::collections::VecDeque<String>,
    timer: slint::Timer,
    toast: slint::Timer,
    scheduled: slint::Timer,
    wallpaper: Option<PathBuf>,
    started: Instant,
    lost: bool,
    routes_loaded: bool,
    startup_check: bool,
    launch_pending: bool,
    startup_allowed: bool,
    active_id: usize,
    health: recovery::Monitor,
    retry_reason: &'static str,
    resume_pending: bool,
    retry_used: bool,
    retry_wait: bool,
    retry: slint::Timer,
    ping_cancel: Arc<std::sync::atomic::AtomicBool>,
    cancel_start: bool,
    closing: bool,
    checkpoint: Option<std::thread::JoinHandle<bool>>,
    pending_row: Option<V>,
}
impl State {
    fn schedule_timer(&self, u: &App) {
        let needed = self.data["gaming"] != true && self.data["subscriptions"].as_array().into_iter().flatten().any(|s| {
            s["disabled"] != true && s["url"].is_string()
                && matches!(s["intervalHours"].as_u64(), Some(1..=8760))
        });
        if !needed {
            self.scheduled.stop();
        } else if !self.scheduled.running() {
            let weak = u.as_weak();
            self.scheduled.start(slint::TimerMode::Repeated, Duration::from_secs(900), move || {
                if let Some(ui) = weak.upgrade() {
                    ui.invoke_action("schedule".into(), 0)
                }
            });
        }
    }
    fn message(&mut self, u: &App, text: &str) {
        u.set_status(text.into());
        u.set_flash(text.into());
        if self.data["activityLog"] != false {
            self.events.push_front(format!(
                "{}    {text}",
                chrono::Local::now().format("%H:%M:%S")
            ));
            self.events.truncate(80);
            if u.get_page() == 5 { self.logs(u); }
        }
        let weak = u.as_weak();
        self.toast.start(
            slint::TimerMode::SingleShot,
            Duration::from_secs(3),
            move || {
                if let Some(u) = weak.upgrade() {
                    u.set_flash(S::default())
                }
            },
        );
        u.set_notices(u.get_notices().wrapping_add(1));
        if u.get_paused() && u.get_notify() {
            self.tray.notify(text)
        }
    }
    fn logs(&self, u: &App) {
        let q = u.get_log_filter().to_lowercase();
        u.set_history(
            self.events
                .iter()
                .filter(|x| x.to_lowercase().contains(&q))
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
                .into(),
        );
    }
    fn send(&self, u: &App, job: Job) -> R<()> {
        if u.get_busy() {
            return Err("busy".into());
        }
        let clear_probe = matches!(&job, Job::Probe(_));
        self.loopback.send(u, job, self.data.clone())?;
        if clear_probe { u.set_address_info(S::default()); }
        u.set_busy(true);
        u.set_status(tr(u, "Выполняется…", "Working…").into());
        Ok(())
    }
    fn timer(&self, u: &App) {
        let active = self.session.is_some();
        let monitor =
            !u.get_paused() && (u.get_page() == 4 || (u.get_page() == 0 && u.get_monitor() && !u.get_gaming()));
        if !active && !monitor {
            self.timer.stop();
            return;
        }
        let interval = Duration::from_secs(if u.get_paused() { 4 } else if u.get_gaming() || u.get_eco() { 2 } else { 1 });
        if self.timer.running() {
            if self.timer.interval() != interval { self.timer.set_interval(interval); }
            return;
        }
        let weak = u.as_weak();
        self.timer.start(
            slint::TimerMode::Repeated,
            interval,
            move || {
                if let Some(ui) = weak.upgrade() {
                    ui.invoke_action("tick".into(), 0)
                }
            },
        );
    }
    fn finish(&mut self, u: &App) -> R<()> {
        u.set_busy(false);
        u.set_testing(false);
        u.set_download_percent(-1);
        let result = self.loopback.recv()?;
        if std::mem::take(&mut self.cancel_start) {
            if let Done::Connected(s, _) = result {
                u.set_phase(6);
                return self.send(u, Job::Stop(s,None));
            }
            u.set_phase(0);
            self.message(u,tr(u,"Подключение отменено","Connection cancelled"));
            if self.closing { self.exit(u)?; }
            return Ok(());
        }
        match result {
            Done::Failure(ru,en) => {
                self.launch_pending = false;
                u.set_phase(5);
                self.message(u,tr(u,ru,en));
            }
            #[cfg(target_os="linux")]
            Done::Https(ok) => {
                let success = ok && u.get_online() && service::traffic().is_some()
                    && self.session.as_mut().is_some_and(|s| s.running());
                u.set_verified(success);
                self.message(u,if success {
                    tr(u,"HTTPS через TUN работает · chatgpt.com","HTTPS via TUN succeeded · chatgpt.com")
                } else {
                    tr(u,"Нет ответа HTTPS от chatgpt.com. Проверьте DNS и сервер","No HTTPS response from chatgpt.com. Check DNS and server")
                });
            }
            Done::NeedAdmin => {
                self.launch_pending = false;
                u.set_phase(5);
                self.message(u, if cfg!(target_os="linux") {
                    tr(u,"Не найден pkexec. Проверьте установку Polkit","pkexec missing. Check Polkit installation")
                } else { tr(u, "Для туннеля нужны права администратора", "The tunnel requires administrator rights") });
            }
            Done::AdapterBusy => {
                self.launch_pending = false;
                u.set_phase(5);
                self.message(u, tr(u, "Адаптер KITSUNE уже существует", "KITSUNE adapter already exists"));
            }
            Done::Registered(on) => {
                u.set_registered(on);
                self.message(u, tr(u, "Автозапуск обновлён", "Startup registration updated"));
            }
            Done::Cancelled => self.message(u, tr(u, "Проверка отменена", "Test cancelled")),
            Done::Error => {
                self.launch_pending = false;
                if u.get_phase() == 1 {
                    u.set_phase(5)
                }
                self.message(
                    u,
                    tr(
                        u,
                        "Операция не выполнена. Проверьте данные и права.",
                        "Operation failed. Check input and permissions.",
                    ),
                );
            }
            Done::Saved(v, kind) => {
                if matches!(kind, "import" | "replace" | "remove" | "subs" | "restore" | "rules" | "profile") {
                    self.tray.invalidate();
                }
                if self.session.is_some() && (matches!(kind, "rules" | "profile")
                    || (kind=="settings" && (self.data["prefs"]!=v["prefs"] || self.data["kill"]!=v["kill"]
                      || self.data["localProxiesV4"]!=v["localProxiesV4"]))) {
                    u.set_reconnect_needed(true);
                }
                self.data = Arc::new(v);
                if self.session.is_none() {settings::caption(u,&self.data);}
                if matches!(kind, "pick" | "rules" | "profile" | "import" | "replace" | "remove" | "subs") {
                    settings::route_warning(u, &self.data);
                }
                self.meter.invalidate();
                if matches!(kind, "subs" | "restore" | "import" | "settings") {
                    self.schedule_timer(u);
                }
                if self.data["activityLog"] == false || kind == "restore" {
                    self.events.clear();
                    u.set_history(S::default());
                }
                if u.get_page() == 4 && !u.get_paused() {
                    self.meter.report(u, &self.data, self.session.is_some());
                }
                if kind=="discord" {
                    u.set_legacy_discord(false);
                    u.set_discord_route(match engine::discord_mode(&self.data["prefs"]) {
                        "vpn"=>1, "provider"=>2,_=>0
                    });
                }
                if kind == "restore" {
                    settings::load(u, &self.data);
                    self.background(u)?;
                }
                if matches!(kind, "import" | "replace") {
                    u.set_source(S::default());
                    u.set_page(1)
                }
                if matches!(kind, "subs" | "import" | "replace" | "remove" | "restore") {
                    if u.get_replace_id() >= 0 || kind == "restore" {
                        u.set_source(S::default());
                    }
                    u.set_replace_id(-1);
                    u.global::<Provider>().set_editing(false);
                    u.global::<Catalog>().set_edit_id(-1)
                }
                if kind == "pick" {
                    u.set_page(0)
                }
                if kind == "star" && u.get_page() == 1 && !u.get_paused() {
                    editor::filter(u, &self.data, false);
                } else if kind == "pick" {
                    editor::active(u, &self.data, index(&self.data));
                } else if !matches!(kind, "star" | "stats" | "layout" | "preset" | "rules" | "profile") {
                    editor::render(u, &self.data);
                    if self.session.is_some() {
                        editor::active(u, &self.data, self.active_id);
                    }
                }
                if self.routes_loaded && !self.closing {
                    let result = match kind {
                        "restore" | "rules" => routes::load(u, &self.data),
                        "subs" | "profile" | "import" => routes::refresh(u, &self.data),
                        _ => Ok(()),
                    };
                    if result.is_err() {
                        self.routes_loaded = false;
                        u.global::<Routing>().set_message(tr(u,
                            "Изменения записаны. Не удалось открыть профиль правил.",
                            "Changes saved. Could not open the routing profile.").into());
                    }
                }
                if kind == "stats" {
                    u.set_status(tr(u, "Сеанс сохранён", "Session saved").into());
                } else {
                    self.message(u, tr(u, "Изменения сохранены", "Changes saved"))
                }
            }
            Done::Connected(s, id) => {
                settings::caption(u,&self.data);
                u.set_reconnect_needed(false);
                u.set_verified(false);
                u.set_awaiting_auth(cfg!(target_os="linux"));
                self.health = recovery::Monitor::new(&self.data);
                self.active_id = id;
                editor::active(u, &self.data, id);
                self.session = Some(s);
                self.started = Instant::now();
                self.lost = false;
                self.meter = stats::Meter::default();
                stats::end_display(u);
                u.set_address_info(S::default());
                u.set_phase(2);
                u.set_status(if cfg!(target_os="linux") {
                    tr(u,"Подтвердите запрос Polkit. Ожидание TUN…","Approve the Polkit prompt. Waiting for TUN…")
                } else { tr(u, "Проверка адаптера…", "Checking adapter…") }.into());
            }
            Done::Stopped => {
                settings::caption(u,&self.data);
                u.set_reconnect_needed(false);
                editor::active(u, &self.data, index(&self.data));
                u.set_phase(if self.lost { 5 } else { 0 });
                stats::end_display(u);
                u.set_address_info(S::default());
                self.message(
                    u,
                    if self.lost && self.retry_reason == "retryWakeV4" {
                        tr(u, "Выход из сна", "Resumed from sleep")
                    } else if self.lost && self.retry_reason == "retryLinkV4" {
                        tr(u, "Смена сетевого адаптера", "Network adapter changed")
                    } else if self.lost && self.retry_reason == "watchSocksV4" {
                        tr(u, "Локальный SOCKS5 не отвечает", "Local SOCKS5 is not responding")
                    } else if self.lost && !self.meter.has_data() && cfg!(target_os="linux") {
                        tr(u,"TUN не запущен. Проверьте разрешение Polkit и Xray","TUN did not start. Check Polkit authorization and Xray")
                    } else if self.lost {
                        tr(u, "Туннель недоступен", "Tunnel unavailable")
                    } else {
                        tr(u, "Отключено", "Disconnected")
                    },
                );
            }
            Done::Remote(rows, profile, key) => {
                if routes::accept_remote(u, rows, profile, key).is_err() {
                    self.message(u, tr(u, "Импорт отменён. Черновик изменён", "Import cancelled. Draft changed"));
                } else { u.set_status(tr(u, "Черновик загружен", "Draft loaded").into()); }
            }
            Done::Input(text) => {
                u.set_replace_id(-1);
                u.set_compact(false);
                u.set_page(2);
                u.global::<Provider>().set_editing(false);
                u.set_source(text.into());
                u.set_status(
                    tr(
                        u,
                        "Проверьте содержимое перед импортом",
                        "Review input before importing",
                    )
                    .into(),
                );
            }
            Done::Picture(path, img) => {
                let selected = self.wallpaper.as_ref() != Some(&path);
                self.wallpaper = Some(path);
                appearance::wallpaper(u, Some(img));
                if selected { u.set_scenery(true); }
                u.set_status("KITSUNE".into());
            }
            Done::Art(v) => {
                appearance::load(u, &v);
                u.set_status("KITSUNE".into());
            }
            Done::Probe(text) => {
                if !u.get_paused() { u.set_address_info(text.into()); }
                self.message(u, tr(u, "Проверка завершена", "Check complete"));
            }
            Done::Notice(text) => {
                if !text.is_empty() {
                    u.set_versions(text.into())
                }
                self.message(u, tr(u, "Готово", "Done"));
            }
        }
        self.timer(u);
        if self.pending_row.is_some() && !u.get_busy() {
            self.flush(u)?
        }
        if self.closing && !u.get_busy() {
            self.exit(u)?
        } else if self.startup_check && !u.get_busy() && !self.closing {
            self.action(u, "schedule", 1)?;
        } else if !u.get_busy() && !self.closing && self.launch_pending && !self.startup_check {
            self.launch(u)?;
        }
        Ok(())
    }
    fn launch(&mut self, u: &App) -> R<()> {
        self.launch_pending = false;
        if self.session.is_none() && !self.closing && self.data["connectOnLaunchV4"] == true {
            self.action(u, "connect", 0)?;
        }
        Ok(())
    }
    fn flush(&mut self, u: &App) -> R<()> {
        let row = self.pending_row.take().ok_or("session")?;
        self.send(u, Job::Record(row))
    }
    fn stop(&mut self, u: &App) -> R<()> {
        self.resume_pending = false;
        self.health = Default::default();
        if let Some(s) = self.session.take() {
            if !self.lost && self.meter.has_data() && let Some(pair) = service::traffic() {
                self.meter.sample(u, pair, &self.data);
            }
            if self.meter.has_data() {
                self.pending_row = Some(self.meter.row(&self.data, self.active_id));
            }
            u.set_phase(6);
            let writer = self.checkpoint.take();
            self.send(u, Job::Stop(s, writer))?;
        }
        Ok(())
    }
    fn exit(&mut self, u: &App) -> R<()> {
        self.closing = true;
        self.loopback.closing();
        self.ping_cancel.store(true, std::sync::atomic::Ordering::Release);
        self.retry.stop();
        self.retry_wait = false;
        if !u.get_busy() {
            if self.session.is_some() {
                self.stop(u)?
            } else {
                slint::quit_event_loop()?
            }
        }
        Ok(())
    }
    fn background(&mut self, u: &App) -> R<()> {
        self.wallpaper = None;
        appearance::wallpaper(u, None);
        if let Some(p) = self.data["wallpaper"].as_str() {
            self.wallpaper = Some(p.into());
            if u.get_scenery() && !u.get_paused() && !self.closing {
                self.send(u, Job::Picture(p.into()))?;
            }
        }
        Ok(())
    }
}

pub fn run() -> R<()> {
    appearance::fit_display();
    let _instance = native::exclusive()?;
    let v = store::load()?;
    let ui = App::new()?;
    appearance::bind(&ui);
    settings::load(&ui, &v);
    if let Ok(registered) = startup::current() {
        ui.set_startup_available(true);
        ui.set_registered(registered);
    }
    apps::bind(&ui);
    ui.set_compact(ui.get_mini());
    ui.set_conflict(engine::incy());
    editor::render(&ui, &v);
    ui.set_status(if cfg!(windows) {"KITSUNE   /   DPAPI"} else {"KITSUNE   /   Linux"}.into());
    let tray = tray::start(ui.as_weak(), ui.get_hotkeys(), settings::shortcuts(&v));
    tray.update(&ui, &v);
    let mut state = State {
        launch_pending: false,
        startup_allowed: v["connectOnLaunchV4"] == true,
        active_id: index(&v),
        health: Default::default(),
        retry_reason: "retryLostV4",
        resume_pending: false,
        retry_used: false,
        retry_wait: false,
        retry: Default::default(),
        ping_cancel: Default::default(),
        data: Arc::new(v),
        session: None,
        tray,
        meter: Default::default(),
        loopback: worker::Queue::new(),
        events: Default::default(),
        timer: Default::default(),
        toast: Default::default(),
        scheduled: Default::default(),
        wallpaper: None,
        started: Instant::now(),
        lost: false,
        routes_loaded: false,
        startup_check: false,
        cancel_start: false,
        closing: false,
        checkpoint: None,
        pending_row: None,
    };
    if ui.get_start_hidden() {
        state.wallpaper = state.data["wallpaper"].as_str().map(PathBuf::from);
    } else {
        state.background(&ui)?;
    }
    state.timer(&ui);
    state.schedule_timer(&ui);
    let weak = ui.as_weak();
    ui.on_action(move |op, n| {
        let Some(u) = weak.upgrade() else { return };
        if state.action(&u, &op, n).is_err() {
            state.message(
                &u,
                tr(
                    &u,
                    "Проверьте ввод и состояние подключения",
                    "Check input and connection state",
                ),
            )
        }
        if !matches!(op.as_str(), "filter" | "route" | "logs" | "report" | "visibility" | "detail" | "quota" | "system-style")
            && !(op.as_str() == "tick" && state.session.is_none() && u.get_phase() != 6)
        {
            state.tray.update(&u, &state.data)
        }
    });
    let weak = ui.as_weak();
    ui.on_drop_file(move |file| {
        if let Some(u) = weak.upgrade() {
            u.set_dropped(file);
            u.invoke_action("drop".into(), 0)
        }
    });
    let weak = ui.as_weak();
    ui.window().on_close_requested(move || {
        if let Some(u) = weak.upgrade() {
            u.invoke_action(if u.get_close_mini() { "hide" } else { "exit" }.into(), 0)
        }
        slint::CloseRequestResponse::KeepWindowShown
    });
    native::bind(&ui);
    ui.show()?;
    native::chrome(&ui);
    let weak = ui.as_weak();
    slint::Timer::single_shot(Duration::from_millis(450), move || {
        if let Some(u) = weak.upgrade() {
            if u.get_start_hidden() {
                u.invoke_action("hide".into(), 0)
            }
            u.invoke_action("startup".into(), 1)
        }
    });
    slint::run_event_loop_until_quit()?;
    Ok(())
}
