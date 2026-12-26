//! Commands shared by the window, hotkeys and notification area.
use super::*;

impl State {
    pub(super) fn action(&mut self, u: &App, op: &str, n: i32) -> R<()> {
        let v = &self.data;
        let id = n.max(0) as usize;
        let sub = u.get_provider().max(0) as usize;
        let p = u.global::<Provider>();
        let c = u.global::<Catalog>();
        let offline = self.session.is_none();
        let slot = ["preset", "preset2", "preset3"][u.get_preset_slot().clamp(0, 2) as usize];
        if self.closing && !matches!(op, "done" | "exit") { return Ok(()); }
        match op {
            "system-style" | "resume" => {
                let (battery, reduced, light) = native::system_style();
                u.set_on_battery(battery);
                u.set_reduced(reduced);
                u.global::<Art>().set_windows_light(light);
                if !u.get_paused() { native::chrome(u); }
                if op == "resume" && !offline && v["retryWakeV4"] == true && !self.retry_used {
                    self.resume_pending = true;
                }
            }
            "done" => {
                self.finish(u)?;
                let disconnected = self.lost && !u.get_busy() && self.session.is_none();
                if disconnected { self.lost = false; }
                if disconnected && !self.retry_used && !self.retry_wait && !self.closing
                    && self.data[self.retry_reason] == true
                {
                    self.retry_used = true;
                    self.retry_wait = true;
                    u.set_phase(4);
                    self.message(u, tr(u, "Повтор через 8 секунд. Нажмите «Остановить» для отмены.",
                        "Retry in 8 seconds. Press Stop to cancel."));
                    let weak = u.as_weak();
                    self.retry.start(slint::TimerMode::SingleShot, Duration::from_secs(8), move || {
                        if let Some(ui) = weak.upgrade() {
                            ui.invoke_action("retry".into(), 0);
                        }
                    });
                }
            }
            "retry" | "connect" if self.retry_wait => {
                self.retry.stop();
                self.retry_wait = false;
                u.set_phase(0);
                if op == "retry" && !self.closing && offline && !u.get_busy() && v[self.retry_reason] == true && !engine::incy() {
                    let target = if self.retry_reason == "retryLostV4" && self.active_id == index(v) {
                        recovery::target(v)
                    } else { self.active_id };
                    self.send(u, Job::Connect(target))?;
                    u.set_phase(1);
                } else {
                    self.message(u, tr(u, "Повтор отменён", "Retry cancelled"));
                }
            }
            "retry" => {}
            "hotkey-conflict" => self.message(u, tr(u, "Горячая клавиша занята", "Shortcut unavailable")),
            "clear-cache" if !u.get_busy() && u.get_page() == 6 => {
                c.set_rows(ModelRc::default());
                u.global::<AppPicker>().invoke_command(0);
                stats::clear_plot(u);
                appearance::wallpaper(u, None);
                u.set_breakdown(S::default());
                self.meter.invalidate();
                u.set_history(S::default());
                u.set_dropped(S::default());
                self.message(u, tr(u, "Кэш очищен. Фон вернётся на главной", "Cache cleared. Wallpaper reloads on Overview"));
            }
            "clear-logs" => {
                self.events.clear();
                u.set_history(S::default());
            }
            "clear-import" => {
                c.set_edit_id(-1);
                c.set_removing(false);
                u.set_dropped(S::default());
            }
            "startup" => {
                self.launch_pending = self.startup_allowed && offline && u.get_phase() == 0;
                self.startup_allowed = false;
                self.action(u, "schedule", 1)?;
            }
            "exit" => self.exit(u)?,
            "show" | "settings-page" => {
                native::show(u)?;
                if op == "settings-page" {
                    u.set_compact(false);
                    u.set_page(6)
                }
                self.action(u, "visibility", 0)?;
            }
            "hide" => {
                u.set_address_info(S::default());
                u.set_paused(true);
                appearance::wallpaper(u, None);
                if self.session.is_some() { stats::clear_plot(u); }
                u.set_breakdown(S::default());
                self.meter.invalidate();
                u.set_history(S::default());
                c.set_rows(ModelRc::default());
                if u.get_page() == 6 && u.get_section() == 2 {
                    u.global::<AppPicker>().invoke_command(0);
                }
                if self.tray.available() {
                    u.hide()?;
                    #[cfg(all(target_os="linux", target_env="gnu"))]
                    native::release_hidden_memory();
                } else {
                    u.window().set_minimized(true)
                }
                self.timer(u);
            }
            "visibility" => {
                if u.get_paused() {
                    u.set_address_info(S::default());
                    c.set_rows(ModelRc::default());
                    if u.global::<AppPicker>().get_busy() || u.global::<AppPicker>().get_source() != 0 {
                        u.global::<AppPicker>().invoke_command(0);
                    }
                    self.timer(u);
                    return Ok(());
                }
                if u.get_page() == 5 { self.logs(u); }
                if u.get_page() != 1 && u.get_replace_id() < 0 {
                    c.set_edit_id(-1);
                    c.set_removing(false);
                }
                if u.get_page() == 3 && !self.routes_loaded {
                    routes::load(u, v)?;
                    self.routes_loaded = true;
                }
                if u.get_page() != 1 || u.get_paused() {
                    c.set_rows(ModelRc::default());
                } else if c.get_rows().row_count() == 0 {
                    editor::filter(u, v, false);
                }
                if u.get_page() == 4 && !u.get_paused() {
                    self.meter.report(u, v, !offline);
                }
                self.timer(u);
                if !u.get_busy() && !u.get_paused() && u.get_scenery()
                    && (u.get_page() == 0 || (u.get_page() == 6 && u.get_section() == 4))
                    && !u.global::<Art>().get_has_wallpaper()
                    && let Some(path) = self.wallpaper.clone()
                {
                    self.send(u, Job::Picture(path))?;
                }
            }
            "report" => self.meter.report(u, v, !offline),
            "logs" => self.logs(u),
            "filter" if !u.get_paused() && u.get_page() == 1 => editor::filter(u, v, n == 1),
            "detail" => editor::detail(u, v, id)?,
            "quota" => {
                editor::quota(u, v);
                if self.routes_loaded { routes::refresh(u, v)?; }
            }
            "remote-rules" if offline && self.routes_loaded && u.get_page() == 3 && !self.retry_wait =>
                self.send(u, routes::remote(u, v)?)?,
            "route" if self.routes_loaded => routes::edit(u, v, n)?,
            "tick" => {
                let visible = !u.get_paused();
                if visible && ((u.get_monitor() && !u.get_gaming() && u.get_page() == 0) || u.get_page() == 4) {
                    self.meter.resources(u, self.session.as_ref());
                }
                if let Some(s) = self.session.as_mut() {
                    #[cfg(target_os="linux")]
                    if u.get_phase()==2 && u.get_awaiting_auth() && s.xray_started() {
                        u.set_awaiting_auth(false);
                        self.started=Instant::now();
                        u.set_status(tr(u,"Запуск Xray · проверка TUN…","Starting Xray · checking TUN…").into());
                    }
                    let pair = service::traffic();
                    let trigger = if u.get_busy() || self.retry_used { None }
                        else if self.resume_pending && v["retryWakeV4"] == true { Some("retryWakeV4") }
                        else if pair.is_some() && u.get_online() { self.health.tick().filter(|k| v[*k] == true) }
                        else { None };
                    if trigger.is_some() || !s.running() || (self.started.elapsed().as_secs() > (if u.get_awaiting_auth() && u.get_phase()==2 { 90 } else { 25 }) && pair.is_none()) {
                        if !u.get_busy() {
                            self.retry_reason = trigger.unwrap_or("retryLostV4");
                            self.lost = true;
                            self.stop(u)?;
                        }
                    } else if let Some(pair) = pair {
                        self.started = Instant::now();
                        if !u.get_online() {
                            u.set_phase(3);
                            u.set_verified(false);
                            self.message(u, if cfg!(target_os="linux") {
                                tr(u,"TUN активен. Нажмите «Проверить HTTPS»","TUN active. Check HTTPS to verify connectivity")
                            } else { tr(u, "Адаптер подключён", "Adapter connected") });
                        }
                        self.meter.sample(u, pair, &self.data);
                        if self.checkpoint.as_ref().is_some_and(|h| h.is_finished())
                            && let Some(h) = self.checkpoint.take()
                            && !h.join().unwrap_or(false)
                        {
                            self.message(u, tr(u, "Не удалось записать статистику", "Traffic checkpoint failed"));
                        }
                        if self.checkpoint.is_none() && !self.closing && self.meter.checkpoint_due(self.data["gaming"]==true) {
                            let row = self.meter.row(&self.data, self.active_id);
                            self.checkpoint = Some(std::thread::Builder::new().name("kitsune-stats".into())
                                .spawn(move || store::checkpoint(&row).is_ok())?);
                        }
                    } else if u.get_online() {
                        u.set_verified(false);
                        u.set_phase(4);
                        u.set_traffic("—".into());
                        u.set_status(
                            tr(
                                u,
                                "Ожидание восстановления адаптера",
                                "Waiting for adapter recovery",
                            )
                            .into(),
                        );
                    }
                }
            }
            _ if self.retry_wait => return Err("retry pending".into()),
            "schedule" => {
                self.startup_check = n == 1 && u.get_busy();
                if offline && v["gaming"] != true && !u.get_busy() && !p.get_editing() && u.get_replace_id() < 0 && c.get_edit_id() < 0 {
                    let list = subscriptions::due(v, n == 1);
                    if !list.is_empty() {
                        self.send(u, Job::Refresh(list))?
                    }
                }
                if n == 1 && self.launch_pending && !u.get_busy() {
                    self.launch(u)?;
                }
            }
            "last-session" if offline && !u.get_busy() && !self.closing => {
                self.startup_allowed = false;
                self.launch_pending = false;
                let id = stats::last_server(v).ok_or("previous server unavailable")?;
                if engine::incy() { return Err("conflict".into()); }
                self.retry_used = false;
                self.send(u, Job::Connect(id))?;
                u.set_phase(1);
            }
            "connect" if u.get_busy() && u.get_phase()==1 => {
                self.cancel_start = true;
                self.loopback.cancel_start();
                u.set_status(tr(u,"Отмена подключения…","Cancelling connection…").into());
            }
            #[cfg(target_os="linux")]
            "https" if u.get_online() && !u.get_busy() => {
                u.set_verified(false);
                self.send(u, Job::Https)?;
            }
            "connect" if !u.get_busy() => {
                self.startup_allowed = false;
                self.launch_pending = false;
                self.retry_used = false;
                self.lost = false;
                if offline {
                    if !subscriptions::enabled(v, &v["servers"][index(v)]) {
                        u.set_compact(false);
                        u.set_page(1);
                        return Ok(());
                    }
                    let conflict = engine::incy();
                    u.set_conflict(conflict);
                    if conflict {
                        self.message(u,tr(u,"Сначала отключите туннель Incy","Disconnect Incy first"));
                    } else {
                        self.send(u, Job::Connect(index(v)))?;
                        u.set_phase(1);
                    }
                } else {
                    self.stop(u)?
                }
            }
            "cancel" if !u.get_busy() => {
                settings::load(u, v);
                editor::render(u, v);
                if !offline { editor::active(u, v, self.active_id); }
                self.background(u)?;
            }
            "color" => {
                if let Some(color) = native::choose(u.global::<Art>().get_accent()) {
                    appearance::accent(u, color)
                }
            }
            "hex" => appearance::accent(
                u,
                appearance::parse_color(&u.get_accent_text()).ok_or("color")?,
            ),
            "default-art" if !u.get_busy() => {
                appearance::load(u, &V::Null);
                self.wallpaper = None;
                appearance::wallpaper(u, None);
            }
            "load-preset" if v[slot].is_object() => appearance::load(u, &v[slot]),
            "load-preset" => self.message(u, tr(u, "Пресет ещё не сохранён", "Empty preset")),
            "default-bg" if !u.get_busy() => {
                self.wallpaper = None;
                appearance::wallpaper(u, None);
                u.set_scenery(true)
            }
            "clipboard" | "open" | "drop" if !u.get_source().trim().is_empty() || p.get_editing() => {
                self.message(u, tr(u, "Сначала завершите редактирование и очистите поле импорта",
                    "Finish editing and clear the import field first"));
            }
            "wallpaper" | "open" | "import-art" if !u.get_busy() => {
                if let Some(path) = native::open_file() {
                    self.send(
                        u,
                        match op {
                            "wallpaper" => Job::Picture(path),
                            "open" => Job::File(path),
                            _ => Job::ReadStyle(path),
                        },
                    )?
                }
            }
            "export-art" | "diagnostics" if !u.get_busy() => {
                if let Some(path) = native::save_file() {
                    let body = if op == "export-art" {
                        appearance::snapshot(u)
                    } else {
                        json!({"version":env!("CARGO_PKG_VERSION"),"servers":v["servers"].as_array().map(Vec::len),"events":self.events.len(),"resources":u.get_resources().as_str()})
                    };
                    self.send(u, Job::Export(path, body))?
                }
            }
            "drop" if u.get_replace_id() < 0 && u.get_source().trim().is_empty() && !p.get_editing() => {
                let file = PathBuf::from(u.get_dropped().as_str());
                u.set_dropped(S::default());
                self.send(u, Job::File(file))?;
            }
            "clipboard" if u.get_source().trim().is_empty() && !p.get_editing() => self.send(u, Job::Clipboard)?,
            "edit-manual" if offline && !u.get_busy() && manual::allowed(v, id) => {
                if !u.get_source().trim().is_empty() {
                    self.message(u, tr(u, "Сначала очистите поле импорта", "Clear the import field first"));
                    return Ok(());
                }
                u.set_replace_id(n);
                p.set_editing(false);
                u.set_page(2);
            }
            "import" if offline && !u.get_busy() => {
                let src = u.get_source().to_string();
                let job = match usize::try_from(u.get_replace_id()) {
                    Ok(id) => Job::Replace(id, src),
                    Err(_) => Job::Import(src),
                };
                self.send(u, job)?;
            }
            "refresh" | "refresh-all" if offline => {
                let list = if op == "refresh" {
                    vec![sub]
                } else {
                    v["subscriptions"]
                        .as_array()
                        .ok_or("subscriptions")?
                        .iter()
                        .enumerate()
                        .filter(|(_, s)| s["disabled"] != true)
                        .map(|(i, _)| i)
                        .collect()
                };
                self.send(u, Job::Refresh(list))?
            }
            "ping" if u.get_testing() => {
                self.ping_cancel.store(true, std::sync::atomic::Ordering::Release);
                u.set_status(tr(u, "Отмена проверки…", "Cancelling test…").into());
            }
            "best" if !offline => {
                self.message(u, tr(u, "Сначала отключите туннель", "Disconnect the tunnel first"));
            }
            "ping" | "best" if !u.get_busy() => {
                self.ping_cancel.store(false, std::sync::atomic::Ordering::Release);
                self.send(u, Job::Ping(op == "best", self.ping_cancel.clone()))?;
                u.set_testing(true);
            }
            "probe" | "dns-test" if u.get_online() => self.send(u, Job::Probe(op == "dns-test"))?,
            #[cfg(target_os="linux")]
            "discord-mode" if offline && !u.get_busy() && v["prefs"]["ruSplit"]==true && id<3 => {
                let mut next=(**v).clone();
                next["prefs"]["discordRoute"]=["direct","vpn","provider"][id].into();
                next["prefs"]["discordUdp"]=(id==1).into();
                self.send(u,Job::Save(next,"discord"))?;
            }
            "register-startup" if u.get_startup_available() => self.send(u, Job::Startup(!u.get_registered()))?,
            "backup" => self.send(u, Job::Backup)?,
            "restore" if offline => self.send(u, Job::Restore)?,
            "save" => self.send(u, Job::Preference(worker::Preference::Language(u.get_en())))?,
            "layout" => self.send(u, Job::Preference(worker::Preference::Rail(u.get_rail())))?,
            "preset" => self.send(u, Job::Preference(worker::Preference::Preset(slot, appearance::snapshot(u))))?,
            "star" => self.send(u, Job::Favorite(id))?,
            "pick" if offline => self.send(u, Job::Select(id))?,
            "xray" | "geo" | "check" if offline => self.send(u, Job::Update(op.into()))?,
            _ if !u.get_busy() => {
                if op == "pick" && !offline {
                    self.message(u, tr(u, "Отключите туннель перед сменой сервера", "Disconnect before changing server"));
                    return Ok(());
                }
                let mut next = (**v).clone();
                let kind = match op {
                    "settings" => {
                        if let Err(msg) = settings::apply(u, &mut next) {
                            self.message(u, msg);
                            return Ok(());
                        }
                        next["wallpaper"] = json!(self.wallpaper);
                        native::chrome(u);
                        "settings"
                    }
                    "rules" if self.routes_loaded => {
                        routes::apply(u, &mut next)?;
                        "rules"
                    }
                    "profile" if offline => {
                        routes::select(&mut next, id)?;
                        "profile"
                    }
                    "remove-manual" if offline && c.get_removing() && c.get_edit_id() == n => {
                        manual::remove(&mut next, id)?;
                        "remove"
                    }
                    "rename" if v["servers"][id].is_object() => {
                        let name = c.get_edit_title();
                        if name.trim().is_empty() || name.len() > 200 || name.contains("://")
                            || name.chars().any(char::is_control) {
                            return Err("alias".into());
                        }
                        next["servers"][id]["alias"] = name.trim().into();
                        c.set_edit_id(-1);
                        "alias"
                    }
                    "toggle" if offline => {
                        subscriptions::toggle(&mut next, sub)?;
                        "subs"
                    }
                    "remove-sub" if offline && p.get_confirming() => {
                        subscriptions::remove(&mut next, sub)?;
                        "subs"
                    }
                    "edit-sub" if offline => {
                        subscriptions::edit(
                            &mut next,
                            sub,
                            &p.get_title(),
                            &p.get_agent(),
                            &p.get_hwid(),
                            p.get_hours().max(0) as u32,
                            p.get_on_start(),
                        )?;
                        if !p.get_url().trim().is_empty() {
                            subscriptions::set_url(&mut next, sub, &p.get_url())?
                        }
                        "subs"
                    }
                    _ => return Err("unavailable".into()),
                };
                self.send(u, Job::Save(next, kind))?
            }
            _ => return Err("busy".into()),
        }
        Ok(())
    }
}
