//! Interactive, memory-only preview. Never install desktop, tray or file picker handlers here.
use super::*;

fn notice(u: &App, text: &str) {
    let serial = u.get_notices().wrapping_add(1);
    u.set_notices(serial);
    u.set_flash(text.into());
    let weak = u.as_weak();
    slint::Timer::single_shot(Duration::from_secs(3), move || {
        if let Some(u) = weak.upgrade() {
            if u.get_notices() == serial {
                u.set_flash(S::default());
            }
        }
    });
}

fn refresh(u: &App, data: &V) {
    u.set_status(
        tr(
            u,
            "ДЕМО    ·    Без доступа к сети",
            "DEMO    ·    No network access",
        )
        .into(),
    );
    editor::render(u, data);
    stats::report(u, data, 0);
}

fn transition(u: &App, timer: &slint::Timer, check: &slint::Timer) {
    let start = matches!(u.get_phase(), 0 | 5);
    u.set_phase(if start { 1 } else { 6 });
    let weak = u.as_weak();
    check.stop();
    if start {
        let weak = u.as_weak();
        check.start(
            slint::TimerMode::SingleShot,
            Duration::from_millis(650),
            move || {
                if let Some(u) = weak.upgrade() {
                    u.set_phase(2);
                }
            },
        );
    }
    let ms = if start { 1300 } else { 650 };
    timer.start(
        slint::TimerMode::SingleShot,
        Duration::from_millis(ms),
        move || {
            let Some(u) = weak.upgrade() else { return };
            if start {
                preview::connected(&u);
            } else {
                u.set_phase(0);
                stats::end_display(&u);
            }
        },
    );
}

pub fn run() -> R<()> {
    appearance::fit_display();
    let u = App::new()?;
    let minimized = u.as_weak();
    use slint::winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};
    u.window().on_winit_window_event(move |window, event| {
        if let Some(u) = minimized.upgrade() {
            if matches!(
                event,
                WindowEvent::Resized(_) | WindowEvent::Focused(_) | WindowEvent::Occluded(_)
            ) {
                u.set_paused(
                    window.is_minimized()
                        || !window.is_visible()
                        || matches!(event, WindowEvent::Occluded(true)),
                );
            }
        }
        EventResult::Propagate
    });
    let mut data = preview::demo();
    data["sessions"] = json!([{"server":"Tokyo · Demo","subscription":1,"seconds":754,
        "at":chrono::Local::now().timestamp() - 1800,"bytes":479000000}]);
    appearance::bind(&u);
    settings::load(&u, &data);
    refresh(&u, &data);
    routes::load(&u, &data)?;
    let mut events = "12:31:45   DEMO   ·   Xray  /  TUN\n12:31:43   DEMO   ·   KITSUNE";
    u.set_history(events.into());
    let weak = u.as_weak();
    u.global::<AppPicker>().on_command(move |op| {
        if let Some(u) = weak.upgrade() {
            if op != 0 {
                notice(
                    &u,
                    tr(
                        &u,
                        "В демо доступен ручной ввод",
                        "Use manual input in demo mode",
                    ),
                );
            }
        }
    });
    let weak = u.as_weak();
    let timer = slint::Timer::default();
    let check = slint::Timer::default();
    let mut presets = [V::Null, V::Null, V::Null];
    u.on_action(move |op, n| {
        let Some(u) = weak.upgrade() else { return };
        let id = n as usize;
        let slot = u.get_preset_slot().clamp(0, 2) as usize;
        let saved = tr(
            &u,
            "Сохранено до закрытия демо",
            "Saved for this demo session",
        );
        let invalid = tr(&u, "Проверьте введённые данные", "Check the entered values");
        match op.as_str() {
            "exit" => {
                let _ = slint::quit_event_loop();
            }
            "connect" => transition(&u, &timer, &check),
            "visibility" if u.get_page() == 1 => editor::filter(&u, &data, false),
            "visibility" | "clear-import" | "system-style" => (),
            "filter" => editor::filter(&u, &data, n == 1),
            "detail" => {
                let _ = editor::detail(&u, &data, id);
            }
            "pick" | "star" | "rename" if data["servers"][id].is_object() => {
                match op.as_str() {
                    "pick" => {
                        data["selected"] = id.into();
                        u.set_page(0);
                    }
                    "star" => {
                        data["servers"][id]["favorite"] =
                            (data["servers"][id]["favorite"] != true).into()
                    }
                    _ => {
                        let c = u.global::<Catalog>();
                        data["servers"][id]["alias"] = c.get_edit_title().trim().into();
                        c.set_edit_id(-1);
                    }
                }
                editor::render(&u, &data);
            }
            "quota" => editor::quota(&u, &data),
            "report" => stats::report(&u, &data, 0),
            "logs" | "clear-logs" => {
                if op == "clear-logs" {
                    events = "";
                }
                let query = u.get_log_filter().to_lowercase();
                u.set_history(
                    events
                        .lines()
                        .filter(|s| s.to_lowercase().contains(&query))
                        .collect::<Vec<_>>()
                        .join("\n")
                        .into(),
                );
            }
            // Only pure editor operations. 12 and 13 open real file dialogs.
            "route" if matches!(n, 0..=11 | 14..=15) => {
                let _ = routes::edit(&u, &data, n);
            }
            "rules" => {
                let mut next = data.clone();
                if routes::apply(&u, &mut next).is_ok() {
                    data = next;
                    let _ = routes::load(&u, &data);
                    notice(&u, saved);
                } else {
                    notice(&u, invalid);
                }
            }
            "save" => {
                data["en"] = u.get_en().into();
                refresh(&u, &data);
                let _ = routes::refresh(&u, &data);
            }
            "layout" => data["appearance"]["rail"] = u.get_rail().into(),
            "cancel" => {
                settings::load(&u, &data);
                refresh(&u, &data);
            }
            "settings" => {
                let mut next = data.clone();
                match settings::apply(&u, &mut next) {
                    Ok(()) => {
                        data = next;
                        refresh(&u, &data);
                        notice(&u, saved);
                    }
                    Err(message) => notice(&u, message),
                }
            }
            "default-art" => appearance::load(&u, &V::Null),
            "preset" => {
                presets[slot] = appearance::snapshot(&u);
                notice(&u, saved);
            }
            "load-preset" if presets[slot].is_object() => appearance::load(&u, &presets[slot]),
            "load-preset" => notice(&u, tr(&u, "Пресет пуст", "Empty preset")),
            "hex" => match appearance::parse_color(&u.get_accent_text()) {
                Some(color) => appearance::accent(&u, color),
                None => notice(&u, invalid),
            },
            _ => notice(
                &u,
                tr(
                    &u,
                    "Это действие недоступно в демо",
                    "Unavailable in demo mode",
                ),
            ),
        }
    });
    u.run()?;
    Ok(())
}
