//! Isolated UI harness. Never installs the production action callback.
use super::*;
use std::io::Write;
pub(super) fn demo() -> V {
    let cities = [
        "Tokyo",
        "Osaka",
        "Stockholm",
        "Helsinki",
        "Amsterdam",
        "Frankfurt",
        "Seoul",
        "Vienna",
    ];
    let codes = ["JP", "JP", "SE", "FI", "NL", "DE", "KR", "AT"];
    let servers=(0..103).map(|i|json!({"name":format!("{}  ·  {:02}",cities[i%8],i/8+1),"countryCode":codes[i%8],"tcp":format!("{} ms",32+i*13%146),"favorite":i%3==0,"network":if i%2==0{"tcp"}else{"xhttp"},"proxyProtocol":"VLESS","security":"reality","subscriptionId":1})).collect::<Vec<_>>();
    json!({"servers":servers,"selected":0,"subscriptions":[{"id":1,"profileName":"Sora  ·  Demo","userInfoTotal":100000000000u64,"userInfoDownload":35100000000u64,"userInfoExpire":1829952000}],
 "prefs":{"ruSplit":true,"perAppProxyApps":[if cfg!(windows) {"example.exe"} else {"firefox"}],"excludedRoutes":"10.0.0.0/8"},
 "rules":[{"type":"field","domain":["domain:example.org"],"outboundTag":"proxy"},{"type":"field","ip":["10.0.0.0/8"],"outboundTag":"direct"}]})
}
pub(super) fn connected(u: &App) {
    u.set_phase(3);
    u.set_uptime("00:12:34".into());
    u.set_traffic("↓ 32.80   ↑ 5.26 Mbps".into());
    u.set_downloaded("421 MB".into());
    u.set_uploaded("58 MB".into());
    let curve = |h: f32| {
        ModelRc::new(VecModel::from(
            (0..60)
                .map(|i| {
                    let x = i as f32;
                    h * (0.6 + 0.15 * (x / 3.).sin() + 0.2 * (x / 1.7).cos() + 0.05 * x.sin())
                })
                .collect::<Vec<_>>(),
        ))
    };
    u.set_chart(curve(1.));
    u.set_outgoing(curve(0.35));
    stats::redraw(u);
    u.set_averages("↓ 18.46   ↑ 3.24 Mbps      ·      Max ↓ 58.04   ↑ 8.92 Mbps".into());
}
pub fn run() -> R<()> {
    appearance::fit_display();
    let started = Instant::now();
    let u = App::new()?;
    let mut data = demo();
    appearance::bind(&u);
    settings::load(&u, &data);
    assert!(!u.get_auto_connect() && !u.get_retry_lost() && !u.get_fallback());
    assert!(!u.get_local_socks() && !u.get_local_http());
    assert!(!u.get_retry_wake() && !u.get_retry_link() && !u.get_watch_socks());
    assert!(!u.get_capture_dns() && !u.get_fake_dns());
    assert!(!u.get_lan_direct() && !u.get_block_ipv6());
    u.set_local_socks(true);
    assert!(settings::apply(&u, &mut data).is_err());
    u.set_local_socks(false);
    assert_eq!(u.get_discord_route(), 0);
    for (choice, saved) in [(1, "vpn"), (2, "provider"), (0, "direct")] {
        u.set_discord_route(choice);
        settings::apply(&u, &mut data)?;
        assert_eq!(data["prefs"]["discordRoute"], saved);
        settings::load(&u, &data);
        assert_eq!(u.get_discord_route(), choice);
    }
    for mode in [2,3,1,0] {
        u.get_service_modes().set_row_data(0, mode);
        settings::apply(&u,&mut data)?;
        assert_eq!(data["prefs"]["serviceRoutesV6"]["youtube"],engine::services::CHOICES[mode as usize]);
        settings::load(&u,&data);
        assert_eq!(u.get_service_modes().row_data(0),Some(mode));
    }
    u.set_mtu(1460);
    settings::apply(&u, &mut data)?;
    assert_eq!(data["prefs"]["tunMtu"], 1460);
    u.set_dns("oops".into());
    assert!(settings::apply(&u, &mut data).is_err());
    settings::load(&u, &data);
    u.set_status(concat!("KITSUNE     /     DEMO     ·     ",env!("CARGO_PKG_VERSION")).into());
    editor::render(&u, &data);

    let mode = std::env::args().nth(2).unwrap_or_default();
    assert_eq!(u.invoke_find_settings("".into()).row_count(), 18);
    assert_eq!(u.invoke_find_settings("MTU".into()).row_data(0), Some(1));
    assert_eq!(u.get_country().as_str(), "JP");
    if !matches!(mode.as_str(), "" | "record" | "bench") {
        return Err("preview mode".into());
    }
    if mode != "bench" {
        u.set_startup_available(true); // Synthetic state only. No desktop action callback.
        editor::filter(&u, &data, false);
        routes::load(&u, &data)?;
        data["sessions"] = json!([{"server":"Tokyo · Demo","subscription":1,"seconds":754,
            "at":chrono::Local::now().timestamp() - 1800,"bytes":479000000}]);
        stats::report(&u, &data, 0);
    }
    let dir = PathBuf::from("target/k04/preview");
    fs::create_dir_all(&dir)?;
    let weak = u.as_weak();
    let timer = slint::Timer::default();
    let mut i = 0;
    match mode.as_str() {
        "record" => {
            u.set_ambient(true);
            u.set_reduced(false);
            u.set_battery(false);
            let mut file = fs::File::create(dir.join("reel.rgba"))?;
            let timing = dir.join("reel-us.txt");
            let mut timestamps = Vec::with_capacity(196);
            let clock = Instant::now();
            timer.start(
                slint::TimerMode::Repeated,
                Duration::from_millis(40),
                move || {
                    let Some(ui) = weak.upgrade() else { return };
                    if let Ok(p) = ui.window().take_snapshot() {
                        timestamps.push(clock.elapsed().as_micros().to_string());
                        if i == 0 {
                            let _ = fs::write(
                                dir.join("reel.size"),
                                format!("{}x{}", p.width(), p.height()),
                            );
                        }
                        if file.write_all(p.as_bytes()).is_err() {
                            std::process::exit(4)
                        }
                    }
                    i += 1;
                    match i {
                        16 => ui.set_phase(1),
                        32 => ui.set_phase(2),
                        48 => connected(&ui),
                        76 => {
                            ui.set_section(5);
                            ui.set_page(6)
                        }
                        95 => {
                            ui.set_motion(3);
                            ui.set_replay(1)
                        }
                        115 => {
                            ui.set_section(4);
                            ui.set_theme(2)
                        }
                        140 => ui.set_page(0),
                        149 => ui.set_phase(4),
                        158 => ui.set_phase(6),
                        173 => {
                            stats::end_display(&ui);
                            ui.set_phase(5);
                        }
                        187 => ui.set_phase(0),
                        196 => {
                            if timestamps.len() != 196
                                || file.flush().is_err()
                                || fs::write(&timing, timestamps.join("\n")).is_err()
                            {
                                std::process::exit(4);
                            }
                            let _ = slint::quit_event_loop();
                        }
                        _ => {}
                    }
                },
            );
        }
        "bench" => {
            let ready = dir.join("ready-ms.txt");
            slint::Timer::single_shot(Duration::ZERO, move || {
                let _ = fs::write(ready, started.elapsed().as_millis().to_string());
            });
            timer.start(
                slint::TimerMode::Repeated,
                Duration::from_secs(8),
                move || {
                    if let Some(ui) = weak.upgrade() {
                        if i == 0 {
                            ui.set_paused(true);
                            let _ = ui.hide();
                        } else {
                            let _ = slint::quit_event_loop();
                        }
                        i += 1;
                    }
                },
            );
        }
        _ => {
            let mut meter = stats::Meter::default();
            timer.start(
                slint::TimerMode::Repeated,
                Duration::from_millis(790),
                move || {
                    let Some(ui) = weak.upgrade() else { return };
                    let k = i % 45;
                    let name = [
                        "home",
                        "online",
                        "servers",
                        "subscriptions",
                        "routing",
                        "stats",
                        "activity",
                        "general",
                        "tunnel",
                        "apps",
                        "updates",
                        "appearance",
                        "motion",
                        "data",
                        "proxy",
                        "grouped",
                        "error",
                        "narrow",
                        "light",
                        "compact",
                        "retry",
                        "download",
                        "recovered",
                        "checking",
                        "connection",
                        "dns",
                        "routesources",
                        "feed",
                        "security",
                        "keys",
                        "alerts",
                        "performance",
                        "about",
                        "midnight",
                        "sakura",
                        "crimson",
                        "neon",
                        "cyber",
                        "arctic",
                        "emerald",
                        "amoled",
                        "system",
                        "collapsed",
                        "longname",
                        "services",

                    ][k];
                    if let Ok(p) = ui.window().take_snapshot() {
                        let path = dir.join(format!(
                            "{}-{name}.png",
                            if ui.get_en() { "en" } else { "ru" }
                        ));
                        if image::save_buffer(
                            path,
                            p.as_bytes(),
                            p.width(),
                            p.height(),
                            image::ColorType::Rgba8,
                        )
                        .is_err()
                        {
                            std::process::exit(3)
                        }
                    }
                    i += 1;
                    match i % 45 {
                        0 if i == 90 => {
                            let _ = slint::quit_event_loop();
                        }
                        0 => {
                            ui.set_compact(false);
                            ui.set_page(0);
                            ui.set_scale(100);
                            ui.set_busy(false);
                            ui.set_download_percent(-1);
                            ui.set_theme(0);
                            ui.set_en(true);
                            settings::caption(&ui,&data);
                            ui.set_report_mode(0);
                            ui.set_phase(0);
                            stats::end_display(&ui);
                            editor::render(&ui, &data);
                            editor::filter(&ui, &data, false);
                            let _ = routes::load(&ui, &data);
                            stats::report(&ui, &data, 0);
                        }
                        1 => connected(&ui),
                        2..=6 => {
                            ui.set_page((i % 45 - 1) as i32);
                            meter.resources(&ui, None);
                            ui.set_history(
                                "12:31:45   DEMO   ·   Xray  /  TUN\n12:31:43   DEMO   ·   KITSUNE"
                                    .into(),
                            );
                        }
                        7..=14 => {
                            ui.set_page(6);
                            ui.set_section((i % 45 - 7) as i32)
                        }
                        15 => {
                            ui.set_page(4);
                            ui.set_report_mode(2);
                            stats::report(&ui, &data, 0);
                        }
                        16 => {
                            ui.set_page(0);
                            ui.set_phase(5);
                            stats::end_display(&ui);
                        }
                        17 => {
                            ui.set_scale(90);
                            ui.set_rail(true);
                            ui.set_phase(0);
                            ui.set_page(6);
                            ui.set_section(9);
                        }
                        18 => {
                            ui.set_rail(false);
                            ui.set_scale(100);
                            ui.set_theme(9);
                            ui.set_page(0)
                        }
                        19 => {
                            ui.set_theme(0);
                            ui.set_compact(true)
                        }
                        20 => {
                            ui.set_phase(4);
                            ui.set_traffic("—".into());
                        }
                        21 => {
                            ui.set_compact(false);
                            ui.set_page(6);
                            ui.set_section(3);
                            ui.set_phase(0);
                            ui.set_busy(true);
                            ui.set_download_percent(63);
                        }
                        22 => {
                            ui.set_busy(false);
                            ui.set_download_percent(-1);
                            ui.set_page(4);
                            ui.set_averages(S::default());
                            ui.set_report_mode(0);
                            data["sessions"][0]["interrupted"] = true.into();
                            stats::report(&ui, &data, 0);
                            data["sessions"][0]["interrupted"] = false.into();
                        }
                        24..=32 => {
                            ui.set_scale(100);
                            ui.set_phase(0);
                            ui.set_page(6);
                            ui.set_section((i % 45 - 16) as i32);
                        }
                        33..=41 => {
                            ui.set_page(0);
                            ui.set_theme(if i % 45 == 41 { 10 } else { (i % 45 - 32) as i32 });
                        }
                        42 => {
                            ui.set_theme(0);
                            ui.set_rail(true);
                            ui.set_scale(90);
                            ui.set_page(1);
                        }
                        44 => {
                            ui.set_scale(100);
                            ui.set_page(6);
                            ui.set_section(17);
                        }
                        43 => {
                            ui.set_rail(false);
                            ui.set_page(0);
                            ui.set_server("Tokyo · Demo   /   International   /   Long display name   /   Tokyo   /   Osaka   /   Stockholm   /   Helsinki   /   Amsterdam   /   Frankfurt".into());
                        }
                        _ => {
                            ui.set_page(0);
                            ui.set_scale(120);
                            ui.set_phase(2);
                        }
                    }
                },
            );
        }
    }
    u.show()?;
    slint::run_event_loop_until_quit()?;
    Ok(())
}
