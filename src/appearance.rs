use super::*;
use slint::{Color, Image, Rgba8Pixel, SharedPixelBuffer};
use std::time::Instant;

pub fn bind(u: &App) {
    u.set_build_version(env!("CARGO_PKG_VERSION").into());
    #[cfg(target_os="linux")]
    let available: i32 = 120;
    #[cfg(windows)]
    let available = unsafe {
        use windows_sys::Win32::{
            Foundation::RECT,
            UI::WindowsAndMessaging::{SPI_GETWORKAREA, SystemParametersInfoW},
        };
        let mut area = RECT::default();
        if SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut area).cast(), 0) != 0 {
            let scale = u.window().scale_factor().max(0.5);
            let limit = display_scale(
                area.right - area.left,
                area.bottom - area.top,
                (scale * 96.) as u32,
            );
            (limit / scale * 100.).floor() as i32
        } else {
            100
        }
    };
    u.set_scale_limit(available.clamp(100, 120));
    fn elapsed() -> impl FnMut() -> f32 {
        let mut last = Instant::now();
        move || {
            let now = Instant::now();
            let delta = now.duration_since(last).as_secs_f32();
            last = now;
            if delta > 0.35 { 0.0 } else { delta }
        }
    }
    u.on_find_settings(|q| ModelRc::new(VecModel::from(sections(&q))));
    u.on_elapsed(elapsed());
    u.on_work_elapsed(elapsed());
    u.global::<Art>().on_spring(spring);
    let (battery, reduced, light) = native::system_style();
    u.set_on_battery(battery);
    u.set_reduced(reduced);
    u.global::<Art>().set_windows_light(light);
}

// Closed-form unit step, m = 1, initial velocity = 0. No frame counter.
fn spring(t: f32, k: f32, c: f32) -> f32 {
    let h = c * 0.5;
    let d = k - h * h;
    let envelope = (-h * t).exp();
    if d.abs() < 0.001 {
        1.0 - envelope * (1.0 + h * t)
    } else if d > 0.0 {
        let w = d.sqrt();
        1.0 - envelope * ((w * t).cos() + h / w * (w * t).sin())
    } else {
        let w = (-d).sqrt();
        1.0 - envelope * ((w * t).cosh() + h / w * (w * t).sinh())
    }
}
pub fn parse_color(value: &str) -> Option<Color> {
    let s = value.trim().trim_start_matches('#');
    let [r, g, b] = if s.len() == 6 && s.bytes().all(|v| v.is_ascii_hexdigit()) {
        let x = u32::from_str_radix(s, 16).ok()?;
        [(x >> 16) as u8, (x >> 8) as u8, x as u8]
    } else {
        s.split(',')
            .map(|s| s.trim().parse::<u8>())
            .collect::<Result<Vec<_>, _>>()
            .ok()?
            .try_into()
            .ok()?
    };
    Some(Color::from_rgb_u8(r, g, b))
}
pub fn accent(u: &App, color: Color) {
    u.global::<Art>().set_accent_override(color);
    let channel = |x: u8| {
        let c = f32::from(x) / 255.;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    let luma = 0.2126 * channel(color.red())
        + 0.7152 * channel(color.green())
        + 0.0722 * channel(color.blue());
    u.global::<Art>().set_bright_ink(luma < 0.2);
    u.set_accent_text(
        format!(
            "#{:02X}{:02X}{:02X}",
            color.red(),
            color.green(),
            color.blue()
        )
        .into(),
    );
    u.set_custom(true);
}
pub fn load(u: &App, a: &V) {
    let val = |key: &str, fallback: f32, min: f32, max: f32| {
        (a[key].as_f64().unwrap_or(fallback.into()) as f32).clamp(min, max)
    };
    let theme = val("theme", 0., 0., 10.) as i32;
    u.set_theme(if a["version"] == 4 {
        theme
    } else {
        match theme {
            2 => 7,
            other => other,
        }
    });
    u.set_motion(val("motion", 2., 0., 3.) as i32);
    u.set_tempo(val("speed", 100., 50., 160.));
    u.set_ambient(a["ambient"] == true);
    u.set_scenery(a["fox"] != false);
    u.set_rounded(true);
    u.set_radius_value(val(
        "radius",
        if a["rounded"] == false { 4. } else { 16. },
        0.,
        26.,
    ) as i32);
    u.set_font_value(val("font", 15., 13., 17.) as i32);
    u.set_scale(val("scale", 100., 90., 120.) as i32);
    u.set_rail(a["rail"] == true);
    u.set_dense(a["dense"] == true);
    u.set_show_graph(a["graph"] != false);
    u.set_mirror(a["mirror"] == true);
    u.set_art_opacity(val("opacity", 1., 0., 1.));
    u.set_tension(val("tension", 155., 85., 300.));
    u.set_damping(val("damping", 17., 8., 32.));
    u.set_parallax(val("parallax", 0.6, 0., 1.));
    u.set_intensity(val("intensity", 1., 0., 1.5));
    u.set_blur(val("blur", 0., 0., 1.));
    u.set_shade(val("shade", 0.05, 0., 0.85));
    u.set_fps(val("fps", 30., 10., 60.) as i32);
    u.set_particles(val("particles", 9., 0., 24.) as i32);
    u.set_eco(a["eco"] == true);
    u.set_battery(a["battery"] != false);
    u.set_reduce_motion(a["reduce"] != false);
    u.set_custom(false);
    u.set_accent_text(S::default());
    if let Some(color) = a["accent"].as_str().and_then(parse_color) {
        accent(u, color)
    }
}

pub fn snapshot(u: &App) -> V {
    json!({"version":4,"theme":u.get_theme(),"motion":u.get_motion(),"speed":u.get_tempo().round() as i32,
    "ambient":u.get_ambient(),"fox":u.get_scenery(),"radius":u.get_radius_value(),"font":u.get_font_value(),
    "opacity":u.get_art_opacity(),"mirror":u.get_mirror(),"scale":u.get_scale(),"rail":u.get_rail(),"dense":u.get_dense(),"graph":u.get_show_graph(),
    "tension":u.get_tension(),"damping":u.get_damping(),"parallax":u.get_parallax(),"intensity":u.get_intensity(),
    "blur":u.get_blur(),"shade":u.get_shade(),"fps":u.get_fps(),"particles":u.get_particles(),"eco":u.get_eco(),
    "battery":u.get_battery(),"reduce":u.get_reduce_motion(),
    "accent":u.get_custom().then(|| {
        let color = u.global::<Art>().get_accent_override();
        format!("#{:02X}{:02X}{:02X}",color.red(),color.green(),color.blue())
    })})
}
pub fn decode(path: &std::path::Path) -> R<image::RgbaImage> {
    if !path.is_file() || path.metadata()?.len() > 16 * 1024 * 1024 {
        return Err("picture".into());
    }
    let mut reader = image::ImageReader::open(path)?.with_guessed_format()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(80 * 1024 * 1024);
    reader.limits(limits);
    use image::ImageDecoder;
    let decoder = reader.into_decoder()?;
    let (w, h) = decoder.dimensions();
    if w == 0
        || h == 0
        || u64::from(w) * u64::from(h) > 12 * 1024 * 1024
        || decoder.total_bytes() > 64 * 1024 * 1024
    {
        return Err("wallpaper dimensions".into());
    }
    let img = image::DynamicImage::from_decoder(decoder)?;
    Ok(if img.width() <= 1280 && img.height() <= 720 {
        img.into_rgba8()
    } else {
        img.thumbnail(1280, 720).into_rgba8()
    })
}
pub struct Picture {
    sharp: image::RgbaImage,
    soft: image::RgbaImage,
}
impl Picture {
    pub fn read(path: &std::path::Path) -> R<Self> {
        let sharp = decode(path)?;
        let small = image::imageops::thumbnail(
            &sharp,
            (sharp.width() / 4).max(1),
            (sharp.height() / 4).max(1),
        );
        let soft = image::DynamicImage::ImageRgba8(small)
            .fast_blur(3.)
            .into_rgba8();
        Ok(Self { sharp, soft })
    }
}
pub fn wallpaper(u: &App, img: Option<Picture>) {
    let art = u.global::<Art>();
    art.set_has_wallpaper(img.is_some());
    let image = |pixels: image::RgbaImage| {
        Image::from_rgba8(SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
            pixels.as_raw(),
            pixels.width(),
            pixels.height(),
        ))
    };
    if let Some(Picture { sharp, soft }) = img {
        art.set_wallpaper(image(sharp));
        art.set_soft_wallpaper(image(soft));
    } else {
        art.set_wallpaper(Image::default());
        art.set_soft_wallpaper(Image::default());
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stable_damped_response() {
        for c in [8., 20., 32.] {
            assert!(spring(0., 100., c).abs() < 0.0001);
            assert!((spring(3., 100., c) - 1.).abs() < 0.001);
        }
        assert!(spring(0.28, 155., 12.) > 1.);
    }
    #[test]
    fn colors() {
        assert_eq!(parse_color("#ffa011"), parse_color("255,160,17"));
        assert!(parse_color("256,0,9").is_none());
        assert!(parse_color("ééé").is_none());
    }
}

// Reserve space for the native frame and caption. Use physical work-area pixels,
// without changing the process DPI awareness selected later by winit.
#[cfg(target_os="linux")]
pub fn fit_display() {
    if std::env::var_os("SLINT_SCALE_FACTOR").is_some() {return;}
    let Some((w,h,scale))=native::display() else {return};
    let factor=display_scale(w,h,(scale*96.) as u32);
    if factor < scale { unsafe { std::env::set_var("SLINT_SCALE_FACTOR",factor.to_string()); } }
}
#[cfg(windows)]
pub fn fit_display() {
    use windows_sys::Win32::{
        Foundation::RECT,
        UI::WindowsAndMessaging::{SPI_GETWORKAREA, SystemParametersInfoW},
    };
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetDpiForSystem() -> u32;
        fn SetThreadDpiAwarenessContext(context: isize) -> isize;
    }
    let mut area = RECT::default();
    let (ok, dpi) = unsafe {
        let old = SetThreadDpiAwarenessContext(-4);
        if old == 0 {
            return;
        }
        let ok = SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut area).cast(), 0);
        let dpi = GetDpiForSystem();
        SetThreadDpiAwarenessContext(old);
        (ok, dpi)
    };
    if ok == 0 || dpi == 0 {
        return;
    }
    let desired = std::env::var("SLINT_SCALE_FACTOR")
        .ok()
        .and_then(|v| v.parse::<f32>().ok())
        .filter(|v| *v > 0.)
        .unwrap_or(dpi as f32 / 96.);
    let fit = display_scale(area.right - area.left, area.bottom - area.top, dpi);
    if fit < desired {
        // Windows process environment only. Called on startup before Slint or workers.
        unsafe {
            std::env::set_var("SLINT_SCALE_FACTOR", fit.to_string());
        }
    }
}

fn display_scale(width: i32, height: i32, dpi: u32) -> f32 {
    let factor = dpi as f32 / 96.;
    ((width as f32 - 24. * factor) / 1060.)
        .min((height as f32 - 56. * factor) / 728.)
        .max(0.5)
}

#[cfg(test)]
#[test]
fn work_area_matrix() {
    for (w, h) in [
        (1280, 720),
        (1366, 768),
        (1600, 900),
        (1920, 1080),
        (2560, 1440),
    ] {
        for dpi in [96, 120, 144, 168, 192] {
            let f = dpi as f32 / 96.;
            let work = h - (48. * f) as i32;
            let fit = display_scale(w, work, dpi).min(f);
            assert!(1060. * fit + 24. * f <= w as f32 + 0.01);
            assert!(728. * fit + 56. * f <= work as f32 + 0.01);
        }
    }
}
fn sections(q: &str) -> Vec<i32> {
    let q = q.trim().to_lowercase();
    let tags = [
        (
            0,
            "общие запуск язык трей компактный закрывать автозапуск general startup language tray compact windows",
        ),
        (
            8,
            "подключение обрыв сон адаптер повтор резерв избранное socks5 connection reconnect wake retry fallback launch",
        ),
        (
            7,
            "сеть прокси порт пароль логин network proxy socks5 http password port username",
        ),
        (1, "tun mtu discord zapret дискорд запрет туннель выборочный россия рф vpn chatgpt распознавание доменов sniffing domain detection selective russia"),
        (17,"сервисы services youtube twitch telegram openai chatgpt codex claude gemini steam minecraft github spotify vesktop discord дискорд сервисы игры"),
        (9, "dns doh https fakedns cloudflare google quad9 перехват"),
        (
            2,
            "приложения раздельный туннель исключения apps split tunnel exe",
        ),
        (
            10,
            "маршрутизация правила обход локальных сетей routing lan bypass rules",
        ),
        (11, "подписки subscriptions hwid user-agent"),
        (
            12,
            "безопасность фильтры утечек имена в трее privacy security ipv6 wfp",
        ),
        (
            4,
            "оформление тема размер масштаб цвет фон шрифт меню акцент график appearance style theme wallpaper scale font accent",
        ),
        (
            5,
            "анимации пружина частицы батарея экономия motion animation speed fps battery",
        ),
        (13, "горячие клавиши shortcuts hotkeys ctrl alt"),
        (14, "уведомления notifications windows"),
        (
            15,
            "игровой режим game gaming производительность ресурсы монитор проверки тайм-аут performance cpu ram tcp timeout",
        ),
        (3, "обновления версии updates xray geoip geosite"),
        (
            6,
            "данные резервная копия журнал кэш восстановить data restore backup cache log dpapi",
        ),
        (16, "о программе версия about version kitsune"),
    ];
    tags.into_iter()
        .filter_map(|(i, text)| {
            q.split_whitespace()
                .all(|word| text.contains(word))
                .then_some(i)
        })
        .collect()
}

#[cfg(test)]
#[test]
fn bilingual_search() {
    let mut ids = sections("");
    ids.sort_unstable();
    assert_eq!(ids, (0..18).collect::<Vec<_>>());
    assert_eq!(sections("  ГорЯЧИЕ клавиши "), vec![13]);
    assert_eq!(sections("  MTU  "), vec![1]);
    assert_eq!(sections("Discord Zapret"), vec![1]);
    assert_eq!(sections("DNS HTTPS"), vec![9]);
    assert!(sections("nonexistent").is_empty());
}
