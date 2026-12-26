pub fn bind(u: &App) {
    #[cfg(target_os = "linux")]
    let _ = listen(u);
    let weak = u.as_weak();
    u.window().on_winit_window_event(move |window, event| {
        if let Some(ui) = weak.upgrade() {
            match event {
                WindowEvent::DroppedFile(path) => {
                    if let Some(file) = path.to_str() {
                        ui.invoke_drop_file(file.into());
                    }
                }
                WindowEvent::Resized(size) => {
                    let pause = size.width == 0
                        || size.height == 0
                        || window.is_minimized()
                        || !window.is_visible();
                    if ui.get_paused() != pause {
                        ui.set_paused(pause);
                        ui.invoke_action("visibility".into(), 0);
                    }
                }
                WindowEvent::Focused(true) => {
                    #[cfg(target_os = "linux")]
                    ui.set_conflict(incy());
                    let (battery, reduced, light) = system_style();
                    ui.set_on_battery(battery);
                    ui.set_reduced(reduced);
                    ui.global::<Art>().set_windows_light(light);
                    if !window.is_minimized() && window.is_visible() {
                        ui.set_paused(false);
                    }
                    ui.invoke_action("visibility".into(), 0);
                }
                WindowEvent::ThemeChanged(_) => {
                    ui.global::<Art>().set_windows_light(system_style().2);
                    chrome(&ui);
                }
                _ => {}
            }
        }
        EventResult::Propagate
    });
}
pub fn show(ui: &App) -> R<()> {
    ui.show()?;
    ui.window().set_minimized(false);
    ui.window().with_winit_window(|w| w.focus_window());
    ui.set_paused(false);
    chrome(ui);
    Ok(())
}
