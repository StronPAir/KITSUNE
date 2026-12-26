// Run in linux/isolate.sh + linux/headless.sh, with the same winit and
// softbuffer artifacts used by the client. No vault or network access.
use std::{num::NonZeroU32, sync::Arc};
use winit::{event_loop::EventLoop, window::Window};

fn main() {
    assert_eq!(std::env::var("WAYLAND_DISPLAY").unwrap(), "kitsune-test");
    assert!(std::env::var_os("DISPLAY").is_none());
    assert_eq!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::path::PathBuf::from(std::env::var_os("KITSUNE_TEST_NETNS").unwrap())
    );
    let ev = EventLoop::new().unwrap();
    #[allow(deprecated)]
    let win = Arc::new(ev.create_window(Window::default_attributes()).unwrap());
    let ctx = softbuffer::Context::new(win.clone()).unwrap();
    let mut surface = softbuffer::Surface::new(&ctx, win.clone()).unwrap();
    for (w, h) in [(1060, 728), (410, 620), (1060, 728), (410, 620), (410, 558)] {
        let mut ages = Vec::new();
        for n in 0..4 {
            surface.resize(NonZeroU32::new(w).unwrap(), NonZeroU32::new(h).unwrap()).unwrap();
            let mut buf = surface.buffer_mut().unwrap();
            ages.push(buf.age());
            buf.fill(0x00131821 + n);
            win.pre_present_notify();
            buf.present().unwrap();
        }
        println!("{w}x{h} {ages:?}");
        assert_eq!(ages, [0, 0, 2, 2], "stale or unnecessarily invalidated Wayland buffer");
    }
}
