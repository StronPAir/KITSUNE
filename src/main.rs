#![windows_subsystem = "windows"]
mod appearance;
mod apps;
mod desktop;
mod demo;
mod editor;
mod engine;
mod import;
mod intake;
mod manual;
#[cfg_attr(target_os="linux", path="linux/native.rs")]
mod native;
mod ping;
mod preview;
mod proxies;
mod recovery;
mod routes;
#[cfg_attr(target_os="linux", path="linux/service.rs")]
mod service;
mod settings;
mod stats;
#[cfg_attr(target_os="linux", path="linux/startup.rs")]
mod startup;
mod store;
mod subscriptions;
#[cfg_attr(target_os="linux", path="linux/tray.rs")]
mod tray;
mod worker;
include!("ui.rs");
use base64::Engine;
use serde_json::{Value as V, json};
use slint::{ComponentHandle, Model, ModelRc, SharedString as S, VecModel};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};
use worker::{Done, Job};
type R<T> = Result<T, Box<dyn std::error::Error>>;
fn index(v: &V) -> usize {
    v["selected"].as_u64().unwrap_or_default() as usize
}
fn name(s: &V) -> &str {
    s["name"].as_str().unwrap_or("—")
}
fn tr<'a>(u: &App, ru: &'a str, en: &'a str) -> &'a str {
    if u.get_en() { en } else { ru }
}
fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("--version") => println!("KITSUNE {}", env!("CARGO_PKG_VERSION")),
        Some("--demo") => {
            if demo::run().is_err() {
                std::process::exit(2)
            }
        }
        Some("--preview") => {
            if let Err(e) = preview::run() {
                let _ = fs::write("preview-error.txt", e.to_string());
                std::process::exit(2)
            }
        }
        #[cfg(target_os="linux")]
        Some("--tray-bridge") => {
            if tray::run_notifier().is_err() { std::process::exit(1); }
        }
        #[cfg(target_os="linux")]
        Some("--check") => {
            if service::verify().is_err() {
                eprintln!("KITSUNE: profile or Xray validation failed");
                std::process::exit(1);
            }
        }
        #[cfg(target_os="linux")]
        Some("--show" | "--toggle") => native::signal(),
        #[cfg(windows)]
        Some("--service") => service::run(),
        None | Some("--startup") => {
            if let Err(_error) = desktop::run() {
                #[cfg(target_os="linux")]
                native::report_error();
                #[cfg(windows)]
                unsafe {
                    windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW(
                        std::ptr::null_mut(),
                        windows_sys::w!(
                            "KITSUNE: another instance is open or the profile could not be loaded."
                        ),
                        windows_sys::w!("KITSUNE"),
                        16,
                    );
                }
            }
        }
        _ => std::process::exit(2),
    }
}
