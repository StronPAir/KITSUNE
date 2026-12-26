use super::*;
use std::{
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Stdio},
};

const TUN: &str = "/sys/class/net/ks_tun";
pub fn elevated() -> bool {
    Path::new("/usr/bin/pkexec").is_file()
}
pub fn adapter_exists() -> R<bool> {
    Ok(Path::new(TUN).try_exists()?)
}
// Xray creates the interface before installing its four split defaults.
// /proc uses little endian IPv4 on x86_64 and network byte order for IPv6.
#[cfg(test)]
fn routes_ready(v4: &str, v6: &str) -> bool {
    ready(v4.as_bytes(), v6.as_bytes())
}
fn ready(mut v4: impl BufRead, mut v6: impl BufRead) -> bool {
    let mut line = String::with_capacity(168);
    let mut found = 0u8;
    while found != 3 {
        line.clear();
        if !matches!(v4.read_line(&mut line), Ok(1..)) {
            return false;
        }
        let mut fields = line.split_ascii_whitespace();
        if fields.next() != Some("ks_tun") {
            continue;
        }
        let dst = fields.next();
        if fields.nth(5) != Some("00000080") {
            continue;
        }
        found |= match dst {
            Some("00000000") => 1,
            Some("00000080") => 2,
            _ => 0,
        };
    }
    while found != 15 {
        line.clear();
        if !matches!(v6.read_line(&mut line), Ok(1..)) {
            return false;
        }
        let mut fields = line.split_ascii_whitespace();
        let dst = fields.next();
        if fields.next() != Some("01") || fields.next_back() != Some("ks_tun") {
            continue;
        }
        found |= match dst {
            Some("00000000000000000000000000000000") => 4,
            Some("80000000000000000000000000000000") => 8,
            _ => 0,
        };
    }
    true
}

#[test]
fn partial_or_foreign_routes_are_not_ready() {
    let v4 = "ks_tun 00000000 0 1 0 0 1 00000080\nks_tun 00000080 0 1 0 0 1 00000080";
    let v6 = "00000000000000000000000000000000 01 0 ks_tun\n80000000000000000000000000000000 01 0 ks_tun";
    assert!(routes_ready(v4, v6));
    assert!(!routes_ready(&v4.replace("00000080", "FFFFFFFF"), v6));
    assert!(!routes_ready(v4, &v6.replacen("ks_tun", "dummy0", 1)));
}

pub fn traffic() -> Option<(u64, u64)> {
    if !Path::new(TUN).exists()
        || !ready(
            BufReader::with_capacity(2048, fs::File::open("/proc/net/route").ok()?),
            BufReader::with_capacity(2048, fs::File::open("/proc/net/ipv6_route").ok()?),
        )
    {
        return None;
    }
    let read = |key| {
        fs::read_to_string(format!("{TUN}/statistics/{key}_bytes"))
            .ok()?
            .trim()
            .parse()
            .ok()
    };
    Some((read("rx")?, read("tx")?))
}
// Linux delivers PR_SET_PDEATHSIG when the thread that spawned the child
// exits. Keep that thread alive beyond the short-lived Connect job.
pub struct Session(Child, std::sync::mpsc::Sender<()>);
impl Session {
    pub fn new(c: &V) -> R<Self> {
        if adapter_exists()? || native::incy() {
            return Err("adapter busy".into());
        }
        let (created, receive) = std::sync::mpsc::sync_channel(0);
        let (release, lifetime) = std::sync::mpsc::channel();
        let config = c.clone();
        std::thread::Builder::new()
            .name("kitsune-session".into())
            .spawn(move || {
                if let Ok(mut child) = engine::start(&config) {
                    drop(config);
                    match created.send(child) {
                        Ok(()) => {
                            let _ = lifetime.recv();
                        }
                        Err(e) => {
                            child = e.0;
                            let _ = child.kill();
                            let _ = child.wait();
                        }
                    }
                }
            })?;
        Ok(Self(receive.recv()?, release))
    }
    pub fn pid(&self) -> Option<u32> {
        Some(self.0.id())
    }
    pub fn xray_started(&self) -> bool {
        fs::read_to_string(format!("/proc/{}/comm", self.0.id()))
            .is_ok_and(|name| name.trim() == "xray")
    }
    pub fn running(&mut self) -> bool {
        !native::incy() && matches!(self.0.try_wait(), Ok(None))
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            unsafe {
                libc::kill(self.0.id() as i32, libc::SIGTERM);
            }
            for _ in 0..40 {
                if matches!(self.0.try_wait(), Ok(Some(_))) {
                    let _ = self.1.send(());
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
        let _ = self.1.send(());
    }
}
pub fn verify() -> R<()> {
    let _lock = native::exclusive()?;
    let v = store::load()?;
    if !v["servers"][index(&v)].is_object() {
        println!("KITSUNE · пустой каталог");
        return Ok(());
    }
    let config = engine::config(&v, index(&v))?;
    engine::check(&config)?;
    println!(
        "KITSUNE · {} профилей · Xray OK · выборочный VPN {}",
        v["servers"].as_array().map_or(0, Vec::len),
        v["prefs"]["ruSplit"]
    );
    Ok(())
}
pub fn update(what: &str, ui: slint::Weak<App>) -> R<String> {
    let mut child = Command::new("/usr/bin/python3")
        .args(["-I", "-c", include_str!("update.py"), what])
        .arg(std::env::current_exe()?.parent().ok_or("app dir")?)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    // Always reap our helper, including on malformed output. Never
    // interrupt the replacement/rollback phase to report a UI error.
    let result = (|| -> R<String> {
        let mut result = String::new();
        let mut previous = None;
        for line in BufReader::new(child.stdout.take().ok_or("stdout")?).lines() {
            let text = line?;
            if let Ok(n @ 0..=100) = text.parse::<i32>() {
                if previous != Some(n) {
                    previous = Some(n);
                    let _ = ui.upgrade_in_event_loop(move |u| u.set_download_percent(n));
                }
            } else {
                result = text
            }
        }
        Ok(result)
    })();
    match child.wait()?.code() {
        Some(0) => result,
        Some(42) if what == "xray" => Err("incompatible-xray".into()),
        _ => Err("update".into()),
    }
}

// Explicit user action only. Never fall back to an unbound socket if the
// tunnel disappears. HEAD carries no account credentials or profile data.
pub fn https() -> bool {
    Command::new("/usr/bin/curl")
        .args([
            "-q",
            "--noproxy",
            "*",
            "--interface",
            "if!ks_tun",
            "--head",
            "--silent",
            "--max-time",
            "8",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "https://chatgpt.com/",
        ])
        .output()
        .is_ok_and(|o| o.status.success() && matches!(o.stdout.as_slice(), [b'2' | b'3', _, _]))
}
