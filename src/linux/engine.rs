use super::*;

pub fn cmd(s: impl AsRef<std::ffi::OsStr>) -> Command {
    if s.as_ref() == r"C:\Windows\System32\curl.exe" {
        Command::new("/usr/bin/curl")
    } else {
        Command::new(s)
    }
}
pub(super) fn tunnel(tun: &mut V, c: &mut V, v: &V, dns: &[&str]) {
    tun["name"] = "ks_tun".into();
    tun["autoSystemRoutingTable"] = json!(["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]);
    if v["kill"] == true || v["prefs"]["captureDnsV4"] == true {
        tun["autoSystemDnsToGateway"] = true.into();
        if c["dns"].is_null() {
            c["dns"] = json!({"servers":dns})
        }
    }
}

fn binary() -> R<PathBuf> {
    if cfg!(test) {
        return Ok(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("linux/dist/xray"));
    }
    Ok(std::env::current_exe()?.with_file_name("xray"))
}
// Do not block on a full pipe while the user is responding to Polkit.
// The anonymous file has no on-disk path and is inherited only as stdin.
fn input(c: &V) -> R<Stdio> {
    use std::{io::Seek, os::fd::FromRawFd};
    let fd = unsafe { libc::memfd_create(c"kitsune".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut file = unsafe { fs::File::from_raw_fd(fd) };
    serde_json::to_writer(&mut file, c)?;
    file.rewind()?;
    Ok(file.into())
}
fn spawn(test: bool, stdin: Stdio) -> R<Child> {
    let exe = binary()?;
    let mut cmd = if test {
        Command::new(exe)
    } else {
        if cfg!(test) || incy() {
            return Err("tunnel unavailable".into());
        }
        let mut p = Command::new("/usr/bin/pkexec");
        p.args([
            "--disable-internal-agent",
            "/usr/bin/setpriv",
            "--reuid",
            &unsafe { libc::getuid() }.to_string(),
            "--regid",
            &unsafe { libc::getgid() }.to_string(),
            "--clear-groups",
            "--inh-caps=+net_admin",
            "--ambient-caps=+net_admin",
            "--bounding-set=-all,+net_admin",
            "--no-new-privs",
            "--pdeathsig",
            "SIGTERM",
        ])
        .arg(exe);
        p
    };
    cmd.arg("run");
    if test {
        cmd.arg("-test");
    }
    Ok(cmd
        .args(["-format", "json", "-c", "stdin:"])
        .stdin(stdin)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?)
}

pub fn start(c: &V) -> R<Child> {
    spawn(false, input(c)?)
}

// A stalled -test may never drain stdin. Start the deadline before
// writing, and reap only the validation process created by this call.
fn validate_child(
    mut child: Child,
    c: &V,
    timeout: Duration,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> R<()> {
    let started = Instant::now();
    let input = child.stdin.take();
    std::thread::scope(|scope| {
        let writer = std::thread::Builder::new()
            .spawn_scoped(scope, move || input.is_some_and(|pipe| feed(pipe, c)));
        let mut finished = false;
        while writer.is_ok()
            && started.elapsed() < timeout
            && !cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire))
        {
            match child.try_wait() {
                Ok(Some(_)) => {
                    finished = true;
                    break;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(25)),
                Err(_) => break,
            }
        }
        if !finished {
            let _ = child.kill();
        }
        let status = child.wait()?;
        let sent = writer.is_ok_and(|handle| handle.join().unwrap_or(false));
        if !finished || !sent || !status.success() {
            return Err("Xray -test failed or timed out".into());
        }
        Ok(())
    })
}

pub fn check(c: &V) -> R<()> {
    validate_child(
        spawn(true, Stdio::piped())?,
        c,
        Duration::from_secs(20),
        None,
    )
}

pub fn preflight(c: &V, cancel: &std::sync::atomic::AtomicBool) -> R<()> {
    validate_child(
        spawn(true, Stdio::piped())?,
        c,
        Duration::from_secs(20),
        Some(cancel),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validation_timeout_includes_blocked_stdin() -> R<()> {
        let child = Command::new("/usr/bin/sleep")
            .arg("5")
            .stdin(Stdio::piped())
            .spawn()?;
        let started = Instant::now();
        let data = V::String("x".repeat(2 * 1024 * 1024));
        assert!(validate_child(child, &data, Duration::from_millis(150), None).is_err());
        assert!(started.elapsed() < Duration::from_secs(4));
        Ok(())
    }

    #[test]
    fn large_launch_input_is_seekable_and_complete() -> R<()> {
        let data = json!({"payload":"a".repeat(1024*1024)});
        let out = Command::new("/usr/bin/cat").stdin(input(&data)?).output()?;
        assert!(out.status.success());
        assert_eq!(serde_json::from_slice::<V>(&out.stdout)?, data);
        Ok(())
    }

    pub(super) fn demo() -> R<V> {
        let mut c = json!({"outbounds":[{"protocol":"trojan","tag":"vpn","settings":{"servers":[{"address":"demo.invalid","port":443,"password":"test"}]}}],
            "routing":{"rules":[{"type":"field","network":"tcp,udp","outboundTag":"vpn"}]}});
        let v = json!({"prefs":{"ruSplit":true},"rules":[
            {"domain":["domain:forced.example"],"outboundTag":"proxy"}]});
        configure(&mut c, &v, &V::Null)?;
        Ok(c)
    }
    #[test]
    fn split_priority() -> R<()> {
        let c = demo()?;
        let rules = c["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["outboundTag"], "direct");
        assert_eq!(rules[0]["domain"][0], "geosite:discord");
        assert_eq!(rules[1]["outboundTag"], "direct");
        assert_eq!(rules[2]["outboundTag"], "vpn");
        assert_eq!(rules[1]["network"], "tcp,udp");
        assert_eq!(rules[2]["domain"][0], "domain:forced.example");
        assert_eq!(rules.last().unwrap()["outboundTag"], "vpn");
        assert_eq!(c["inbounds"][0]["sniffing"]["routeOnly"], true);
        assert_eq!(c["inbounds"][0]["sniffing"]["enabled"], true);
        Ok(())
    }
    #[test]
    #[ignore = "use linux/isolate.sh with --test-threads=1"]
    fn isolated_discord_processes() -> R<()> {
        assert_eq!(
            fs::read_link("/proc/self/ns/net")?.into_os_string(),
            std::env::var_os("KITSUNE_TEST_NETNS").ok_or("linux/isolate.sh required")?
        );
        assert!(std::path::Path::new("/sys/class/net/dummy0").exists() && !incy());
        assert_eq!(fs::read_dir("/sys/class/net")?.count(), 2);
        let mut c = demo()?;
        // Make the fallback observably different from the Discord exception.
        c["outbounds"][0] = json!({"protocol":"blackhole","tag":"vpn"});
        c["routing"]["rules"].as_array_mut().ok_or("rules")?.insert(
            2,
            json!({"type":"field","network":"tcp,udp","outboundTag":"vpn"}),
        );
        let mut child = Command::new("/usr/bin/python3")
            .arg("-I")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("linux/test-discord.py"))
            .stdin(Stdio::piped())
            .spawn()?;
        let sent = child.stdin.take().is_some_and(|pipe| feed(pipe, &c));
        assert!(child.wait()?.success() && sent);
        Ok(())
    }

    #[test]
    #[ignore = "use linux/isolate.sh"]
    fn isolated_tun() -> R<()> {
        assert_eq!(
            fs::read_link("/proc/self/ns/net")?.into_os_string(),
            std::env::var_os("KITSUNE_TEST_NETNS").ok_or("linux/isolate.sh required")?
        );
        assert!(std::path::Path::new("/sys/class/net/dummy0").exists() && !incy());
        assert_eq!(fs::read_dir("/sys/class/net")?.count(), 2);
        let mut c = demo()?;
        let local = json!({"localProxiesV4":{"socks":true,"http":true,
            "socksPort":18080,"httpPort":18081,"user":"fixture","password":"only-for-test"}});
        proxies::append(&mut c, &local)?;
        check(&c)?;
        c["outbounds"] = json!([{"protocol":"blackhole","tag":"direct"},{"protocol":"blackhole","tag":"vpn","settings":{"response":{"type":"http"}}}]);
        let mut child = Command::new(binary()?)
            .args(["run", "-format", "json", "-c", "stdin:"])
            .stdin(Stdio::piped())
            .spawn()?;
        assert!(feed(child.stdin.take().unwrap(), &c));
        let result = std::panic::catch_unwind(|| {
            std::thread::sleep(Duration::from_secs(2));
            assert!(service::traffic().is_some());
            for dst in ["1.1.1.1", "210.1.1.1", "2606:4700:4700::1111"] {
                let out = Command::new("ip")
                    .args(["route", "get", dst])
                    .output()
                    .unwrap();
                assert!(String::from_utf8_lossy(&out.stdout).contains("ks_tun"));
            }
            for proxy in ["socks5h://127.0.0.1:18080", "http://127.0.0.1:18081"] {
                let out = Command::new("/usr/bin/curl")
                    .args([
                        "-q",
                        "--noproxy",
                        "",
                        "--proxy",
                        proxy,
                        "--proxy-user",
                        "fixture:only-for-test",
                        "--max-time",
                        "4",
                        "-so",
                        "/dev/null",
                        "-w",
                        "%{http_code}",
                        "http://chatgpt.com/",
                    ])
                    .output()
                    .unwrap();
                assert_eq!(out.stdout, b"403", "{proxy}");
            }
            assert!(
                !service::https(),
                "a blackhole must never pass the TLS check"
            );
            // The same Russian address must not override an AI hostname.
            // No traffic leaves the namespace: both outbounds are blackholes.
            for (host, addr, vpn) in [
                ("example.invalid", "77.88.8.8", false),
                ("chatgpt.com", "77.88.8.8", true),
                ("example.invalid", "203.0.113.8", true),
            ] {
                let out = Command::new("/usr/bin/curl")
                    .args([
                        "-q",
                        "--noproxy",
                        "*",
                        "-so",
                        "/dev/null",
                        "-w",
                        "%{http_code}",
                        "--max-time",
                        "3",
                        "--resolve",
                        &format!("{host}:80:{addr}"),
                        &format!("http://{host}/"),
                    ])
                    .output()
                    .unwrap();
                if vpn {
                    assert_eq!(out.stdout, b"403", "{host} {addr}");
                } else {
                    assert_eq!(out.status.code(), Some(52), "{host} {addr}");
                }
            }
            for (host, vpn) in [
                ("chatgpt.com", true),
                ("ws.chatgpt.com", true),
                ("auth.openai.com", true),
                ("codex.openai.com", true),
                ("cdn.openaimerge.com", true),
                ("feature.oaistatsig.com", true),
                ("cdn.oaistatic.com", true),
                ("files.oaiusercontent.com", true),
                ("api.openai.com", true),
                ("api.anthropic.com", true),
                ("gemini.google.com", true),
                ("discord.com", false),
                ("ptb.discord.com", false),
                ("canary.discord.com", false),
                ("discord.com.example.org", true),
                ("gateway.discord.gg", false),
                ("cdn.discordapp.com", false),
                ("media.discordapp.net", false),
                ("voice.discord.media", false),
                (
                    "discord-attachments-uploads-prd.storage.googleapis.com",
                    false,
                ),
                ("youtube.com", true),
                ("www.twitch.tv", true),
                ("www.minecraft.net", true),
                ("aistudio.google.com", true),
                ("api.vencord.dev", false),
                ("example.su", false),
                ("xn--e1afmkfd.xn--p1ai", false),
                ("www.ozon.ru", false),
                ("www.avito.ru", false),
                ("claude.ai", true),
                ("yandex.ru", false),
                ("www.google.com", true),
                ("example.com", true),
                ("bank.example.ru", false),
                ("gosuslugi.ru", false),
                ("vk.com", false),
                ("example.ru.invalid", true),
                ("forced.example", true),
            ] {
                let out = Command::new("/usr/bin/curl")
                    .args([
                        "-q",
                        "--noproxy",
                        "*",
                        "-so",
                        "/dev/null",
                        "-w",
                        "%{http_code}",
                        "--max-time",
                        "3",
                        "--resolve",
                        &format!("{host}:80:203.0.113.8"),
                        &format!("http://{host}/"),
                    ])
                    .output()
                    .unwrap();
                if vpn {
                    assert_eq!(out.stdout, b"403", "{host}");
                } else {
                    assert_eq!(out.status.code(), Some(52), "{host}");
                }
            }
        });
        unsafe {
            libc::kill(child.id() as i32, libc::SIGTERM);
        }
        child.wait()?;
        assert!(!service::adapter_exists()?);
        result.unwrap();
        Ok(())
    }
}

#[test]
fn cancellation_reaps_blocked_validator() -> R<()> {
    let child = Command::new("/usr/bin/sleep")
        .arg("5")
        .stdin(Stdio::piped())
        .spawn()?;
    let cancel = std::sync::atomic::AtomicBool::new(true);
    let started = Instant::now();
    let data = V::String("x".repeat(1024 * 1024));
    assert!(validate_child(child, &data, Duration::from_secs(10), Some(&cancel)).is_err());
    assert!(started.elapsed() < Duration::from_secs(4));
    Ok(())
}

// Compile direct UDP separately after all first-match priorities are fixed.
// A shorter inactivity policy on the TUN itself would also affect idle TCP.
// Do not replace provider policy, steal a user level or enroll this outbound
// in a selector used by a balancer or background availability probe.
pub(super) fn direct_udp(c: &mut V, direct: &str) -> R<()> {
    const LEVEL: u64 = 61006;
    fn reserved(v: &V) -> bool {
        match v {
            V::Object(o) => o.iter().any(|(k, v)| {
                (k.eq_ignore_ascii_case("level") || k.eq_ignore_ascii_case("userLevel"))
                    && v == LEVEL
                    || reserved(v)
            }),
            V::Array(a) => a.iter().any(reserved),
            _ => false,
        }
    }
    if c.as_object()
        .is_none_or(|o| o.keys().any(|k| k.eq_ignore_ascii_case("policy")))
        || reserved(&c["outbounds"])
    {
        return Ok(());
    }
    let selectors: Vec<_> = c["routing"]["balancers"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|b| &b["selector"])
        .chain([
            &c["observatory"]["subjectSelector"],
            &c["burstObservatory"]["subjectSelector"],
        ])
        .flat_map(|v| v.as_array().into_iter().flatten())
        .filter_map(V::as_str)
        .map(str::to_owned)
        .collect();
    let outs = c["outbounds"].as_array_mut().ok_or("outbounds")?;
    let Ok(tag) = isolated_tag(outs, "kitsune-udp", &selectors) else {
        return Ok(());
    };
    outs.push(json!({"protocol":"freedom","tag":tag,"settings":{"userLevel":LEVEL}}));
    c["policy"] = json!({"levels":{(LEVEL.to_string()):{"connIdle":45}}});
    let rules = c["routing"]["rules"].as_array_mut().ok_or("rules")?;
    for mut rule in std::mem::take(rules) {
        if rule["outboundTag"] == direct && rule.get("ruleTag").is_none() {
            match rule["network"].as_str() {
                Some("udp") => rule["outboundTag"] = tag.as_str().into(),
                None | Some("tcp,udp" | "udp,tcp")
                    if rule["network"].is_null() || rule["network"].is_string() =>
                {
                    let mut udp = rule.clone();
                    udp["network"] = "udp".into();
                    udp["outboundTag"] = tag.as_str().into();
                    rule["network"] = "tcp".into();
                    rules.push(udp);
                }
                _ => (),
            }
        }
        rules.push(rule);
    }
    Ok(())
}

#[test]
fn separate_udp_preserves_tcp_and_custom_policy() -> R<()> {
    let c = tests::demo()?;
    let mut tuned = c.clone();
    direct_udp(&mut tuned, "direct")?;
    let rows = tuned["routing"]["rules"].as_array().unwrap();
    assert_eq!(rows[0]["network"], "udp");
    assert_eq!(rows[0]["outboundTag"], "kitsune-udp");
    assert_eq!(rows[1]["network"], "tcp");
    assert_eq!(rows[1]["outboundTag"], "direct");
    assert_eq!(rows[0]["domain"], rows[1]["domain"]);
    assert_eq!(rows[2]["process"], rows[3]["process"]);
    let mut custom = c.clone();
    custom["policy"] = json!({"levels":{"0":{"connIdle":120}}});
    let before = custom.clone();
    direct_udp(&mut custom, "direct")?;
    assert_eq!(custom, before);
    Ok(())
}

#[test]
#[ignore = "linux/isolate.sh, bounded direct UDP load"]
fn isolated_direct_load() -> R<()> {
    let server = json!({"fullConfigJson":json!({"outbounds":[{"protocol":"trojan","tag":"vpn","settings":{"servers":[{"address":"demo.invalid","port":443,"password":"test"}]}}]}).to_string()});
    let v = json!({"prefs":{"ruSplit":true},"rules":[
        {"ip":["203.0.113.0/24","2001:db8:2::/64"],"outboundTag":"direct"}]});
    let c = Batch::new(&v).config(&v, &server)?;
    check(&c)?;
    let mut child = Command::new("/usr/bin/python3")
        .arg("-I")
        .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("linux/test-load.py"))
        .arg("--stdin")
        .stdin(input(&c)?)
        .spawn()?;
    assert!(child.wait()?.success());
    Ok(())
}
