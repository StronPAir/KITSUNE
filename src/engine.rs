use super::*;
pub(crate) mod selective;
pub(crate) mod services;
pub(crate) use selective::mode as discord_mode;
use std::io::{BufWriter, Write};
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
use std::process::{Child, ChildStdin, Stdio};

#[cfg(windows)]
pub fn cmd(s: impl AsRef<std::ffi::OsStr>) -> Command {
    use std::os::windows::process::CommandExt;
    let mut c = Command::new(s);
    c.creation_flags(0x08000000);
    c
}

pub use crate::native::incy;
#[cfg(target_os="linux")]
#[path="linux/engine.rs"]
mod linux;
#[cfg(target_os="linux")]
#[path="linux/zapret.rs"]
pub(crate) mod zapret;
#[cfg(target_os="linux")]
pub use linux::{check, start, cmd, preflight};

pub fn config(v: &V, i: usize) -> R<V> {
    Batch::new(v).config(v, &v["servers"][i])
}

// A snapshot lives for one validation batch. A new connection always reads
// fresh data, including after a change to the running nfqws or its lists.
pub struct Batch(Vec<V>);
impl Batch {
    pub fn new(_v: &V) -> Self {
        #[cfg(target_os="linux")]
        if _v["prefs"]["ruSplit"] == true {return Self(zapret::active())}
        Self(Vec::new())
    }

    pub fn config(&self, v: &V, server: &V) -> R<V> {
        let mut c = store::config_json(server)?;
        let _direct = configure_with(&mut c, v, server, &self.0)?;
        #[cfg(target_os="linux")]
        if let Some(tag) = _direct
            && v["prefs"]["shortDirectUdpV6"] != false {
            linux::direct_udp(&mut c, &tag)?;
        }
        Ok(c)
    }
}

pub fn doh_url(text: &str) -> R<String> {
    let url = import::https(text)?;
    if text.contains('#') || url.path() == "/" || text.len() > 2048 {
        return Err("DoH URL".into());
    }
    Ok(url.to_string())
}

#[cfg(test)]
fn configure(c: &mut V, v: &V, server: &V) -> R<()> {
    configure_with(c,v,server,&[]).map(|_| ())
}

fn configure_with(c: &mut V, v: &V, server: &V, zapret: &[V]) -> R<Option<String>> {
    import::sanitize(c)?;
    if !c["routing"].is_null() && !c["routing"].is_object() {
        return Err("invalid Xray configuration".into());
    }
    let prefs = &v["prefs"];
    let fake = prefs["fakeDnsV4"] == true;
    let intercept = prefs["captureDnsV4"] == true;
    let doh = prefs["xrayDohV4"].as_str().filter(|s| !s.is_empty());
    if intercept && (!c["dns"].is_null() || !c["fakedns"].is_null() || !c["fakeDns"].is_null()) {
        return Err("provider DNS takes precedence".into());
    }
    if fake {
        if !intercept || doh.is_some() || prefs["enableSniffing"] == false
            || prefs["perAppProxyEnabled"] == true || prefs["blockIpv6V4"] == true {
            return Err("incompatible FakeDNS settings".into());
        }
        c["dns"] = json!({"servers":["fakedns"],"queryStrategy":"UseIPv4"});
        c["fakedns"] = json!({"ipPool":"198.18.0.0/15","poolSize":4096});
    } else if c["dns"].is_null() {
        if let Some(url) = doh {
            c["dns"] = json!({"servers":[doh_url(url)?]});
        } else if intercept {
            return Err("DNS resolver required".into());
        }
    }
    let dns = prefs["vpnDns"]
        .as_str()
        .unwrap_or("1.1.1.1")
        .split(',')
        .map(str::trim)
        .collect::<Vec<_>>();
    let mtu = prefs["tunMtu"].as_u64().unwrap_or(1280);
    if !(1280..=9000).contains(&mtu) || dns.iter().any(|x| x.parse::<std::net::IpAddr>().is_err()) {
        return Err("TUN settings".into());
    }
    let mut tun = json!({
        "name":"KITSUNE", "mtu":mtu, "gateway":["172.28.91.1/30","fd80:7744::1/126"],
        "dns":dns,"autoSystemRoutingTable":["0.0.0.0/0","::/0"],"autoOutboundsInterface":"auto"
    });
    #[cfg(target_os="linux")]
    linux::tunnel(&mut tun,c,v,&dns);
    #[cfg(windows)]
    if v["kill"] == true {
        tun["autoSystemWfpBlockLeak"] = json!(["dns", "misconfigtun"])
    }
    c["inbounds"] = json!([{
        "tag":"tun-in","protocol":"tun","settings":tun,
        "sniffing":{"enabled":prefs["enableSniffing"]!=false,
                    "destOverride":["http","tls","quic"],"routeOnly":true}
    }]);
    if fake {
        c["inbounds"][0]["sniffing"] = json!({"enabled":true,"destOverride":["fakedns"],"routeOnly":false});
    }
    let mut priority = Vec::new();
    let mut direct=None;
    if prefs["ruSplit"] == true {
        if prefs["enableSniffing"] == false {return Err("sniffing required".into())}
        // Preserve the application's actual CDN endpoint. FakeDNS requires
        // destination replacement to turn its synthetic IP back into a host.
        c["inbounds"][0]["sniffing"]["routeOnly"]=(!fake).into();
        let (first, tag) = selective::selective(c, prefs, zapret)?;
        priority=first;
        direct=Some(tag);
    }
    proxies::append(c, v)?;
    c["log"] = json!({"loglevel":"warning"});
    #[cfg(target_os="linux")]
    let mut effective;
    #[cfg(target_os="linux")]
    let prefs = if v["kill"] == true {
        effective = prefs.clone();
        effective["captureDnsV4"] = true.into();
        &effective
    } else {
        prefs
    };
    merge_routes(c, prefs, routes::rules_for(v, &server["subscriptionId"])?, priority)?;
    Ok(direct)
}

// Names like "direct" in a subscription need not refer to a freedom outbound.
fn unused(outs: &[V], base: &str) -> String {
    let mut tag = base.to_owned();
    let mut n = 0;
    while outs.iter().any(|out| out["tag"] == tag) {
        n += 1;
        tag = format!("kitsune-{base}-{n}");
    }
    tag
}

fn helper(outs: &mut Vec<V>, tag: &str, protocol: &str, selectors: &[String]) -> R<String> {
    // A provider can attach redirects, detours or socket settings even
    // to a correctly named freedom. Reuse only an unconfigured helper.
    if let Some(name) = outs.iter().find_map(|o| {
        let name = o["tag"].as_str()?;
        (o["protocol"] == protocol && o.as_object()?.len() == 2
            && !name.is_empty() && !selectors.iter().any(|s| name.starts_with(s.as_str()))
            && (name == tag || name.starts_with(&format!("kitsune-{tag}-"))))
            .then_some(name)
    }) {
        return Ok(name.to_owned());
    }
    let tag = isolated_tag(outs, tag, selectors)?;
    outs.push(json!({"tag":tag, "protocol":protocol}));
    Ok(tag)
}

fn isolated_tag(outs: &[V], base: &str, selectors: &[String]) -> R<String> {
    ["", "@", "~", "_", "#"]
        .into_iter()
        .map(|prefix| unused(outs, &format!("{prefix}{base}")))
        .find(|tag| !selectors.iter().any(|prefix| tag.starts_with(prefix.as_str())))
        .ok_or_else(|| "local tag overlaps provider selector".into())
}

fn proxy_target(outs: &mut [V], balancers: &[String], selectors: &[String], r: &mut V) -> R<()> {
    if let Some(tag) = balancers.first() {
        r.as_object_mut()
            .ok_or("invalid rule")?
            .remove("outboundTag");
        r["balancerTag"] = tag.as_str().into();
    } else {
        let i = outs
            .iter()
            .position(|o| {
                !matches!(
                    o["protocol"].as_str(),
                    None | Some("freedom" | "blackhole" | "dns" | "loopback")
                )
            })
            .ok_or("no proxy outbound")?;
        if outs[i]["tag"].as_str().is_none_or(str::is_empty) {
            outs[i]["tag"] = isolated_tag(outs, "kitsune-proxy", selectors)?.into();
        }
        r["outboundTag"] = outs[i]["tag"].clone();
    }
    Ok(())
}

fn merge_routes(c: &mut V, p: &V, custom: &[V], priority: Vec<V>) -> R<()> {
    let balancers = c["routing"]["balancers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|b| b["tag"].as_str())
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let enabled = p["perAppProxyEnabled"] == true;
    let apps = p["perAppProxyApps"].as_array().filter(|a| !a.is_empty());
    let only = enabled && p["perAppProxyMode"] == "only";
    let sniffing = if only {
        c["inbounds"][0]["tag"] = "kitsune-split".into();
        c["inbounds"][0]
            .as_object_mut()
            .ok_or("TUN")?
            .remove("sniffing")
    } else {
        None
    };
    // Keep local outbounds out of both load balancing and provider probes.
    let selectors = c["routing"]["balancers"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|b| &b["selector"])
        .chain([&c["observatory"]["subjectSelector"], &c["burstObservatory"]["subjectSelector"]])
        .flat_map(|v| v.as_array().into_iter().flatten())
        .filter_map(V::as_str)
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let outs = c["outbounds"].as_array_mut().ok_or("outbounds")?;
    if outs.is_empty()
        || outs
            .iter()
            .any(|o| o["protocol"].as_str().is_none_or(str::is_empty))
    {
        return Err("invalid outbound".into());
    }
    let mut prefix = Vec::with_capacity(custom.len() + 3);
    if enabled
        && apps.is_some_and(|a| {
            a.iter()
                .any(|s| s.as_str().is_none_or(|s| s.trim().is_empty()))
        })
    {
        return Err("invalid process".into());
    }
    let mut ips = p["excludedRoutes"]
        .as_str()
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    if p["bypassLanV4"] == true {
        ips.extend(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"]);
    }
    let wants = |tag: &str| custom.iter().any(|r| r["enabled"] != false && r["outboundTag"] == tag);
    let direct = if only || (enabled && apps.is_some()) || !ips.is_empty() || wants("direct") {
        helper(outs, "direct", "freedom", &selectors)?
    } else {
        String::new()
    };
    let block = if wants("block") || p["blockIpv6V4"] == true {
        helper(outs, "block", "blackhole", &selectors)?
    } else {
        String::new()
    };

    if p["captureDnsV4"] == true {
        let dns_tag = isolated_tag(outs, "kitsune-dns", &selectors)?;
        outs.push(json!({"tag":dns_tag,"protocol":"dns","settings":{}}));
        let tag = if only { "kitsune-split" } else { "tun-in" };
        prefix.push(json!({"type":"field","inboundTag":[tag],
            "network":"tcp,udp","port":"53","outboundTag":dns_tag}));
    }
    // Keep both system routes. Dropping the IPv6 route would let traffic
    // bypass the tunnel. This rule matches literal IPv6 destinations only.
    if p["blockIpv6V4"] == true {
        prefix.push(json!({"type":"field","ip":["::/0"],"outboundTag":block}));
    }
    // Xray loopback preserves provider routing for selected applications.
    // The second pass has a different inbound tag, so it cannot re-enter
    // the local split selector. Other processes bypass the tunnel.
    if only {
        let apps = apps.ok_or("empty process allowlist")?;
        let relay = isolated_tag(outs, "kitsune-app", &selectors)?;
        outs.push(json!({"tag":relay,"protocol":"loopback",
            "settings":{"inboundTag":"tun-in","sniffing":sniffing}}));
        prefix.push(json!({"type":"field","inboundTag":["kitsune-split"],"process":apps,"outboundTag":relay}));
        prefix.push(json!({"type":"field","inboundTag":["kitsune-split"],"outboundTag":direct}));
    }
    // A later deny may be the fallback of an allowlist. Never move it
    // ahead of the preceding exceptions, even for unrelated applications.
    let mut insert_at = prefix.len();
    for rule in custom {
        routes::validate(rule)?;
        if rule["enabled"] == false {
            continue;
        }
        let mut r = rule.clone();
        let fields = r.as_object_mut().ok_or("rule")?;
        fields.remove("enabled");
        fields.remove("group");
        if let Some(tag) = r["balancerTag"].as_str() {
            if !balancers.iter().any(|t| t == tag) {
                return Err("unknown balancer".into());
            }
        } else {
            match r["outboundTag"].as_str() {
                Some("proxy") => proxy_target(outs, &balancers, &selectors, &mut r)?,
                Some("direct") => r["outboundTag"] = direct.as_str().into(),
                Some("block") => r["outboundTag"] = block.as_str().into(),
                Some(tag) if outs.iter().any(|o| o["tag"] == tag && o["protocol"] != "loopback") => (),
                _ => return Err("unknown outbound".into()),
            }
        }
        prefix.push(r);
        if rule["outboundTag"] == "block" {
            insert_at = prefix.len();
        }
    }
    if !priority.is_empty() {
        prefix.splice(insert_at..insert_at, priority);
    }
    if !ips.is_empty() {
        prefix.push(json!({"type":"field","ip":ips,"outboundTag":direct}));
    }
    if enabled
        && p["perAppProxyMode"] == "bypass"
        && let Some(apps) = apps
    {
        prefix.push(json!({"type":"field","process":apps,"outboundTag":direct}));
    }

    let rules = &mut c["routing"]["rules"];
    if !rules.is_null() {
        prefix.append(rules.as_array_mut().ok_or("rules")?);
    }
    *rules = V::Array(prefix);
    Ok(())
}

#[cfg(windows)]
fn binary() -> R<PathBuf> {
    #[cfg(test)]
    {
        let exe =
            PathBuf::from(std::env::var_os("KITSUNE_TEST_XRAY").ok_or("test Xray not configured")?);
        let root = env!("CARGO_MANIFEST_DIR");
        // Wine exposes the isolated Linux build tree under its Z: drive.
        let root = if root.starts_with('/') { format!("Z:{root}") } else { root.to_owned() };
        let expected = PathBuf::from(root).join("target/windows/runtime/xray.exe");
        if !exe.is_absolute() || exe != expected || exe.symlink_metadata()?.file_type().is_symlink() {
            return Err("isolated test path required".into());
        }
        Ok(exe)
    }
    #[cfg(not(test))]
    {
        Ok(std::env::current_exe()?.with_file_name("xray.exe"))
    }
}

#[cfg(windows)]
fn spawn(test: bool) -> R<Child> {
    if !test && (cfg!(test) || incy()) {
        return Err("tunnel unavailable".into());
    }
    let exe = binary()?;
    let mut x = cmd(&exe);
    x.current_dir(exe.parent().ok_or("Xray folder")?).arg("run");
    if test {
        x.arg("-test");
    }
    Ok(x.args(["-c", "stdin:"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?)
}

fn feed(pipe: ChildStdin, config: &V) -> bool {
    let mut writer = BufWriter::new(pipe);
    serde_json::to_writer(&mut writer, config).is_ok() && writer.flush().is_ok()
}

#[cfg(windows)]
pub struct Sidecar {
    child: Child,
    _lifetime: std::os::windows::io::OwnedHandle,
}
#[cfg(windows)]
impl std::ops::Deref for Sidecar {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.child
    }
}
#[cfg(windows)]
impl std::ops::DerefMut for Sidecar {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}
#[cfg(windows)]
fn contain(child: &Child) -> R<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::JobObjects::*;
    // The unnamed, non-inheritable job belongs only to this launch. Assign it
    // before sending the configuration so a crash cannot leave a live tunnel.
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }
        let lifetime = OwnedHandle::from_raw_handle(job);
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            std::mem::size_of_val(&info) as u32,
        ) == 0
            || AssignProcessToJobObject(job, child.as_raw_handle()) == 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(lifetime)
    }
}
#[cfg(windows)]
pub fn start(c: &V, test: bool) -> R<Sidecar> {
    let mut child = spawn(test)?;
    let lifetime = match contain(&child) {
        Ok(job) => job,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    let mut sidecar = Sidecar {
        child,
        _lifetime: lifetime,
    };
    let pipe = sidecar.stdin.take().ok_or("Xray stdin")?;
    // Closing this launch's job unblocks the pipe even if the core never reads it.
    std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new().spawn_scoped(scope, move || {
            let _ = tx.send(feed(pipe, c));
        })?;
        if rx.recv_timeout(Duration::from_secs(20)) != Ok(true) {
            drop(sidecar);
            return Err("Xray input".into());
        }
        Ok(sidecar)
    })
}

#[cfg(windows)]
pub fn check(c: &V) -> R<()> {
    use windows_sys::Win32::System::Threading::WaitForSingleObject;
    let mut child = spawn(true)?;
    let stdin = child.stdin.take();
    // Bound the write as well as the wait. Only the handle returned by our
    // own "-test" spawn is ever closed or terminated on a timeout.
    let ok = std::thread::scope(|scope| {
        let writer = std::thread::Builder::new()
            .spawn_scoped(scope, move || stdin.is_some_and(|pipe| feed(pipe, c)));
        // SAFETY: child owns this handle until after the wait completes.
        if writer.is_err() || unsafe { WaitForSingleObject(child.as_raw_handle(), 20_000) } != 0 {
            let _ = child.kill();
        }
        child.wait().is_ok_and(|s| s.success()) && writer.is_ok_and(|h| h.join().unwrap_or(false))
    });
    if !ok {
        return Err("Xray -test failed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
