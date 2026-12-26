//! Explicit opt-in only. A retry is consumed once and never changes the saved selection.
use super::*;

pub fn target(v: &V) -> usize {
    let current = index(v);
    let node = &v["servers"][current];
    if v["fallbackFavoriteV4"] != true || !subscriptions::enabled(v, node) {
        return current;
    }
    v["servers"].as_array().into_iter().flatten().enumerate()
        .filter(|(i, s)| *i != current && s["favorite"] == true
            && s["subscriptionId"] == node["subscriptionId"]
            && subscriptions::enabled(v, s) && editor::latency(s) != u64::MAX)
        .min_by_key(|(_, s)| editor::latency(s))
        .map_or(current, |(i, _)| i)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_known_favorites_in_same_group() {
        let mut v = json!({"selected":0,"servers":[
            {"subscriptionId":1},
            {"subscriptionId":2,"favorite":true,"tcp":"1 ms"},
            {"subscriptionId":1,"favorite":true},
            {"subscriptionId":1,"tcp":"2 ms"},
            {"subscriptionId":1,"favorite":true,"tcp":"45 ms"},
            {"subscriptionId":1,"favorite":true,"tcp":"35 ms"}]});
        assert_eq!(target(&v), 0);
        v["fallbackFavoriteV4"] = true.into();
        assert_eq!(target(&v), 5);
        assert_eq!(index(&v), 0);
        v["subscriptions"] = json!([{"id":1,"disabled":true}]);
        assert_eq!(target(&v), 0);
    }
}

#[derive(Default)]
pub struct Monitor {
    last: Option<Instant>,
    work: Option<std::thread::JoinHandle<Observation>>,
    baseline: Option<Vec<u32>>,
    candidate: Option<Vec<u32>>,
    failures: u8,
    network: bool,
    socks: Option<u16>,
}
struct Observation {
    links: Option<Vec<u32>>,
    healthy: bool,
}

impl Monitor {
    pub fn new(v: &V) -> Self {
        let proxy = &v["localProxiesV4"];
        let socks = (v["watchSocksV4"] == true && proxy["socks"] == true)
            .then(|| proxy["socksPort"].as_u64().and_then(|n| u16::try_from(n).ok()))
            .flatten().filter(|n| *n >= 1024);
        Self { socks, network: v["retryLinkV4"] == true, ..Default::default() }
    }

    fn observe(&mut self, sample: Observation) -> Option<&'static str> {
        self.failures = if sample.healthy { 0 } else { self.failures.saturating_add(1) };
        if self.failures >= 3 { return Some("watchSocksV4"); }
        if let Some(links) = sample.links.filter(|v| !v.is_empty()) {
            if self.baseline.is_none() {
                self.baseline = Some(links);
            } else if self.baseline.as_ref() == Some(&links) {
                self.candidate = None;
            } else if self.candidate.as_ref() == Some(&links) {
                self.baseline = self.candidate.take();
                return Some("retryLinkV4");
            } else {
                self.candidate = Some(links);
            }
        } else {
            self.candidate = None;
        }
        None
    }

    pub fn tick(&mut self) -> Option<&'static str> {
        if !self.network && self.socks.is_none() { return None; }
        if self.work.as_ref().is_some_and(|h| h.is_finished()) {
            let sample = self.work.take()?.join().ok()?;
            return self.observe(sample);
        }
        if self.work.is_none() && self.last.is_none_or(|t| t.elapsed().as_secs() >= 15) {
            self.last = Some(Instant::now());
            let (network, port) = (self.network, self.socks);
            self.work = std::thread::Builder::new().name("kitsune-health".into()).spawn(move || {
                Observation {
                    links: if network { links() } else { None },
                    healthy: port.is_none_or(|p| handshake(p).is_ok()),
                }
            }).ok();
        }
        None
    }
}

// Negotiate only the authentication method. No credential or destination is sent.
fn handshake(port: u16) -> R<()> {
    use std::io::{Read, Write};
    let timeout = Duration::from_secs(2);
    let mut stream = std::net::TcpStream::connect_timeout(&([127,0,0,1], port).into(), timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(&[5, 1, 2])?;
    let mut method = [0; 2];
    stream.read_exact(&mut method)?;
    if method != [5, 2] { return Err("SOCKS negotiation".into()); }
    Ok(())
}

#[cfg(target_os="linux")]
fn links()->Option<Vec<u32>> {
    let mut active=vec![];
    for dir in fs::read_dir("/sys/class/net").ok()?.flatten(){
        let p=dir.path();
        if !p.join("device").exists() || fs::read_to_string(p.join("operstate")).ok()?.trim()!="up" { continue; }
        active.push(fs::read_to_string(p.join("ifindex")).ok()?.trim().parse().ok()?);
    }
    active.sort_unstable();
    Some(active)
}
#[cfg(windows)]
fn links() -> Option<Vec<u32>> {
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    service::interfaces(|rows| {
        let mut active = rows.iter().filter(|r| matches!(r.Type, 6 | 71 | 243 | 244)
            && r.OperStatus == IfOperStatusUp).map(|r| r.InterfaceIndex).collect::<Vec<_>>();
        active.sort_unstable();
        active
    }).ok()
}

#[cfg(test)]
mod health_tests {
    use super::*;
    #[test]
    fn ignore_flapping_and_missing_links() {
        let mut m = Monitor::default();
        for n in [1,2,1,2,0,2] {
            assert_eq!(m.observe(Observation { links: (n != 0).then_some(vec![n]), healthy: true }), None);
        }
        assert_eq!(m.observe(Observation { links: Some(vec![2]), healthy: true }), Some("retryLinkV4"));
    }
    #[test]
    fn three_consecutive_timeouts_required() {
        let mut m = Monitor::new(&json!({}));
        assert!(!m.network && m.socks.is_none());
        for healthy in [false,false,true,false,false] {
            assert_eq!(m.observe(Observation { links: None, healthy }), None);
        }
        assert_eq!(m.observe(Observation { links: None, healthy: false }), Some("watchSocksV4"));
    }
}
