use super::*;
use std::collections::HashMap;
use std::net::IpAddr;

const CONDITIONS: &[&str] = &[
    "domain",
    "ip",
    "process",
    "port",
    "network",
    "protocol",
    "source",
    "sourceIP",
    "sourcePort",
    "localIP",
    "localPort",
    "inboundTag",
    "user",
    "attrs",
    "localOs",
];

fn atom(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 2048 && !s.contains(char::is_control)
}

fn ports(s: &str) -> bool {
    s.split(',').all(|part| {
        let (a, b) = part.trim().split_once('-').unwrap_or((part, part));
        matches!((a.trim().parse::<u16>(), b.trim().parse::<u16>()),
            (Ok(lo),Ok(hi)) if lo > 0 && lo <= hi)
    })
}

fn cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (a, b) = s.split_once('/').map_or((s, None), |(a, b)| (a, Some(b)));
    let ip = a.parse::<IpAddr>().ok()?;
    let width = if ip.is_ipv4() { 32 } else { 128 };
    let bits = b.map(str::parse::<u8>).transpose().ok()?.unwrap_or(width);
    (bits <= width).then_some((ip, bits))
}

fn contains(addr: IpAddr, net: IpAddr, bits: u8) -> bool {
    match (addr, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            bits == 0 || (a.to_bits() ^ n.to_bits()) >> (32 - bits) == 0
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            bits == 0 || (a.to_bits() ^ n.to_bits()) >> (128 - bits) == 0
        }
        _ => false,
    }
}

fn regex(s: &str) -> Option<regex::Regex> {
    regex::RegexBuilder::new(s)
        .size_limit(512 * 1024)
        .build()
        .ok()
}

fn geo(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.@!".contains(&c))
}

fn domain(s: &str) -> bool {
    if !atom(s) {
        return false;
    }
    match s.split_once(':') {
        Some(("regexp", pat)) => !pat.is_empty() && regex(pat).is_some(),
        Some(("geosite", tag)) => geo(tag),
        Some(("keyword", word)) => atom(word),
        Some(("dotless", word)) => !word.contains('.'),
        Some(("domain" | "full", host)) => {
            !host.contains(['/', ':', '*', ' ']) && url::Host::parse(host).is_ok()
        }
        None => !s.contains(['/', ' ']),
        _ => false,
    }
}

pub(super) fn validate(rule: &V) -> R<()> {
    let obj = rule.as_object().ok_or("rule")?;
    let has_tag = |k: &str| rule[k].as_str().is_some_and(atom);
    if has_tag("outboundTag") == has_tag("balancerTag")
        || !CONDITIONS.iter().any(|k| obj.contains_key(*k))
    {
        return Err("target or condition".into());
    }
    for (key, value) in obj {
        let strings = |test: fn(&str) -> bool| {
            value.as_array().is_some_and(|a| {
                !a.is_empty()
                    && a.iter()
                        .all(|v| v.as_str().is_some_and(|s| atom(s) && test(s)))
            })
        };
        let ok = match key.as_str() {
            "group" | "ruleTag" | "outboundTag" | "balancerTag" => value.as_str().is_some_and(atom),
            "enabled" => value.is_boolean(),
            "type" => value == "field",
            "domain" => strings(domain),
            "ip" | "source" | "sourceIP" | "localIP" => strings(|s| {
                let s = s.strip_prefix('!').unwrap_or(s);
                s.strip_prefix("geoip:")
                    .map_or_else(|| cidr(s).is_some(), geo)
            }),
            "port" | "sourcePort" | "localPort" => {
                value.as_str().is_some_and(ports)
                    || value.as_u64().is_some_and(|p| (1..=65535).contains(&p))
            }
            "network" => matches!(value.as_str(), Some("tcp" | "udp" | "tcp,udp" | "udp,tcp")),
            "attrs" => value
                .as_object()
                .is_some_and(|m| !m.is_empty() && m.values().all(V::is_string)),
            "process" | "inboundTag" | "protocol" | "user" | "localOs" => strings(atom),
            // Subscription rules cannot authorize callbacks, webhooks or arbitrary extensions.
            _ => false,
        };
        if !ok {
            return Err("invalid rule field".into());
        }
    }
    Ok(())
}

pub(super) fn target(r: &V) -> &str {
    r["outboundTag"]
        .as_str()
        .or_else(|| r["balancerTag"].as_str())
        .unwrap_or("—")
}

pub(super) fn summary(r: &V) -> String {
    CONDITIONS
        .iter()
        .filter_map(|k| {
            r.get(*k).map(|v| {
                let text = if let Some(items) = v.as_array() {
                    items
                        .iter()
                        .filter_map(V::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                } else if let Some(s) = v.as_str() {
                    s.to_owned()
                } else {
                    v.to_string()
                };
                format!("{k}  ·  {text}")
            })
        })
        .collect::<Vec<_>>()
        .join("   +   ")
}

// The UI edits a single condition. Compound rules remain losslessly editable as JSON.
const FIELDS: [(&str, &str); 10] = [
    ("domain", ""),
    ("domain", "domain:"),
    ("domain", "full:"),
    ("domain", "keyword:"),
    ("domain", "regexp:"),
    ("ip", ""),
    ("ip", "geoip:"),
    ("domain", "geosite:"),
    ("process", ""),
    ("port", ""),
];

pub(super) fn make(kind: usize, s: &str, dest: usize, balancer: &str, group: &str) -> R<V> {
    let s = s.trim();
    let mut r = json!({"type":"field"});
    match dest {
        0..=2 => r["outboundTag"] = ["proxy", "direct", "block"][dest].into(),
        3 => r["balancerTag"] = balancer.trim().into(),
        _ => return Err("destination".into()),
    }
    if !group.trim().is_empty() {
        r["group"] = group.trim().into();
    }
    match kind {
        10 | 11 => r["network"] = if kind == 10 { "tcp" } else { "udp" }.into(),
        9 => r["port"] = s.into(),
        _ => {
            let (field, prefix) = *FIELDS.get(kind).ok_or("rule type")?;
            let value = if s.starts_with(prefix) {
                s.to_owned()
            } else {
                format!("{prefix}{s}")
            };
            r[field] = json!([value]);
        }
    }
    validate(&r)?;
    Ok(r)
}

pub(super) fn simple_rule(r: &V) -> Option<(i32, &str, i32)> {
    if CONDITIONS.iter().filter(|k| r.get(**k).is_some()).count() != 1 {
        return None;
    }
    let dest = match r["outboundTag"].as_str() {
        Some("proxy") => 0,
        Some("direct") => 1,
        Some("block") => 2,
        None => 3,
        _ => return None,
    };
    if let Some(net) = r["network"].as_str() {
        let kind = match net {
            "tcp" => 10,
            "udp" => 11,
            _ => return None,
        };
        return Some((kind, "", dest));
    }
    if let Some(s) = r["port"].as_str() {
        return Some((9, s, dest));
    }
    for (kind, (key, prefix)) in FIELDS.iter().enumerate().rev() {
        if let Some(arr) = r[*key].as_array()
            && let [v] = arr.as_slice()
            && let Some(s) = v.as_str()?.strip_prefix(prefix)
        {
            return Some((kind as i32, s, dest));
        }
    }
    None
}

// Compare predicates independently of their destinations and editor metadata.
fn single_range(value: &V) -> Option<(u16, u16)> {
    if let Some(port) = value.as_u64().and_then(|n| u16::try_from(n).ok()) {
        return Some((port, port));
    }
    let text = value.as_str()?;
    let (a, b) = text.split_once('-').unwrap_or((text, text));
    Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
}

pub(super) fn conflict(rows: &[V]) -> Option<(usize, usize)> {
    let mut seen = HashMap::new();
    let mut predicates = HashMap::new();
    let mut both = None;
    // Index earlier port intervals by start. The end is checked separately
    // so partial intersections never imply complete shadowing.
    let mut ranges = std::collections::BTreeMap::<u16, (u16, usize)>::new();
    let mut suffixes = HashMap::new();
    let mut networks = HashMap::new();
    for (i, r) in rows
        .iter()
        .enumerate()
        .filter(|(_, r)| r["enabled"] != false)
    {
        let sig = CONDITIONS
            .iter()
            .filter_map(|k| r.get(*k).map(|val| (*k, val)))
            .collect::<Vec<_>>();
        for &(field, value) in &sig {
            if let Some(&j) = predicates.get(&(field, value)) {
                return Some((j + 1, i + 1));
            }
            if field == "network" {
                if let Some(j) = both {
                    return Some((j + 1, i + 1));
                }
                if sig.len() == 1 && matches!(value.as_str(), Some("tcp,udp" | "udp,tcp")) {
                    both = Some(i);
                }
            }
            if field == "port"
                && let Some((lo, hi)) = single_range(value)
            {
                if let Some((_, &(end, j))) = ranges.range(..=lo).next_back()
                    && end >= hi
                {
                    return Some((j + 1, i + 1));
                }
                if sig.len() == 1 {
                    // Keep the frontier strictly increasing by endpoint.
                    while let Some((&start, &(end, _))) = ranges.range(lo..).next() {
                        if end > hi {
                            break;
                        }
                        ranges.remove(&start);
                    }
                    ranges.insert(lo, (hi, i));
                }
            }
        }
        if sig.len() == 1 {
            predicates.insert(sig[0], i);
        }
        // A single broader predicate may shadow a narrower one. Walk only
        // ancestors of that domain or IP prefix, never all earlier rules.
        if let [(field, value)] = sig.as_slice()
            && let Some([item]) = value.as_array().map(Vec::as_slice)
            && let Some(s) = item.as_str()
        {
            if *field == "domain"
                && let Some((kind @ ("domain" | "full"), host)) = s.split_once(':')
            {
                let host = host.to_ascii_lowercase();
                let mut tail = host.as_str();
                let mut first = None;
                loop {
                    if let Some(&j) = suffixes.get(tail) {
                        first = Some(first.map_or(j, |k: usize| k.min(j)));
                    }
                    let Some((_, rest)) = tail.split_once('.') else {
                        break;
                    };
                    tail = rest;
                }
                if let Some(j) = first {
                    return Some((j + 1, i + 1));
                }
                if kind == "domain" {
                    suffixes.insert(host, i);
                }
            } else if *field == "ip"
                && let Some((address, bits)) = cidr(s)
            {
                let (raw, width) = match address {
                    IpAddr::V4(a) => (u128::from(a.to_bits()), 32u8),
                    IpAddr::V6(a) => (a.to_bits(), 128u8),
                };
                let key = |n: u8| (width, n, if n == 0 { 0 } else { raw >> (width - n) });
                if let Some(&j) = (0..=bits).filter_map(|n| networks.get(&key(n))).min() {
                    return Some((j + 1, i + 1));
                }
                networks.insert(key(bits), i);
            }
        }
        if let Some(first) = seen.insert(sig, i) {
            return Some((first + 1, i + 1));
        }
    }
    None
}

fn suffix(s: &str, base: &str) -> bool {
    s == base
        || s.strip_suffix(base)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn domain_match(needle: &str, s: &str) -> Option<bool> {
    if let Some(pattern) = s.strip_prefix("regexp:") {
        return regex(pattern).map(|re| re.is_match(needle));
    }
    let s_lower = s.to_ascii_lowercase();
    Some(match s_lower.split_once(':') {
        Some(("domain", d)) => suffix(needle, d),
        Some(("full", d)) => needle == d,
        Some(("keyword", word)) => needle.contains(word),
        Some(("dotless", word)) => !needle.contains('.') && needle.contains(word),
        Some(_) => return None,
        None => needle.contains(&s_lower),
    })
}

fn match_rule(rule: &V, needle: &str, ip: Option<IpAddr>) -> Option<bool> {
    let mut decisive = false;
    if let Some(values) = rule["domain"].as_array() {
        if ip.is_some() {
            return Some(false);
        }
        let mut unknown = false;
        let found = values
            .iter()
            .filter_map(V::as_str)
            .any(|s| match domain_match(needle, s) {
                Some(m) => m,
                None => {
                    unknown = true;
                    false
                }
            });
        if !found {
            return (!unknown).then_some(false);
        }
        decisive = true;
    }
    if let Some(values) = rule["ip"].as_array() {
        let ip = ip?;
        let mut positive = false;
        let mut inverse = None;
        let mut unknown = false;
        for value in values.iter().filter_map(V::as_str) {
            let negated = value.starts_with('!');
            match cidr(value.trim_start_matches('!')) {
                Some((net, bits)) if negated => {
                    inverse = Some(inverse.unwrap_or(true) && !contains(ip, net, bits));
                }
                Some((net, bits)) => positive |= contains(ip, net, bits),
                None => unknown = true,
            }
        }
        if !positive && unknown {
            return None;
        }
        if !positive && inverse != Some(true) {
            return Some(false);
        }
        decisive = true;
    }
    if CONDITIONS.iter().skip(2).any(|k| rule.get(*k).is_some()) {
        return None;
    }
    decisive.then_some(true)
}

pub(super) fn explain(rows: &[V], needle: &str, en: bool) -> R<String> {
    let query = needle.trim().trim_end_matches('.').to_ascii_lowercase();
    let ip = query.parse::<IpAddr>().ok();
    if query.is_empty()
        || (ip.is_none() && (query.contains(['/', ':', ' ']) || url::Host::parse(&query).is_err()))
    {
        return Err("domain or IP".into());
    }
    for (i, r) in rows
        .iter()
        .enumerate()
        .filter(|(_, r)| r["enabled"] != false)
    {
        let label = if en { "Rule" } else { "Правило" };
        match match_rule(r, &query, ip) {
            Some(true) => return Ok(format!("{label} {}  →  {}", i + 1, target(r))),
            Some(false) => (),
            None => {
                let why = if en {
                    "needs context, DNS or geodata"
                } else {
                    "нужны контекст, DNS или геоданные"
                };
                return Ok(format!("{label} {} · {why}", i + 1));
            }
        }
    }
    Ok(if en {
        "No matching custom rule"
    } else {
        "Нет совпадения в своих правилах"
    }
    .to_owned())
}

// A draft preview, never a claim about a socket or provider geodata.
pub(super) fn diagnose(rows: &[V], needle: &str, p: &V, en: bool) -> R<String> {
    use crate::engine::selective::{AI, DISCORD, OPENAI, discord_apps};
    let mut parts = needle.split_whitespace();
    let raw = parts.next().ok_or("address")?;
    let network = parts.next().map(str::to_ascii_lowercase);
    if !matches!(network.as_deref(), None | Some("tcp" | "udp")) {
        return Err("network".into());
    }
    let port = parts.next().map(str::parse::<u16>).transpose()?;
    if port == Some(0) || parts.next().is_some() {
        return Err("port".into());
    }
    let normalized;
    let text = if raw.starts_with("app:") || raw.parse::<IpAddr>().is_ok() {
        raw
    } else {
        if raw.contains(['/', ':', '@', '?', '#']) {
            return Err("domain".into());
        }
        normalized = url::Host::parse(raw)?.to_string();
        &normalized
    };
    let matches_port = |value: &V, n: u16| {
        if let Some((lo, hi)) = single_range(value) {
            return (lo..=hi).contains(&n);
        }
        value.as_str().is_some_and(|s| {
            s.split(',').any(|range| {
                single_range(&V::from(range)).is_some_and(|(lo, hi)| (lo..=hi).contains(&n))
            })
        })
    };
    let reduce = |rule: &V| {
        let mut r = rule.clone();
        if let Some(fields) = r.as_object_mut() {
            if let Some(proto) = network.as_deref()
                && let Some(n) = fields.remove("network")
                && !n.as_str().is_some_and(|s| s.split(',').any(|x| x == proto))
            {
                fields.insert("enabled".into(), false.into());
            }
            if let Some(n) = port
                && let Some(value) = fields.remove("port")
                && !matches_port(&value, n)
            {
                fields.insert("enabled".into(), false.into());
            }
        }
        r
    };
    let app = text.strip_prefix("app:").map(str::trim);
    if app.is_some_and(|s| !atom(s)) {
        return Err("process".into());
    }
    let query = text.trim_end_matches('.').to_ascii_lowercase();
    let has = |list: &[&str]| list.iter().any(|d| domain_match(&query, d) == Some(true));
    let discord = app.map_or_else(|| has(DISCORD), |s| discord_apps().contains(&s));
    let direct = discord && p["ruSplit"] == true && engine::discord_mode(p) == "direct";
    let tr = |ru: &'static str, us: &'static str| if en { us } else { ru };
    if p["perAppProxyEnabled"] == true && p["perAppProxyMode"] == "only" {
        return Ok(tr(
            "Сначала проверяется список выбранных приложений",
            "Selected app list is checked first",
        )
        .into());
    }
    let count = if direct {
        rows.iter()
            .rposition(|r| r["enabled"] != false && r["outboundTag"] == "block")
            .map_or(0, |i| i + 1)
    } else {
        rows.len()
    };
    if port == Some(53) && p["captureDnsV4"] == true {
        return Ok(tr("TUN → перехват DNS", "TUN → DNS interception").into());
    }
    if text.parse::<std::net::Ipv6Addr>().is_ok() && p["blockIpv6V4"] == true {
        return Ok(tr("IPv6 → блокировка", "IPv6 → block").into());
    }
    let mut reduced = Vec::new();
    let rules = if network.is_some() {
        for row in &rows[..count] {
            let mut r = reduce(row);
            if r["enabled"] != false && !CONDITIONS.iter().any(|k| r.get(*k).is_some()) {
                // The caller supplied all predicates. A remaining port-only rule is universal.
                if let Some(name) = app {
                    r["process"] = json!([name])
                } else if text.parse::<IpAddr>().is_ok() {
                    r["ip"] = json!([text])
                } else {
                    r["domain"] = json!([format!("full:{query}")])
                }
            }
            reduced.push(r)
        }
        &reduced[..]
    } else {
        &rows[..count]
    };
    if let Some(name) = app {
        for (i, r) in rules
            .iter()
            .enumerate()
            .filter(|(_, r)| r["enabled"] != false)
        {
            let Some(process) = r["process"].as_array() else {
                return Ok(format!(
                    "{} {} · {}",
                    tr("Правило", "Rule"),
                    i + 1,
                    tr("нужен адрес или протокол", "address or protocol required")
                ));
            };
            if !process.iter().any(|s| s == name) {
                if process.iter().any(|s| {
                    s.as_str()
                        .is_some_and(|s| s.contains('/') || s.contains(':'))
                }) {
                    return Ok(tr("Нужен путь процесса", "Process path required").into());
                }
                continue;
            }
            if CONDITIONS
                .iter()
                .any(|k| *k != "process" && r.get(*k).is_some())
            {
                return Ok(tr(
                    "У правила есть другие условия",
                    "Additional conditions apply",
                )
                .into());
            }
            return Ok(format!(
                "{} {} → {}",
                tr("Правило", "Rule"),
                i + 1,
                target(r)
            ));
        }
    } else {
        let msg = explain(rules, text, en)?;
        if msg != explain(&[], text, en)? {
            return Ok(msg);
        }
    }
    if !direct {
        let ip = text.parse::<IpAddr>().ok();
        let listed = |name: &str| {
            p["perAppProxyApps"]
                .as_array()
                .is_some_and(|xs| xs.iter().any(|x| x == name))
        };
        let in_net =
            |x: &str| ip.is_some_and(|i| cidr(x).is_some_and(|(net, bits)| contains(i, net, bits)));
        let lan = engine::services::LAN.iter().any(|x| in_net(x));
        if (p["perAppProxyEnabled"] == true
            && p["perAppProxyMode"] == "bypass"
            && app.is_some_and(listed))
            || p["excludedRoutes"]
                .as_str()
                .is_some_and(|s| s.lines().any(|x| in_net(x.trim())))
            || (lan && p["bypassLanV4"] == true)
        {
            return Ok(tr(
                "Исключение → напрямую через TUN",
                "Exception → direct via TUN",
            )
            .into());
        }
        if p["ruSplit"] == true {
            if discord {
                return Ok(match engine::discord_mode(p) {
                    "vpn" => tr(
                        "Discord → VPN · выбор сервиса",
                        "Discord → VPN · service choice",
                    ),
                    "provider" => tr("Discord → правила провайдера", "Discord → provider rules"),
                    _ => tr(
                        "Discord · прежний режим, важен протокол",
                        "Discord · legacy mode depends on protocol",
                    ),
                }
                .into());
            }
            if app.is_none() {
                for service in engine::services::CATALOG {
                    if !(has(service.domains) || service.ips.iter().any(|x| in_net(x))) {
                        continue;
                    }
                    let choice = match service.choice(p) {
                        1 => tr("напрямую", "direct"),
                        2 => "VPN",
                        3 => tr("блокировка", "block"),
                        _ => continue,
                    };
                    return Ok(format!(
                        "{} → {choice} · {}",
                        service.name,
                        tr("выбор сервиса", "service choice")
                    ));
                }
                if has(engine::services::RU) || lan {
                    return Ok(tr(
                        "РФ / LAN → напрямую · выборочный VPN",
                        "RU / LAN → direct · selective VPN",
                    )
                    .into());
                }
                if has(OPENAI) || has(engine::services::CLAUDE) || has(engine::services::GEMINI) {
                    return Ok(tr(
                        "Домены ИИ → VPN · выборочный режим",
                        "AI domains → VPN · selective mode",
                    )
                    .into());
                }
                #[cfg(target_os = "linux")]
                if ip.is_none() && engine::zapret::candidate(&query) {
                    for r in engine::zapret::active() {
                        let r = reduce(&r);
                        if r["enabled"] == false {
                            continue;
                        }
                        match match_rule(&r, &query, None) {
                            Some(true) => {
                                return Ok(tr(
                                    "Список Zapret → напрямую через TUN · прогноз",
                                    "Zapret list → direct via TUN · estimate",
                                )
                                .into());
                            }
                            None => {
                                return Ok(tr(
                                    "Уточните протокол и порт, например tcp 443",
                                    "Specify protocol and port, e.g. tcp 443",
                                )
                                .into());
                            }
                            _ => (),
                        }
                    }
                }
            }
        }
    }
    if !direct && p["ruSplit"] == true && app.is_none() {
        return Ok(tr(
            "По умолчанию VPN · возможны совпадения Geo и профиля",
            "VPN by default · Geo or provider rules may match",
        )
        .into());
    }
    Ok(if direct {
        tr(
            "Discord → напрямую через TUN · Zapret не проверен",
            "Discord → direct via TUN · Zapret unverified",
        )
    } else if p["ruSplit"] == true && app.is_none() && (has(OPENAI) || has(AI)) {
        tr(
            "Список ИИ → VPN · проверьте исключения и профиль",
            "AI list → VPN · check exclusions and provider rules",
        )
    } else {
        tr(
            "Проверьте исключения, GeoSite и правила провайдера",
            "Check exclusions, GeoSite and provider rules",
        )
    }
    .into())
}
