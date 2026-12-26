use super::*;
use base64::engine::general_purpose::*;
use std::io::{Read, Write};
use std::process::Stdio;
const MAX_SOURCE: usize = 32 * 1024 * 1024;
const MAX_NODES: usize = 4096;

pub fn https(s: &str) -> R<url::Url> {
    if s.len() > 16384
        || !s.starts_with("https://")
        || s.contains(['"', '\\'])
        || s.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("invalid URL".into());
    }
    let mut url = url::Url::parse(s)?;
    if url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() {
        return Err("expected HTTPS subscription URL".into());
    }
    // Fragments are display labels and never part of the HTTP destination.
    url.set_fragment(None);
    Ok(url)
}
fn decode(s: &str) -> R<String> {
    let b = s.trim().trim_end_matches('=');
    Ok(String::from_utf8(
        STANDARD_NO_PAD
            .decode(b)
            .or_else(|_| URL_SAFE_NO_PAD.decode(b))?,
    )?)
}
fn unescape(s: &str) -> String {
    url::form_urlencoded::parse(
        format!("x={}", s.replace('+', "%2B").replace('&', "%26")).as_bytes(),
    )
    .next()
    .unwrap()
    .1
    .to_string()
}
fn uri(s: &str) -> R<V> {
    if let Some(b) = s.strip_prefix("vmess://") {
        let a: V = serde_json::from_str(&decode(b)?)?;
        return proxy(
            &json!({"type":"vmess","name":a["ps"],"server":a["add"],"port":a["port"],"uuid":a["id"],"network":a["net"],"security":a["tls"],"sni":a["sni"],"host":a["host"],"path":a["path"],"serviceName":a["path"],"fp":a["fp"],"alpn":a["alpn"],"cipher":a["scy"]}),
        );
    }
    // Older Shadowsocks links encode the complete method:secret@endpoint.
    let normalized;
    let s = if let Some(part) = s.strip_prefix("ss://")
        && !part.split('#').next().unwrap_or("").contains('@')
    {
        let (payload, name) = part.split_once('#').unwrap_or((part, ""));
        let plain = decode(payload)?;
        let (auth, endpoint) = plain.rsplit_once('@').ok_or("ss")?;
        normalized = format!(
            "ss://{}@{}#{}",
            URL_SAFE_NO_PAD.encode(auth),
            endpoint,
            name
        );
        normalized.as_str()
    } else {
        s
    };
    let u = url::Url::parse(s)?;
    let host = u.host_str().ok_or("server")?.trim_matches(['[', ']']);
    let mut a = json!({"name":unescape(u.fragment().unwrap_or("")),"type":u.scheme(),"server":host,"port":u.port().unwrap_or(443),"uuid":unescape(u.username()),"password":unescape(u.username())});
    if let Some(password) = u.password() {
        a["password"] = format!("{}:{}", unescape(u.username()), unescape(password)).into();
    }
    for (k, v) in u.query_pairs() {
        match k.as_ref() {
            "type" => a["network"] = v.as_ref().into(),
            "security" | "sni" | "fp" | "pbk" | "sid" | "spx" | "flow" | "path" | "host"
            | "mode" | "serviceName" | "encryption" | "alpn" | "authority" | "extra" | "pqv" => {
                a[k.as_ref()] = v.as_ref().into()
            }
            "udpIdleTimeout" => a["udpIdleTimeout"] = v.as_ref().into(),
            "plugin" | "obfs" | "obfs-password" | "pinSHA256" | "mport" if !v.is_empty() => {
                return Err("unsupported transport option".into());
            }
            "allowInsecure" | "insecure" if matches!(v.as_ref(), "1" | "true") => {
                return Err("unsafe TLS".into());
            }
            _ => {}
        }
    }
    if u.scheme() == "ss" {
        let pair = if let Some(p) = u.password() {
            format!("{}:{}", u.username(), unescape(p))
        } else {
            decode(&unescape(u.username()))?
        };
        let (m, p) = pair.split_once(':').ok_or("ss")?;
        a["cipher"] = m.into();
        a["password"] = p.into();
    }
    proxy(&a)
}
fn proxy(a: &V) -> R<V> {
    let get = |k: &str| a[k].as_str().unwrap_or("");
    let addr = get("server");
    if addr.is_empty()
        || addr.len() > 255
        || addr.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("server".into());
    }
    let port = a["port"]
        .as_u64()
        .or_else(|| get("port").parse().ok())
        .filter(|n| (1..=65535).contains(n))
        .ok_or("port")?;
    let kind = match get("type") {
        "ss" => "shadowsocks",
        "hy2" | "hysteria2" => "hysteria",
        p @ ("vless" | "vmess" | "trojan") => p,
        _ => return Err("protocol".into()),
    };
    let mut s = json!({"address":addr,"port":port});
    if (!a["skip-cert-verify"].is_null() && a["skip-cert-verify"] != false)
        || (!a["tls"].is_null() && !a["tls"].is_boolean())
        || !a["dialer-proxy"].is_null() || !a["ports"].is_null()
        || !a["fingerprint"].is_null() || !a["ca"].is_null() || !a["plugin"].is_null() || !a["obfs"].is_null() {
        return Err("unsupported or unsafe proxy option".into());
    }
    if (matches!(kind, "vless" | "vmess") && get("uuid").trim().is_empty())
        || (!matches!(kind, "vless" | "vmess") && get("password").is_empty())
        || (kind == "shadowsocks" && get("cipher").is_empty())
    {
        return Err("missing proxy fields".into());
    }
    match kind {
        "vless" | "vmess" => {
            let mut user = json!({"id":get("uuid")});
            if kind == "vless" {
                user["flow"] = get("flow").into();
                user["encryption"] = if get("encryption").is_empty() {
                    "none"
                } else {
                    get("encryption")
                }
                .into()
            } else {
                user["security"] = if get("cipher").is_empty() {
                    "auto"
                } else {
                    get("cipher")
                }
                .into()
            }
            s["users"] = json!([user]);
            s = json!({"vnext":[s]})
        }
        "hysteria" => s["version"] = 2.into(),
        _ => {
            s["password"] = get("password").into();
            if kind == "shadowsocks" {
                s["method"] = get("cipher").into()
            }
            s = json!({"servers":[s]})
        }
    }
    let net = match get("network") {
        _ if kind == "hysteria" => "hysteria",
        "" | "raw" | "tcp" => "tcp",
        "websocket" | "ws" if a["ws-opts"]["v2ray-http-upgrade"] == true => "httpupgrade",
        "websocket" | "ws" => "ws",
        "splithttp" | "xhttp" => "xhttp",
        n @ ("grpc" | "httpupgrade") => n,
        _ => return Err("unsupported share-link transport".into()),
    };
    let sec = if a["reality-opts"].is_object() {
        "reality"
    } else if get("security").is_empty() {
        if a["tls"] == true || matches!(kind, "trojan" | "hysteria") {
            "tls"
        } else {
            "none"
        }
    } else {
        get("security")
    };
    let sni = if get("sni").is_empty() {
        get("servername")
    } else {
        get("sni")
    };
    let mut st = json!({"network":net,"security":sec});
    let fp = if get("fp").is_empty() {
        get("client-fingerprint")
    } else {
        get("fp")
    };
    if !matches!(sec, "none" | "tls" | "reality") || (kind == "hysteria" && sec != "tls") {
        return Err("unsupported security".into());
    }
    if sec == "reality" {
        let pk = a["reality-opts"]["public-key"]
            .as_str()
            .unwrap_or(get("pbk"));
        let sid = a["reality-opts"]["short-id"].as_str().unwrap_or(get("sid"));
        if pk.is_empty()
            || sni.is_empty()
            || sid.len() > 16
            || !sid.len().is_multiple_of(2)
            || !sid.bytes().all(|c| c.is_ascii_hexdigit())
            || !matches!(net, "tcp" | "xhttp" | "grpc")
        {
            return Err("invalid REALITY".into());
        }
        st["realitySettings"] = json!({"serverName":sni,"fingerprint":if fp.is_empty(){"chrome"}else{fp},"publicKey":pk,"shortId":sid,"spiderX":get("spx")});
        if !get("pqv").is_empty() {
            st["realitySettings"]["mldsa65Verify"] = get("pqv").into();
        }
    }
    if sec == "tls" {
        st["tlsSettings"] = json!({"serverName":sni,"fingerprint":fp});
        if a["alpn"].is_array() {
            st["tlsSettings"]["alpn"] = a["alpn"].clone()
        } else if !get("alpn").is_empty() {
            st["tlsSettings"]["alpn"] = json!(get("alpn").split(',').collect::<Vec<_>>())
        }
    }
    match net {
        "ws" => {
            let opts = &a["ws-opts"];
            let mut host = get("host");
            let mut headers = serde_json::Map::new();
            if !opts["headers"].is_null() {
                for (key, val) in opts["headers"].as_object().ok_or("headers")? {
                    let text = val.as_str().ok_or("header value")?;
                    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        || text.contains(char::is_control) || text.len() > 4096 {
                        return Err("invalid header".into());
                    }
                    if key.eq_ignore_ascii_case("host") { host = text; }
                    else { headers.insert(key.clone(), val.clone()); }
                }
            }
            st["wsSettings"] = json!({"path":opts["path"].as_str().or_else(|| a["ws-path"].as_str()).unwrap_or(get("path")),
                "host":host,"headers":headers});
        }
        "grpc" => {
            st["grpcSettings"] = json!({"serviceName":a["grpc-opts"]["grpc-service-name"].as_str().unwrap_or(get("serviceName")),"authority":a["grpc-opts"]["grpc-authority"].as_str().unwrap_or(get("authority")),"multiMode":get("mode")=="multi"})
        }
        "xhttp" => {
            let opts = &a["xhttp-opts"];
            st["xhttpSettings"] = json!({"path":opts["path"].as_str().unwrap_or(get("path")),"host":opts["host"].as_str().unwrap_or(get("host")),"mode":opts["mode"].as_str().unwrap_or(get("mode"))});
            if !get("extra").is_empty() {
                let extra: V = serde_json::from_str(get("extra"))?;
                if !extra.is_object() {
                    return Err("xhttp extra".into());
                }
                st["xhttpSettings"]["extra"] = extra
            } else if opts["extra"].is_object() {
                st["xhttpSettings"]["extra"] = opts["extra"].clone()
            }
        }
        "httpupgrade" => {
            let opts = if a["ws-opts"]["v2ray-http-upgrade"] == true { &a["ws-opts"] } else { &a["http-upgrade-opts"] };
            st["httpupgradeSettings"] = json!({"path":opts["path"].as_str().unwrap_or(get("path")),
                "host":opts["host"].as_str().or_else(|| opts["headers"]["Host"].as_str()).unwrap_or(get("host"))});
        }
        "hysteria" => {
            st["hysteriaSettings"] = json!({"version":2,"auth":get("password")});
            if !a["udpIdleTimeout"].is_null() {
                let seconds = a["udpIdleTimeout"].as_u64().or_else(|| get("udpIdleTimeout").parse().ok())
                    .filter(|n| (1..=600).contains(n)).ok_or("idle timeout")?;
                st["hysteriaSettings"]["udpIdleTimeout"] = seconds.into();
            }
        }
        _ => {}
    }
    Ok(
        json!({"remarks":get("name"),"outbounds":[{"tag":"proxy","protocol":kind,"settings":s,"streamSettings":st},{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}]}),
    )
}
/// Keep provider routing, outbounds, DNS, policy and observatories. Local
/// listeners/log sinks belong to this client. Reject local-file directives
/// even inside nested transports, before passing data to an elevated core.
#[path = "sanitize.rs"]
mod profile;
pub use profile::sanitize;

fn metadata(meta: &mut V, key: &str, value: &str) {
    let value = value.trim();
    if value.is_empty() || value.len() > 262144 || value.chars().any(|c| c.is_control()) {
        return;
    }
    let key = key.trim().to_ascii_lowercase();
    match key.as_str() {
        "profile-title" | "subscription-name" => {
            if key == "subscription-name" && !meta["profile-title"].is_null() {
                return;
            }
            let title = if let Some(b) = value.strip_prefix("base64:") {
                let Ok(s) = decode(b) else { return };
                s
            } else {
                value.to_string()
            };
            let title = title.lines().next().unwrap_or("").trim();
            if !title.is_empty() && !title.contains("://") && title.chars().count() <= 128 {
                meta["profile-title"] = title.into()
            }
        }
        "profile-update-interval" => {
            if let Ok(n) = value.parse::<u32>()
                && (1..=8760).contains(&n)
            {
                meta[key] = n.into();
            }
        }
        "subscription-userinfo" if value.len() <= 1024 => meta[key] = value.into(),
        "routing" | "autorouting" => meta[key] = value.into(),
        _ => (),
    }
}

// Consume one provider object at a time. Do not retain hundreds of decoded
// serde_json trees while constructing compact rows for the encrypted store.
fn json_objects(s: &str, mut accept: impl FnMut(V) -> R<()>) -> R<()> {
    let Some(rest) = s.strip_prefix('[') else {
        return accept(serde_json::from_str(s)?);
    };
    let mut rest = rest.trim_start();
    loop {
        if !rest.starts_with('{') {
            return Err("expected Xray object".into());
        }
        let mut stream = serde_json::Deserializer::from_str(rest).into_iter::<V>();
        accept(stream.next().ok_or("missing object")??)?;
        rest = rest[stream.byte_offset()..].trim_start();
        if rest == "]" {
            return Ok(());
        }
        rest = rest
            .strip_prefix(',')
            .ok_or("malformed array")?
            .trim_start();
    }
}

fn comment_metadata(meta: &mut V, comment: &str) {
    if let Some((key, value)) = comment.split_once(':')
        && key.len() <= 64
    {
        let key = key.trim().to_ascii_lowercase();
        if meta[&key].is_null() {
            metadata(meta, &key, value)
        }
    }
}

fn skip_metadata<'a>(mut text: &'a str, meta: &mut V) -> &'a str {
    text = text.trim().trim_start_matches('\u{feff}').trim();
    while let Some(rest) = text.strip_prefix('#') {
        let (comment, tail) = rest.split_once('\n').unwrap_or((rest, ""));
        comment_metadata(meta, comment);
        text = tail.trim_start();
    }
    text
}

fn parse_limit(s: &str, meta: &mut V, limit: usize) -> R<Vec<V>> {
    if s.len() > MAX_SOURCE {
        return Err("oversized input".into());
    }
    let s = skip_metadata(s, meta);
    if s.is_empty() {
        return Err("empty import".into());
    }
    // Decode at most once. Never recursively unwrap provider instructions.
    let decoded;
    let s = if !s.contains("://") && !s.starts_with(['[', '{']) && !s.contains("proxies:") {
        decoded = if s.bytes().any(|b| b.is_ascii_whitespace()) {
            decode(&s.split_whitespace().collect::<String>())?
        } else {
            decode(s)?
        };
        skip_metadata(&decoded, meta)
    } else {
        s
    };
    let mut servers = Vec::new();
    let mut bytes = 0;
    let mut accept = |mut c: V| -> R<()> {
        if servers.len() >= limit {
            return Err("too many proxies".into());
        }
        sanitize(&mut c)?;
        let outs = c["outbounds"].as_array().ok_or("outbounds")?;
        let out = outs
            .iter()
            .find(|o| {
                !matches!(
                    o["protocol"].as_str(),
                    Some("freedom" | "blackhole" | "dns" | "loopback")
                )
            })
            .unwrap_or(&outs[0]);
        let a = &out["settings"];
        let endpoint = if a["vnext"].is_array() {
            &a["vnext"][0]
        } else if a["servers"].is_array() {
            &a["servers"][0]
        } else {
            a
        };
        let name = c["remarks"]
            .as_str()
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 512
                    && !s.contains("://")
                    && !s.chars().any(char::is_control)
            })
            .unwrap_or("Xray");
        let text = c.to_string();
        bytes += text.len();
        if bytes > MAX_SOURCE {
            return Err("expanded import too large".into());
        }
        // Metadata is resident even with the window hidden. Never copy whole
        // nested provider objects or arbitrary large strings into this block.
        let short = |v: &V, len: usize| -> V {
            v.as_str()
                .filter(|s| s.len() <= len && !s.chars().any(char::is_control))
                .map_or(V::Null, V::from)
        };
        let port = endpoint["port"].as_u64()
            .or_else(|| endpoint["port"].as_str()?.parse().ok())
            .filter(|p| (1..=65535).contains(p));
        let mut row = json!({"name":name,"address":short(&endpoint["address"], 255),"port":port,
            "proxyProtocol":short(&out["protocol"], 64),
            "network":short(&out["streamSettings"]["network"], 64),
            "security":short(&out["streamSettings"]["security"], 64)});
        row["fullConfigJson"] = text.into();

        servers.push(row);
        Ok(())
    };
    if s.starts_with(['[', '{']) {
        json_objects(s, accept)?;
        return Ok(servers);
    }
    if s.lines()
        .any(|line| line.trim_start().starts_with("proxies:"))
    {
        if s.len() > 8 * 1024 * 1024 { return Err("YAML limit".into()); }
        let v: V = serde_yaml::from_str(s)?;
        let rows = v["proxies"].as_array().ok_or("yaml")?;
        if rows.len() > limit {
            return Err("too many proxies".into());
        }
        for row in rows {
            accept(proxy(row)?)?;
        }
        return Ok(servers);
    }
    for line in s.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(comment) = line.strip_prefix('#') {
            comment_metadata(meta, comment);
            continue;
        }
        if let Some((scheme, body)) = line.split_once("://")
            && matches!(scheme, "incy" | "happ")
        {
            let key = if body.starts_with("autorouting/") {
                "autorouting"
            } else if body.starts_with("routing/") || body.starts_with("onadd/") {
                "routing"
            } else {
                continue;
            };
            if meta[key].is_null() {
                metadata(meta, key, line)
            }
            continue;
        }
        if !line.contains("://") {
            return Err("unrecognized subscription line".into());
        }
        accept(uri(line)?)?;
    }
    Ok(servers)
}

fn parse(s: &str, meta: &mut V) -> R<Vec<V>> {
    parse_limit(s, meta, MAX_NODES)
}

/// Manual edits never dereference URLs or apply provider metadata.
pub fn manual(source: &str) -> R<V> {
    let mut nodes = parse_limit(source, &mut json!({}), 1)?;
    nodes.pop().ok_or_else(|| "expected one server".into())
}

fn response(raw: &str) -> R<(&str, V)> {
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .ok_or("missing response headers")?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1));
    if status != Some("200") || head.len() > 524288 {
        return Err("unexpected HTTP response".into());
    }
    let mut meta = json!({});
    for line in head.lines().skip(1) {
        if let Some((key, value)) = line.split_once(':') {
            metadata(&mut meta, key, value)
        }
    }
    Ok((body, meta))
}

pub fn route_url(sub: &V) -> R<String> {
    if sub["disabled"] == true { return Err("disabled".into()); }
    let base = https(sub["url"].as_str().ok_or("provider")?)?;
    let raw = sub["autorouting"].as_str().ok_or("autorouting")?.trim();
    let tail = ["incy://autorouting/", "happ://autorouting/"].iter()
        .find_map(|prefix| raw.strip_prefix(*prefix)).unwrap_or(raw);
    let tail = tail.strip_prefix("onadd/").or_else(|| tail.strip_prefix("add/")).unwrap_or(tail);
    let address = if tail.starts_with("https://") { tail.to_owned() }
        else if tail.starts_with("https%") { unescape(tail) }
        else { decode(tail.strip_prefix("base64:").unwrap_or(tail))? };
    let url = https(&address)?;
    if url.origin() != base.origin() || url == base || url.host_str().is_none_or(|h| !h.contains('.')) {
        return Err("unexpected routing origin".into());
    }
    Ok(url.to_string())
}

pub fn route_text(url: &str) -> R<String> {
    let raw = download(url, "", concat!("KITSUNE/",env!("CARGO_PKG_VERSION")), 1024 * 1024)?;
    let (body, _) = response(&raw)?;
    Ok(body.trim_start_matches('\u{feff}').to_owned())
}

fn download(s: &str, hwid: &str, ua: &str, limit: usize) -> R<String> {
    if cfg!(test) { return Err("remote access disabled in tests".into()); }
    let u = https(s)?;
    let mut req = format!("url = \"{}\"\n", u.as_str());
    for (k, v) in [("User-Agent", ua), ("x-hwid", hwid)] {
        if v.len() > 512
            || !v
                .bytes()
                .all(|c| (32..=126).contains(&c) && !matches!(c, b'"' | b'\\'))
        {
            return Err("header".into());
        }
        if !v.is_empty() {
            req += &format!("header = \"{k}: {v}\"\n")
        }
    }
    // No curlrc, glob expansion, redirects, shell, command-line credentials,
    // error dumps or automatic transfer to an alternative host.
    let mut proc = engine::cmd(r"C:\Windows\System32\curl.exe")
        .args([
            "-q",
            "-gfsi",
            "--suppress-connect-headers",
            "--max-time",
            "25",
            "--max-filesize",
            &limit.to_string(),
            "--proto",
            "=https",
            "-K",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut data = Vec::new();
    let received = (|| -> R<()> {
        proc.stdin
            .take()
            .ok_or("stdin")?
            .write_all(req.as_bytes())?;
        proc.stdout
            .take()
            .ok_or("stdout")?
            .take((limit + 524289) as u64)
            .read_to_end(&mut data)?;
        if data.len() > limit + 524288 {
            return Err("response too large".into());
        }
        Ok(())
    })();
    let status = proc.wait()?;
    received?;
    if !status.success() {
        return Err("download".into());
    }
    Ok(String::from_utf8(data)?)
}

pub fn fetch(source: &str, hwid: &str, ua: &str) -> R<(Vec<V>, V)> {
    if source.len() > MAX_SOURCE {
        return Err("source too large".into());
    }
    let source = source.trim().trim_start_matches('\u{feff}').trim();
    let wrapped;
    let mut crypt = false;
    let source = if let Some(b) = source.strip_prefix("incy://crypt1/") {
        if b.len() > 90000 {
            return Err("crypt1".into());
        }
        wrapped = crypt1(b)?;
        https(&wrapped)?;
        crypt = true;
        wrapped.as_str()
    } else if let Some(t) = [
        "incy://import/",
        "happ://add/",
        "happ://import/",
        "incy://add/",
    ]
    .into_iter()
    .find_map(|p| source.strip_prefix(p))
    {
        if t.contains("://") {
            t
        } else {
            wrapped = unescape(t);
            wrapped.as_str()
        }
    } else {
        source
    };
    let raw;
    let (body, mut meta) = if source.starts_with("https://") {
        raw = download(source, hwid, ua, MAX_SOURCE)?;
        let (body, mut meta) = response(&raw)?;
        meta["url"] = source.into();
        if crypt {
            meta["importedViaCrypt1"] = true.into()
        }
        (body, meta)
    } else {
        (source, json!({}))
    };
    let servers = parse(body, &mut meta)?;
    if servers.is_empty() {
        return Err("empty list".into());
    }
    Ok((servers, meta))
}

pub fn tag_for_validation(v: &V, nodes: &mut [V], meta: &V) {
    let Some(url) = meta["url"].as_str().and_then(|s| https(s).ok()) else {
        return;
    };
    if let Some(sub) = v["subscriptions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|s| s["url"].as_str().and_then(|s| https(s).ok()).as_ref() == Some(&url))
    {
        for node in nodes {
            node["subscriptionId"] = sub["id"].clone()
        }
    }
}

pub fn validate(v: &V, nodes: &[V], closing: &std::sync::atomic::AtomicBool) -> R<()> {
    if nodes.is_empty() {
        return Err("no servers".into());
    }
    let mut seen = std::collections::HashSet::new();
    let batch = engine::Batch::new(v);
    for node in nodes {
        if closing.load(std::sync::atomic::Ordering::Acquire) { return Err("closing".into()); }
        let text = node["fullConfigJson"].as_str().ok_or("missing config")?;
        if !seen.insert((text, &node["subscriptionId"])) {
            continue;
        }
        let config = batch.config(v, node)?;
        engine::check(&config)?;
    }
    Ok(())
}

// INCY crypt1 wire format, public key material from incy-link-encoder.
#[cfg(not(has_crypt1))]
fn crypt1(_: &str) -> R<String> {
    Err("INCY crypt1 unavailable in this build".into())
}
#[cfg(all(has_crypt1, target_os="linux"))]
fn crypt1(payload:&str)->R<String>{
    use ring::aead::*;
    let mut wire=URL_SAFE_NO_PAD.decode(payload.trim_end_matches('/').trim_end_matches('='))?;
    if !(29..=65536).contains(&wire.len()){return Err("crypt1 length".into())}
    let key=LessSafeKey::new(UnboundKey::new(&AES_256_GCM,include_bytes!("crypt1.bin")).map_err(|_|"key")?);
    let nonce=Nonce::assume_unique_for_key(wire[..12].try_into()?);
    let out=key.open_in_place(nonce,Aad::empty(),&mut wire[12..]).map_err(|_|"crypt1 authentication")?;
    let v:V=serde_json::from_slice(out)?;
    if v["v"]!=1 {return Err("crypt1 version".into())}
    Ok(v["url"].as_str().ok_or("url")?.to_owned())
}
#[cfg(all(has_crypt1, windows))]
fn crypt1(payload: &str) -> R<String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Security::Cryptography::*;
    let mut wire = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('/').trim_end_matches('='))?;
    if wire.len() < 29 || wire.len() > 65536 {
        return Err("crypt1 length".into());
    }
    let (nonce, data) = wire.split_at_mut(12);
    let (ct, tag) = data.split_at_mut(data.len() - 16);
    let mut out = vec![0; ct.len()];
    unsafe {
        let mut alg = null_mut();
        let mut key = null_mut();
        if BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_AES_ALGORITHM, null(), 0) != 0 {
            return Err("AES".into());
        }
        let mode: Vec<u16> = "ChainingModeGCM\0".encode_utf16().collect();
        if BCryptSetProperty(
            alg,
            BCRYPT_CHAINING_MODE,
            mode.as_ptr().cast(),
            (mode.len() * 2) as u32,
            0,
        ) != 0
            || BCryptGenerateSymmetricKey(
                alg,
                &mut key,
                null_mut(),
                0,
                include_bytes!("crypt1.bin").as_ptr(),
                32,
                0,
            ) != 0
        {
            BCryptCloseAlgorithmProvider(alg, 0);
            return Err("GCM".into());
        }
        let mut auth: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO = std::mem::zeroed();
        auth.cbSize = std::mem::size_of_val(&auth) as u32;
        auth.dwInfoVersion = 1;
        auth.pbNonce = nonce.as_mut_ptr();
        auth.cbNonce = 12;
        auth.pbTag = tag.as_mut_ptr();
        auth.cbTag = 16;
        let mut n = 0;
        let status = BCryptDecrypt(
            key,
            ct.as_ptr(),
            ct.len() as u32,
            (&raw const auth).cast(),
            null_mut(),
            0,
            out.as_mut_ptr(),
            out.len() as u32,
            &mut n,
            0,
        );
        BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
        if status != 0 {
            return Err("crypt1 authentication".into());
        }
        out.truncate(n as usize);
    }
    let v: V = serde_json::from_slice(&out)?;
    if v["v"] != 1 {
        return Err("crypt1 version".into());
    }
    Ok(v["url"].as_str().ok_or("url")?.to_owned())
}
pub fn routing(text: &str) -> R<V> {
    let mut t = text.trim();
    if t.len() > MAX_SOURCE {
        return Err("routing too large".into());
    }
    if matches!(t, "off" | "incy://routing/off" | "happ://routing/off") {
        return Ok(json!([]));
    }
    if let Some(body) = t
        .strip_prefix("incy://")
        .or_else(|| t.strip_prefix("happ://"))
    {
        for marker in [
            "routing/add/",
            "routing/onadd/",
            "autorouting/add/",
            "autorouting/onadd/",
            "onadd/",
            "routing/",
        ] {
            if let Some(tail) = body.strip_prefix(marker) {
                t = tail;
                break;
            }
        }
    }
    if t.contains("://") && !t.starts_with(['[', '{']) {
        return Err("remote routing needs explicit import".into());
    }
    let t = t.strip_prefix("base64:").unwrap_or(t);
    let decoded = decode(t).unwrap_or_else(|_| t.to_owned());
    let mut v: V = serde_json::from_str(&decoded)?;
    if v.is_array() {
        return Ok(v);
    }
    if v["routing"]["rules"].is_array() {
        return Ok(v["routing"]["rules"].take());
    }
    if v["rules"].is_array() {
        return Ok(v["rules"].take());
    }
    let mut list = vec![];
    for kind in ["Block", "Direct", "Proxy"] {
        for (suffix, key) in [("Sites", "domain"), ("Ip", "ip"), ("Apps", "process")] {
            let values = &v[format!("{kind}{suffix}")];
            if let Some(arr) = values.as_array()
                && !arr.is_empty()
            {
                if arr
                    .iter()
                    .any(|s| s.as_str().is_none_or(|s| s.trim().is_empty()))
                {
                    return Err("invalid rule".into());
                }
                let mut item = json!({"type":"field","outboundTag":kind.to_lowercase()});
                item[key] = values.clone();
                list.push(item)
            }
        }
    }
    if list.is_empty() {
        return Err("routing".into());
    }
    Ok(V::Array(list))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixtures() -> Vec<(&'static str, String)> {
        let user = format!("{:08x}-{:04x}-4000-8000-{:012x}", 0, 0, 1);
        let reality = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let vm = json!({"add":"demo.invalid","port":"443","id":user,"net":"ws","tls":"tls","path":"/","scy":"auto"});
        let ss = URL_SAFE_NO_PAD.encode("aes-128-gcm:demo");
        let ss_legacy = STANDARD.encode("aes-128-gcm:demo@demo.invalid:8080");
        let full = json!({"remarks":"Sample","dns":{"servers":["localhost"]},"outbounds":[
            {"protocol":"trojan","tag":"gateway","settings":{"servers":[{"address":"demo.invalid","port":443,"password":"demo"}]},
             "streamSettings":{"network":"tcp","security":"tls"}},
            {"protocol":"freedom","tag":"local"}],
            "routing":{"balancers":[{"tag":"pool","selector":["gateway"]}],
                "rules":[{"type":"field","network":"tcp","balancerTag":"pool"}]}});
        vec![
            (
                "Reality Vision",
                format!(
                    "vless://{user}@demo.invalid:443?security=reality&sni=demo.invalid&pbk={reality}&type=tcp&flow=xtls-rprx-vision#Demo"
                ),
            ),
            (
                "gRPC",
                format!(
                    "vless://{user}@demo.invalid:443?security=tls&type=grpc&serviceName=tunnel#RPC"
                ),
            ),
            (
                "XHTTP",
                format!(
                    "vless://{user}@demo.invalid:443?security=tls&type=xhttp&path=%2Fa&mode=auto"
                ),
            ),
            (
                "VMess WS",
                format!("vmess://{}", STANDARD.encode(vm.to_string())),
            ),
            (
                "Trojan",
                "trojan://demo@demo.invalid:443?security=tls".into(),
            ),
            ("Shadowsocks SIP002", format!("ss://{ss}@demo.invalid:8080")),
            ("Shadowsocks legacy", format!("ss://{ss_legacy}#Test")),
            (
                "Hysteria2",
                "hy2://demo@demo.invalid:443?sni=demo.invalid".into(),
            ),
            (
                "Clash subset",
                format!(
                    "proxies:\n  - name: Example\n    type: vless\n    server: demo.invalid\n    port: 443\n    uuid: {user}\n    network: grpc\n    tls: true\n    grpc-opts:\n      grpc-service-name: rpc"
                ),
            ),
            ("Xray object", full.to_string()),
            ("Xray array", json!([full, full]).to_string()),
        ]
    }
    #[test]
    fn links_json_and_clash() {
        for (case, text) in fixtures() {
            let (rows, _) =
                fetch(&text, "", "").unwrap_or_else(|_| panic!("parser rejected {case}"));
            assert_eq!(rows.len(), if case == "Xray array" { 2 } else { 1 });
            assert!(rows[0]["address"].is_string());
            let conf: V =
                serde_json::from_str(rows[0]["fullConfigJson"].as_str().unwrap()).unwrap();
            let out = &conf["outbounds"][0];
            match case {
                "Reality Vision" => assert_eq!(
                    out["settings"]["vnext"][0]["users"][0]["flow"],
                    "xtls-rprx-vision"
                ),
                "XHTTP" => assert_eq!(out["streamSettings"]["xhttpSettings"]["path"], "/a"),
                "Clash subset" => {
                    assert_eq!(out["streamSettings"]["grpcSettings"]["serviceName"], "rpc")
                }
                "Hysteria2" => assert_eq!(out["streamSettings"]["hysteriaSettings"]["version"], 2),
                "Xray object" => assert_eq!(conf["routing"]["rules"][0]["balancerTag"], "pool"),
                _ => {}
            }
        }
    }

    #[test]
    #[ignore = "requires an isolated Xray copy explicitly provided in KITSUNE_TEST_XRAY"]
    fn check_imports_with_xray() {
        assert!(std::env::var_os("KITSUNE_TEST_XRAY").is_some());
        let v = json!({"rules":[],"prefs":{}});
        for (case, text) in fixtures() {
            let (rows, _) =
                fetch(&text, "", "").unwrap_or_else(|_| panic!("parser rejected {case}"));
            if validate(&v, &rows, &Default::default()).is_err() {
                panic!("Xray -test rejected {case}")
            }
        }
    }

    #[test]
    fn nested_metadata_does_not_trigger_actions() {
        let route =
            URL_SAFE_NO_PAD.encode(json!({"DirectSites":["domain:example.org"]}).to_string());
        let body = format!(
            "#profile-title: ignored\n#profile-update-interval: 12\nhapp://routing/onadd/{route}\nincy://autorouting/add/https://demo.invalid/routes\nincy://connect\n#new-url: https://other.invalid\ntrojan://demo@demo.invalid:443#First"
        );
        let raw = format!(
            "HTTP/2 200 OK\r\nProfile-Title: base64:{}\r\nSubscription-Userinfo: upload=1; download=4; total=10; expire=50\r\nnew-url: https://other.invalid\r\n\r\n{}",
            STANDARD.encode("Пример"),
            STANDARD.encode(body)
        );
        let (body, mut meta) = response(&raw).unwrap();
        assert_eq!(parse(body, &mut meta).unwrap().len(), 1);
        assert!(meta["new-url"].is_null());
        assert_eq!(meta["profile-title"], "Пример");
        assert_eq!(meta["profile-update-interval"], 12);
        assert_eq!(subscriptions::usage(&meta), (5, 10, 50));
        assert_eq!(
            routing(meta["routing"].as_str().unwrap()).unwrap()[0]["outboundTag"],
            "direct"
        );
        assert!(routing(meta["autorouting"].as_str().unwrap()).is_err());
        assert_eq!(routing("off").unwrap(), json!([]));
        assert!(response("HTTP/2 302\r\nLocation: https://other.invalid\r\n\r\nbody").is_err());
    }

    #[test]
    fn deep_links() {
        for source in [
            "incy://import/trojan%3A%2F%2Fdemo%40demo.invalid%3A443",
            "happ://add/trojan://demo@demo.invalid:443",
        ] {
            assert_eq!(fetch(source, "", "").unwrap().0.len(), 1);
        }
    }

    #[cfg(not(has_crypt1))]
    #[test]
    fn unavailable_crypt1_rejects_input() {
        assert!(crypt1("fixture").is_err());
    }

    #[cfg(has_crypt1)]
    #[test]
    fn authenticated_crypt1() {
        // Synthetic fixture encrypted with the publicly distributed INCY
        // encoder format. Never pass the recovered URL to the downloader.
        let wire = "BQUFBQUFBQUFBQUFaKJjdOwADdOSv7TuVJUyULYW9sr56B9LdAKaww2DiixS1QhbbtqZ_6P9P_7j8t7YnnrOVSl_DdO9ByWH";
        assert!(crypt1(wire).is_ok_and(|s| s == "https://demo.invalid/fixture"));
        let mut tampered = URL_SAFE_NO_PAD.decode(wire).unwrap();
        tampered[13] ^= 1;
        assert!(crypt1(&URL_SAFE_NO_PAD.encode(tampered)).is_err());
        assert!(crypt1("short").is_err());
    }

    #[test]
    fn leading_directives_preserve_json_and_header_priority() {
        let row = json!({"outbounds":[{"protocol":"freedom"}]});
        let encoded = STANDARD.encode(format!("#profile-title: body\r\n[{row}]"));
        let mut meta = json!({"profile-title":"header"});
        let body = format!("#profile-update-interval: 12\n{encoded}");
        assert_eq!(parse(&body, &mut meta).unwrap().len(), 1);
        assert_eq!(meta["profile-title"], "header");
        assert_eq!(meta["profile-update-interval"], 12);
    }

    #[test]
    fn manual_is_local_and_single_node_only() {
        let row = json!({"outbounds":[{"protocol":"freedom","settings":{"address":{"inner":"value"}}}]});
        let node = manual(&row.to_string()).unwrap();
        assert!(node["address"].is_null());
        assert_eq!(store::config_json(&node).unwrap(), row);
        assert!(manual(&format!("[{row},{row}]")).is_err());
        assert!(manual("https://demo.invalid/list").is_err());
        assert!(manual("incy://connect").is_err());
    }

    #[test]
    fn array_boundaries_are_strict() {
        let valid = json!({"remarks":"comma, bracket ]", "outbounds":[{"protocol":"freedom"}]});
        let text = format!("[ {valid},\r\n {valid} ]");
        assert_eq!(fetch(&text, "", "").unwrap().0.len(), 2);
        for bad in [
            format!("[{valid},]"),
            format!("[{valid}] tail"),
            format!("[{valid} {valid}]"),
            format!("[{valid}"),
        ] {
            assert!(fetch(&bad, "", "").is_err());
        }
    }

    #[test]
    fn reject_invalid_or_unsafe_inputs() {
        for s in [
            "",
            "[]",
            "[null]",
            "{}",
            "vmess://broken",
            "vless://@demo.invalid:443",
            "ss://broken",
            "hy2://demo@demo.invalid?obfs=x",
            "trojan://demo@demo.invalid:0",
            "trojan://demo@demo.invalid?insecure=1",
            "incy://connect",
            "trojan://demo@demo.invalid\nbroken record",
            "vless://x@demo.invalid?security=reality",
        ] {
            assert!(fetch(s, "", "").is_err());
        }
        for u in [
            "http://demo.invalid",
            "https://user@demo.invalid",
            "https://demo.invalid\nheader=x",
            "https://demo.invalid/\"",
        ] {
            assert!(https(u).is_err())
        }
        let mut c = json!({"api":{},"log":{"access":"ignored"},"inbounds":[{"protocol":"http"}],
            "outbounds":[{"protocol":"freedom"}],"dns":{"servers":["localhost"]},"observatory":{}});
        sanitize(&mut c).unwrap();
        assert!(c["inbounds"].is_null() && c["log"].is_null() && c["api"].is_null());
        assert!(c["dns"].is_object() && c["observatory"].is_object());
        c["outbounds"][0]["streamSettings"]["tlsSettings"]["masterKeyLog"] = "file".into();
        assert!(sanitize(&mut c).is_err());
        c["outbounds"][0]["streamSettings"] = V::Null;
        c["routing"]["rules"] = json!([{"webhook":"denied"}]);
        assert!(sanitize(&mut c).is_err());
    }
}

#[cfg(test)]
mod extended_tests {
    use super::*;
    #[test]
    fn autorouting_is_bound_to_the_source_origin() {
        let mut sub = json!({"url":"https://demo.invalid/list","autorouting":"incy://autorouting/add/https://demo.invalid/rules"});
        assert_eq!(route_url(&sub).unwrap(), "https://demo.invalid/rules");
        for bad in ["http://demo.invalid/rules", "https://demo.invalid:8080/rules",
            "https://other.invalid/x", "https://demo.invalid/list#same", "https://user@demo.invalid/x"] {
            sub["autorouting"] = bad.into();
            assert!(route_url(&sub).is_err());
        }
        sub["autorouting"] = "happ://autorouting/onadd/https%3A%2F%2Fdemo.invalid%2Frules".into();
        assert_eq!(route_url(&sub).unwrap(), "https://demo.invalid/rules");
        sub["disabled"] = true.into();
        assert!(route_url(&sub).is_err());
    }
    #[test]
    fn clash_headers_and_upgrade() {
        let mut node = json!({"type":"trojan","server":"demo.invalid","port":443,"password":"demo",
            "network":"ws","ws-opts":{"path":"/test","headers":{"Host":"demo.invalid","X-Demo":"ok"}}});
        let st = &proxy(&node).unwrap()["outbounds"][0]["streamSettings"];
        assert_eq!(st["wsSettings"]["headers"]["X-Demo"], "ok");
        node["ws-opts"]["headers"]["X-Demo"] = "bad\r\n".into();
        assert!(proxy(&node).is_err());
        node["ws-opts"] = json!({"v2ray-http-upgrade":true,"path":"/demo"});
        assert_eq!(proxy(&node).unwrap()["outbounds"][0]["streamSettings"]["httpupgradeSettings"]["path"], "/demo");
    }
    #[test]
    fn hysteria_timeout_is_bounded() {
        let mut node = json!({"type":"hy2","server":"demo.invalid","port":443,"password":"demo","udpIdleTimeout":45});
        assert_eq!(proxy(&node).unwrap()["outbounds"][0]["streamSettings"]["hysteriaSettings"]["udpIdleTimeout"],45);
        node["udpIdleTimeout"] = 0.into();
        assert!(proxy(&node).is_err());
    }
}

#[cfg(test)]
#[test]
fn closing_stops_import_before_reading_any_config() {
    let flag = std::sync::atomic::AtomicBool::new(true);
    let error = validate(&V::Null, &[json!({})], &flag).unwrap_err();
    assert_eq!(error.to_string(), "closing");
}

#[cfg(test)]
#[test]
fn ambiguous_provider_dns_is_rejected() {
    let mut c = json!({"DNS":{"servers":["localhost"]},"Outbounds":[{"protocol":"freedom"}]});
    sanitize(&mut c).unwrap();
    assert_eq!(c["dns"]["servers"][0], "localhost");
    c["Dns"] = json!({});
    assert!(sanitize(&mut c).is_err());
}
