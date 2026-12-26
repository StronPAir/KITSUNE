//! Optional listeners belong to this session only. Provider inbounds have
//! already been removed and the first inbound remains the TUN.
use super::*;

pub fn load(u: &App, v: &V) {
    let p = &v["localProxiesV4"];
    u.set_local_socks(p["socks"] == true);
    u.set_local_http(p["http"] == true);
    u.set_socks_port(p["socksPort"].as_i64().unwrap_or(10808).clamp(1024, 65535) as i32);
    u.set_http_port(p["httpPort"].as_i64().unwrap_or(10809).clamp(1024, 65535) as i32);
    u.set_proxy_user(p["user"].as_str().unwrap_or_default().into());
    u.set_proxy_password(p["password"].as_str().unwrap_or_default().into());
}

pub fn save(u: &App, v: &mut V) -> Result<(), &'static str> {
    let p = json!({
        "socks":u.get_local_socks(), "http":u.get_local_http(),
        "socksPort":u.get_socks_port(), "httpPort":u.get_http_port(),
        "user":u.get_proxy_user().trim(), "password":u.get_proxy_password().as_str()
    });
    validate(&p).map_err(|_| tr(u,
        "Проверьте порты, логин и пароль от 12 символов ASCII",
        "Check ports, username and password (12+ ASCII characters)"))?;
    v["localProxiesV4"] = p;
    Ok(())
}

fn validate(p: &V) -> R<()> {
    let socks = p["socks"] == true;
    let http = p["http"] == true;
    if !socks && !http { return Ok(()); }
    let valid_port = |k: &str| p[k].as_u64().is_some_and(|n| (1024..=65535).contains(&n));
    let user = p["user"].as_str().ok_or("username")?;
    let password = p["password"].as_str().ok_or("password")?;
    if (socks && !valid_port("socksPort")) || (http && !valid_port("httpPort"))
        || (socks && http && p["socksPort"] == p["httpPort"])
        || !(1..=128).contains(&user.len()) || user.contains(':')
        || !(12..=255).contains(&password.len())
        || !user.bytes().chain(password.bytes()).all(|b| b.is_ascii_graphic())
    {
        return Err("invalid proxy settings".into());
    }
    Ok(())
}

pub fn append(config: &mut V, v: &V) -> R<()> {
    let p = &v["localProxiesV4"];
    validate(p)?;
    let inputs = config["inbounds"].as_array_mut().ok_or("inbounds")?;
    for (protocol, key, tag) in [("socks", "socksPort", "kitsune-socks"), ("http", "httpPort", "kitsune-http")] {
        if p[protocol] != true { continue; }
        let mut settings = json!({"accounts":[{"user":p["user"],"pass":p["password"]}]});
        if protocol == "socks" {
            settings["auth"] = "password".into();
            settings["udp"] = false.into();
        }
        inputs.push(json!({"tag":tag, "listen":"127.0.0.1", "port":p[key],
                            "protocol":protocol, "settings":settings}));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disabled_by_default_and_loopback_only() {
        let mut cfg = json!({"inbounds":[{"protocol":"tun"}]});
        append(&mut cfg, &V::Null).unwrap();
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 1);
        let mut v = json!({"localProxiesV4":{"socks":true,"http":true,"socksPort":18080,"httpPort":18080}});
        assert!(append(&mut cfg, &v).is_err());
        let p = &mut v["localProxiesV4"];
        p["user"] = "demo".into();
        p["password"] = "x".repeat(12).into();
        assert!(validate(p).is_err());
        p["httpPort"] = 18081.into();
        append(&mut cfg, &v).unwrap();
        assert_eq!(cfg["inbounds"][0]["protocol"], "tun");
        for i in [1usize,2] {
            assert_eq!(cfg["inbounds"][i]["listen"], "127.0.0.1");
            assert_eq!(cfg["inbounds"][i]["settings"]["accounts"][0]["user"], "demo");
        }
        assert_eq!(cfg["inbounds"][1]["settings"]["auth"], "password");
    }
}
