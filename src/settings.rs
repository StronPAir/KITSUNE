use super::*;
pub fn route_warning(u: &App, v: &V) {
    let id = &v["servers"][index(v)]["subscriptionId"];
    let last_block = routes::rules_for(v, id).ok().and_then(|rules| {
        rules.iter().rposition(|r| r["enabled"] != false && r["outboundTag"] == "block")
    });
    u.set_discord_block_row(last_block.map_or(0, |i| (i + 1) as i32));
}

pub fn load(u: &App, v: &V) {
    route_warning(u, v);
    appearance::load(u, &v["appearance"]);
    apps::load(u, v);
    proxies::load(u, v);
    u.set_start_hidden(v["startHidden"] == true);
    u.set_notify(v["notify"] != false);
    u.set_only(v["prefs"]["perAppProxyMode"] == "only");
    let p = &v["prefs"];
    u.set_en(v["en"] == true);
    u.set_linux_os(cfg!(target_os="linux"));
    u.set_short_udp(p["shortDirectUdpV6"] != false);
    u.set_service_names(ModelRc::new(VecModel::from(engine::services::CATALOG.iter().map(|s| S::from(s.name)).collect::<Vec<_>>())));
    u.set_service_modes(ModelRc::new(VecModel::from(engine::services::CATALOG.iter().map(|s|s.choice(p) as i32).collect::<Vec<_>>())));
    caption(u,v);
    u.set_legacy_discord(engine::discord_mode(p) == "legacy");
    u.set_discord_route(match engine::discord_mode(p) {
        "vpn" => 1,
        "provider" => 2,
        "legacy" => 3,
        _ => 0,
    });
    u.set_ru_split(v["prefs"]["ruSplit"] == true);
    u.set_guard(v["kill"] == true);
    u.set_mini(v["compact"] == true);
    u.set_hotkeys(v["hotkeys"] != false);
    let [open, toggle] = shortcuts(v);
    u.set_open_key(char::from(open).to_string().into());
    u.set_toggle_key(char::from(toggle).to_string().into());
    u.set_auto_connect(v["connectOnLaunchV4"] == true);
    u.set_retry_wake(v["retryWakeV4"] == true);
    u.set_retry_link(v["retryLinkV4"] == true);
    u.set_watch_socks(v["watchSocksV4"] == true);
    u.set_retry_lost(v["retryLostV4"] == true);
    u.set_fallback(v["fallbackFavoriteV4"] == true);
    u.set_logging(v["activityLog"] != false);
    u.set_privacy(v["privateTray"] == true);
    u.set_gaming(v["gaming"] == true);
    u.set_monitor(v["monitor"] == true);
    u.set_close_mini(v["minimize"] == true);
    u.set_send_id(p["sendHWID"] != false);
    u.set_bypass(p["perAppProxyEnabled"] == true);
    u.set_sniff(p["enableSniffing"] != false);
    u.set_lan_direct(p["bypassLanV4"] == true);
    u.set_block_ipv6(p["blockIpv6V4"] == true);
    u.set_mtu(p["tunMtu"].as_i64().unwrap_or(1280).clamp(1280, 9000) as i32);
    u.set_jobs(v["jobs"].as_i64().unwrap_or(8).clamp(1, 32) as i32);
    u.set_timeout(p["pingTimeout"].as_i64().unwrap_or(3).clamp(1, 15) as i32);
    u.set_dns(p["vpnDns"].as_str().unwrap_or("1.1.1.1,8.8.8.8").into());
    u.set_fake_dns(p["fakeDnsV4"] == true);
    u.set_capture_dns(p["captureDnsV4"] == true);
    u.set_doh(p["xrayDohV4"].as_str().unwrap_or_default().into());
    u.set_networks(p["excludedRoutes"].as_str().unwrap_or("").into());
    u.set_processes(
        p["perAppProxyApps"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(V::as_str)
            .collect::<Vec<_>>()
            .join("\n")
            .into(),
    );
    u.set_agent(v["agent"].as_str().unwrap_or("INCY/1.0/Windows").into());
}
fn cidr(s: &str) -> bool {
    if let Some((ip, bits)) = s.split_once('/') {
        matches!((ip.parse::<std::net::IpAddr>(),bits.parse::<u8>()),(Ok(ip),Ok(b)) if b<=if ip.is_ipv4(){32}else{128})
    } else {
        s.parse::<std::net::IpAddr>().is_ok()
    }
}
pub fn apply(u: &App, next: &mut V) -> Result<(), &'static str> {
    let en = u.get_en();
    let dns = u.get_dns();
    let dns = dns.split(',').map(str::trim).collect::<Vec<_>>();
    if !dns.iter().all(|s| s.parse::<std::net::IpAddr>().is_ok()) {
        return Err(if en {
            "Invalid DNS address"
        } else {
            "Проверьте IP-адреса DNS"
        });
    }
    let lines = |s: S| {
        s.lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect::<Vec<_>>()
    };
    let networks = lines(u.get_networks());
    if !networks.iter().all(|s| cidr(s)) {
        return Err(if en {
            "Invalid network prefix"
        } else {
            "Ошибка в исключениях IP / CIDR"
        });
    }
    let apps = lines(u.get_processes());
    if apps.iter().any(|s| {
        (cfg!(windows) && !s.to_lowercase().ends_with(".exe"))
            || (s.contains(['/', '\\']) && !std::path::Path::new(s).is_absolute())
            || s.contains(['"', '*', '?'])
    }) {
        return Err(if en {
            "Expected an executable name or absolute path"
        } else {
            "Укажите имена программ или полные пути"
        });
    }
    if u.get_bypass() && u.get_only() && apps.is_empty() {
        return Err(if en {
            "Select at least one app"
        } else {
            "Выберите хотя бы одно приложение"
        });
    }
    let agent = u.get_agent();
    if agent.trim().is_empty() || agent.len() > 512 || !agent.bytes().all(|b| (32..=126).contains(&b) && !matches!(b, b'"' | b'\\')) {
        return Err(if en { "Invalid User-Agent" } else { "Проверьте User-Agent" });
    }
    let pair = letters(&u.get_open_key(), &u.get_toggle_key());
    if u.get_hotkeys() && pair.is_none() {
        return Err(if en { "Use two different letters A–Z" } else { "Укажите две разные буквы A–Z" });
    }
    let [open, toggle] = pair.unwrap_or_else(|| shortcuts(next));
    next["openKey"] = char::from(open).to_string().into();
    next["toggleKey"] = char::from(toggle).to_string().into();
    next["connectOnLaunchV4"] = u.get_auto_connect().into();
    if u.get_watch_socks() && !u.get_local_socks() {
        return Err(if en { "Enable local SOCKS5 for monitoring" } else { "Для контроля отклика включите локальный SOCKS5" });
    }
    next["retryWakeV4"] = u.get_retry_wake().into();
    next["retryLinkV4"] = u.get_retry_link().into();
    next["watchSocksV4"] = u.get_watch_socks().into();
    next["retryLostV4"] = u.get_retry_lost().into();
    next["fallbackFavoriteV4"] = u.get_fallback().into();
    next["activityLog"] = u.get_logging().into();
    next["privateTray"] = u.get_privacy().into();
    next["appearance"] = appearance::snapshot(u);
    next["startHidden"] = u.get_start_hidden().into();
    next["notify"] = u.get_notify().into();
    next["en"] = en.into();
    if u.get_ru_split() && !u.get_sniff() {
        return Err(if en {"Enable domain detection for selective VPN"} else {"Для выборочного VPN включите распознавание доменов"});
    }
    {
        let modes=u.get_service_modes();
        let routes=&mut next["prefs"]["serviceRoutesV6"];
        if !routes.is_object() {*routes=json!({});}
        for (i,s) in engine::services::CATALOG.iter().enumerate() {
            let Some(&mode)=modes.row_data(i).and_then(|n|engine::services::CHOICES.get(n as usize)) else {
                return Err(if en {"Invalid service route"} else {"Ошибка маршрута сервиса"});
            };
            routes[s.id]=mode.into();
        }
        #[cfg(target_os="linux")]
        { next["prefs"]["shortDirectUdpV6"]=u.get_short_udp().into(); }
    }
    let route = u.get_discord_route();
    if route == 3 && u.get_legacy_discord() {
        next["prefs"]["discordRoute"] = V::Null;
        next["prefs"]["discordUdp"] = true.into();
    } else {
        next["prefs"]["discordRoute"] = match route {
            0 => "direct", 1 => "vpn", 2 => "provider",
            _ => return Err(if en {"Invalid Discord route"} else {"Ошибка маршрута Discord"}),
        }.into();
        next["prefs"]["discordUdp"] = (route == 1).into();
    }
    next["prefs"]["ruSplit"] = u.get_ru_split().into();
    next["kill"] = u.get_guard().into();
    next["compact"] = u.get_mini().into();
    next["hotkeys"] = u.get_hotkeys().into();
    next["minimize"] = u.get_close_mini().into();
    next["gaming"] = u.get_gaming().into();
    next["monitor"] = u.get_monitor().into();
    next["agent"] = agent.trim().into();
    next["jobs"] = u.get_jobs().into();
    let p = &mut next["prefs"];
    p["tunMtu"] = u.get_mtu().into();
    p["vpnDns"] = dns.join(",").into();
    let doh = u.get_doh();
    if !doh.trim().is_empty() && engine::doh_url(doh.trim()).is_err() {
        return Err(if en { "Invalid HTTPS resolver URL" } else { "Проверьте HTTPS-адрес DoH" });
    }
    if u.get_capture_dns() && !u.get_fake_dns() && doh.trim().is_empty() {
        return Err(if en { "Enter a DoH resolver" } else { "Укажите адрес DoH" });
    }
    if u.get_capture_dns() && u.get_fake_dns() &&
        (!doh.trim().is_empty() || !u.get_sniff() || u.get_bypass() || u.get_block_ipv6()) {
        return Err(if en { "FakeDNS needs sniffing, no DoH, split or IPv6 block" }
            else { "Для FakeDNS включите распознавание, уберите DoH, split и блок IPv6" });
    }
    p["captureDnsV4"] = u.get_capture_dns().into();
    p["fakeDnsV4"] = (u.get_capture_dns() && u.get_fake_dns()).into();
    p["xrayDohV4"] = doh.trim().into();
    p["sendHWID"] = u.get_send_id().into();
    p["pingTimeout"] = u.get_timeout().into();
    p["enableSniffing"] = u.get_sniff().into();
    p["bypassLanV4"] = u.get_lan_direct().into();
    p["blockIpv6V4"] = u.get_block_ipv6().into();
    p["perAppProxyEnabled"] = u.get_bypass().into();
    p["perAppProxyMode"] = if u.get_only() { "only" } else { "bypass" }.into();
    p["perAppProxyApps"] = json!(apps);
    p["excludedRoutes"] = networks.join("\n").into();
    proxies::save(u, next)?;
    apps::save(u, next);
    Ok(())
}

fn letters(a: &str, b: &str) -> Option<[u8; 2]> {
    fn letter(s: &str) -> Option<u8> {
        let &[c] = s.trim().as_bytes() else { return None };
        c.is_ascii_alphabetic().then(|| c.to_ascii_uppercase())
    }
    let keys = [letter(a)?, letter(b)?];
    (keys[0] != keys[1]).then_some(keys)
}

pub fn shortcuts(v: &V) -> [u8; 2] {
    letters(v["openKey"].as_str().unwrap_or(""), v["toggleKey"].as_str().unwrap_or(""))
        .unwrap_or(*b"KV")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shortcut_validation() {
        assert_eq!(letters(" k ", "v"), Some(*b"KV"));
        for invalid in ["", "К", "VK", "v", "1"] {
            assert_eq!(letters(invalid, "V"), None);
        }
        assert_eq!(shortcuts(&V::Null), *b"KV");
    }
}

pub fn caption(u:&App,v:&V) {
    let p=&v["prefs"];
    let caption=if p["ruSplit"]!=true {
        tr(u,"Правила профиля","Profile rules").to_string()
    } else {
        let mode=match engine::discord_mode(p){
            "vpn"=>"VPN",
            "legacy"=>"UDP",
            "provider"=>tr(u,"профиль","provider"),
            _=>tr(u,"напрямую","direct"),
        };
        format!("{}   ·   Discord → {mode}",tr(u,"Выборочный VPN","Selective VPN"))
    };
    u.set_policy_caption(caption.into());
}
