use super::*;

// Keep the provider's internal loopbacks and service-specific pools. The
// broad default and generic Google rule must not capture unrelated sites.
pub(super) fn selective(c: &mut V, prefs: &V, zapret: &[V]) -> R<(Vec<V>, String)> {
    let mode = mode(prefs);
    let source = match c["routing"]["rules"].take() {
        V::Null => Vec::new(),
        V::Array(rules) => rules,
        _ => return Err("invalid provider rules".into()),
    };
    let mut pools: Vec<String> = c["routing"]["balancers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|b| b["tag"].as_str().map(str::to_owned))
        .collect();
    // A provider can end its rules with a private loopback or a specific
    // service. Neither is a default for the client's public inbounds.
    let mut private = std::collections::HashSet::new();
    let mut public = std::collections::HashSet::new();
    let mut fallback_pool = None;
    for rule in &source {
        let Some(tag) = rule["balancerTag"].as_str() else { continue };
        if rule.get("inboundTag").is_some()
            && !rule["inboundTag"].as_array().is_some_and(|tags| tags.iter().any(|t| t == "tun-in"))
        {
            private.insert(tag);
            continue;
        }
        public.insert(tag);
        if rule.as_object().is_some_and(|fields| fields.keys().all(|key|
            matches!(key.as_str(), "type" | "network" | "inboundTag" | "balancerTag" | "ruleTag")))
            && (rule.get("network").is_none() || matches!(rule["network"].as_str(), Some("tcp,udp" | "udp,tcp")))
        {
            fallback_pool = Some(tag);
        }
    }
    pools.retain(|tag| !private.contains(tag.as_str()) || public.contains(tag.as_str()));
    if let Some(default) = fallback_pool
        && let Some(i) = pools.iter().position(|p| p == default)
    {
        pools.swap(0, i)
    }
    let selectors: Vec<String> = c["routing"]["balancers"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|b| &b["selector"])
        .chain([
            &c["observatory"]["subjectSelector"],
            &c["burstObservatory"]["subjectSelector"],
        ])
        .flat_map(|v| v.as_array().into_iter().flatten())
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    let outs = c["outbounds"].as_array_mut().ok_or("outbounds")?;
    // Never inherit a subscription's redirect or proxySettings for direct traffic.
    let direct = helper(outs, "direct", "freedom", &selectors)?;
    let mut rules: Vec<V> = source
        .iter()
        .filter(|r| r.get("inboundTag").is_some())
        .cloned()
        .collect();
    let mut discord = discord_rules(mode, &source, outs, &pools, &selectors, &direct)?;
    let provider_len = rules.len();
    let priority = if mode == "direct" {
        discord
    } else {
        discord.append(&mut rules);
        rules = discord;
        Vec::new()
    };
    let mut ai = json!({"type":"field","domain":OPENAI});
    if let Some(group) = source
        .iter()
        .find(|r| {
            r.get("inboundTag").is_none()
                && r["balancerTag"].as_str().is_some_and(|tag| pools.iter().any(|pool| pool == tag))
                && r["domain"]
                .as_array()
                .is_some_and(|d| d.iter().any(|v| v == "domain:chatgpt.com"))
        })
        .and_then(|r| r["balancerTag"].as_str())
    {
        ai["balancerTag"] = group.into();
    } else {
        proxy_target(outs, &pools, &selectors, &mut ai)?
    }
    {
        let at = rules.len() - provider_len;
        rules.splice(
            at..at,
            services::local(prefs, zapret, outs, &pools, &selectors, &direct, ai)?,
        );
    }
    for rule in source {
        if rule.get("inboundTag").is_some() || !rule["balancerTag"].is_string() {
            continue;
        }
        if rule["ip"] == json!(["geoip:telegram"])
            || rule["domain"].as_array().is_some_and(|ds| {
                !ds.is_empty()
                    && ds.iter().all(|d| {
                        d.as_str()
                            .is_some_and(|s| s.starts_with("domain:") || s.starts_with("full:"))
                    })
                    && !ds
                        .iter()
                        .any(|d| d == "domain:google.com" || d == "full:cp.cloudflare.com")
            })
        {
            rules.push(rule)
        }
    }
    let mut blocked = json!({"type":"field","domain":AI});
    proxy_target(outs, &pools, &selectors, &mut blocked)?;
    rules.push(blocked);
    let mut fallback = json!({"type":"field","network":"tcp,udp","outboundTag":direct});
    proxy_target(outs, &pools, &selectors, &mut fallback)?;
    rules.push(fallback);
    c["routing"]["domainStrategy"] = "AsIs".into();
    c["routing"]["rules"] = rules.into();
    Ok((priority, direct))
}

pub(crate) fn mode(p: &V) -> &'static str {
    match p["discordRoute"].as_str() {
        Some("provider") => "provider",
        Some("vpn") => "vpn",
        None if p["discordUdp"] == true => "legacy",
        _ => "direct",
    }
}

pub(crate) fn discord_apps() -> &'static [&'static str] {
    if cfg!(windows) {
        &[
            "Discord.exe",
            "DiscordCanary.exe",
            "DiscordPTB.exe",
            "DiscordDevelopment.exe",
            "Vesktop.exe",
            "Equibop.exe",
            "ArmCord.exe",
            "Legcord.exe",
        ]
    } else {
        &[
            "discord-phoenix",
            "Discord",
            "discord",
            "DiscordCanary",
            "DiscordPTB",
            "DiscordDevelopment",
            "discord-canary",
            "discord-ptb",
            "vesktop",
            "Vesktop",
            "equibop",
            "Equibop",
            "armcord",
            "ArmCord",
            "legcord",
            "Legcord",
        ]
    }
}
pub(crate) const DISCORD: &[&str] = &[
    "geosite:discord",
    "domain:discord.com",
    "domain:discord.gg",
    "domain:discordapp.com",
    "domain:discordapp.net",
    "domain:discord.media",
    "domain:discordcdn.com",
    "domain:discordstatus.com",
    "domain:vencord.dev",
    "domain:vesktop.dev",
    "domain:discord.gift",
    "domain:dis.gd",
    "domain:discord-activities.com",
    "domain:discordactivities.com",
    "domain:discordsays.com",
    "full:discord-attachments-uploads-prd.storage.googleapis.com",
];
pub(crate) const OPENAI: &[&str] = &[
    "geosite:openai",
    "domain:openai.com",
    "domain:chatgpt.com",
    "domain:oaistatic.com",
    "domain:oaiusercontent.com",
    "domain:chatgpt.livekit.cloud",
    "domain:oaistatsig.com",
    "domain:chat.com",
    "full:openaiapi-site.azureedge.net",
    "full:cdn.openaimerge.com",
];
pub(crate) const AI: &[&str] = &[
    "geosite:ru-blocked",
    "domain:claude.ai",
    "domain:anthropic.com",
    "domain:claude.com",
    "domain:gemini.google.com",
    "domain:generativelanguage.googleapis.com",
    "domain:aistudio.google.com",
];

fn discord_rules(
    mode: &str,
    source: &[V],
    outs: &mut Vec<V>,
    pools: &[String],
    selectors: &[String],
    direct: &str,
) -> R<Vec<V>> {
    let apps = discord_apps();
    // Keep core hosts even when the packaged GeoSite snapshot lags upstream.
    let mut domain = json!({"type":"field","domain":DISCORD});
    let mut process = json!({"type":"field","process":apps,"network":"tcp,udp"});
    let mut rules = Vec::new();
    match mode {
        "direct" => {
            domain["outboundTag"] = direct.into();
            process["outboundTag"] = direct.into();
        }
        "vpn" | "legacy" => {
            if mode == "legacy" {
                process["network"] = "udp".into();
            }
            rules.push(
                json!({"type":"field","process":apps,"network":process["network"],
                "ip":["geoip:private","224.0.0.0/4","ff00::/8"],"outboundTag":direct}),
            );
            proxy_target(outs, pools, selectors, &mut domain)?;
            proxy_target(outs, pools, selectors, &mut process)?;
        }
        "provider" => {
            // Second pass restricted to this loopback. Preserve the original
            // first-match order, including catch-all rules and default outbound.
            let relay = isolated_tag(outs, "kitsune-discord", selectors)?;
            if outs[0]["tag"].as_str().is_none_or(str::is_empty) {
                outs[0]["tag"] = isolated_tag(outs, "kitsune-default", selectors)?.into();
            }
            for rule in source {
                if let Some(tags) = rule["inboundTag"].as_array()
                    && !tags.is_empty()
                    && !tags.iter().any(|t| t == "tun-in")
                {
                    continue;
                }
                let mut copy = rule.clone();
                copy.as_object_mut()
                    .ok_or("invalid provider rule")?
                    .insert("inboundTag".into(), json!([relay]));
                rules.push(copy);
            }
            rules.push(json!({"type":"field","inboundTag":[relay],"outboundTag":outs[0]["tag"]}));
            outs.push(json!({"protocol":"loopback","tag":relay,"settings":{"inboundTag":relay}}));
            domain["outboundTag"] = relay.clone().into();
            process["outboundTag"] = relay.into();
        }
        _ => return Err("invalid Discord mode".into()),
    }
    // Keep the replay rules on their private relay. Only the entry points
    // should match user traffic, never a provider's internal loopback.
    for rule in rules.iter_mut().chain([&mut domain, &mut process]) {
        if rule.get("inboundTag").is_none() {
            rule["inboundTag"] = json!(["tun-in", "kitsune-http", "kitsune-socks"]);
        }
    }
    rules.extend([domain, process]);
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(p: V, custom: &[V]) -> R<V> {
        let mut c = json!({
            "inbounds":[{"tag":"tun-in"}],
            "outbounds":[{"tag":"vpn","protocol":"trojan"},
                {"tag":"direct","protocol":"freedom","proxySettings":{"tag":"vpn"}}],
            "routing":{"rules":[
                {"inboundTag":["tun-in"],"domain":["geosite:discord"],"outboundTag":"vpn"},
                {"network":"tcp,udp","outboundTag":"vpn"}
            ]}
        });
        let (priority, _) = selective(&mut c, &p, &[])?;
        merge_routes(&mut c, &p, custom, priority)?;
        Ok(c)
    }

    #[test]
    fn discord_defaults_to_clean_freedom_before_provider_and_lists() -> R<()> {
        for p in [
            json!({}),
            json!({"discordUdp":false}),
            json!({"discordRoute":"direct","discordUdp":true}),
        ] {
            let c = build(p, &[])?;
            let r = &c["routing"]["rules"];
            let clean = &c["outbounds"][2];
            assert_eq!(
                *clean,
                json!({"protocol":"freedom","tag":"kitsune-direct-1"})
            );
            assert_eq!(r[0]["outboundTag"], clean["tag"]);
            assert_eq!(r[0]["domain"][0], "geosite:discord");
            assert_eq!(r[1]["outboundTag"], clean["tag"]);
            assert_eq!(r[1]["network"], "tcp,udp");
            assert!(r[1]["ip"].is_null());
            let names = r[1]["process"].as_array().unwrap();
            for name in [
                "Discord",
                "DiscordPTB",
                "DiscordCanary",
                "Vesktop",
                "Equibop",
            ] {
                let binary = if cfg!(windows) {
                    format!("{name}.exe")
                } else {
                    name.to_owned()
                };
                assert!(names.iter().any(|n| n == &binary));
            }
            assert!(!names.iter().any(|n| matches!(
                n.as_str(),
                Some("electron" | "chrome.exe" | "firefox" | "Update.exe")
            )));
            assert_eq!(r[7]["outboundTag"], "vpn");
            assert_eq!(r[2]["domain"][0], "geosite:openai");
            let blocked = 8;
            assert_eq!(r[blocked]["domain"][0], "geosite:ru-blocked");
            assert!(
                !r[blocked]["domain"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("geosite:discord"))
            );
        }
        Ok(())
    }

    #[test]
    fn discord_beats_general_proxy_and_provider_rules() -> R<()> {
        let c = build(
            json!({}),
            &[json!({"network":"tcp,udp","outboundTag":"proxy"})],
        )?;
        let r = &c["routing"]["rules"];
        assert_eq!(r[0]["domain"][0], "geosite:discord");
        assert_eq!(r[1]["network"], "tcp,udp");
        assert_eq!(r[2]["outboundTag"], "vpn");
        Ok(())
    }

    #[test]
    fn discord_preserves_dns_and_blocks_before_direct() -> R<()> {
        let c = build(
            json!({"captureDnsV4":true,"blockIpv6V4":true}),
            &[
                json!({"network":"udp","outboundTag":"proxy"}),
                json!({"domain":["domain:discord.com"],"outboundTag":"block"}),
            ],
        )?;
        let r = &c["routing"]["rules"];
        assert_eq!(r[0]["port"], "53");
        assert_eq!(r[1]["ip"][0], "::/0");
        assert_eq!(r[2]["outboundTag"], "vpn");
        assert_eq!(r[3]["outboundTag"], "block");
        assert_eq!(r[4]["domain"][0], "geosite:discord");
        assert_eq!(r[5]["network"], "tcp,udp");
        Ok(())
    }

    #[test]
    fn discord_vpn_is_explicit_and_old_udp_does_not_expand_to_tcp() -> R<()> {
        for (prefs, network) in [
            (json!({"discordUdp":true}), "udp"),
            (json!({"discordRoute":"vpn"}), "tcp,udp"),
        ] {
            let c = build(prefs, &[])?;
            let r = &c["routing"]["rules"];
            assert_eq!(r[0]["ip"][0], "geoip:private");
            assert_eq!(r[1]["outboundTag"], "vpn");
            assert_eq!(r[2]["outboundTag"], "vpn");
            assert_eq!(r[2]["network"], network);
        }
        Ok(())
    }

    #[test]
    fn discord_provider_replays_rules_only_for_relay() -> R<()> {
        let c = build(json!({"discordRoute":"provider"}), &[])?;
        let r = &c["routing"]["rules"];
        for i in 0..3usize {
            assert_eq!(r[i]["inboundTag"], json!(["kitsune-discord"]));
            assert_eq!(r[i]["outboundTag"], "vpn");
        }
        assert_eq!(r[3]["outboundTag"], "kitsune-discord");
        assert_eq!(r[4]["outboundTag"], "kitsune-discord");
        assert_eq!(c["outbounds"][3]["protocol"], "loopback");
        Ok(())
    }
}
