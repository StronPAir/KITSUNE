// Fixed service catalog. Preferences only store a choice by id, never a rule
// or an outbound name. Keep common CDNs, browsers and Java out of this list.
use super::*;

pub const CHOICES: [&str; 4] = ["auto", "direct", "vpn", "block"];
pub struct Service {
    pub id: &'static str,
    pub name: &'static str,
    pub domains: &'static [&'static str],
    pub ips: &'static [&'static str],
}
impl Service {
    pub fn choice(&self, p: &V) -> usize {
        CHOICES
            .iter()
            .position(|&s| p["serviceRoutesV6"][self.id] == s)
            .unwrap_or(0)
    }
}
const fn hosts(id: &'static str, name: &'static str, domains: &'static [&'static str]) -> Service {
    Service {
        id,
        name,
        domains,
        ips: &[],
    }
}
pub const LAN: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];
pub const RU: &[&str] = &[
    "domain:ru",
    "domain:su",
    "domain:xn--p1ai",
    "geosite:category-ru",
    "domain:vk.com",
    "domain:yandex.com",
    "domain:gosuslugi.ru",
    "domain:vk.me",
    "domain:vkuseraudio.net",
    "domain:yandex.net",
    "domain:yastatic.net",
    "domain:vkvideo.ru",
];
pub const CLAUDE: &[&str] = &[
    "domain:claude.ai",
    "domain:anthropic.com",
    "domain:claude.com",
    "domain:claudeusercontent.com",
];
pub const GEMINI: &[&str] = &[
    "domain:gemini.google.com",
    "domain:generativelanguage.googleapis.com",
    "domain:aistudio.google.com",
    "domain:ai.google.dev",
];
pub const CATALOG: &[Service] = &[
    hosts(
        "youtube",
        "YouTube",
        &[
            "domain:youtube.com",
            "domain:youtu.be",
            "domain:youtube-nocookie.com",
            "domain:googlevideo.com",
            "domain:ytimg.com",
            "domain:youtubei.googleapis.com",
            "domain:youtube.googleapis.com",
            "domain:yt3.ggpht.com",
            "domain:yt4.ggpht.com",
            "domain:yt3.googleusercontent.com",
            "domain:youtubeembeddedplayer.googleapis.com",
            "domain:youtubekids.com",
            "domain:youtube-ui.l.google.com",
            "domain:wide-youtube.l.google.com",
            "domain:yt-video-upload.l.google.com",
            "domain:ytimg.l.google.com",
        ],
    ),
    hosts(
        "twitch",
        "Twitch",
        &[
            "domain:twitch.tv",
            "domain:ttvnw.net",
            "domain:live-video.net",
            "domain:jtvnw.net",
            "domain:twitchcdn.net",
        ],
    ),
    Service {
        ips: &["geoip:telegram"],
        ..hosts(
            "telegram",
            "Telegram",
            &[
                "domain:telegram.org",
                "domain:t.me",
                "domain:telegram.me",
                "domain:telegram-cdn.org",
            ],
        )
    },
    hosts("openai", "ChatGPT / OpenAI / Codex", selective::OPENAI),
    hosts("claude", "Claude", CLAUDE),
    hosts("gemini", "Gemini / AI Studio", GEMINI),
    hosts(
        "steam",
        "Steam",
        &[
            "domain:steampowered.com",
            "domain:steamcommunity.com",
            "domain:steamcontent.com",
            "domain:steamstatic.com",
            "domain:steamserver.net",
        ],
    ),
    hosts(
        "minecraft",
        "Minecraft",
        &[
            "domain:minecraft.net",
            "domain:minecraftservices.com",
            "domain:mojang.com",
            "domain:minecraftrealms.com",
        ],
    ),
    hosts(
        "github",
        "GitHub",
        &[
            "domain:github.com",
            "domain:githubusercontent.com",
            "domain:githubassets.com",
        ],
    ),
    hosts(
        "spotify",
        "Spotify",
        &[
            "domain:spotify.com",
            "domain:scdn.co",
            "domain:spotifycdn.com",
        ],
    ),
    Service {
        ips: &["geoip:ru"],
        ..hosts("ru", "RU", RU)
    },
    Service {
        ips: LAN,
        ..hosts(
            "lan",
            "LAN",
            &["domain:local", "domain:home.arpa", "full:localhost"],
        )
    },
];

pub(super) fn local(
    p: &V,
    zapret: &[V],
    outs: &mut Vec<V>,
    pools: &[String],
    selectors: &[String],
    direct: &str,
    ai: V,
) -> R<Vec<V>> {
    let mut rules = Vec::new();
    let mut regional = Vec::new();
    for service in CATALOG {
        let choice = service.choice(p);
        if choice == 0 {
            continue;
        }
        let mut rule = json!({"type":"field"});
        match choice {
            1 => rule["outboundTag"] = direct.into(),
            2 => proxy_target(outs, pools, selectors, &mut rule)?,
            3 => rule["outboundTag"] = helper(outs, "block", "blackhole", selectors)?.into(),
            _ => return Err("service route".into()),
        }
        let dest = if service.id == "ru" {
            &mut regional
        } else {
            &mut rules
        };
        rule["domain"] = json!(service.domains);
        dest.push(rule.clone());
        if !service.ips.is_empty() {
            rule.as_object_mut().ok_or("service")?.remove("domain");
            rule["ip"] = json!(service.ips);
            dest.push(rule);
        }
    }
    // Domain-specific AI decisions precede country lists and the provider's
    // catch-all for tun-in. Never capture internal provider loopback traffic.
    rules.push(ai);
    let mut other =
        json!({"type":"field","domain":CLAUDE.iter().chain(GEMINI).collect::<Vec<_>>()});
    proxy_target(outs, pools, selectors, &mut other)?;
    rules.push(other);
    let has_regional = !regional.is_empty();
    rules.extend(regional);
    if !has_regional {
        rules.push(json!({"type":"field","domain":RU,"outboundTag":direct}));
    }
    if p["serviceRoutesV6"]["lan"]
        .as_str()
        .is_none_or(|s| !CHOICES[1..].contains(&s))
    {
        rules.push(json!({"type":"field","ip":LAN,"outboundTag":direct}));
    }
    for mut rule in zapret.iter().cloned() {
        rule["outboundTag"] = direct.into();
        rules.push(rule);
    }
    if !has_regional {
        rules.push(json!({"type":"field","ip":["geoip:ru"],"outboundTag":direct}));
    }
    for rule in &mut rules {
        rule["inboundTag"] = json!(["tun-in", "kitsune-http", "kitsune-socks"]);
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalog_round_trip_and_strict_isolation() -> R<()> {
        for service in CATALOG {
            for mode in &CHOICES[1..] {
                let mut p = json!({"ruSplit":true,"serviceRoutesV6":{(service.id):mode}});
                let mut c = json!({"outbounds":[{"protocol":"trojan","tag":"vpn"}]});
                configure(&mut c, &json!({"prefs":p}), &V::Null)?;
                let manual = &c["routing"]["rules"][if service.id == "ru" { 4 } else { 2 }];
                assert_eq!(manual["domain"], json!(service.domains));
                assert_eq!(&manual["outboundTag"], *mode);
                assert_eq!(manual["inboundTag"][0], "tun-in");
                p["ruSplit"] = false.into();
                let mut strict = json!({"outbounds":[{"protocol":"trojan","tag":"vpn"}]});
                configure(&mut strict, &json!({"prefs":p}), &V::Null)?;
                assert_eq!(strict["routing"]["rules"], json!([]));
            }
        }
        Ok(())
    }

    #[test]
    fn ai_before_provider_and_regional_fallback() -> R<()> {
        let mut c = json!({"outbounds":[{"protocol":"trojan","tag":"vpn"},{"protocol":"freedom","tag":"direct"}],
            "routing":{"rules":[{"inboundTag":["tun-in"],"network":"tcp,udp","outboundTag":"direct"}]}});
        configure(&mut c, &json!({"prefs":{"ruSplit":true}}), &V::Null)?;
        let r = &c["routing"]["rules"];
        assert_eq!(r[2]["outboundTag"], "vpn");
        assert_eq!(r[3]["outboundTag"], "vpn");
        assert_eq!(r[4]["domain"][0], "domain:ru");
        assert_eq!(r[6]["ip"][0], "geoip:ru");
        Ok(())
    }

    #[test]
    fn internal_pool_and_discord_do_not_cross_inbounds() -> R<()> {
        for mode in ["direct", "vpn", "provider"] {
            let mut c = json!({"outbounds":[{"protocol":"trojan","tag":"vpn"}],
                "routing":{"balancers":[{"tag":"internal","selector":["vpn"]},{"tag":"public","selector":["vpn"]}],
                    "rules":[{"inboundTag":["private"],"domain":["domain:chatgpt.com"],"balancerTag":"internal"}]}});
            configure(&mut c, &json!({"prefs":{"ruSplit":true,"discordRoute":mode}}), &V::Null)?;
            let rules = c["routing"]["rules"].as_array().unwrap();
            let ai = rules.iter().find(|r| r["domain"][0] == "geosite:openai").unwrap();
            assert_eq!(ai["balancerTag"], "public");
            assert_eq!(rules.last().unwrap()["balancerTag"], "public");
            assert!(rules.iter().any(|r| r["inboundTag"] == json!(["private"]) && r["balancerTag"] == "internal"));
            for rule in rules.iter().filter(|r| r["domain"][0] == "geosite:discord" || r["process"].is_array()) {
                assert_eq!(rule["inboundTag"], json!(["tun-in","kitsune-http","kitsune-socks"]));
            }
        }
        Ok(())
    }
}
