use super::*;

fn fixture() -> V {
    json!({
        "dns":{"servers":["localhost"]},
        "outbounds":[{"protocol":"trojan","tag":"remote","settings":{"servers":[{"address":"demo.invalid","port":443,"password":"demo"}]}}],
        "observatory":{"subjectSelector":["remote"],"probeInterval":"60s","probeURL":"https://demo.invalid/test"},
        "routing":{
            "balancers":[{"tag":"pool","selector":["remote"]}],
            "rules":[{"type":"field","network":"tcp,udp","balancerTag":"pool"}]
        }
    })
}

#[test]
fn doh_does_not_override_provider_dns() {
    let v = json!({"prefs":{"xrayDohV4":"https://demo.invalid/dns-query"}});
    let mut cfg = fixture();
    configure(&mut cfg, &v, &V::Null).unwrap();
    assert_eq!(cfg["dns"], fixture()["dns"]);
    cfg["dns"] = V::Null;
    configure(&mut cfg, &v, &V::Null).unwrap();
    assert_eq!(cfg["dns"]["servers"][0], v["prefs"]["xrayDohV4"]);
    assert!(doh_url("http://demo.invalid/dns-query").is_err());
}

#[test]
fn ipv6_policy_keeps_tun_route_and_precedes_lan_bypass() {
    let mut c = fixture();
    let v = json!({"prefs":{"blockIpv6V4":true,"bypassLanV4":true}});
    configure(&mut c, &v, &V::Null).unwrap();
    let routes=&c["inbounds"][0]["settings"]["autoSystemRoutingTable"];
    #[cfg(windows)]
    assert_eq!(routes[1],"::/0");
    #[cfg(target_os="linux")]
    assert_eq!(*routes,json!(["0.0.0.0/1","128.0.0.0/1","::/1","8000::/1"]));
    let rules = &c["routing"]["rules"];
    assert_eq!(rules[0]["ip"], json!(["::/0"]));
    assert_eq!(rules[0]["outboundTag"], "block");
    assert_eq!(rules[1]["outboundTag"], "direct");
    assert_eq!(rules[2]["balancerTag"], "pool");
}

fn split() -> V {
    json!({
        "prefs":{"perAppProxyApps":["App.exe","C:/Demo/Example.exe"],"perAppProxyEnabled":true,
            "perAppProxyMode":"only","excludedRoutes":"192.0.2.0/24"},
        "rules":[
            {"domain":["domain:example.org"],"group":"demo","outboundTag":"proxy"},
            {"enabled":false,"network":"tcp","outboundTag":"block"}
        ]
    })
}

#[test]
fn split_retains_provider_rules_balancers_dns_and_observatory() {
    let source = fixture();
    let mut c = source.clone();
    configure(&mut c, &split(), &V::Null).unwrap();
    for field in ["dns", "observatory"] {
        assert_eq!(c[field], source[field]);
    }
    assert_eq!(c["outbounds"][0], source["outbounds"][0]);
    assert_eq!(c["routing"]["balancers"], source["routing"]["balancers"]);
    let r = &c["routing"]["rules"];
    assert_eq!(r.as_array().unwrap().len(), 5);
    assert_eq!(r[4], source["routing"]["rules"][0]);
    assert_eq!(r[3]["ip"], json!(["192.0.2.0/24"]));
    assert_eq!(r[2]["balancerTag"], "pool");
    assert!(r[2].get("group").is_none() && r[2].get("outboundTag").is_none());
    assert_eq!(r[1]["outboundTag"], "direct");
    assert_eq!(r[0]["process"][0], "App.exe");
    let relay = &c["outbounds"][2];
    assert_eq!(r[0]["outboundTag"], relay["tag"]);
    assert_eq!(r[0]["inboundTag"][0], c["inbounds"][0]["tag"]);
    assert_eq!(relay["protocol"], "loopback");
    assert_eq!(relay["settings"]["inboundTag"], "tun-in");
    assert_eq!(relay["settings"]["sniffing"]["enabled"], true);
}

#[test]
fn provider_only_does_not_add_outbounds() {
    let mut c = fixture();
    let original = c["outbounds"].clone();
    configure(&mut c, &json!({}), &V::Null).unwrap();
    assert_eq!(c["outbounds"], original);
}

#[test]
fn local_tags_stay_out_of_provider_pools() {
    let mut c = fixture();
    c["routing"]["balancers"][0]["selector"] = json!(["remote", "d", "kitsune"]);
    c["observatory"]["subjectSelector"] = json!(["remote", "@"]);
    configure(&mut c, &split(), &V::Null).unwrap();
    for out in &c["outbounds"].as_array().unwrap()[1..] {
        let tag = out["tag"].as_str().unwrap();
        assert!(!tag.starts_with(['d', '@']) && !tag.starts_with("kitsune"));
    }
    let mut c = fixture();
    c["routing"]["balancers"][0]["selector"] = json!([""]);
    assert!(configure(&mut c, &split(), &V::Null).is_err());
}

#[test]
fn bypass_avoids_misnamed_provider_tag() {
    let mut c = fixture();
    c["outbounds"][0]["tag"] = "direct".into();
    let mut v = split();
    v["prefs"]["perAppProxyMode"] = "bypass".into();
    configure(&mut c, &v, &V::Null).unwrap();
    assert_eq!(c["outbounds"][0]["tag"], "direct");
    let tag = &c["routing"]["rules"][2]["outboundTag"];
    assert_ne!(tag, "direct");
    assert_eq!(tag, &c["outbounds"][1]["tag"]);
    assert_eq!(c["outbounds"][1]["protocol"], "freedom");
}

#[test]
fn invalid_inputs_return_errors() {
    for bad in [
        V::Null,
        json!({"outbounds":[null]}),
        json!({"outbounds":[]}),
        json!({"routing":7,"outbounds":[{"protocol":"freedom"}]}),
    ] {
        let mut c = bad;
        assert!(configure(&mut c, &split(), &V::Null).is_err());
    }
    let mut v = split();
    v["prefs"]["perAppProxyApps"] = json!([]);
    assert!(configure(&mut fixture(), &v, &V::Null).is_err());
    v["prefs"]["perAppProxyEnabled"] = false.into();
    v["rules"] = json!([{"domain":["a"],"balancerTag":"unknown"}]);
    assert!(configure(&mut fixture(), &v, &V::Null).is_err());
}

#[test]
#[ignore = "requires an isolated Xray copy explicitly provided in KITSUNE_TEST_XRAY"]
fn xray_validates_split_and_bypass() {
    let mut v = split();
    for mode in ["only", "bypass"] {
        v["prefs"]["perAppProxyMode"] = mode.into();
        let mut c = fixture();
        configure(&mut c, &v, &V::Null).unwrap();
        assert!(check(&c).is_ok(), "Xray -test failed for {mode}");
    }
}

#[test]
#[ignore = "isolated Xray -test only"]
fn xray_validates_loopback_proxies() {
    let mut cfg = fixture();
    let v = json!({"localProxiesV4":{"socks":true,"http":true,
        "socksPort":18080,"httpPort":18081,"user":"demo","password":"x".repeat(12)}});
    configure(&mut cfg, &v, &V::Null).unwrap();
    assert!(check(&cfg).is_ok());
}

#[test]
fn dns_interception_is_scoped_and_preserves_provider() {
    let v = json!({"prefs":{"captureDnsV4":true,"xrayDohV4":"https://demo.invalid/dns-query"}});
    let mut c = fixture();
    assert!(configure(&mut c, &v, &V::Null).is_err());
    assert_eq!(c["dns"], fixture()["dns"]);
    c["dns"] = V::Null;
    configure(&mut c, &v, &V::Null).unwrap();
    let first = &c["routing"]["rules"][0];
    assert_eq!(first["port"], "53");
    assert_eq!(first["inboundTag"], json!(["tun-in"]));
    assert!(c["outbounds"].as_array().unwrap().iter().any(|o|
        o["tag"] == first["outboundTag"] && o["protocol"] == "dns"));
}
#[test]
fn fake_dns_requires_reversible_sniffing() {
    let mut c = fixture();
    c["dns"] = V::Null;
    let mut v = json!({"prefs":{"captureDnsV4":true,"fakeDnsV4":true,"enableSniffing":false}});
    assert!(configure(&mut c, &v, &V::Null).is_err());
    v["prefs"]["enableSniffing"] = true.into();
    configure(&mut c, &v, &V::Null).unwrap();
    assert_eq!(c["dns"]["servers"][0], "fakedns");
    assert_eq!(c["inbounds"][0]["sniffing"]["routeOnly"], false);
}

#[test]
#[ignore = "isolated Xray -test only, no DNS queries"]
fn xray_validates_opt_in_dns_profiles() {
    for prefs in [json!({"captureDnsV4":true,"xrayDohV4":"https://demo.invalid/dns-query"}),
        json!({"captureDnsV4":true,"fakeDnsV4":true})] {
        let mut c = fixture();
        c["dns"] = V::Null;
        configure(&mut c, &json!({"prefs":prefs}), &V::Null).unwrap();
        assert!(check(&c).is_ok());
    }
}

#[test]
fn discord_is_scoped_to_selective_and_keeps_provider_dns() -> R<()> {
    let source = fixture();
    let mut c = source.clone();
    let mut v = json!({"prefs":{"discordRoute":"direct","ruSplit":false}});
    configure(&mut c, &v, &V::Null)?;
    assert_eq!(c["routing"], source["routing"]);
    assert_eq!(c["outbounds"], source["outbounds"]);
    v["prefs"]["ruSplit"] = true.into();
    let mut c = source.clone();
    configure(&mut c, &v, &V::Null)?;
    assert_eq!(c["dns"], source["dns"]);
    assert_eq!(c["inbounds"][0]["sniffing"]["routeOnly"], true);
    let fallback = c["routing"]["rules"].as_array().unwrap().last().unwrap();
    assert_eq!(fallback["network"], "tcp,udp");
    assert_eq!(fallback["balancerTag"], "pool");
    assert_eq!(c["routing"]["rules"][0]["outboundTag"], "direct");
    assert_eq!(c["routing"]["rules"][2]["balancerTag"], "pool");
    Ok(())
}

#[test]
fn discord_bound_profile_cannot_force_default_udp_into_pool() -> R<()> {
    let mut c = fixture();
    let v = json!({"prefs":{"ruSplit":true},"routingBySubscription":{"42":"games"},
        "routingProfiles":{"games":[{"network":"udp","balancerTag":"pool"}]}});
    configure(&mut c,&v,&json!({"subscriptionId":42}))?;
    let r = &c["routing"]["rules"];
    assert_eq!(r[0]["domain"][0],"geosite:discord");
    assert_eq!(r[1]["network"],"tcp,udp");
    assert_eq!(r[1]["outboundTag"],"direct");
    assert_eq!(r[2]["balancerTag"],"pool");
    Ok(())
}

#[test]
#[ignore = "isolated Xray -test"]
fn xray_validates_discord_modes_with_balancer() -> R<()> {
    for mode in ["direct","vpn","provider"] {
        let mut c = fixture();
        let v = json!({"prefs":{"ruSplit":true,"discordRoute":mode}});
        configure(&mut c,&v,&V::Null)?;
        check(&c)?;
    }
    Ok(())
}

#[test]
fn bypass_rejects_provider_freedom_with_detour() -> R<()> {
    let mut c = fixture();
    c["outbounds"].as_array_mut().unwrap().push(json!({
        "protocol":"freedom","tag":"direct","proxySettings":{"tag":"remote"}
    }));
    let v = json!({"prefs":{"ruSplit":true,"bypassLanV4":true}});
    configure(&mut c,&v,&V::Null)?;
    let clean = &c["outbounds"][2];
    assert_eq!(*clean,json!({"protocol":"freedom","tag":"kitsune-direct-1"}));
    for i in 0..3usize {
        assert_eq!(c["routing"]["rules"][i]["outboundTag"],clean["tag"]);
    }
    Ok(())
}

#[cfg(target_os="linux")]
#[test]
fn own_tun_binding_and_routing_marks_rejected() {
    for options in [json!({"interface":"ks_tun"}),json!({"Mark":10})] {
        let mut c=fixture();
        c["outbounds"][0]["streamSettings"]["sockopt"]=options;
        assert!(configure(&mut c,&json!({}),&V::Null).is_err());
    }
}
