use super::*;

#[test]
fn broader_suffixes_and_cidrs_only_shadow_later_rules() {
    for (a, b) in [
        (logic::make(1, "example.org", 0, "", "").unwrap(),
         logic::make(2, "www.example.org", 1, "", "").unwrap()),
        (logic::make(5, "192.0.2.0/24", 0, "", "").unwrap(),
         logic::make(5, "192.0.2.127/25", 1, "", "").unwrap()),
        (logic::make(5, "::/0", 0, "", "").unwrap(),
         logic::make(5, "2001:db8::1", 1, "", "").unwrap()),
    ] {
        assert_eq!(logic::conflict(&[a.clone(), b.clone()]), Some((1, 2)));
        assert_eq!(logic::conflict(&[b, a]), None);
    }
}

#[test]
fn validating_a_subscription_uses_its_own_server() {
    let before = json!({"selected":2,"servers":[
        {"subscriptionId":1},{"subscriptionId":2},{"subscriptionId":1},{}
    ]});
    let mut after = before.clone();
    save_profile(&mut after, "Work", vec![], Some("2"), true).unwrap();
    assert_eq!(validation_indices(&before, &after), vec![1]);
    after["rules"] = json!([{"network":"tcp","outboundTag":"block"}]);
    assert_eq!(validation_indices(&before, &after), vec![2, 1, 3]);
    assert!(validation_indices(&after, &after).is_empty());
}

#[test]
fn profile_binding_survives_reordering_and_selection() {
    let mut v = json!({"servers":[{"subscriptionId":7}],"selected":0,"rules":[]});
    save_profile(
        &mut v,
        "Work",
        vec![json!({"domain":["domain:example.org"],"outboundTag":"block"})],
        Some("7"),
        true,
    )
    .unwrap();
    assert_eq!(current(&v, &json!(7)), "Work");
    assert_eq!(rules_for(&v, &json!(7)).unwrap().len(), 1);
    assert!(rules_for(&v, &V::Null).unwrap().is_empty());
    assert_eq!(names(&v), vec![DEFAULT, "Work"]);
    assert!(select(&mut v, 999).is_err());
    select(&mut v, 0).unwrap();
    assert_eq!(current(&v, &json!(7)), DEFAULT);
    v["servers"][0]["subscriptionId"] = V::Null;
    select(&mut v, 1).unwrap();
    assert_eq!(current(&v, &json!(8)), "Work");
    assert_eq!(current(&v, &json!(7)), DEFAULT);
}

#[test]
fn visual_rules_round_trip() {
    for (i, s) in [
        "sample",
        "example.org",
        "api.example.org",
        "demo",
        r"^demo[0-9]+\.org$",
        "2001:db8::/32",
        "private",
        "google",
        "C:/Example/App.exe",
        "53,80,400-500",
        "",
        "",
    ]
    .iter()
    .enumerate()
    {
        let r = logic::make(i, s, 3, "pool", "Examples").unwrap();
        assert_eq!(logic::simple_rule(&r), Some((i as i32, *s, 3)));
        assert_eq!(target(&r), "pool");
    }
}

#[test]
fn rejects_empty_ambiguous_malformed_or_active_content() {
    for bad in [
        json!({"outboundTag":"proxy"}),
        json!({"outboundTag":"proxy","balancerTag":"pool","domain":["example"]}),
        json!({"outboundTag":"direct","domain":["regexp:("]}),
        json!({"outboundTag":"direct","domain":[]}),
        json!({"outboundTag":"direct","domain":["ext:local:foo"]}),
        json!({"outboundTag":"direct","port":"443-80"}),
        json!({"outboundTag":"direct","network":"icmp"}),
        json!({"outboundTag":"proxy","ip":["2001:db8::/129"]}),
        json!({"outboundTag":"proxy","domain":["demo"],"webhook":{"url":"https://demo.invalid"}}),
    ] {
        assert!(validate(&bad).is_err());
    }
    assert!(parse("[null]").is_err());
    assert!(parse("{").is_err());
}

#[test]
fn diagnostics_respect_order_disabled_rules_and_boundaries() {
    let rows = parse(
        r#"[
        {"domain":["domain:example.org"],"outboundTag":"direct","enabled":false},
        {"domain":["domain:example.org"],"outboundTag":"proxy"},
        {"domain":["domain:example.org"],"outboundTag":"block","group":"ads"},
        {"ip":["192.0.2.0/24","2001:db8::/32"],"outboundTag":"direct"}
    ]"#,
    )
    .unwrap();
    assert_eq!(logic::conflict(&rows), Some((2, 3)));
    assert!(
        logic::explain(&rows, "EXAMPLE.org.", true)
            .unwrap()
            .ends_with("proxy")
    );
    assert!(
        logic::explain(&rows, "api.example.org", true)
            .unwrap()
            .ends_with("proxy")
    );
    assert!(
        !logic::explain(&rows, "badexample.org", true)
            .unwrap()
            .ends_with("proxy")
    );
    assert!(
        logic::explain(&rows, "192.0.2.255", true)
            .unwrap()
            .ends_with("direct")
    );
    assert!(
        logic::explain(&rows, "2001:db8::1", true)
            .unwrap()
            .ends_with("direct")
    );
    assert!(
        logic::explain(&rows, "192.0.3.0", true)
            .unwrap()
            .contains("No matching")
    );
}

#[test]
fn explanation_is_conservative_for_geodata_and_compound_rules() {
    for first in [
        json!({"domain":["geosite:demo"],"outboundTag":"direct"}),
        json!({"domain":["example.org"],"port":443,"outboundTag":"direct"}),
    ] {
        let rows = [
            first,
            json!({"domain":["example.org"],"outboundTag":"proxy"}),
        ];
        assert!(
            logic::explain(&rows, "example.org", true)
                .unwrap()
                .contains("context")
        );
    }
}

#[test]
fn ports_and_network_can_cover_compound_rules() {
    let narrow = json!({"port":443,"network":"tcp","outboundTag":"proxy"});
    for broad in [json!({"port":"400-500","outboundTag":"block"}),
        json!({"network":"udp,tcp","outboundTag":"block"})] {
        assert_eq!(logic::conflict(&[broad.clone(),narrow.clone()]), Some((1,2)));
        assert_eq!(logic::conflict(&[narrow.clone(),broad]), None);
    }
}
#[test]
fn partial_port_overlap_is_not_shadowing() {
    let rows = [json!({"port":"100-300"}),json!({"port":"200-400"}),json!({"port":"250-399"})];
    assert_eq!(logic::conflict(&rows), Some((2,3)));
}

#[test]
fn preview_explains_discord_priority_and_ai_boundaries() -> R<()> {
    let prefs=json!({"ruSplit":true});
    let rows=[json!({"domain":["domain:discord.com"],"outboundTag":"proxy"})];
    let vesktop = if cfg!(windows) { "app:Vesktop.exe" } else { "app:Vesktop" };
    for query in ["gateway.discord.com",vesktop] {
        assert!(logic::diagnose(&rows,query,&prefs,true)?.contains("direct via TUN"));
    }
    assert!(logic::diagnose(&[], "ws.chatgpt.com.", &prefs,true)?.contains("VPN"));
    for query in ["app:electron","chatgpt.com.invalid","discord.com.invalid"] {
        assert!(logic::diagnose(&[],query,&prefs,true)?.contains("provider"));
    }
    assert!(logic::diagnose(&[json!({"process":["Discord"],"outboundTag":"block"})],"app:Discord",&prefs,true)?.ends_with("block"));
    Ok(())
}

#[test]
fn protocol_diagnostics_and_overrides()->R<()> {
    let p=json!({"ruSplit":true,"serviceRoutesV6":{"youtube":"block","claude":"direct"}});
    let rows=[json!({"network":"udp","port":"443,9000-9010","outboundTag":"proxy"})];
    for q in ["youtube.com udp 443","app:java udp 9001","192.0.2.1 udp 9000"] {
        assert!(logic::diagnose(&rows,q,&p,true)?.ends_with("proxy"));
    }
    assert!(logic::diagnose(&rows,"youtube.com tcp 443",&p,true)?.contains("block"));
    assert!(logic::diagnose(&rows,"api.anthropic.com udp 9011",&p,true)?.contains("direct"));
    assert!(logic::diagnose(&[],"госуслуги.рф",&p,true)?.contains("direct"));
    assert!(logic::diagnose(&[],"192.168.11.20",&p,true)?.contains("direct"));
    for q in ["a.com udp 65536","app:java udp 0","youtube.com icmp"] {
        assert!(logic::diagnose(&rows,q,&p,true).is_err());
    }
    Ok(())
}
