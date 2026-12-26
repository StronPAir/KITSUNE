//! Changes here operate only on the caller's candidate snapshot. The caller
//! validates configs, persists the candidate and only then publishes it.
use super::*;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn safe_title(t: &str) -> bool {
    !t.contains("://")
        && !t.contains('@')
        && !t.contains("www.")
        && !t.to_ascii_lowercase().contains("%3a%2f%2f")
        && !t.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        && t.chars().count() <= 128
}

pub fn title(sub: &V) -> &str {
    ["customName", "profile-title", "profileName", "name"]
        .iter()
        .filter_map(|k| sub[*k].as_str())
        .map(str::trim)
        .find(|s| !s.is_empty() && safe_title(s))
        .unwrap_or("Subscription")
}

pub fn usage(sub: &V) -> (u64, u64, u64) {
    let raw = sub["subscription-userinfo"].as_str().unwrap_or_default();
    let number = |x: &V| x.as_u64().or_else(|| x.as_str()?.parse().ok());
    let field = |key: &str, old: &str| {
        raw.split(';')
            .filter_map(|f| f.split_once('='))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(key))
            .and_then(|(_, v)| v.trim().parse::<u64>().ok())
            .or_else(|| if raw.is_empty() { number(&sub[old]) } else { None })
            .unwrap_or(0)
    };
    (
        field("upload", "userInfoUpload").saturating_add(field("download", "userInfoDownload")),
        field("total", "userInfoTotal"),
        field("expire", "userInfoExpire"),
    )
}

pub fn enabled(v: &V, node: &V) -> bool {
    node.is_object()
        && (node["subscriptionId"].is_null()
            || !v["subscriptions"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|s| s["id"] == node["subscriptionId"] && s["disabled"] == true))
}

fn valid_header(s: &str) -> bool {
    s.len() <= 512
        && s.bytes()
            .all(|c| (32..=126).contains(&c) && !matches!(c, b'"' | b'\\'))
}

pub fn request(v: &V, i: usize) -> R<(String, String, String)> {
    let sub = &v["subscriptions"][i];
    if sub["disabled"] == true {
        return Err("disabled".into());
    }
    let url = sub["url"].as_str().ok_or("subscription URL")?;
    // Refresh cannot change the destination by wrapping an arbitrary deep link.
    import::https(url)?;
    let ua = sub["agent"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or(v["agent"].as_str())
        .unwrap_or("INCY/1.0/Windows");
    let hwid = if v["prefs"]["sendHWID"] == false {
        ""
    } else {
        sub["hwid"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or(v["hwid"].as_str())
            .unwrap_or_default()
    };
    if !valid_header(hwid) || !valid_header(ua) {
        return Err("header".into());
    }
    Ok((url.to_owned(), hwid.to_owned(), ua.to_owned()))
}

fn due_at(v: &V, startup: bool, time: u64) -> Vec<usize> {
    v["subscriptions"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .filter_map(|(i, s)| {
            if s["disabled"] == true || !s["url"].is_string() {
                return None;
            }
            // Only a local user preference may enable automatic requests.
            let hours = s["intervalHours"].as_u64().unwrap_or(0);
            let last = s["lastUpdated"].as_u64().unwrap_or(0);
            ((startup && s["onStart"] == true)
                || ((1..=8760).contains(&hours) && time.saturating_sub(last) >= hours * 3600))
                .then_some(i)
        })
        .collect()
}

pub fn due(v: &V, startup: bool) -> Vec<usize> {
    due_at(v, startup, now())
}

fn get_mut(v: &mut V, i: usize) -> R<&mut V> {
    v.get_mut("subscriptions")
        .and_then(|s| s.get_mut(i))
        .filter(|s| s.is_object())
        .ok_or_else(|| "subscription".into())
}

pub fn edit(
    v: &mut V,
    i: usize,
    title: &str,
    ua: &str,
    hwid: &str,
    interval_hours: u32,
    on_start: bool,
) -> R<()> {
    let title = title.trim();
    if !safe_title(title) || !valid_header(ua) || !valid_header(hwid) || interval_hours > 8760 {
        return Err("invalid subscription settings".into());
    }
    let s = get_mut(v, i)?;
    s["customName"] = title.into();
    s["agent"] = ua.trim().into();
    s["hwid"] = hwid.trim().into();
    s["intervalHours"] = interval_hours.into();
    s["onStart"] = on_start.into();
    Ok(())
}

pub fn set_url(v: &mut V, i: usize, url: &str) -> R<()> {
    let url = url.trim();
    let new_url = import::https(url)?;
    if v["subscriptions"]
        .as_array()
        .ok_or("subscriptions")?
        .iter()
        .enumerate()
        .any(|(j, s)| {
            j != i
                && s["url"]
                    .as_str()
                    .and_then(|u| import::https(u).ok())
                    .as_ref()
                    == Some(&new_url)
        })
    {
        return Err("duplicate URL".into());
    }
    let s = get_mut(v, i)?;
    let old = s["url"].as_str().and_then(|u| import::https(u).ok());
    if old.is_none_or(|u| u.origin() != new_url.origin()) {
        // Never forward overrides or launch an unattended request to a different provider.
        s["hwid"] = V::Null;
        s["agent"] = V::Null;
        s["intervalHours"] = 0.into();
        s["onStart"] = false.into();
    }
    s["url"] = url.into();
    Ok(())
}

fn keep_selection(v: &mut V) {
    if !enabled(v, &v["servers"][index(v)]) {
        let next = v["servers"]
            .as_array()
            .into_iter()
            .flatten()
            .position(|s| enabled(v, s));
        v["selected"] = next.unwrap_or(0).into();
    }
}

pub fn toggle(v: &mut V, i: usize) -> R<()> {
    let s = get_mut(v, i)?;
    s["disabled"] = (s["disabled"] != true).into();
    keep_selection(v);
    Ok(())
}

pub fn remove(v: &mut V, i: usize) -> R<()> {
    let id = v["subscriptions"][i]["id"].clone();
    if id.is_null() || !v["servers"].is_array() {
        return Err("missing data".into());
    }
    let old = index(v);
    let changed = v["servers"][old]["subscriptionId"] == id;
    let subs = v["subscriptions"].as_array_mut().ok_or("subscriptions")?;
    subs.remove(i);
    if let Some(map) = v["routingBySubscription"].as_object_mut() {
        map.remove(
            &id.as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| id.to_string()),
        );
    }
    let rows = v["servers"].as_array_mut().ok_or("servers")?;
    let selected = rows
        .iter()
        .take(old)
        .filter(|s| s["subscriptionId"] != id)
        .count();
    rows.retain(|s| s["subscriptionId"] != id);
    v["selected"] = if changed { 0 } else { selected }.into();
    keep_selection(v);
    Ok(())
}

fn keys(s: &V) -> [String; 3] {
    let name = s["name"].as_str().unwrap_or("").trim().to_lowercase();
    let kind = |key: &str| s[key].as_str().unwrap_or("").to_ascii_lowercase();
    let protocol = kind("proxyProtocol");
    let port = s["port"].as_u64().or_else(|| s["port"].as_str()?.parse().ok());
    let endpoint = format!("{:?}", (&protocol, kind("network"), kind("address"), port));
    [
        format!("a:{endpoint}|{name}"),
        format!("b:{endpoint}"),
        format!("c:{protocol:?}|{name}"),
    ]
}

// Keep the first-choice exact match. An ambiguous fallback (e.g. same endpoint
// and transport with different names) must never inherit someone else's star.
fn reconcile(old: &[V], new: &mut [V], id: &V, selected: usize) -> Option<usize> {
    let mut lookup: HashMap<String, Option<usize>> = HashMap::new();
    for (i, s) in old
        .iter()
        .enumerate()
        .filter(|(_, s)| s["subscriptionId"] == *id)
    {
        for key in keys(s) {
            lookup
                .entry(key)
                .and_modify(|k| *k = None)
                .or_insert(Some(i));
        }
    }
    let mut found = None;
    let mut used = std::collections::HashSet::new();
    let identities: Vec<_> = new.iter().map(keys).collect();
    for rank in 0..3 {
        let mut counts = HashMap::new();
        for key in &identities {
            *counts.entry(key[rank].as_str()).or_insert(0usize) += 1;
        }
        for (i, s) in new.iter_mut().enumerate() {
            if s["subscriptionId"] == *id {
                continue;
            }
            let key = identities[i][rank].as_str();
            if let Some(&Some(j)) = lookup.get(key)
                && counts[key] == 1
                && used.insert(j)
            {
                s["subscriptionId"] = id.clone();
                for field in ["favorite", "alias", "tcp", "pings", "latencyHistory", "_statsId", "id"] {
                    if !old[j][field].is_null() {
                        s[field] = old[j][field].clone();
                    }
                }
                if s["_statsId"].is_null() && old[j]["_kitsuneConfig"].is_string() {
                    s["_statsId"] = old[j]["_kitsuneConfig"].clone();
                }
                if j == selected {
                    found = Some(i)
                }
            }
        }
    }
    found
}

pub fn merge(v: &mut V, mut nodes: Vec<V>, meta: V) -> R<()> {
    if nodes.is_empty() || nodes.iter().any(|n| !n["fullConfigJson"].is_string()) {
        return Err("empty or incomplete import".into());
    }
    let old = index(v);
    let rows = v["servers"].as_array().ok_or("servers")?;
    let Some(url) = meta["url"].as_str() else {
        let first = rows.len();
        let rows = v["servers"].as_array_mut().ok_or("servers")?;
        for n in &mut nodes {
            n["subscriptionId"] = V::Null
        }
        rows.extend(nodes);
        if first == 0 {
            v["selected"] = 0.into()
        }
        keep_selection(v);
        return Ok(());
    };
    let dest = import::https(url)?;
    let subs = v["subscriptions"].as_array().ok_or("subscriptions")?;
    let mut matching = subs.iter().enumerate().filter(|(_, s)| {
        s["url"]
            .as_str()
            .and_then(|u| import::https(u).ok())
            .as_ref()
            == Some(&dest)
    });
    let existing = matching.next().map(|(i, _)| i);
    if matching.next().is_some() {
        return Err("ambiguous subscription URL".into());
    }
    let mut sub = if let Some(i) = existing {
        if subs[i]["disabled"] == true || subs[i]["id"].is_null() {
            return Err("subscription disabled or invalid".into());
        }
        subs[i].clone()
    } else {
        let mut id = v["nextSubscriptionId"]
            .as_u64()
            .unwrap_or(subs.len() as u64);
        let unique = loop {
            let candidate = format!("kitsune-{id}");
            if !subs.iter().any(|s| s["id"] == candidate) {
                break candidate;
            }
            id = id.checked_add(1).ok_or("id overflow")?;
        };
        json!({"id":unique,"url":url,"intervalHours":0,"onStart":false})
    };
    // Keep local settings. Never present obsolete provider instructions or
    // a legacy quota as data from the new response.
    for key in ["userInfoUpload", "userInfoDownload", "userInfoTotal", "userInfoExpire"] {
        if let Some(fields) = sub.as_object_mut() {
            fields.remove(key);
        }
    }
    for k in [
        "profile-title",
        "profile-update-interval",
        "routing",
        "autorouting",
        "subscription-userinfo",
    ] {
        sub[k] = meta[k].clone()
    }
    if meta["importedViaCrypt1"] == true {
        sub["importedViaCrypt1"] = true.into()
    }
    sub["lastUpdated"] = now().into();
    let id = &sub["id"];
    for n in &mut nodes {
        n["subscriptionId"] = V::Null
    }
    let matched = reconcile(rows, &mut nodes, id, old);
    for n in &mut nodes {
        n["subscriptionId"] = id.clone()
    }
    let first = rows
        .iter()
        .position(|s| s["subscriptionId"] == *id)
        .unwrap_or(rows.len());
    let adjusted = if rows.get(old).is_none() || rows[old]["subscriptionId"] == *id {
        first + matched.unwrap_or(0)
    } else {
        rows.iter()
            .take(old)
            .filter(|s| s["subscriptionId"] != *id)
            .count()
            + if first <= old { nodes.len() } else { 0 }
    };
    let rows = v["servers"].as_array_mut().ok_or("servers")?;
    rows.retain(|s| s["subscriptionId"] != *id);
    rows.splice(first..first, nodes);
    if let Some(i) = existing {
        v["subscriptions"][i] = sub
    } else {
        let number = sub["id"]
            .as_str()
            .and_then(|s| s.strip_prefix("kitsune-"))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        v["nextSubscriptionId"] = number.saturating_add(1).into();
        v["subscriptions"]
            .as_array_mut()
            .ok_or("subscriptions")?
            .push(sub);
    }
    v["selected"] = adjusted.into();
    keep_selection(v);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn empty() -> V {
        json!({"subscriptions":[],"servers":[],"selected":0,"prefs":{"sendHWID":true}})
    }
    fn node(name: &str) -> V {
        json!({"name":name,"proxyProtocol":"vless","network":"grpc","address":name,"port":443,"fullConfigJson":"{}"})
    }
    fn meta(id: &str) -> V {
        json!({"url":format!("https://demo.invalid/{id}"),"profile-title":id,"profile-update-interval":2,"onStart":true})
    }
    #[test]
    fn refresh_preserves_selection_favorites_and_local_options() {
        let mut v = empty();
        merge(&mut v, vec![node("a"), node("b")], meta("first")).unwrap();
        edit(&mut v, 0, "Custom", "Demo", "", 4, false).unwrap();
        v["servers"][1]["favorite"] = true.into();
        v["servers"][1]["alias"] = "Custom node".into();
        v["servers"][1]["pings"] = json!([32, 45]);
        v["servers"][1]["port"] = "443".into();
        v["servers"][1]["tcp"] = "45 ms".into();
        v["selected"] = 1.into();
        merge(&mut v, vec![node("c")], meta("second")).unwrap();
        assert_eq!(index(&v), 1);
        let mut b = node("b");
        b["name"] = "new title".into();
        merge(&mut v, vec![b, node("a")], meta("first")).unwrap();
        assert_eq!(index(&v), 0);
        assert_eq!(v["servers"][0]["favorite"], true);
        assert_eq!(v["servers"][0]["alias"], "Custom node");
        assert_eq!(v["servers"][0]["pings"], json!([32, 45]));
        assert_eq!(v["servers"][0]["tcp"], "45 ms");
        assert_eq!(title(&v["subscriptions"][0]), "Custom");
        assert_eq!(v["subscriptions"][0]["intervalHours"], 4);
        assert_eq!(v["subscriptions"][0]["onStart"], false);
        v["selected"] = 2.into();
        merge(&mut v, vec![node("a")], meta("first")).unwrap();
        assert_eq!(v["servers"][index(&v)]["name"], "c");
        let orig = v.clone();
        assert!(merge(&mut v, vec![], meta("second")).is_err());
        assert_eq!(v, orig);
    }
    #[test]
    fn refresh_discards_stale_quota_and_provider_routes() {
        let mut v = empty();
        let mut first = meta("one");
        first["subscription-userinfo"] = "upload=1; total=100".into();
        first["routing"] = "off".into();
        merge(&mut v, vec![node("a")], first).unwrap();
        v["subscriptions"][0]["userInfoExpire"] = 100.into();
        assert_eq!(usage(&v["subscriptions"][0]), (1, 100, 0));
        merge(&mut v, vec![node("a")], meta("one")).unwrap();
        assert_eq!(usage(&v["subscriptions"][0]), (0, 0, 0));
        assert!(v["subscriptions"][0]["routing"].is_null());
    }

    #[test]
    fn schedule_is_opt_in_and_disabled_sources_are_not_used() {
        let mut v = empty();
        merge(&mut v, vec![node("a")], meta("first")).unwrap();
        merge(&mut v, vec![node("b")], meta("second")).unwrap();
        assert!(due_at(&v, true, u64::MAX).is_empty());
        edit(&mut v, 0, "", "", "", 1, true).unwrap();
        v["subscriptions"][0]["lastUpdated"] = 100.into();
        assert_eq!(due_at(&v, true, 100), [0]);
        assert!(due_at(&v, false, 3699).is_empty());
        assert_eq!(due_at(&v, false, 3700), [0]);
        toggle(&mut v, 0).unwrap();
        assert!(due_at(&v, true, 4000).is_empty());
        assert!(request(&v, 0).is_err());
        assert_eq!(index(&v), 1);
        assert!(merge(&mut v, vec![node("c")], meta("first")).is_err());
        remove(&mut v, 0).unwrap();
        assert_eq!(index(&v), 0);
        assert_eq!(v["servers"][0]["name"], "b");
        merge(&mut v, vec![node("d")], meta("third")).unwrap();
        assert_ne!(v["subscriptions"][0]["id"], v["subscriptions"][1]["id"]);
        assert!(remove(&mut v, 500).is_err());
    }
    #[test]
    fn headers_and_url_changes() {
        let mut v = empty();
        merge(&mut v, vec![node("a")], meta("first")).unwrap();
        merge(&mut v, vec![node("b")], meta("second")).unwrap();
        assert!(edit(&mut v, 0, "", "bad\nname", "", 1, false).is_err());
        assert!(edit(&mut v, 0, "", "", "", 9999, false).is_err());
        assert!(set_url(&mut v, 0, "https://demo.invalid/second").is_err());
        assert!(set_url(&mut v, 0, "https://demo.invalid/second#another-label").is_err());
        assert!(set_url(&mut v, 0, "http://demo.invalid").is_err());
        edit(&mut v, 0, "Custom", "Sample", "sample", 3, true).unwrap();
        assert!(!request(&v, 0).unwrap().1.is_empty());
        v["prefs"]["sendHWID"] = false.into();
        assert!(request(&v, 0).unwrap().1.is_empty());
        set_url(&mut v, 0, "https://other.invalid/demo").unwrap();
        assert_eq!(v["subscriptions"][0]["onStart"], false);
        assert_eq!(v["subscriptions"][0]["intervalHours"], 0);
        assert!(v["subscriptions"][0]["hwid"].is_null());
        assert_eq!(
            title(&json!({"profileName":"https://demo.invalid/private"})),
            "Subscription"
        );
        assert_eq!(
            usage(
                &json!({"userInfoUpload":1,"userInfoDownload":2,"userInfoTotal":"10","userInfoExpire":30})
            ),
            (3, 10, 30)
        );
    }
}
