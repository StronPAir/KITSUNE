use super::*;
use slint::Model;
use std::collections::{BTreeSet, HashMap};
pub fn title(s: &V) -> &str {
    s["alias"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| name(s))
}
fn location(s: &V) -> String {
    for key in ["countryCode", "country", "region"] {
        if let Some(country) = s[key]
            .as_str()
            .filter(|s| s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic()))
        {
            return country.to_ascii_uppercase();
        }
    }
    let code: String = name(s)
        .chars()
        .filter(|c| ('\u{1f1e6}'..='\u{1f1ff}').contains(c))
        .take(2)
        .filter_map(|c| char::from_u32(c as u32 - 0x1f1e6 + 65))
        .collect();
    if code.len() == 2 {
        code
    } else {
        "—".to_string()
    }
}
fn describe(s: &V) -> String {
    ["proxyProtocol", "network", "security"]
        .into_iter()
        .filter_map(|k| s[k].as_str())
        .filter(|s| !s.is_empty() && *s != "none")
        .collect::<Vec<_>>()
        .join("  ·  ")
        .to_uppercase()
}
pub fn latency(s: &V) -> u64 {
    s["tcp"]
        .as_str()
        .and_then(|v| v.split_whitespace().next()?.parse().ok())
        .unwrap_or(u64::MAX)
}
fn model<T: Clone + 'static>(rows: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(rows))
}
pub fn active(u: &App, v: &V, id: usize) {
    let node = &v["servers"][id];
    let en = u.get_en();
    u.set_selected(id as i32);
    u.set_country(location(node).into());
    u.set_server(
        if subscriptions::enabled(v, node) {
            title(node)
        } else if en {
            "Choose a server"
        } else {
            "Выберите сервер"
        }
        .into(),
    );
    u.set_latency(node["tcp"].as_str().unwrap_or("—").into());
    u.set_spec(describe(node).into());
}
pub fn render(u: &App, v: &V) {
    let servers = v["servers"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    active(u, v, index(v));
    let en = u.get_en();
    let count = servers
        .iter()
        .filter(|s| subscriptions::enabled(v, s))
        .count();
    u.set_count(format!("{count}  {}", if en { "servers" } else { "серверов" }).into());
    let mut protocols = vec![S::from(if en {
        "All protocols"
    } else {
        "Все протоколы"
    })];
    protocols.extend(
        servers
            .iter()
            .filter_map(|s| s["proxyProtocol"].as_str())
            .map(str::to_uppercase)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(S::from),
    );
    let c = u.global::<Catalog>();
    let prev = c.get_protocols().row_data(c.get_protocol().max(0) as usize);
    let pos = protocols
        .iter()
        .position(|p| Some(p) == prev.as_ref())
        .unwrap_or(0);
    c.set_protocols(model(protocols));
    c.set_protocol(pos as i32);
    let titles = v["subscriptions"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|s| {
            S::from(format!(
                "{}{}",
                subscriptions::title(s),
                if s["disabled"] == true {
                    if en { "  • Off" } else { "  • Выкл." }
                } else {
                    ""
                }
            ))
        })
        .collect::<Vec<_>>();
    let current = u
        .get_provider()
        .clamp(0, titles.len().saturating_sub(1) as i32);
    u.set_providers(model(titles));
    u.set_provider(current);
    if !u.global::<Provider>().get_editing() {
        quota(u, v);
    }
    if u.get_page() == 1 && !u.get_paused() {
        filter(u, v, false)
    }
}
pub fn quota(ui: &App, v: &V) {
    let sub = &v["subscriptions"][ui.get_provider().max(0) as usize];
    let p = ui.global::<Provider>();
    p.set_confirming(false);
    p.set_url(S::default());
    // Saving a schedule must not turn a provider-supplied title into a permanent alias.
    p.set_title(sub["customName"].as_str().unwrap_or_default().into());
    p.set_agent(sub["agent"].as_str().unwrap_or("").into());
    p.set_hwid(sub["hwid"].as_str().unwrap_or("").into());
    p.set_disabled(sub["disabled"] == true);
    p.set_hours(sub["intervalHours"].as_i64().unwrap_or(0).clamp(0, 8760) as i32);
    p.set_on_start(sub["onStart"] == true);
    let (used, total, expire) = subscriptions::usage(sub);
    let count = v["servers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["subscriptionId"] == sub["id"])
        .count();
    let en = ui.get_en();
    let amount = if total > 0 {
        format!(
            "{:.2} / {:.2} GB   ·   {:.2} GB {}",
            used as f64 / 1e9,
            total as f64 / 1e9,
            total.saturating_sub(used) as f64 / 1e9,
            if en { "left" } else { "осталось" }
        )
    } else if used > 0 {
        format!("{:.2} GB", used as f64 / 1e9)
    } else {
        "—".to_owned()
    };
    p.set_quota(
        format!(
            "{}  {count}     •     {amount}",
            if en { "Servers" } else { "Серверы" }
        )
        .into(),
    );
    p.set_progress(if total == 0 {
        0.
    } else {
        (used as f32 / total as f32).min(1.)
    });
    let expiry = i64::try_from(expire)
        .ok()
        .filter(|x| *x > 0)
        .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0));
    p.set_expire(
        expiry
            .map(|ts| {
                format!(
                    "{}  {}",
                    if en { "Until" } else { "До" },
                    ts.with_timezone(&chrono::Local).format("%d.%m.%Y")
                )
            })
            .unwrap_or_default()
            .into(),
    );
}
pub fn filter(u: &App, v: &V, animate: bool) {
    let c = u.global::<Catalog>();
    let wanted = c.get_search().trim().to_lowercase();
    let proto = (c.get_protocol() > 0)
        .then(|| c.get_protocols().row_data(c.get_protocol() as usize))
        .flatten();
    let stars = c.get_favorites();
    let sort = c.get_sort();
    let old: HashMap<_, _> = if animate && u.global::<Art>().get_animated() {
        c.get_rows()
            .iter()
            .enumerate()
            .map(|(i, r)| (r.id, i as i32))
            .collect()
    } else {
        HashMap::new()
    };
    let mut sources = HashMap::new();
    for sub in v["subscriptions"].as_array().into_iter().flatten() {
        if !sub["id"].is_null() {
            sources.entry(&sub["id"]).or_insert_with(|| (subscriptions::title(sub), false)).1 |= sub["disabled"] == true;
        }
    }
    let mut list = Vec::new();
    for (i, s) in v["servers"].as_array().into_iter().flatten().enumerate() {
        let (source, disabled) = sources.get(&s["subscriptionId"]).copied().unwrap_or(("", false));
        if !s.is_object() || disabled
            || (stars && s["favorite"] != true)
            || proto.as_ref().is_some_and(|p| {
                !s["proxyProtocol"]
                    .as_str()
                    .unwrap_or("")
                    .eq_ignore_ascii_case(p.as_str())
            })
        {
            continue;
        }
        let country = location(s);
        let subtitle = if source.is_empty() {
            describe(s)
        } else {
            format!("{}   /   {source}", describe(s))
        };
        if !wanted.is_empty()
            && !format!("{} {country} {subtitle}", title(s))
                .to_lowercase()
                .contains(&wanted)
        {
            continue;
        }
        let t = latency(s);
        let group = match sort {
            2 => title(s).to_lowercase(),
            3 => country.clone(),
            4 => source.to_lowercase(),
            _ => String::new(),
        };
        list.push((
            group,
            if sort == 1 { t } else { 0 },
            ServerRow {
                id: i as i32,
                title: title(s).into(),
                subtitle: subtitle.into(),
                country: country.into(),
                favorite: s["favorite"] == true,
                manual: s["subscriptionId"].is_null(),
                chosen: i == index(v),
                latency: s["tcp"].as_str().unwrap_or("—").into(),
                origin: 0,
                quality: match t {
                    0..=70 => 3,
                    71..=170 => 2,
                    u64::MAX => 0,
                    _ => 1,
                },
            },
        ))
    }
    if sort != 0 {
        list.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.id.cmp(&b.2.id)))
    }
    c.set_rows(model(
        list.into_iter()
            .enumerate()
            .map(|(i, (_, _, mut row))| {
                row.origin = old.get(&row.id).copied().unwrap_or(i as i32);
                row
            })
            .collect(),
    ));
}
pub fn detail(u: &App, v: &V, id: usize) -> R<()> {
    let s = &v["servers"][id];
    if !s.is_object() {
        return Err("selection".into());
    }
    let c = u.global::<Catalog>();
    c.set_manual(s["subscriptionId"].is_null());
    c.set_removing(false);
    c.set_edit_id(id as i32);
    c.set_edit_title(title(s).into());
    c.set_samples(
        s["pings"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(V::as_u64)
                    .map(|t| t.to_string())
                    .collect::<Vec<_>>()
                    .join(" · ")
                    + " ms"
            })
            .unwrap_or_else(|| s["tcp"].as_str().unwrap_or("—").to_owned())
            .into(),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numeric_latency_and_country() {
        let x = json!({"name":"🇯🇵 Tokyo","tcp":"105 ms"});
        assert_eq!(latency(&x), 105);
        assert_eq!(location(&x), "JP");
        assert_eq!(latency(&V::Null), u64::MAX);
    }
}
