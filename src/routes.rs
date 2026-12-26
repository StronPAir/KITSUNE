//! The editor only manipulates an in-memory draft. Apply is committed by
//! the main worker after engine validation, like all other preference changes.
use super::*;
use slint::{ComponentHandle, Model};
mod logic;
use logic::{summary, target};
mod files;

const DEFAULT: &str = "Default";
const LIMIT: usize = 1024 * 1024;
const MAX_RULES: usize = 4096;

pub fn validate(rule: &V) -> R<()> {
    logic::validate(rule)
}

fn binding<'a>(v: &'a V, id: &V) -> Option<&'a str> {
    let key = subscription_key(id)?;
    v["routingBySubscription"].get(key)?.as_str()
}

fn subscription_key(id: &V) -> Option<String> {
    match id {
        V::String(s) if !s.is_empty() => Some(s.clone()),
        V::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

pub(crate) fn current<'a>(v: &'a V, id: &V) -> &'a str {
    binding(v, id)
        .or_else(|| v["routingActive"].as_str())
        .unwrap_or(DEFAULT)
}

fn profile<'a>(v: &'a V, name: &str) -> R<&'a [V]> {
    let rules = if name == DEFAULT {
        if v["rules"].is_null() {
            return Ok(&[]);
        }
        &v["rules"]
    } else {
        &v["routingProfiles"][name]
    };
    Ok(rules.as_array().ok_or("missing route profile")?)
}

pub fn rules_for<'a>(v: &'a V, id: &V) -> R<&'a [V]> {
    profile(v, current(v, id))
}

/// Validate changes on a representative server of each affected subscription.
/// A subscription override must be checked even when another server is selected.
pub fn validation_indices(before: &V, after: &V) -> Vec<usize> {
    let Some(servers) = after["servers"].as_array() else {
        return Vec::new();
    };
    let mut groups = std::collections::HashSet::new();
    let mut indices = Vec::new();
    for i in std::iter::once(crate::index(after)).chain(0..servers.len()) {
        let Some(server) = servers.get(i) else {
            continue;
        };
        let id = &server["subscriptionId"];
        if !groups.insert(subscription_key(id)) {
            continue;
        }
        let old = current(before, id);
        let new = current(after, id);
        if old != new || profile(before, old).ok() != profile(after, new).ok() {
            indices.push(i);
        }
    }
    indices
}

pub fn names(v: &V) -> Vec<&str> {
    std::iter::once(DEFAULT)
        .chain(
            v["routingProfiles"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.keys().map(String::as_str))
                .filter(|n| *n != DEFAULT),
        )
        .collect()
}

/// The tray changes the current subscription if it has an explicit override.
/// Otherwise the global default changes and other bindings are left intact.
pub fn select(v: &mut V, index: usize) -> R<()> {
    let name = names(v).get(index).ok_or("route profile")?.to_string();
    let id = &v["servers"][crate::index(v)]["subscriptionId"];
    if let Some(key) = subscription_key(id)
        && binding(v, id).is_some()
    {
        v["routingBySubscription"][key] = name.into();
    } else {
        v["routingActive"] = name.into();
    }
    Ok(())
}

pub(crate) fn parse(s: &str) -> R<Vec<V>> {
    if s.len() > LIMIT {
        return Err("rules too large".into());
    }
    let V::Array(rows) = import::routing(s)? else {
        return Err("rules".into());
    };
    if rows.len() > MAX_RULES {
        return Err("too many rules".into());
    }
    for r in &rows {
        validate(r)?;
    }
    Ok(rows)
}

fn localized(en: bool, a: &str, b: &str) -> S {
    if en { a } else { b }.into()
}

fn filter(ui: &App) {
    let g = ui.global::<Routing>();
    let needle = g.get_query().trim().to_lowercase();
    let all = g.get_all_rows();
    if needle.is_empty() {
        g.set_rows(all);
    } else {
        let visible = all
            .iter()
            .filter(|r| {
                [&r.summary, &r.dest, &r.group]
                    .iter()
                    .any(|s| s.to_lowercase().contains(&needle))
            })
            .collect::<Vec<_>>();
        g.set_rows(ModelRc::new(VecModel::from(visible)));
    }
}

fn update(ui: &App, rows: &[V]) -> R<()> {
    let g = ui.global::<Routing>();
    let draft = serde_json::to_string_pretty(rows)?;
    if rows.len() > MAX_RULES || draft.len() > LIMIT {
        return Err("too many rules".into());
    }
    let model = rows
        .iter()
        .enumerate()
        .map(|(i, r)| RouteRow {
            index: i as i32,
            summary: summary(r).into(),
            dest: target(r).to_uppercase().into(),
            group: r["group"].as_str().unwrap_or("").into(),
            active: r["enabled"] != false,
        })
        .collect::<Vec<_>>();
    g.set_draft(draft.into());
    g.set_raw(false);
    g.set_all_rows(ModelRc::new(VecModel::from(model)));
    g.set_conflicts(
        logic::conflict(rows)
            .map(|(a, b)| {
                if ui.get_en() {
                    format!("Rule {a} takes priority and covers rule {b}.")
                } else {
                    format!("Правило {a} срабатывает раньше и перекрывает правило {b}.")
                }
            })
            .unwrap_or_default()
            .into(),
    );
    g.set_message(S::default());
    g.set_editing(-1);
    g.set_row(-1);
    g.set_value(S::default());
    filter(ui);
    Ok(())
}

pub fn load(ui: &App, v: &V) -> R<()> {
    let idx = ui.get_provider().max(0) as usize;
    let id = &v["subscriptions"][idx]["id"];
    let labels = names(v);
    let g = ui.global::<Routing>();
    g.set_remote_available(import::route_url(&v["subscriptions"][idx]).is_ok());
    g.set_provider_key(subscription_key(id).unwrap_or_default().into());
    g.set_provider(if subscription_key(id).is_some() {
        ui.get_providers()
            .row_data(idx)
            .unwrap_or_else(|| format!("№ {}", idx + 1).into())
    } else {
        S::default()
    });
    let selected = labels
        .iter()
        .position(|&s| s == current(v, id))
        .unwrap_or(0);
    g.set_profiles(ModelRc::new(VecModel::from(
        labels.iter().map(|n| S::from(*n)).collect::<Vec<_>>(),
    )));
    g.set_profile(selected as i32);
    g.set_specific(binding(v, id).is_some());
    g.set_original_specific(g.get_specific());
    g.set_new_profile(S::default());
    g.set_query(S::default());
    update(ui, profile(v, labels[selected])?)?;
    g.set_baseline(g.get_draft());
    Ok(())
}

pub fn refresh(ui: &App, v: &V) -> R<()> {
    let g = ui.global::<Routing>();
    if g.get_modified() || g.get_file_busy() {
        g.set_message(localized(
            ui.get_en(),
            "Draft retained. Undo to load the current profile.",
            "Черновик сохранён в окне. «Отменить» загрузит текущий профиль.",
        ));
        return Ok(());
    }
    load(ui, v)
}

fn draft_provider<'a>(ui: &App, v: &'a V) -> R<Option<&'a V>> {
    let key = ui.global::<Routing>().get_provider_key();
    if key.is_empty() {
        return Ok(None);
    }
    v["subscriptions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|s| subscription_key(&s["id"]).as_deref() == Some(key.as_str()))
        .map(Some)
        .ok_or_else(|| "draft subscription removed".into())
}

pub fn apply(ui: &App, v: &mut V) -> R<()> {
    let g = ui.global::<Routing>();
    if g.get_file_busy() || (!g.get_raw() && (g.get_editing() >= 0 || !g.get_value().trim().is_empty())) {
        g.set_message(localized(
            ui.get_en(),
            "Finish adding or changing the rule first.",
            "Сначала добавьте правило или завершите его изменение.",
        ));
        return Err("unfinished edit".into());
    }
    let rows = parse(&g.get_draft())?;
    if serde_json::to_string_pretty(&rows)?.len() > LIMIT {
        return Err("expanded rule list too large".into());
    }
    let new = g.get_new_profile();
    let chosen = if new.trim().is_empty() {
        names(v)
            .get(g.get_profile() as usize)
            .ok_or("profile")?
            .to_string()
    } else {
        let n = new.trim();
        if n.len() > 96
            || n.contains(char::is_control)
            || names(v).len() >= 64
            || names(v).iter().any(|name| name.eq_ignore_ascii_case(n))
        {
            return Err("profile name".into());
        }
        n.to_owned()
    };
    let id = draft_provider(ui, v)?.and_then(|sub| subscription_key(&sub["id"]));
    save_profile(v, &chosen, rows, id.as_deref(), g.get_specific())?;
    Ok(())
}

fn save_profile(v: &mut V, name: &str, rows: Vec<V>, id: Option<&str>, specific: bool) -> R<()> {
    if !v.is_object()
        || ["routingBySubscription", "routingProfiles"]
            .iter()
            .any(|&k| !v[k].is_null() && !v[k].is_object())
    {
        return Err("route profile store".into());
    }
    if specific {
        let key = id.ok_or("no subscription")?;
        v["routingBySubscription"][key] = name.into();
    } else {
        if let Some(key) = id
            && let Some(map) = v["routingBySubscription"].as_object_mut()
        {
            map.remove(key);
        }
        v["routingActive"] = name.into();
    }
    if name == DEFAULT {
        v["rules"] = V::Array(rows);
    } else {
        v["routingProfiles"][name] = V::Array(rows);
    }
    Ok(())
}

pub fn remote(ui: &App, v: &V) -> R<Job> {
    let g = ui.global::<Routing>();
    if g.get_file_busy() || g.get_modified() || g.get_editing() >= 0 || !g.get_value().is_empty() {
        return Err("draft busy".into());
    }
    let sub = draft_provider(ui, v)?.ok_or("provider")?;
    Ok(Job::Remote(import::route_url(sub)?, g.get_profile(), g.get_provider_key().to_string()))
}

pub fn accept_remote(ui: &App, rows: Vec<V>, profile: i32, key: String) -> R<()> {
    let g = ui.global::<Routing>();
    if ui.get_page() != 3 || g.get_file_busy() || g.get_modified() || g.get_profile() != profile
        || g.get_provider_key().as_str() != key || g.get_editing() >= 0 || !g.get_value().is_empty() {
        return Err("draft changed".into());
    }
    g.set_query(S::default());
    update(ui, &rows)?;
    g.set_message(localized(ui.get_en(), "Review the downloaded draft before applying.", "Проверьте загруженный черновик перед применением."));
    Ok(())
}

pub fn edit(ui: &App, v: &V, op: i32) -> R<()> {
    if dispatch(ui, v, op).is_err() {
        ui.global::<Routing>().set_message(localized(
            ui.get_en(),
            "Invalid input. Check the rule condition, target or JSON.",
            "Проверьте условие, назначение или синтаксис JSON.",
        ));
    }
    Ok(())
}

fn dispatch(ui: &App, v: &V, op: i32) -> R<()> {
    let g = ui.global::<Routing>();
    if g.get_file_busy() {
        return Ok(());
    }
    let en = ui.get_en();
    g.set_message(S::default());
    match op {
        0 => return load(ui, v),
        1 => {
            let labels = names(v);
            let name = labels.get(g.get_profile() as usize).ok_or("profile")?;
            g.set_new_profile(S::default());
            g.set_query(S::default());
            update(ui, profile(v, name)?)?;
            g.set_baseline(g.get_draft());
            return Ok(());
        }
        2 => {
            let sub = draft_provider(ui, v)?.ok_or("provider")?;
            let Some(text) = sub["routing"].as_str().or_else(|| sub["autorouting"].as_str()) else {
                g.set_message(localized(
                    en,
                    "No static routing profile in this subscription.",
                    "В этой подписке нет статического профиля маршрутизации.",
                ));
                return Ok(());
            };
            g.set_query(S::default());
            return update(ui, &parse(text)?);
        }
        10 => {
            filter(ui);
            return Ok(());
        }
        12 | 13 => return files::dialog(ui, op == 13),
        _ => (),
    }
    let mut rows = parse(&g.get_draft())?;
    let i = g.get_row() as usize;
    match op {
        3 => {
            g.set_query(S::default());
        }
        4 => {
            let mut r = logic::make(
                g.get_kind() as usize,
                &g.get_value(),
                g.get_destination() as usize,
                &g.get_balancer(),
                &g.get_group(),
            )?;
            if g.get_editing() >= 0 {
                let old = rows.get_mut(g.get_editing() as usize).ok_or("editing")?;
                for k in ["enabled", "ruleTag"] {
                    if let Some(value) = old.get(k) {
                        r[k] = value.clone();
                    }
                }
                *old = r;
            } else {
                rows.push(r);
            }
            g.set_query(S::default());
        }
        5..=9 | 14..=15 if i < rows.len() => match op {
            5 => rows[i]["enabled"] = (rows[i]["enabled"] == false).into(),
            6 => rows.insert(i + 1, rows[i].clone()),
            7 => {
                let r = &rows[i];
                let Some((kind, s, dest)) = logic::simple_rule(r) else {
                    g.set_raw(true);
                    g.set_message(localized(
                        en,
                        "Edit compound rules in JSON.",
                        "Составные правила редактируются в JSON.",
                    ));
                    return Ok(());
                };
                g.set_editing(i as i32);
                g.set_value(s.into());
                g.set_kind(kind);
                g.set_group(r["group"].as_str().unwrap_or("").into());
                g.set_destination(dest);
                g.set_balancer(r["balancerTag"].as_str().unwrap_or("").into());
                return Ok(());
            }
            8 => {
                rows.remove(i);
            }
            9 => {
                let to = g.get_drop_row() as usize;
                if to < rows.len() {
                    let item = rows.remove(i);
                    rows.insert(to, item);
                }
            }
            14 if i > 0 => rows.swap(i, i - 1),
            15 if i + 1 < rows.len() => rows.swap(i, i + 1),
            _ => (),
        },
        11 => {
            g.set_message(logic::diagnose(&rows, &g.get_query(), &v["prefs"], en)?.into());
            return Ok(());
        }
        _ => return Err("unknown route action".into()),
    }
    update(ui, &rows)
}

#[cfg(test)]
mod tests;
