//! Candidate changes only. The worker validates the replacement before publishing it.
use super::*;

pub fn allowed(v: &V, id: usize) -> bool {
    let row = &v["servers"][id];
    row.is_object() && row["subscriptionId"].is_null()
}

pub fn replace(v: &mut V, id: usize, mut node: V) -> R<()> {
    if !allowed(v, id) || !node["fullConfigJson"].is_string() || !node["subscriptionId"].is_null() {
        return Err("manual server required".into());
    }
    let old = &v["servers"][id];
    for key in ["alias", "favorite", "_statsId", "id"] {
        if let Some(value) = old.get(key) {
            node[key] = value.clone();
        }
    }
    if node["_statsId"].is_null() && old["_kitsuneConfig"].is_string() {
        node["_statsId"] = old["_kitsuneConfig"].clone();
    }
    v["servers"][id] = node;
    Ok(())
}

pub fn remove(v: &mut V, id: usize) -> R<()> {
    if !allowed(v, id) {
        return Err("manual server required".into());
    }
    let selected = index(v);
    let rows = v["servers"].as_array_mut().ok_or("servers")?;
    rows.remove(id);
    let rows = v["servers"].as_array().ok_or("servers")?;
    let next = if selected == id {
        rows.iter().position(|row| subscriptions::enabled(v, row)).unwrap_or(0)
    } else {
        selected.saturating_sub(usize::from(selected > id))
    };
    v["selected"] = next.into();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remove_preserves_selection_and_protects_provider() {
        let mut v = json!({"selected":1,"servers":[{},{"subscriptionId":7},{}]});
        assert!(remove(&mut v, 1).is_err());
        assert!(remove(&mut v, 3).is_err());
        remove(&mut v, 0).unwrap();
        assert_eq!(index(&v), 0);
        assert_eq!(v["servers"][0]["subscriptionId"], 7);
    }

    #[test]
    fn replacement_keeps_identity_and_drops_stale_latency() {
        let mut v = json!({"servers":[{"alias":"A","favorite":true,"tcp":"9 ms","pings":[9]}]});
        replace(&mut v, 0, json!({"fullConfigJson":"{}"})).unwrap();
        assert_eq!(v["servers"][0]["alias"], "A");
        assert_eq!(v["servers"][0]["favorite"], true);
        assert!(v["servers"][0]["pings"].is_null());
        assert!(v["servers"][0]["tcp"].is_null());
    }
}
