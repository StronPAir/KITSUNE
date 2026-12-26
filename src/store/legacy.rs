//! The v3 vault and INCY databases are migration inputs only.
use super::*;
use base64::Engine;
use rusqlite::types::ValueRef;

pub(super) fn read_incy(path: &Path, r: &Path) -> R<V> {
    let mut v = json!({"servers":[],"subscriptions":[],"rules":[],"selected":0,"kill":false,"en":native::english(),"prefs":{}});
    if path.try_exists()? {
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN")?;
        v["prefs"] = serde_json::from_slice(&fs::read(r.join("preferences.json"))?)?;
        if !v["prefs"].is_object() {
            return Err("invalid Incy preferences".into());
        }
        for name in ["hwid", "device_id"] {
            v[name] = fs::read_to_string(r.join(name))
                .unwrap_or_default()
                .trim()
                .into()
        }
        for name in ["hwid", "socks5_password"] {
            if let Ok(bytes) = fs::read(r.join(".secrets").join(name)) {
                v["protected"][name] = base64::engine::general_purpose::STANDARD
                    .encode(bytes)
                    .into()
            }
        }
        for t in ["subscriptions", "servers"] {
            let mut q = db.prepare(&format!("SELECT * FROM {t} ORDER BY orderIndex"))?;
            let cols = q
                .column_names()
                .into_iter()
                .map(String::from)
                .collect::<Vec<_>>();
            let mut rows = q.query([])?;
            while let Some(row) = rows.next()? {
                let mut a = json!({});
                for (i, k) in cols.iter().enumerate() {
                    a[k] = match row.get_ref(i)? {
                        ValueRef::Null => V::Null,
                        ValueRef::Integer(n) => n.into(),
                        ValueRef::Real(n) => n.into(),
                        ValueRef::Text(s) => std::str::from_utf8(s)?.into(),
                        ValueRef::Blob(b) => {
                            base64::engine::general_purpose::STANDARD.encode(b).into()
                        }
                    }
                }
                // SQLite has no Boolean storage class. Normalize only known
                // flags, preserving provider metadata and opaque identifiers.
                let flags: &[&str] = if t == "servers" {
                    &["favorite"]
                } else {
                    &["disabled", "onStart"]
                };
                for &key in flags {
                    if let Some(n @ (0 | 1)) = a[key].as_i64() {
                        a[key] = (n == 1).into();
                    }
                }
                if t == "servers" && !a["id"].is_null() && a["id"] == v["prefs"]["selectedServerId"]
                {
                    v["selected"] = v[t].as_array().ok_or("record list")?.len().into()
                }
                v[t].as_array_mut().ok_or("record list")?.push(a);
            }
        }
    }
    Ok(v)
}
