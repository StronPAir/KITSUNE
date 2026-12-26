use super::{R, V};

pub fn sanitize(c: &mut V) -> R<()> {
    let obj = c.as_object_mut().ok_or("config")?;
    // Xray's JSON decoder may accept case variants. Never let a second DNS
    // or routing object override an inspected block when it is serialized.
    for expected in [
        "dns",
        "fakedns",
        "routing",
        "outbounds",
        "observatory",
        "burstObservatory",
    ] {
        let mut keys = obj.keys().filter(|k| k.eq_ignore_ascii_case(expected));
        if let Some(key) = keys.next().cloned() {
            if keys.next().is_some() {
                return Err("ambiguous profile fields".into());
            }
            if key != expected {
                let value = obj.remove(&key).ok_or("profile key")?;
                obj.insert(expected.to_owned(), value);
            }
        }
    }
    obj.retain(|k, _| {
        !matches!(
            k.to_ascii_lowercase().as_str(),
            "inbounds" | "inbound" | "inbounddetour" | "log" | "api" | "metrics" | "reverse"
        )
    });
    fn check(v: &V) -> R<()> {
        match v {
            V::Object(obj) => {
                for (k, value) in obj {
                    let key = k.to_ascii_lowercase();
                    // A provider must not override Xray's physical interface
                    // binding with our TUN or set Linux routing marks.
                    #[cfg(target_os="linux")]
                    if key=="sockopt" && let Some(opts)=value.as_object() {
                        for (name,setting) in opts {
                            if (name.eq_ignore_ascii_case("interface") && setting.as_str().is_some_and(|s|s=="ks_tun"))
                                || (name.eq_ignore_ascii_case("mark") && !setting.is_null() && setting!=0) {
                                return Err("unsupported socket routing override".into());
                            }
                        }
                    }
                    if matches!(
                        key.as_str(),
                        "masterkeylog"
                            | "certificatefile"
                            | "keyfile"
                            | "webhook"
                            | "webhookurl"
                            | "keylogfile"
                            | "certfile"
                            | "privatekeyfile"
                    ) && !value.is_null()
                        && value != ""
                        && value != "none"
                    {
                        return Err("unsupported file or webhook directive".into());
                    }
                    check(value)?;
                }
            }
            V::Array(items) => {
                for value in items {
                    check(value)?
                }
            }
            V::String(s)
                if s.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("ext:"))
                    || s.get(..10)
                        .is_some_and(|p| p.eq_ignore_ascii_case("ext-geoip:"))
                    || s.get(..12)
                        .is_some_and(|p| p.eq_ignore_ascii_case("ext-geosite:")) =>
            {
                let file = s.split(':').nth(1).unwrap_or_default();
                if !matches!(file, "geoip.dat" | "geosite.dat") {
                    return Err("external geodata".into());
                }
            }
            _ => (),
        }
        Ok(())
    }
    check(c)?;
    if !c["outbounds"]
        .as_array()
        .is_some_and(|a| !a.is_empty() && a.iter().all(|o| o["protocol"].is_string()))
    {
        return Err("missing outbound".into());
    }
    Ok(())
}
