//! TCP measurement only for user-selected server lists, on one lazy I/O runtime.
use super::*;
use std::sync::OnceLock;
static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
pub fn run(v: &mut V, best: bool, cancel: &std::sync::atomic::AtomicBool) -> R<()> {
    let timeout = Duration::from_secs(v["prefs"]["pingTimeout"].as_u64().unwrap_or(3).clamp(1, 15));
    let limit = if v["gaming"] == true { 2 } else { 32 };
    let parallel = v["jobs"].as_u64().unwrap_or(8).clamp(1, limit) as usize;
    let endpoints = v["servers"]
        .as_array()
        .ok_or("servers")?
        .iter()
        .enumerate()
        .filter(|(_, s)| subscriptions::enabled(v, s))
        .filter_map(|(id, s)| {
            let host = s["address"].as_str()?.trim_matches(['[', ']']);
            let port = s["port"]
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .or_else(|| s["port"].as_str()?.parse().ok())?;
            (!host.is_empty() && port > 0).then(|| (id, host.to_string(), port))
        })
        .collect::<Vec<_>>();
    if endpoints.is_empty() {
        return Err("no endpoints".into());
    }
    if RT.get().is_none() {
        let _ = RT.set(
            tokio::runtime::Builder::new_current_thread()
                .max_blocking_threads(3)
                .enable_all()
                .build()?,
        );
    }
    let mut fastest = None;
    RT.get().ok_or("runtime")?.block_on(async {
        let mut tasks = tokio::task::JoinSet::new();
        let mut iter = endpoints.into_iter();
        while !cancel.load(std::sync::atomic::Ordering::Acquire) {
            while tasks.len() < parallel && !cancel.load(std::sync::atomic::Ordering::Acquire) {
                let Some((id, host, port)) = iter.next() else {
                    break;
                };
                tasks.spawn(async move {
                    let start = std::time::Instant::now();
                    let ok = matches!(
                        tokio::time::timeout(
                            timeout,
                            tokio::net::TcpStream::connect((host.as_str(), port))
                        )
                        .await,
                        Ok(Ok(_))
                    );
                    (id, ok.then(|| start.elapsed().as_millis() as u64))
                });
            }
            let Ok(result) = tokio::time::timeout(Duration::from_millis(250), tasks.join_next()).await else {
                continue;
            };
            let Some(result) = result else {
                break;
            };
            if let Ok((id, time)) = result {
                let s = &mut v["servers"][id];
                s["tcp"] = time.map(|t| format!("{t} ms")).unwrap_or("—".into()).into();
                if let Some(ms) = time {
                    if fastest.is_none_or(|x| (ms, id) < x) {
                        fastest = Some((ms, id))
                    }
                    if !s["pings"].is_array() {
                        s["pings"] = json!([])
                    }
                    if let Some(a) = s["pings"].as_array_mut() {
                        a.push(ms.into());
                        a.drain(..a.len().saturating_sub(12));
                    }
                }
            }
        }
    });
    if best && !cancel.load(std::sync::atomic::Ordering::Acquire) {
        let (_, id) = fastest.ok_or("no responding endpoints")?;
        v["selected"] = id.into();
    }
    Ok(())
}
