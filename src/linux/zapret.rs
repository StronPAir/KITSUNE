// Read-only adapter for zapret-linux. Never invoke its scripts or import
// arbitrary hostnames from lists into a privileged routing decision.
use super::*;
use std::collections::BTreeSet;

const SERVICES: &[&str] = &[
    "youtube.com",
    "youtube-nocookie.com",
    "youtu.be",
    "googlevideo.com",
    "ytimg.com",
    "yt3.ggpht.com",
    "yt4.ggpht.com",
    "yt3.googleusercontent.com",
    "youtubei.googleapis.com",
    "youtubeembeddedplayer.googleapis.com",
    "youtubekids.com",
    "youtube-ui.l.google.com",
    "wide-youtube.l.google.com",
    "yt-video-upload.l.google.com",
    "ytimg.l.google.com",
    "jnn-pa.googleapis.com",
    "play.google.com",
    "twitch.tv",
    "ttvnw.net",
    "live-video.net",
    "betterttv.net",
    "frankerfacez.com",
    "7tv.app",
    "7tv.io",
    "ffzap.com",
    "klipy.com",
    "localizeapi.com",
];

fn domains(list: &str, excluded: &str) -> Option<Vec<String>> {
    fn entries(data: &str) -> Option<BTreeSet<String>> {
        let mut result = BTreeSet::new();
        for line in data.lines() {
            let host = line
                .split('#')
                .next()?
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if host.is_empty() {
                continue;
            }
            if host.len() > 253
                || !host.contains('.')
                || host.parse::<std::net::IpAddr>().is_ok()
                || host.split('.').any(|l| {
                    l.is_empty()
                        || l.len() > 63
                        || l.starts_with('-')
                        || l.ends_with('-')
                        || !l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
            {
                return None;
            }
            result.insert(host);
        }
        Some(result)
    }
    let allow = entries(list)?;
    let deny = entries(excluded)?;
    let covers = |parent: &str, child: &str| {
        child == parent || child.strip_suffix(parent).is_some_and(|s| s.ends_with('.'))
    };
    Some(
        SERVICES
            .iter()
            .filter(|s| allow.contains(**s) && !deny.iter().any(|d| covers(s, d) || covers(d, s)))
            .map(|s| format!("domain:{s}"))
            .collect(),
    )
}

fn valid_ports(s: &str) -> bool {
    s.len() <= 128
        && s.split(',').all(|part| {
            let (a, b) = part.split_once('-').unwrap_or((part, part));
            [a, b].iter().all(|s| s.bytes().all(|c| c.is_ascii_digit()))
                && matches!((a.parse::<u16>(),b.parse::<u16>()),(Ok(lo),Ok(hi)) if lo>0 && lo<=hi)
        })
}

fn policy(args: &[&str], load: impl Fn(&str) -> Option<String>) -> Vec<V> {
    let mut rules = vec![];
    let mut cache = std::collections::HashMap::new();
    if args.len() > 1024 {
        return rules;
    }
    'groups: for group in args.split(|s| *s == "--new").take(64) {
        let mut filters = Vec::new();
        let mut list = String::new();
        let mut excluded = String::new();
        for &arg in group {
            if let Some((name, ports)) = arg.split_once('=')
                && matches!(name, "--filter-tcp" | "--filter-udp")
            {
                if !valid_ports(ports) || filters.len() >= 2 {
                    continue 'groups;
                }
                let network = if name == "--filter-tcp" { "tcp" } else { "udp" };
                if filters.iter().any(|&(proto, _)| proto == network) {
                    continue 'groups;
                }
                filters.push((network, ports));
                continue;
            }
            if arg.starts_with("--filter-") || arg.starts_with("--ipset=") {
                continue 'groups;
            }
            let (dest, file) = if let Some(path) = arg.strip_prefix("--hostlist=") {
                (&mut list, path)
            } else if let Some(path) = arg.strip_prefix("--hostlist-exclude=") {
                (&mut excluded, path)
            } else if arg.starts_with("--hostlist") {
                continue 'groups;
            } else {
                continue;
            };
            if !matches!(
                file,
                "lists/list-general.txt"
                    | "lists/list-general-user.txt"
                    | "lists/list-google.txt"
                    | "lists/list-exclude.txt"
                    | "lists/list-exclude-user.txt"
            ) {
                continue 'groups;
            }
            let Some(data) = cache.entry(file).or_insert_with(|| load(file)) else {
                continue 'groups;
            };
            if data.len() > 65536 || dest.len() + data.len() > 196608 {
                continue 'groups;
            }
            dest.push_str(data);
            dest.push('\n');
        }
        if list.is_empty() || filters.is_empty() {
            continue;
        }
        let Some(hosts) = domains(&list, &excluded) else {
            continue;
        };
        if hosts.is_empty() {
            continue;
        }
        for (network, port) in filters {
            let r = json!({"type":"field","network":network,"port":port,"domain":hosts});
            if !rules.contains(&r) {
                rules.push(r)
            }
        }
    }
    rules
}

#[cfg(not(test))]
pub(crate) fn active() -> Vec<V> {
    use std::io::Read;
    let Ok(home) = native::home() else {
        return vec![];
    };
    let root = home.join("zapret-linux");
    let Ok(entries) = fs::read_dir("/proc") else {
        return vec![];
    };
    for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().parse::<u32>().is_err() {
            continue;
        }
        let p = entry.path();
        if !fs::read_to_string(p.join("comm")).is_ok_and(|s| s.trim() == "nfqws") {
            continue;
        }
        let mut cmd = String::new();
        if fs::File::open(p.join("cmdline"))
            .and_then(|f| f.take(65537).read_to_string(&mut cmd))
            .is_err()
            || cmd.len() > 65536
        {
            continue;
        };
        let args: Vec<_> = cmd.split_terminator('\0').collect();
        if args.first().copied() != root.join("nfqws").to_str() {
            continue;
        }
        return policy(&args, |file| {
            let path = root.join("zapret-latest").join(file);
            use std::os::unix::fs::OpenOptionsExt;
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
                .open(path)
                .ok()?;
            if !file.metadata().ok()?.is_file() {
                return None;
            }
            let mut text = String::new();
            file.take(65537).read_to_string(&mut text).ok()?;
            (text.len() <= 65536).then_some(text)
        });
    }
    vec![]
}
#[cfg(test)]
pub(crate) fn active() -> Vec<V> {
    vec![]
}

#[test]
fn lists_respect_exclusions_ports_and_shared_hosts() {
    let rules = policy(
        &[
            "nfqws",
            "--filter-tcp=443",
            "--hostlist=lists/list-google.txt",
            "--hostlist-exclude=lists/list-exclude.txt",
            "--new",
            "--filter-udp=443",
            "--ipset=lists/ipset-all.txt",
        ],
        |f| {
            Some(
                if f.contains("exclude") {
                    "a.twitch.tv"
                } else {
                    "youtube.com\ntwitch.tv\ncloudfront.net\nopenai.com\ngoogle.com"
                }
                .into(),
            )
        },
    );
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["network"], "tcp");
    assert_eq!(rules[0]["port"], "443");
    assert_eq!(rules[0]["domain"], json!(["domain:youtube.com"]));
    assert!(policy(&["--filter-tcp=443", "--hostlist=../invalid"], |_| panic!()).is_empty());
}

#[test]
fn filters_ranges_invalid_files_and_batch_cache() {
    let calls = std::cell::Cell::new(0);
    let args = [
        "--filter-tcp=8443,8080-8088",
        "--hostlist=lists/list-general-user.txt",
        "--new",
        "--filter-udp=443",
        "--hostlist=lists/list-general-user.txt",
        "--new",
        "--filter-tcp=0",
        "--hostlist=lists/list-general-user.txt",
    ];
    let result = policy(&args, |_| {
        calls.set(calls.get() + 1);
        Some("YouTube.com # lab\nchatgpt.com".into())
    });
    assert_eq!(calls.get(), 1);
    assert_eq!(result.len(), 2);
    assert_eq!(result[0]["port"], "8443,8080-8088");
    assert_eq!(result[1]["domain"], json!(["domain:youtube.com"]));
    assert!(policy(&args, |_| Some("youtube.com\nregexp:.*".into())).is_empty());
    assert!(policy(&args, |_| Some("x".repeat(65537))).is_empty());
    assert!(policy(&args, |_| None).is_empty());
}

pub(crate) fn candidate(host: &str) -> bool {
    SERVICES
        .iter()
        .any(|s| host == *s || host.strip_suffix(s).is_some_and(|v| v.ends_with('.')))
}

#[test]
fn ambiguous_filters_do_not_expand_direct_routes() {
    let list = "--hostlist=lists/list-google.txt";
    let args = ["--filter-tcp=80", "--filter-tcp=443", list, "--new", "--filter-udp=443", list];
    let rules = policy(&args, |_| Some("youtube.com".into()));
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["network"], "udp");
}
