use super::*;
use ring::{
    aead::*,
    rand::{SecureRandom, SystemRandom},
};
use std::sync::OnceLock;

pub(super) fn home() -> R<PathBuf> {
    if cfg!(test) {
        return Err("production profile disabled in tests".into());
    }
    Ok(crate::native::home()?.join(".local/share/kitsune"))
}
fn random<const N: usize>() -> R<[u8; N]> {
    let mut b = [0; N];
    SystemRandom::new().fill(&mut b).map_err(|_| "random")?;
    Ok(b)
}
pub(super) fn random_id() -> R<String> {
    Ok(format!("{:032x}", u128::from_le_bytes(random()?)))
}

#[cfg(not(test))]
fn key() -> R<[u8; 32]> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::process::{Command, Stdio};
    let args = ["application", "org.kitsune.vpn", "purpose", "vault-v4"];
    let lookup = || {
        Command::new("/usr/bin/secret-tool")
            .arg("lookup")
            .args(args)
            .output()
    };
    let mut out = lookup()?;
    if !out.status.success() {
        if home()?.join(DATABASE).try_exists()?
            || home()?.join(BACKUP).try_exists()?
            || !out.stderr.is_empty()
        {
            return Err("unlock Secret Service".into());
        }
        let encoded = STANDARD.encode(random::<32>()?);
        let mut child = Command::new("/usr/bin/secret-tool")
            .args(["store", "--label=KITSUNE VPN"])
            .args(args)
            .stdin(Stdio::piped())
            .spawn()?;
        let sent = child.stdin.take().is_some_and(|mut pipe| {
            pipe.write_all(encoded.as_bytes()).is_ok()
        });
        if !child.wait()?.success() || !sent {
            return Err("keyring".into());
        }
        out = lookup()?;
    }
    if !out.status.success() {
        return Err("keyring".into());
    }
    STANDARD
        .decode(String::from_utf8(out.stdout)?.trim())?
        .try_into()
        .map_err(|_| "key length".into())
}
#[cfg(test)]
fn key() -> R<[u8; 32]> {
    random()
}

pub(super) fn crypt(data: &[u8], enc: bool, machine: bool, purpose: &[u8]) -> R<Vec<u8>> {
    if machine {
        return Err("system scope unsupported".into());
    }
    static KEY: OnceLock<LessSafeKey> = OnceLock::new();
    if KEY.get().is_none() {
        let _ = KEY.set(LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &key()?).map_err(|_| "vault key")?,
        ));
    }
    let k = KEY.get().ok_or("vault key")?;
    if enc {
        let nonce = random::<12>()?;
        let mut buf = data.to_vec();
        k.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(purpose),
            &mut buf,
        )
        .map_err(|_| "seal")?;
        Ok([nonce.as_slice(), &buf].concat())
    } else {
        if data.len() < 28 {
            return Err("truncated".into());
        }
        let nonce = Nonce::assume_unique_for_key(data[..12].try_into()?);
        let mut buf = data[12..].to_vec();
        Ok(k.open_in_place(nonce, Aad::from(purpose), &mut buf)
            .map_err(|_| "authentication")?
            .to_vec())
    }
}

pub fn load() -> R<V> {
    use std::os::unix::fs::DirBuilderExt;
    let root = home()?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&root)?;
    load_at(&root, || {
        let home = crate::native::home()?;
        let mut v = legacy::read_incy(
            &home.join(".local/share/incy/incy.db"),
            &home.join(".config/incy"),
        )?;
        v["prefs"]["ruSplit"] = true.into();
        v["prefs"]["enableSniffing"] = true.into();
        v["prefs"]["vpnDns"] = "1.1.1.1,8.8.8.8".into();
        v["agent"] = "INCY/1.0/Linux".into();
        v["hotkeys"] = false.into();
        for sub in v["subscriptions"].as_array_mut().ok_or("subscriptions")? {
            sub["onStart"] = false.into();
            sub["intervalHours"] = 0.into();
        }
        let file = home.join(".config/kitsune/domains.txt");
        if file.exists() {
            for line in fs::read_to_string(file)?
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('#'))
            {
                let (domain, target) = line
                    .strip_prefix('-')
                    .map_or((line, "proxy"), |d| (d, "direct"));
                let rule = json!({"type":"field","domain":[format!("domain:{domain}")],"outboundTag":target});
                crate::routes::validate(&rule)?;
                v["rules"].as_array_mut().ok_or("rules")?.push(rule);
            }
        }
        Ok(v)
    })
}
