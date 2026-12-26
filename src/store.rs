//! DPAPI is applied *before* any bytes are handed to SQLite. Only the manifest
//! and the selected server need to be decrypted during an ordinary session.
use super::{R, V, native};
use rusqlite::{
    Connection, OpenFlags, TransactionBehavior,
    backup::{Backup, StepResult},
};
use serde_json::json;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},

};
#[cfg(windows)]
use std::ptr::{null,null_mut};
#[cfg(windows)]
use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};

mod legacy;
#[cfg(target_os="linux")]
#[path="linux/vault.rs"]
mod vault;
#[cfg(target_os="linux")]
use vault::{crypt,home,random_id};
#[cfg(target_os="linux")]
pub use vault::load;
#[cfg(test)]
mod tests;

const DATABASE: &str = "vault-v4.sqlite3";
const BACKUP: &str = "vault-v4.backup";
const LEGACY: &str = "vault.bin";
const BEFORE_MIGRATION: &str = "vault-v3-pre-migration.bin";
const INLINE: &str = "fullConfigJson";
const REFERENCE: &str = "_kitsuneConfig";
const MANIFEST: &[u8] = b"KITSUNE/4/manifest";

#[cfg(windows)]
fn home() -> R<PathBuf> {
    if cfg!(test) { return Err("production profile disabled in tests".into()); }
    let root = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA")?);
    if !root.is_absolute() { return Err("profile path".into()); }
    Ok(root.join("Kitsune"))
}
pub fn dp(data: &[u8], enc: bool, machine: bool) -> R<Vec<u8>> {
    crypt(data, enc, machine, &[])
}

#[cfg(windows)]
fn crypt(data: &[u8], enc: bool, machine: bool, purpose: &[u8]) -> R<Vec<u8>> {
    let blob = |bytes: &[u8]| -> R<_> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: bytes.len().try_into()?,
            pbData: bytes.as_ptr() as _,
        })
    };
    let src = blob(data)?;
    let entropy = blob(purpose)?;
    let extra = if purpose.is_empty() {
        null()
    } else {
        &entropy as *const _
    };
    let mut dst = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // Both input slices are alive throughout the synchronous Windows call.
    // DPAPI owns the result and requires exactly one LocalFree on success.
    unsafe {
        let ok = if enc {
            CryptProtectData(
                &src,
                null(),
                extra,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN
                    | if machine {
                        CRYPTPROTECT_LOCAL_MACHINE
                    } else {
                        0
                    },
                &mut dst,
            )
        } else {
            CryptUnprotectData(
                &src,
                null_mut(),
                extra,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut dst,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if dst.pbData.is_null() {
            return Err("DPAPI returned no data".into());
        }
        let bytes = std::slice::from_raw_parts_mut(dst.pbData, dst.cbData as usize);
        let v = bytes.to_vec();
        if !enc {
            for byte in bytes {
                std::ptr::write_volatile(byte, 0);
            }
        }
        LocalFree(dst.pbData.cast());
        Ok(v)
    }
}

#[cfg(windows)]
fn random_id() -> R<String> {
    let mut bytes = [0; 16];
    // The system RNG takes a writable buffer and no algorithm handle.
    let ok = unsafe {
        BCryptGenRandom(
            null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if ok != 0 {
        return Err("system RNG failed".into());
    }
    Ok(format!("{:032x}", u128::from_le_bytes(bytes)))
}

fn validate(v: &V) -> R<&Vec<V>> {
    let servers = v["servers"].as_array().ok_or("missing servers")?;
    let valid_array = |key: &str| {
        v[key]
            .as_array()
            .is_some_and(|a| a.iter().all(V::is_object))
    };
    if !valid_array("subscriptions")
        || !valid_array("rules")
        || !v["prefs"].is_object()
        || !servers.iter().all(V::is_object)
        || servers.iter().any(|s| {
            (!s[INLINE].is_null() && !s[INLINE].is_string())
                || (!s[REFERENCE].is_null()
                    && !s[REFERENCE].as_str().is_some_and(|id| {
                        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
                    }))
        })
    {
        return Err("invalid vault structure".into());
    }
    Ok(servers)
}

fn open(path: &Path, flags: OpenFlags) -> R<Connection> {
    let db = Connection::open_with_flags(path, flags)?;
    db.busy_timeout(std::time::Duration::from_secs(3))?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;
                      PRAGMA synchronous=FULL; PRAGMA cache_size=-512;",
    )?;
    if !flags.contains(OpenFlags::SQLITE_OPEN_CREATE)
        && db.query_row("PRAGMA user_version", [], |row| row.get::<_, i32>(0))? != 4
    {
        return Err("unsupported vault version".into());
    }
    Ok(db)
}

fn create(path: &Path) -> R<Connection> {
    let db = open(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
    )?;
    db.execute_batch(
        "PRAGMA user_version=4;
         CREATE TABLE manifest(slot INTEGER PRIMARY KEY, payload BLOB NOT NULL);
         CREATE TABLE config(id TEXT PRIMARY KEY NOT NULL, payload BLOB NOT NULL);
         CREATE TABLE pin(
            slot INTEGER NOT NULL REFERENCES manifest(slot) ON UPDATE CASCADE ON DELETE CASCADE,
            id TEXT NOT NULL REFERENCES config(id),
            PRIMARY KEY(slot, id)
         ) WITHOUT ROWID;",
    )?;
    Ok(db)
}

fn read_manifest(db: &Connection, slot: i32) -> R<V> {
    let sealed: Vec<u8> = db.query_row(
        "SELECT payload FROM manifest WHERE slot=?1",
        [slot],
        |row| row.get(0),
    )?;
    let v: V = serde_json::from_slice(&crypt(&sealed, false, false, MANIFEST)?)?;
    validate(&v)?;
    Ok(v)
}

fn read_config(db: &Connection, id: &str) -> R<String> {
    let encrypted: Vec<u8> =
        db.query_row("SELECT payload FROM config WHERE id=?1", [id], |r| r.get(0))?;
    // Bind ciphertext to the opaque row id. A swapped row fails authentication.
    Ok(String::from_utf8(crypt(
        &encrypted,
        false,
        false,
        id.as_bytes(),
    )?)?)
}

/// Never open the user's database for an inline import or a demo fixture.
pub fn config_json(server: &V) -> R<V> {
    if let Some(inline) = server[INLINE].as_str() {
        return Ok(serde_json::from_str(inline)?);
    }
    Ok(serde_json::from_str(&full_config(server)?)?)
}

pub fn full_config(server: &V) -> R<String> {
    if let Some(inline) = server[INLINE].as_str() {
        return Ok(inline.to_owned());
    }
    let id = server[REFERENCE]
        .as_str()
        .ok_or("server has no configuration")?;
    read_config(
        &open(&home()?.join(DATABASE), OpenFlags::SQLITE_OPEN_READ_ONLY)?,
        id,
    )
}

// Only imports/migrations need a new metadata tree. Do not duplicate the large
// strings, and leave the in-memory model untouched if any write or commit fails.
fn compact(db: &Connection, v: &V) -> R<Option<V>> {
    let servers = validate(v)?;
    if !servers.iter().any(|s| s[INLINE].is_string()) {
        return Ok(None);
    }
    let mut result = without(v, "servers")?;
    let mut rows = Vec::with_capacity(servers.len());
    let mut put = db.prepare("INSERT INTO config(id,payload) VALUES(?1,?2)")?;
    for s in servers {
        if let Some(raw) = s[INLINE].as_str() {
            let id = random_id()?;
            let sealed = crypt(raw.as_bytes(), true, false, id.as_bytes())?;
            put.execute(rusqlite::params![&id, &sealed])?;
            let mut item = without(s, INLINE)?;
            if !item["_statsId"].is_string() {
                item["_statsId"] = id.as_str().into();
            }
            item[REFERENCE] = id.into();
            rows.push(item);
        } else {
            rows.push(s.clone());
        }
    }
    result["servers"] = V::Array(rows);
    Ok(Some(result))
}

fn without(v: &V, key: &str) -> R<V> {
    Ok(V::Object(
        v.as_object()
            .ok_or("expected record")?
            .iter()
            .filter(|(k, _)| k.as_str() != key)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    ))
}

fn write(db: &mut Connection, v: &V) -> R<Option<V>> {
    commit(db, v, false)
}

fn commit(db: &mut Connection, v: &V, finish: bool) -> R<Option<V>> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let slim = compact(&tx, v)?;
    let manifest = slim.as_ref().unwrap_or(v);
    let bytes = crypt(&serde_json::to_vec(manifest)?, true, false, MANIFEST)?;
    // Slot 1 is current, slot 2 is the previous good revision. Foreign keys
    // prevent publishing dangling configuration references.
    tx.execute_batch(
        "DELETE FROM manifest WHERE slot=2; UPDATE manifest SET slot=2 WHERE slot=1;",
    )?;
    tx.execute("INSERT INTO manifest VALUES(1, ?1)", [&bytes])?;
    {
        let mut pin = tx.prepare("INSERT OR IGNORE INTO pin VALUES(1, ?1)")?;
        for server in manifest["servers"].as_array().ok_or("missing servers")? {
            if let Some(id) = server[REFERENCE].as_str() {
                pin.execute([id])?;
            }
        }
    }
    tx.execute(
        "DELETE FROM config WHERE id NOT IN (SELECT id FROM pin)",
        [],
    )?;
    if finish {
        tx.execute("DELETE FROM manifest WHERE slot=3", [])?;
    }
    tx.commit()?;
    Ok(slim)
}

/// Compatibility entry point for callers that already own a metadata-only tree.
pub fn save(v: &V) -> R<()> {
    let mut db = open(&home()?.join(DATABASE), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    write(&mut db, v)?;
    Ok(())
}

pub fn save_compact(v: &mut V) -> R<()> {
    let mut db = open(&home()?.join(DATABASE), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    if let Some(slim) = write(&mut db, v)? {
        *v = slim;
    }
    Ok(())
}

// Publish only closed, durable files in the same directory. The old destination
// remains intact if creation, validation or renaming fails.
fn publish<T>(dest: &Path, build: impl FnOnce(&Path) -> R<T>) -> R<T> {
    let tmp = dest.with_file_name(format!("{}.tmp", random_id()?));
    let result = (|| {
        let v = build(&tmp)?;
        fs::rename(&tmp, dest)?;
        Ok(v)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

fn load_at(root: &Path, fallback: impl FnOnce() -> R<V>) -> R<V> {
    let path = root.join(DATABASE);
    if path.try_exists()? {
        let mut db = open(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = db.transaction()?;
        match read_manifest(&tx, 1) {
            Ok(mut v) => {
                tx.commit()?;
                recover_session(&mut db, &mut v)?;
                return Ok(v);
            }
            Err(error) => {
                // Never re-import an older vault over a broken existing database.
                // A transient SQL error is not evidence that the head is damaged.
                if let Some(sql) = error.downcast_ref::<rusqlite::Error>()
                    && !matches!(sql, rusqlite::Error::QueryReturnedNoRows) {
                    return Err(error);
                }
                // A readable manifest alone is insufficient. Verify its
                // references before replacing a potentially recoverable head.
                let Ok(mut previous) = verify_slot(&tx, 2) else {
                    return Err(error);
                };
                tx.execute_batch(
                    "DELETE FROM manifest WHERE slot=1; UPDATE manifest SET slot=1 WHERE slot=2;",
                )?;
                tx.commit()?;
                recover_session(&mut db, &mut previous)?;
                return Ok(previous);
            }
        }
    }
    fs::create_dir_all(root)?;
    let input = root.join(LEGACY);
    let old = if input.try_exists()? {
        let encrypted = fs::read(input)?;
        let v: V = serde_json::from_slice(&dp(&encrypted, false, false)?)?;
        validate(&v)?;
        let before = root.join(BEFORE_MIGRATION);
        if !before.try_exists()? {
            publish(&before, |tmp| {
                let mut file = fs::File::create_new(tmp)?;
                file.write_all(&encrypted)?;
                file.sync_all()?;
                Ok(())
            })?;
        }
        v
    } else {
        fallback()?
    };
    publish(&path, |tmp| {
        let mut db = create(tmp)?;
        write(&mut db, &old)?;
        let v = verify(&db)?;
        db.close().map_err(|(_, e)| e)?;
        Ok(v)
    })
}

#[cfg(windows)]
pub fn load() -> R<V> {
    let root = home()?;
    load_at(&root, || {
        let path = root.parent().ok_or("local app data")?.join("incy/incy.db");
        let roaming = PathBuf::from(std::env::var_os("APPDATA").ok_or("APPDATA")?).join("incy");
        legacy::read_incy(&path, &roaming)
    })
}

// The exhaustive check is reserved for migration and manual snapshots.
fn verify(db: &Connection) -> R<V> {
    let check: String = db.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    if check != "ok" {
        return Err("vault integrity".into());
    }
    verify_slot(db, 1)
}

fn verify_slot(db: &Connection, slot: i32) -> R<V> {
    let v = read_manifest(db, slot)?;
    let mut pinned = db.prepare("SELECT 1 FROM pin WHERE slot=?1 AND id=?2")?;
    let mut seen = std::collections::HashSet::new();
    for s in validate(&v)? {
        if let Some(id) = s[REFERENCE].as_str()
            && seen.insert(id)
        {
            if !pinned.exists(rusqlite::params![slot, id])? {
                return Err("untracked configuration".into());
            }
            read_config(db, id)?;
        }
    }
    Ok(v)
}

fn copy_db(src: &Connection, dst: &mut Connection) -> R<()> {
    if !matches!(Backup::new(src, dst)?.step(-1)?, StepResult::Done) {
        return Err("vault is busy".into());
    }
    Ok(())
}

fn backup_at(root: &Path) -> R<()> {
    let src = open(&root.join(DATABASE), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    publish(&root.join(BACKUP), |tmp| {
        let mut dst = create(tmp)?;
        copy_db(&src, &mut dst)?;
        // A manual snapshot never resumes an in-flight session.
        dst.execute("DELETE FROM manifest WHERE slot=3", [])?;
        verify(&dst)?;
        dst.close().map_err(|(_, e)| e)?;
        Ok(())
    })
}

fn restore_at(root: &Path) -> R<V> {
    let src = open(&root.join(BACKUP), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let snapshot = src.unchecked_transaction()?;
    let v = verify(&snapshot)?;
    let mut dst = open(&root.join(DATABASE), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    copy_db(&snapshot, &mut dst)?;
    Ok(v)
}

pub fn backup() -> R<()> {
    backup_at(&home()?)
}
pub fn restore() -> R<V> {
    restore_at(&home()?)
}

// Reserved slot, different DPAPI entropy. Traffic samples must never rotate
// the two profile revisions or re-encrypt the entire catalog.
const SESSION: &[u8] = b"KITSUNE/4/session";

fn checkpoint_at(db: &Connection, row: &V) -> R<()> {
    let sealed = crypt(&serde_json::to_vec(row)?, true, false, SESSION)?;
    db.execute("INSERT OR REPLACE INTO manifest VALUES(3, ?1)", [&sealed])?;
    Ok(())
}

pub fn checkpoint(row: &V) -> R<()> {
    checkpoint_at(&open(&home()?.join(DATABASE), OpenFlags::SQLITE_OPEN_READ_WRITE)?, row)
}

pub fn finish_session(v: &V) -> R<()> {
    let mut db = open(&home()?.join(DATABASE), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    commit(&mut db, v, true)?;
    Ok(())
}

fn recover_session(db: &mut Connection, v: &mut V) -> R<()> {
    use rusqlite::OptionalExtension;
    let Some(blob) = db.query_row("SELECT payload FROM manifest WHERE slot=3", [],
        |r| r.get::<_, Vec<u8>>(0)).optional()? else { return Ok(()) };
    let Some(mut row) = crypt(&blob, false, false, SESSION).ok()
        .and_then(|b| serde_json::from_slice::<V>(&b).ok())
        .filter(|r| r["at"].is_i64() && r["bytes"].is_u64() && r["node"].is_string())
        else { return Ok(()) };
    row["interrupted"] = true.into();
    crate::stats::insert(v, row);
    commit(db, v, true)?;
    Ok(())
}
