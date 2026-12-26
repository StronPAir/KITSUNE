use super::*;
use std::time::Instant;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> R<Self> {
        let root = std::env::temp_dir().join(format!("kitsune-store-{}", random_id()?));
        fs::create_dir(&root)?;
        Ok(Self(root))
    }

    fn db(&self) -> R<Connection> {
        open(&self.0.join(DATABASE), OpenFlags::SQLITE_OPEN_READ_WRITE)
    }

    fn existing(&self) -> R<V> {
        load_at(&self.0, || Err("unexpected migration".into()))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // Scratch directories are created fresh in the OS temp directory.
        if self.0.parent() == Some(std::env::temp_dir().as_path())
            && self
                .0
                .file_name()
                .is_some_and(|s| s.to_string_lossy().starts_with("kitsune-store-"))
        {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

fn demo(count: usize, size: usize) -> V {
    let rows = (0..count).map(|i| {
        let text = json!({"remarks":format!("mock_config_{i}"), "padding":"X".repeat(size), "outbounds":[]}).to_string();
        json!({"name":format!("mock_server_{i}"),"fullConfigJson":text,"unknown":7})
    }).collect::<Vec<_>>();
    json!({"selected":0,"servers":rows,"subscriptions":[{"customName":"mock_provider"}],
           "rules":[],"prefs":{"keepMe":42},"appearance":{"theme":1}})
}

#[test]
fn migration_103_and_lazy_reload() -> R<()> {
    let root = Scratch::new()?;
    let v = demo(103, 32 * 1024);
    let plain = serde_json::to_vec(&v)?;
    let expected = full_config(&v["servers"][102])?;
    let legacy_bytes = plain.len();
    let encrypted = dp(&plain, true, false)?;
    fs::write(root.0.join(LEGACY), &encrypted)?;
    drop(v);
    drop(plain);

    let start = Instant::now();
    let migrated = root.existing()?;
    let migration = start.elapsed();
    let start = Instant::now();
    let loaded = root.existing()?;
    let reload = start.elapsed();
    let bytes = serde_json::to_vec(&loaded)?.len();
    let id = loaded["servers"][102][REFERENCE]
        .as_str()
        .ok_or("reference")?;
    let start = Instant::now();
    let selected = read_config(&root.db()?, id)?;
    eprintln!(
        "vault synthetic 103 x 32 KiB: legacy={legacy_bytes} B, metadata={bytes} B, migration={migration:?}, warm load={reload:?}, selected={:?}, db={} B",
        start.elapsed(),
        fs::metadata(root.0.join(DATABASE))?.len()
    );
    assert_eq!(loaded, migrated);
    assert_eq!(loaded["servers"].as_array().ok_or("servers")?.len(), 103);
    assert_eq!(loaded["servers"][0]["unknown"], 7);
    assert_eq!(loaded["prefs"]["keepMe"], 42);
    assert!(loaded["servers"][0][INLINE].is_null());
    assert_eq!(selected, expected);
    assert!(bytes < legacy_bytes / 10);
    assert!(fs::read(root.0.join(LEGACY))? == encrypted);
    assert!(fs::read(root.0.join(BEFORE_MIGRATION))? == encrypted);
    let file = fs::read(root.0.join(DATABASE))?;
    for token in ["mock_config_", "mock_provider", "mock_server_", "keepMe"] {
        assert!(
            !file
                .windows(token.len())
                .any(|window| window == token.as_bytes())
        );
    }
    Ok(())
}

#[test]
fn corrupt_legacy_is_not_replaced() -> R<()> {
    let root = Scratch::new()?;
    fs::write(root.0.join(LEGACY), b"malformed")?;
    assert!(load_at(&root.0, || Ok(demo(1, 0))).is_err());
    assert!(!root.0.join(DATABASE).try_exists()?);
    assert_eq!(fs::read(root.0.join(LEGACY))?, b"malformed");
    fs::write(
        root.0.join(LEGACY),
        dp(br#"{"servers":"broken"}"#, true, false)?,
    )?;
    assert!(root.existing().is_err());
    assert!(!root.0.join(DATABASE).try_exists()?);
    Ok(())
}

#[test]
fn read_only_incy_preserves_order_selection_and_extra_columns() -> R<()> {
    let root = Scratch::new()?;
    let source = root.0.join("fixture.db");
    fs::write(
        root.0.join("preferences.json"),
        br#"{"selectedServerId":7}"#,
    )?;
    Connection::open(&source)?.execute_batch(
        "CREATE TABLE servers(orderIndex INTEGER, id INTEGER, fullConfigJson TEXT, extra TEXT);
         INSERT INTO servers VALUES(2,7,'{}','kept'),(1,9,'{}','first');
         CREATE TABLE subscriptions(orderIndex INTEGER, id INTEGER);
         INSERT INTO subscriptions VALUES(1,3);",
    )?;
    let before = fs::read(&source)?;
    let v = load_at(&root.0, || legacy::read_incy(&source, &root.0))?;
    assert_eq!(v["selected"], 1);
    assert_eq!(v["servers"][0]["id"], 9);
    assert_eq!(v["servers"][1]["extra"], "kept");
    assert_eq!(v["subscriptions"][0]["id"], 3);
    assert!(before == fs::read(&source)?);
    Ok(())
}

#[test]
fn failed_commit_preserves_old_manifest_and_rows() -> R<()> {
    let root = Scratch::new()?;
    let original = load_at(&root.0, || Ok(demo(2, 0)))?;
    let mut broken = original.clone();
    broken["servers"][0][REFERENCE] = random_id()?.into();
    broken["servers"][1][INLINE] = "{}".into();
    let mut db = root.db()?;
    assert!(write(&mut db, &broken).is_err());
    assert_eq!(root.existing()?, original);
    assert_eq!(
        db.query_row("SELECT count(*) FROM config", [], |row| row
            .get::<_, i64>(0))?,
        2
    );
    Ok(())
}

#[test]
fn previous_revision_survives_damage_and_old_configs_are_collected() -> R<()> {
    let root = Scratch::new()?;
    let initial = load_at(&root.0, || Ok(demo(2, 0)))?;
    let mut db = root.db()?;
    let next = write(&mut db, &demo(1, 3))?.ok_or("compact")?;
    assert_eq!(root.existing()?, next);
    db.execute("UPDATE manifest SET payload=x'00' WHERE slot=1", [])?;
    assert_eq!(root.existing()?, initial);
    assert_eq!(root.existing()?, initial);

    let mut slim = write(&mut db, &demo(1, 4))?.ok_or("compact")?;
    let id = slim["servers"][0][REFERENCE]
        .as_str()
        .ok_or("id")?
        .to_owned();
    slim["en"] = true.into();
    assert!(write(&mut db, &slim)?.is_none());
    assert_eq!(root.existing()?["servers"][0][REFERENCE], id);
    assert_eq!(
        db.query_row("SELECT count(*) FROM config", [], |row| row
            .get::<_, i64>(0))?,
        1
    );
    Ok(())
}

#[test]
fn snapshot_restores_atomically_and_rejects_broken_backup() -> R<()> {
    let root = Scratch::new()?;
    let original = load_at(&root.0, || Ok(demo(2, 5)))?;
    backup_at(&root.0)?;
    let changed = write(&mut root.db()?, &demo(3, 10))?.ok_or("compact")?;
    assert_eq!(root.existing()?, changed);
    assert_eq!(restore_at(&root.0)?, original);
    assert_eq!(root.existing()?, original);
    let copy = open(&root.0.join(BACKUP), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    copy.execute("UPDATE config SET payload=x'00'", [])?;
    assert!(restore_at(&root.0).is_err());
    assert_eq!(root.existing()?, original);
    Ok(())
}

#[test]
fn corrupt_previous_config_prevents_destructive_recovery() -> R<()> {
    let root = Scratch::new()?;
    let old = load_at(&root.0, || Ok(demo(1, 0)))?;
    let mut db = root.db()?;
    write(&mut db, &demo(2, 0))?;
    db.execute("UPDATE manifest SET payload=x'00' WHERE slot=1", [])?;
    db.execute(
        "UPDATE config SET payload=x'00' WHERE id=?1",
        [old["servers"][0][REFERENCE].as_str().ok_or("id")?],
    )?;
    assert!(root.existing().is_err());
    assert_eq!(
        db.query_row("SELECT count(*) FROM manifest", [], |r| r.get::<_, i64>(0))?,
        2
    );
    Ok(())
}

#[test]
fn backup_requires_tracked_configuration_rows() -> R<()> {
    let root = Scratch::new()?;
    let v = load_at(&root.0, || Ok(demo(1, 0)))?;
    backup_at(&root.0)?;
    root.db()?.execute("DELETE FROM pin WHERE slot=1", [])?;
    assert!(backup_at(&root.0).is_err());
    assert_eq!(restore_at(&root.0)?, v);
    Ok(())
}

#[test]
fn swapped_configs_fail_authentication() -> R<()> {
    let root = Scratch::new()?;
    let v = load_at(&root.0, || Ok(demo(2, 0)))?;
    let a = v["servers"][0][REFERENCE].as_str().ok_or("first")?;
    let b = v["servers"][1][REFERENCE].as_str().ok_or("second")?;
    let db = root.db()?;
    db.execute(
        "UPDATE config SET payload=(SELECT payload FROM config WHERE id=?2) WHERE id=?1",
        [a, b],
    )?;
    assert!(read_config(&db, a).is_err());
    assert!(read_config(&db, b).is_ok());
    assert_eq!(root.existing()?, v);
    assert!(backup_at(&root.0).is_err());
    Ok(())
}

#[test]
fn interrupted_session_is_recovered_exactly_once() -> R<()> {
    let root = Scratch::new()?;
    let mut v = load_at(&root.0, || Ok(demo(2, 0)))?;
    let mut db = root.db()?;
    let node = v["servers"][1][REFERENCE].clone();
    for bytes in [12, 42] {
        checkpoint_at(&db, &json!({"at":100,"bytes":bytes,"node":node}))?;
    }
    assert_eq!(read_manifest(&db, 1)?, v);
    assert!(read_manifest(&db, 2).is_err());
    recover_session(&mut db, &mut v)?;
    recover_session(&mut db, &mut v)?;
    assert_eq!(v["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(v["sessions"][0]["bytes"], 42);
    assert_eq!(v["sessions"][0]["interrupted"], true);
    assert_eq!(crate::stats::last_server(&v), Some(1));
    assert_eq!(root.existing()?, v);
    Ok(())
}

#[test]
fn checkpoint_is_not_part_of_a_manual_snapshot() -> R<()> {
    let root = Scratch::new()?;
    let mut v = load_at(&root.0, || Ok(demo(1, 0)))?;
    let mut db = root.db()?;
    checkpoint_at(&db, &json!({"at":1,"bytes":42,"node":"demo"}))?;
    backup_at(&root.0)?;
    drop(db);
    restore_at(&root.0)?;
    db = root.db()?;
    recover_session(&mut db, &mut v)?;
    assert!(v["sessions"].is_null());
    Ok(())
}

#[test]
fn corrupt_checkpoint_does_not_replace_profile() -> R<()> {
    let root = Scratch::new()?;
    let mut v = load_at(&root.0, || Ok(demo(1, 0)))?;
    let mut db = root.db()?;
    db.execute("INSERT INTO manifest VALUES(3,x'00')", [])?;
    recover_session(&mut db, &mut v)?;
    assert_eq!(root.existing()?, v);
    Ok(())
}

#[test]
fn no_access_to_real_vault_in_unit_tests() {
    assert!(home().is_err());
    assert!(load().is_err());
    assert!(full_config(&json!({"_kitsuneConfig":"synthetic"})).is_err());
}

#[test]
fn absent_head_can_recover_only_from_a_verified_slot() -> R<()> {
    let root = Scratch::new()?;
    let first = load_at(&root.0, || Ok(demo(1, 0)))?;
    let mut db = root.db()?;
    write(&mut db, &demo(2, 0))?;
    db.execute("DELETE FROM manifest WHERE slot=1", [])?;
    assert_eq!(root.existing()?, first);
    Ok(())
}

#[test]
fn malformed_incy_preferences_do_not_create_a_vault() -> R<()> {
    let root = Scratch::new()?;
    let source = root.0.join("fixture.db");
    Connection::open(&source)?.execute_batch(
        "CREATE TABLE servers(orderIndex INTEGER);
         CREATE TABLE subscriptions(orderIndex INTEGER);",
    )?;
    let before = fs::read(&source)?;
    for body in ["[]", "null", "7", "false", "{"] {
        fs::write(root.0.join("preferences.json"), body)?;
        assert!(load_at(&root.0, || legacy::read_incy(&source, &root.0)).is_err());
        assert!(!root.0.join(DATABASE).exists());
        assert_eq!(fs::read(&source)?, before);
    }
    Ok(())
}

#[test]
fn incy_order_flags_and_selection_survive_restart() -> R<()> {
    let root = Scratch::new()?;
    let source = root.0.join("fixture.db");
    Connection::open(&source)?.execute_batch(
        "CREATE TABLE servers(orderIndex INTEGER,id INTEGER,favorite INTEGER,fullConfigJson TEXT);
         CREATE TABLE subscriptions(orderIndex INTEGER,id INTEGER,disabled INTEGER);
         INSERT INTO subscriptions VALUES(1,7,1);
         INSERT INTO servers VALUES(2,42,1,'{}'),(1,31,0,'{}');",
    )?;
    fs::write(
        root.0.join("preferences.json"),
        r#"{"selectedServerId":42}"#,
    )?;
    let before = fs::read(&source)?;
    let v = load_at(&root.0, || legacy::read_incy(&source, &root.0))?;
    assert_eq!(v["selected"], 1);
    assert_eq!(v["servers"][0]["id"], 31);
    assert_eq!(v["servers"][1]["favorite"], true);
    assert_eq!(v["subscriptions"][0]["disabled"], true);
    assert_eq!(root.existing()?, v);
    assert_eq!(fs::read(&source)?, before);
    Ok(())
}
