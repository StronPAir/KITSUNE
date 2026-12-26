use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::io::{Read, Write};

enum ResultKind {
    Cancelled,
    Saved,
    Loaded(Vec<V>),
}

fn decode(text: &str) -> R<Vec<V>> {
    if text.trim_start().starts_with('{')
        && let Ok(v) = serde_json::from_str::<V>(text)
        && let Some(s) = v["kitsune-routing-dpapi-v1"].as_str()
    {
        let plain = store::dp(&STANDARD.decode(s)?, false, false)?;
        return parse(std::str::from_utf8(&plain)?);
    }
    parse(text.trim_start_matches('\u{feff}'))
}

fn choose(importing: bool, draft: &str) -> R<ResultKind> {
    if importing {
        let Some(path) = native::open_file() else {
            return Ok(ResultKind::Cancelled);
        };
        let mut text = String::new();
        fs::File::open(path)?
            .take(2 * LIMIT as u64 + 1)
            .read_to_string(&mut text)?;
        if text.len() > 2 * LIMIT {
            return Err("routing file too large".into());
        }
        Ok(ResultKind::Loaded(decode(&text)?))
    } else {
        let rows = parse(draft)?;
        let bytes = store::dp(&serde_json::to_vec(&rows)?, true, false)?;
        let envelope = json!({"kitsune-routing-dpapi-v1":STANDARD.encode(bytes)});
        let Some(path) = native::save_file() else {
            return Ok(ResultKind::Cancelled);
        };
        // Never replace an unrelated file selected by mistake.
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)?;
        file.write_all(envelope.to_string().as_bytes())?;
        file.sync_all()?;
        Ok(ResultKind::Saved)
    }
}

pub(super) fn dialog(ui: &App, importing: bool) -> R<()> {
    let g = ui.global::<Routing>();
    let draft = g.get_draft().to_string();
    let profile = g.get_profile();
    let weak = ui.as_weak();
    g.set_file_busy(true);
    let worker = std::thread::Builder::new().spawn(move || {
        let result = choose(importing, &draft).ok();
        let _ = weak.upgrade_in_event_loop(move |ui| {
            let g = ui.global::<Routing>();
            let en = ui.get_en();
            g.set_file_busy(false);
            match result {
                Some(ResultKind::Cancelled) => (),
                Some(ResultKind::Saved) => g.set_message(localized(
                    en,
                    "Encrypted for this user account.",
                    "Профиль зашифрован для этой учётной записи.",
                )),
                Some(ResultKind::Loaded(rows))
                    if profile == g.get_profile() && draft == g.get_draft().as_str() =>
                {
                    g.set_query(S::default());
                    if update(&ui, &rows).is_err() {
                        g.set_message(localized(en, "Too many rules.", "Слишком много правил."));
                    }
                }
                Some(ResultKind::Loaded(_)) => g.set_message(localized(
                    en,
                    "Draft has changed. Import cancelled.",
                    "Черновик изменился. Импорт отменён.",
                )),
                None => g.set_message(if importing {
                    localized(
                        en,
                        "Cannot open this routing profile.",
                        "Не удалось прочитать профиль.",
                    )
                } else {
                    localized(
                        en,
                        "Check the rule list and choose a new file.",
                        "Проверьте правила и выберите новое имя файла.",
                    )
                }),
            }
        });
    });
    if worker.is_err() {
        g.set_file_busy(false);
    }
    worker?;
    Ok(())
}
