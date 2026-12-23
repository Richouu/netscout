//! Traduction anglaise de la fenêtre : chaque @tr() des fichiers .slint a sa traduction, avec
//! les mêmes marqueurs, le catalogue ne garde aucune entrée inutilisée, et aucun texte affiché
//! n'échappe à @tr(). Le catalogue est embarqué ; la comparaison avec les fichiers .slint
//! s'affiche en SKIP là où ils sont absents (machine de test Windows, qui ne reçoit que les
//! exécutables).

#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::path::Path;

use netscout_core::i18n::{placeholders, po};

const CATALOG: &str = include_str!("../i18n/en/LC_MESSAGES/netscout-gui.po");

/// Fichiers .slint de la fenêtre, avec leur nom ; `None` hors du dépôt.
fn slint_files() -> Option<Vec<(String, String)>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    if !dir.is_dir() {
        eprintln!(
            "SKIP   sources absentes (exécutable copié hors du dépôt) : contrôle fait sur l'hôte"
        );
        return None;
    }
    let mut files: Vec<(String, String)> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "slint"))
        .map(|path| {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read_to_string(&path).unwrap())
        })
        .collect();
    files.sort();
    Some(files)
}

/// Chaînes d'une ligne de .slint, hors commentaire : (début, contenu tel qu'écrit).
fn strings(line: &str) -> Vec<(usize, &str)> {
    let mut found = Vec::new();
    let mut rest = line;
    let mut offset = 0;
    loop {
        let quote = rest.find('"');
        let comment = rest.find("//");
        let Some(start) = quote.filter(|q| comment.is_none_or(|c| *q < c)) else {
            return found;
        };
        let body = &rest[start + 1..];
        let mut end = None;
        let mut escaped = false;
        for (at, c) in body.char_indices() {
            match c {
                '\\' if !escaped => escaped = true,
                '"' if !escaped => {
                    end = Some(at);
                    break;
                }
                _ => escaped = false,
            }
        }
        let Some(end) = end else {
            return found;
        };
        found.push((offset + start, &body[..end]));
        offset += start + 1 + end + 1;
        rest = &body[end + 1..];
    }
}

#[test]
fn every_window_text_has_an_english_translation() {
    let mut problems = Vec::new();
    let mut used = BTreeSet::new();
    let slint = slint_files();
    for (name, text) in slint.iter().flatten() {
        for (number, line) in text.lines().enumerate() {
            for (start, value) in strings(line) {
                let before = line[..start].trim_end();
                if before.ends_with("@tr(") {
                    used.insert(value.to_owned());
                    continue;
                }
                let decorative = before.ends_with("@image-url(")
                    || before.ends_with("import")
                    || before.ends_with("from")
                    || before.contains("font-family")
                    || value.is_empty()
                    || value == "NetScout"
                    // Raccourci, le même dans les deux langues.
                    || value
                        .trim_start_matches(" · ")
                        .strip_prefix("Ctrl+")
                        .is_some_and(|key| key.len() == 1)
                    || !value.chars().any(char::is_alphabetic);
                if !decorative {
                    problems.push(format!(
                        "{name}:{} : texte sans @tr : {value:?}",
                        number + 1
                    ));
                }
            }
        }
    }
    let entries = po::parse(CATALOG).unwrap();
    let mut known = BTreeSet::new();
    for entry in entries.iter().filter(|entry| !entry.msgid.is_empty()) {
        // Le catalogue et les sources gardent les échappements (\n, \") tels qu'écrits.
        let msgid = entry
            .msgid
            .replace('\\', "\\\\")
            .replace('\n', "\\n")
            .replace('"', "\\\"");
        known.insert(msgid);
        match entry.msgstr.first() {
            Some(msgstr) if !msgstr.is_empty() => {
                if placeholders(&entry.msgid) != placeholders(msgstr) {
                    problems.push(format!("marqueurs différents : {:?}", entry.msgid));
                }
            }
            _ => problems.push(format!("sans traduction : {:?}", entry.msgid)),
        }
    }
    if slint.is_some() {
        for missing in used.difference(&known) {
            problems.push(format!("absent du catalogue : {missing:?}"));
        }
        for unused in known.difference(&used) {
            problems.push(format!("inutilisé dans le catalogue : {unused:?}"));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
