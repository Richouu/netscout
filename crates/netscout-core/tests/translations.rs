//! Catalogue anglais complet : chaque texte passé à tr(), trf() ou tr_in() dans le cœur, la
//! fenêtre et le CLI y a une traduction, avec les mêmes marqueurs de valeurs, et le catalogue
//! ne garde aucune entrée inutilisée.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use netscout_core::i18n::{EN_PO, placeholders, po};

fn sources() -> Vec<PathBuf> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for name in ["netscout-core", "netscout-gui", "netscout-cli"] {
        let mut pending = vec![crates.join(name).join("src")];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension().is_some_and(|ext| ext == "rs")
                    && !path.ends_with("netscout-core/src/i18n.rs")
                {
                    files.push(path);
                }
            }
        }
    }
    files.sort();
    files
}

/// Chaîne Rust ordinaire qui commence `text`, échappements résolus, et sa longueur.
fn literal(text: &str) -> Option<(String, usize)> {
    let mut chars = text.char_indices();
    if chars.next()?.1 != '"' {
        return None;
    }
    let mut out = String::new();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return Some((out, at + 1)),
            '\\' => match chars.next()?.1 {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                '0' => out.push('\0'),
                '"' => out.push('"'),
                '\'' => out.push('\''),
                '\\' => out.push('\\'),
                '\n' => {
                    let rest = &text[at + 2..];
                    let skip = rest.len() - rest.trim_start().len();
                    for _ in 0..rest[..skip].chars().count() {
                        chars.next();
                    }
                }
                'u' => {
                    let rest = &text[at + 2..];
                    let close = rest.find('}')?;
                    let code = u32::from_str_radix(&rest[1..close], 16).ok()?;
                    out.push(char::from_u32(code)?);
                    for _ in 0..=close {
                        chars.next();
                    }
                }
                _ => return None,
            },
            c => out.push(c),
        }
    }
    None
}

/// Textes passés à tr(), trf(), tr_in() et plural() ; les appels dont le texte n'est pas une chaîne
/// littérale sont signalés dans `problems`.
fn used(problems: &mut Vec<String>) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for path in sources() {
        let text = std::fs::read_to_string(&path).unwrap();
        let name = path.display().to_string();
        for (at, _) in text.match_indices("tr") {
            let before = text[..at].chars().next_back();
            if before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '@') {
                continue;
            }
            let rest = &text[at + 2..];
            let rest = if let Some(rest) = rest.strip_prefix("f(") {
                rest
            } else if let Some(rest) = rest.strip_prefix("_in(") {
                match rest.find(',') {
                    Some(comma) => &rest[comma + 1..],
                    None => continue,
                }
            } else if let Some(rest) = rest.strip_prefix('(') {
                rest
            } else {
                continue;
            };
            if text[..at].ends_with("fn ") {
                continue;
            }
            let rest = rest.trim_start();
            match literal(rest) {
                Some((msgid, _)) => {
                    found.insert(msgid);
                }
                None => {
                    let line = text[..at].lines().count();
                    problems.push(format!("{name}:{line} : texte non littéral"));
                }
            }
        }
    }
    plural_calls(&mut found, problems);
    found
}

/// Textes des appels plural(n, "un", "plusieurs") et pluralf(n, "un", "plusieurs", valeurs).
fn plural_calls(found: &mut BTreeSet<String>, problems: &mut Vec<String>) {
    for path in sources() {
        let text = std::fs::read_to_string(&path).unwrap();
        for (at, _) in text.match_indices("plural") {
            let before = text[..at].chars().next_back();
            if before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                || text[..at].ends_with("fn ")
            {
                continue;
            }
            let after = &text[at + "plural".len()..];
            let Some(rest) = after.strip_prefix('(').or_else(|| after.strip_prefix("f(")) else {
                continue;
            };
            let mut depth = 0;
            let comma = rest.char_indices().find(|(_, c)| match c {
                '(' | '[' => {
                    depth += 1;
                    false
                }
                ')' | ']' => {
                    depth -= 1;
                    false
                }
                ',' => depth == 0,
                _ => false,
            });
            let line = text[..at].lines().count();
            let Some((comma, _)) = comma else {
                problems.push(format!("{}:{line} : plural incomplet", path.display()));
                continue;
            };
            let rest = rest[comma + 1..].trim_start();
            let Some((one, len)) = literal(rest) else {
                problems.push(format!("{}:{line} : texte non littéral", path.display()));
                continue;
            };
            let rest = rest[len..]
                .trim_start()
                .trim_start_matches(',')
                .trim_start();
            let Some((many, _)) = literal(rest) else {
                problems.push(format!("{}:{line} : texte non littéral", path.display()));
                continue;
            };
            found.insert(one);
            found.insert(many);
        }
    }
}

#[test]
fn every_text_has_an_english_translation() {
    let mut problems = Vec::new();
    let used = used(&mut problems);
    let entries = po::parse(EN_PO).unwrap();
    let mut known = BTreeSet::new();
    for entry in entries.iter().filter(|entry| !entry.msgid.is_empty()) {
        if !known.insert(entry.msgid.clone()) {
            problems.push(format!("en double dans en.po : {:?}", entry.msgid));
        }
        match entry.msgstr.first() {
            Some(msgstr) if !msgstr.is_empty() => {
                if placeholders(&entry.msgid) != placeholders(msgstr) {
                    problems.push(format!("marqueurs différents : {:?}", entry.msgid));
                }
            }
            _ => problems.push(format!("sans traduction : {:?}", entry.msgid)),
        }
    }
    for missing in used.difference(&known) {
        problems.push(format!("absent de en.po : {missing:?}"));
    }
    for unused in known.difference(&used) {
        problems.push(format!("inutilisé dans en.po : {unused:?}"));
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
