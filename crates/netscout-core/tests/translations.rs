//! Catalogue anglais complet : chaque texte passé à tr(), trf() ou tr_in() dans le cœur, la
//! fenêtre et le CLI y a une traduction, avec les mêmes marqueurs de valeurs, et le catalogue
//! ne garde aucune entrée inutilisée. Le catalogue est embarqué ; les contrôles qui lisent les
//! sources s'affichent en SKIP là où elles sont absentes (machine de test Windows, qui ne
//! reçoit que les exécutables).

#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use netscout_core::i18n::{EN_PO, placeholders, po};

/// Sources Rust du cœur, de la fenêtre et du CLI ; `None` hors du dépôt.
fn sources() -> Option<Vec<PathBuf>> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    if !["netscout-core", "netscout-gui", "netscout-cli"]
        .iter()
        .all(|name| crates.join(name).join("src").is_dir())
    {
        eprintln!(
            "SKIP   sources absentes (exécutable copié hors du dépôt) : contrôle fait sur l'hôte"
        );
        return None;
    }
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
    Some(files)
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

/// Textes passés à tr(), trf(), tr_in() et plural() dans `sources` ; les appels dont le texte
/// n'est pas une chaîne littérale sont signalés dans `problems`.
fn used(sources: &[PathBuf], problems: &mut Vec<String>) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for path in sources {
        let text = std::fs::read_to_string(path).unwrap();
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
    plural_calls(sources, &mut found, problems);
    found
}

/// Textes des appels plural(n, "un", "plusieurs") et pluralf(n, "un", "plusieurs", valeurs).
fn plural_calls(sources: &[PathBuf], found: &mut BTreeSet<String>, problems: &mut Vec<String>) {
    for path in sources {
        let text = std::fs::read_to_string(path).unwrap();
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

/// Chaînes littérales d'un source Rust (ordinaires et brutes), avec leur début et leur fin
/// (guillemets compris) ; commentaires et caractères sont sautés. Le texte est rendu tel
/// qu'écrit, échappements compris.
fn string_literals(text: &str) -> Vec<(usize, usize, &str)> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let rest = &text[at..];
        if rest.starts_with("//") {
            at += rest.find('\n').unwrap_or(rest.len());
        } else if rest.starts_with("/*") {
            at += rest.find("*/").map_or(rest.len(), |end| end + 2);
        } else if let Some(quoted) = rest.strip_prefix('\'') {
            // Caractère (« 'a' », « '\'' », « '\u{202f}' ») ou durée de vie (« 'static »).
            let close = quoted
                .char_indices()
                .skip(1)
                .find(|(_, c)| *c == '\'')
                .map(|(index, _)| index);
            at += match close {
                Some(close) if close < 10 && !quoted[..close].contains(' ') => close + 2,
                _ => 1,
            };
        } else if let Some(raw) = rest.strip_prefix('r').filter(|_| {
            !text[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_')
        }) && raw.trim_start_matches('#').starts_with('"')
        {
            let hashes = raw.len() - raw.trim_start_matches('#').len();
            let body = 1 + hashes + 1;
            let close = format!("\"{}", "#".repeat(hashes));
            let end = rest[body..]
                .find(&close)
                .map_or(rest.len(), |end| body + end);
            found.push((at, at + end + close.len(), &rest[body..end]));
            at += end + close.len();
        } else if rest.starts_with('"') {
            let mut end = 1;
            while end < rest.len() && rest.as_bytes()[end] != b'"' {
                end += if rest.as_bytes()[end] == b'\\' { 2 } else { 1 };
            }
            let end = end.min(rest.len());
            found.push((at, at + end + 1, &rest[1..end]));
            at += end + 1;
        } else {
            at += rest.chars().next().map_or(1, char::len_utf8);
        }
    }
    found
}

/// Vrai si le littéral en `at` est un argument direct de tr(), trf(), tr_in(), plural() ou
/// pluralf(), ou d'une trace (warn!, info!…, pour le développeur) : la parenthèse ouvrante qui
/// le contient suit l'un de ces noms. `literals` permet de sauter les autres chaînes.
fn translated_or_traced(text: &str, at: usize, literals: &[(usize, usize, &str)]) -> bool {
    let mut depth = 0;
    for (index, c) in text[..at].char_indices().rev() {
        if literals
            .iter()
            .any(|(start, end, _)| (*start..*end).contains(&index))
        {
            continue;
        }
        match c {
            ')' | ']' => depth += 1,
            '(' | '[' if depth > 0 => depth -= 1,
            '[' => return false,
            '(' => {
                let before = text[..index].trim_end();
                let (before, traced) = match before.strip_suffix('!') {
                    Some(before) => (before, true),
                    None => (before, false),
                };
                let name: String = before
                    .chars()
                    .rev()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                return if traced {
                    ["warn", "error", "info", "debug", "trace"].contains(&name.as_str())
                } else {
                    ["tr", "trf", "tr_in", "plural", "pluralf"].contains(&name.as_str())
                };
            }
            ';' | '{' | '}' if depth == 0 => return false,
            _ => {}
        }
    }
    false
}

/// Textes français volontairement fixes : en-têtes de l'export CSV (lus par des scripts),
/// valeur de saisie acceptée, journal de plantage et unité systemd (lus par le développeur).
const FIXED: [(&str, &str); 9] = [
    ("export.rs", "Nom personnalisé"),
    ("export.rs", "Détection"),
    ("export.rs", "Système"),
    ("watch/mod.rs", "personnalisé"),
    ("watch/background.rs", "# Écrit par NetScout"),
    ("crash.rs", "NetScout {}, fil « {} »"),
    ("crash.rs", "journal des paniques"),
    ("crash.rs", "journal des plantages"),
    ("crash.rs", "NetScout {}, arrêt sur erreur"),
];

/// Aucun texte en français n'échappe à la traduction dans le cœur, la fenêtre et le CLI :
/// chaque chaîne accentuée hors des tests passe par tr() et ses variantes, sauf les textes fixes.
#[test]
fn no_french_text_escapes_translation() {
    let Some(sources) = sources() else {
        return;
    };
    let mut problems = Vec::new();
    for path in sources {
        let name = path.display().to_string().replace('\\', "/");
        if name.ends_with("test_support.rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let code = text
            .find("#[cfg(test)]")
            .map_or(text.as_str(), |end| &text[..end]);
        let literals = string_literals(code);
        for &(at, _, literal) in &literals {
            let french = literal.contains(['é', 'è', 'à', 'ù', 'ç', 'â', 'ê', 'î', 'ô', 'û', '«']);
            let fixed = FIXED
                .iter()
                .any(|(file, part)| name.ends_with(file) && literal.contains(part));
            if french && !fixed && !translated_or_traced(code, at, &literals) {
                let line = code[..at].lines().count();
                problems.push(format!("{name}:{line} : {literal:?}"));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn every_text_has_an_english_translation() {
    let mut problems = Vec::new();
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
    if let Some(sources) = sources() {
        let used = used(&sources, &mut problems);
        for missing in used.difference(&known) {
            problems.push(format!("absent de en.po : {missing:?}"));
        }
        for unused in known.difference(&used) {
            problems.push(format!("inutilisé dans en.po : {unused:?}"));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
