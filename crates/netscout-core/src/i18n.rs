//! Langue de l'interface : français ou anglais. Les textes du code sont écrits en français et
//! passent par [`tr`] ou [`trf`] ; leur version anglaise vient du catalogue
//! `i18n/en.po`, intégré au programme. La langue courante est commune à toute l'application
//! et peut changer à tout moment ; un thread peut la remplacer pour lui seul ([`scoped`]), ce que
//! font les tests.

use std::cell::Cell;
use std::collections::HashMap;
use std::fmt;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};

/// Langue de l'interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Lang {
    Fr,
    En,
}

impl Lang {
    pub const ALL: [Lang; 2] = [Lang::Fr, Lang::En];

    /// Code enregistré dans les réglages et accepté par `--lang` : « fr » ou « en ».
    pub fn code(self) -> &'static str {
        match self {
            Lang::Fr => "fr",
            Lang::En => "en",
        }
    }

    /// Nom de la langue dans cette langue, tel qu'on le propose dans un choix de langue.
    pub fn native_name(self) -> &'static str {
        match self {
            Lang::Fr => "Français",
            Lang::En => "English",
        }
    }

    /// Code exact « fr » ou « en » (casse indifférente), sinon `None`.
    pub fn from_code(code: &str) -> Option<Lang> {
        Lang::ALL
            .into_iter()
            .find(|lang| lang.code().eq_ignore_ascii_case(code.trim()))
    }

    /// Langue d'une locale du système (« fr_FR.UTF-8 », « fr-CA », « en_US », « C »…) : le
    /// français pour une locale française, l'anglais pour toutes les autres.
    pub fn from_locale(locale: &str) -> Lang {
        let language = locale.split(['_', '-', '.', '@']).next().unwrap_or("");
        if language.eq_ignore_ascii_case("fr") {
            Lang::Fr
        } else {
            Lang::En
        }
    }

    fn index(self) -> u8 {
        match self {
            Lang::Fr => 0,
            Lang::En => 1,
        }
    }

    fn from_index(index: u8) -> Lang {
        if index == 1 { Lang::En } else { Lang::Fr }
    }
}

impl fmt::Display for Lang {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

thread_local! {
    static OVERRIDE: Cell<Option<Lang>> = const { Cell::new(None) };
}

/// Langue courante : celle de ce thread si [`scoped`] l'a remplacée, sinon celle de
/// l'application (français tant que [`set`] n'a pas été appelé).
pub fn current() -> Lang {
    OVERRIDE
        .with(Cell::get)
        .unwrap_or_else(|| Lang::from_index(CURRENT.load(Ordering::Relaxed)))
}

/// Change la langue de toute l'application ; les textes suivants la suivent aussitôt.
pub fn set(lang: Lang) {
    CURRENT.store(lang.index(), Ordering::Relaxed);
}

/// Remplace la langue pour ce thread seulement, jusqu'à la fin de la garde renvoyée.
pub fn scoped(lang: Lang) -> Scoped {
    Scoped {
        previous: OVERRIDE.with(|cell| cell.replace(Some(lang))),
    }
}

/// Garde de [`scoped`] : rétablit la langue précédente du thread.
pub struct Scoped {
    previous: Option<Lang>,
}

impl Drop for Scoped {
    fn drop(&mut self) {
        OVERRIDE.with(|cell| cell.set(self.previous));
    }
}

/// Langue du système : celle de l'interface de Windows, ou ailleurs la locale des messages
/// (`LC_ALL`, puis `LC_MESSAGES`, puis `LANG`). Français si elle est française, sinon anglais.
pub fn system() -> Lang {
    #[cfg(windows)]
    {
        // SAFETY: fonction sans argument ni effet de bord.
        let id = unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() };
        // Langue principale : les 10 bits de poids faible ; 0x0C = LANG_FRENCH.
        if id & 0x3ff == 0x0c {
            Lang::Fr
        } else {
            Lang::En
        }
    }
    #[cfg(not(windows))]
    {
        from_env(|key| std::env::var(key).ok())
    }
}

/// Langue des variables de locale, lues par `get` dans l'ordre de priorité de POSIX.
pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Lang {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(get)
        .find(|value| !value.trim().is_empty())
        .map_or(Lang::En, |value| Lang::from_locale(&value))
}

/// Fichier que l'installateur Windows écrit à côté du programme : la langue choisie pour
/// l'installation (« fr » ou « en »).
pub const INSTALLER_MARKER: &str = "language.txt";

/// Langue choisie à l'installation, si l'installateur l'a notée à côté du programme.
pub fn installed() -> Option<Lang> {
    let exe = std::env::current_exe().ok()?;
    installed_in(exe.parent()?)
}

/// Langue notée par l'installateur dans le dossier `dir`.
pub fn installed_in(dir: &std::path::Path) -> Option<Lang> {
    let text = std::fs::read_to_string(dir.join(INSTALLER_MARKER)).ok()?;
    Lang::from_code(text.trim_start_matches('\u{feff}'))
}

/// Catalogue anglais des textes du cœur, de la fenêtre (hors fichiers .slint) et du CLI.
pub const EN_PO: &str = include_str!("../i18n/en.po");

/// Traductions d'un catalogue .po, par texte source ; sans les entrées non traduites.
#[derive(Debug, Default)]
pub struct Catalog(HashMap<String, String>);

impl Catalog {
    pub fn from_po(text: &str) -> Result<Catalog, po::Error> {
        Ok(Catalog(
            po::parse(text)?
                .into_iter()
                .filter(|entry| !entry.msgid.is_empty())
                .filter_map(|entry| {
                    let msgstr = entry.msgstr.into_iter().next()?;
                    (!msgstr.is_empty()).then_some((entry.msgid, msgstr))
                })
                .collect(),
        ))
    }

    pub fn get(&self, msgid: &str) -> Option<&str> {
        self.0.get(msgid).map(String::as_str)
    }
}

fn english() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        Catalog::from_po(EN_PO).unwrap_or_else(|error| {
            tracing::error!(%error, "catalogue anglais illisible");
            Catalog::default()
        })
    })
}

/// Texte `msgid` (en français) dans la langue courante.
pub fn tr(msgid: &'static str) -> &'static str {
    tr_in(current(), msgid)
}

/// Texte `msgid` (en français) dans la langue `lang`. Un texte absent du catalogue reste
/// en français : les tests vérifient qu'il n'en manque aucun.
pub fn tr_in(lang: Lang, msgid: &'static str) -> &'static str {
    match lang {
        Lang::Fr => msgid,
        Lang::En => english().get(msgid).unwrap_or(msgid),
    }
}

/// Comme [`tr`], avec des valeurs : chaque `{}` prend la suivante, `{0}`, `{1}`… celle de
/// ce rang (une traduction peut ainsi changer leur ordre) ; `{{` et `}}` donnent une accolade.
pub fn trf(msgid: &'static str, args: &[&dyn fmt::Display]) -> String {
    fill(tr(msgid), args)
}

/// « 1 sonde », « 3 sondes » : `one` ou `many`, traduit, avec `n` à la place de `{}`. Le singulier
/// vaut pour 0 et 1 en français, pour 1 seulement en anglais (« 0 probes »).
pub fn plural(n: u64, one: &'static str, many: &'static str) -> String {
    pluralf(n, one, many, &[])
}

/// Comme [`plural`], avec d'autres valeurs après `n` pour les marqueurs suivants.
pub fn pluralf(
    n: u64,
    one: &'static str,
    many: &'static str,
    args: &[&dyn fmt::Display],
) -> String {
    let single = match current() {
        Lang::Fr => n <= 1,
        Lang::En => n == 1,
    };
    let mut values: Vec<&dyn fmt::Display> = vec![&n];
    values.extend_from_slice(args);
    trf(if single { one } else { many }, &values)
}

/// Nombre déjà écrit avec un point décimal (« 12.5 ») : virgule en français, point en anglais.
pub fn decimal(formatted: &str) -> String {
    match current() {
        Lang::Fr => formatted.replace('.', ","),
        Lang::En => formatted.to_owned(),
    }
}

/// Remplit les marqueurs `{}` et `{N}` d'un texte déjà traduit.
pub fn fill(text: &str, args: &[&dyn fmt::Display]) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    let mut next = 0;
    let mut rest = text;
    while let Some(at) = rest.find(['{', '}']) {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        if tail.starts_with("{{") || tail.starts_with("}}") {
            out.push_str(&tail[..1]);
            rest = &tail[2..];
            continue;
        }
        if let Some(close) = tail.find('}')
            && tail.starts_with('{')
            && tail[1..close].bytes().all(|b| b.is_ascii_digit())
        {
            let index = if close == 1 {
                next += 1;
                next - 1
            } else {
                tail[1..close].parse().unwrap_or(usize::MAX)
            };
            match args.get(index) {
                Some(arg) => out.push_str(&arg.to_string()),
                None => out.push_str(&tail[..=close]),
            }
            rest = &tail[close + 1..];
            continue;
        }
        out.push_str(&tail[..1]);
        rest = &tail[1..];
    }
    out.push_str(rest);
    out
}

/// Marqueurs de valeurs d'un texte, triés : `{}` compte par son rang d'apparition, comme
/// `{0}`, `{1}`… Un texte et sa traduction doivent avoir les mêmes.
pub fn placeholders(text: &str) -> Vec<usize> {
    let mut found = Vec::new();
    let mut next = 0;
    let mut rest = text;
    while let Some(at) = rest.find('{') {
        let tail = &rest[at..];
        if let Some(after) = tail.strip_prefix("{{") {
            rest = after;
            continue;
        }
        match tail.find('}') {
            Some(close) if tail[1..close].bytes().all(|b| b.is_ascii_digit()) => {
                if close == 1 {
                    found.push(next);
                    next += 1;
                } else if let Ok(index) = tail[1..close].parse() {
                    found.push(index);
                }
                rest = &tail[close + 1..];
            }
            _ => rest = &tail[1..],
        }
    }
    found.sort_unstable();
    found
}

/// Lecture des catalogues gettext (.po) : ceux du cœur et ceux des fenêtres Slint.
pub mod po {
    use std::fmt;

    /// Une entrée : texte source, forme plurielle éventuelle et traductions (une par forme).
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Entry {
        pub msgctxt: Option<String>,
        pub msgid: String,
        pub msgid_plural: Option<String>,
        pub msgstr: Vec<String>,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub struct Error {
        pub line: usize,
        pub message: &'static str,
    }

    impl fmt::Display for Error {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "ligne {} : {}", self.line, self.message)
        }
    }

    impl std::error::Error for Error {}

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Field {
        Ctxt,
        Id,
        Plural,
        Str(usize),
    }

    /// Entrées du catalogue, dans l'ordre, en-tête (`msgid ""`) compris.
    pub fn parse(text: &str) -> Result<Vec<Entry>, Error> {
        let mut entries = Vec::new();
        let mut entry = Entry::default();
        let mut field: Option<Field> = None;
        let mut started = false;
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            let number = index + 1;
            let error = |message| Error {
                line: number,
                message,
            };
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (keyword, rest) = match line.find(char::is_whitespace) {
                Some(at) if !line.starts_with('"') => (&line[..at], line[at..].trim_start()),
                _ => ("", line),
            };
            let next = match keyword {
                "" => field.ok_or(error("texte hors d'un champ"))?,
                "msgctxt" => Field::Ctxt,
                "msgid" => Field::Id,
                "msgid_plural" => Field::Plural,
                "msgstr" => Field::Str(0),
                _ => match keyword
                    .strip_prefix("msgstr[")
                    .and_then(|n| n.strip_suffix(']'))
                    .and_then(|n| n.parse().ok())
                {
                    Some(n) => Field::Str(n),
                    None => return Err(error("mot-clé inconnu")),
                },
            };
            if !keyword.is_empty()
                && matches!(next, Field::Ctxt | Field::Id)
                && matches!(field, Some(Field::Str(_)))
            {
                entries.push(std::mem::take(&mut entry));
                started = false;
            }
            if !keyword.is_empty() && next == Field::Ctxt && started {
                return Err(error("msgctxt après msgid"));
            }
            let value = unquote(rest).ok_or(error("chaîne mal formée"))?;
            match next {
                Field::Ctxt => entry.msgctxt.get_or_insert_default().push_str(&value),
                Field::Id => {
                    started = true;
                    entry.msgid.push_str(&value);
                }
                Field::Plural => entry.msgid_plural.get_or_insert_default().push_str(&value),
                Field::Str(n) => {
                    if !started {
                        return Err(error("msgstr sans msgid"));
                    }
                    if entry.msgstr.len() <= n {
                        entry.msgstr.resize(n + 1, String::new());
                    }
                    entry.msgstr[n].push_str(&value);
                }
            }
            field = Some(next);
        }
        if started {
            if entry.msgstr.is_empty() {
                return Err(Error {
                    line: text.lines().count(),
                    message: "msgid sans msgstr",
                });
            }
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Contenu d'une chaîne entre guillemets, échappements résolus.
    fn unquote(text: &str) -> Option<String> {
        let inner = text.strip_prefix('"')?.strip_suffix('"')?;
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => out.push(match chars.next()? {
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    '"' => '"',
                    '\\' => '\\',
                    _ => return None,
                }),
                '"' => return None,
                c => out.push(c),
            }
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_locales() {
        assert_eq!(Lang::from_code(" EN "), Some(Lang::En));
        assert_eq!(Lang::from_code("fr"), Some(Lang::Fr));
        assert_eq!(Lang::from_code("de"), None);
        for (locale, lang) in [
            ("fr_FR.UTF-8", Lang::Fr),
            ("fr-CA", Lang::Fr),
            ("fr", Lang::Fr),
            ("fr_BE@euro", Lang::Fr),
            ("en_US.UTF-8", Lang::En),
            ("de_DE.UTF-8", Lang::En),
            ("C", Lang::En),
            ("POSIX", Lang::En),
            ("frisian", Lang::En),
        ] {
            assert_eq!(Lang::from_locale(locale), lang, "{locale}");
        }
    }

    #[test]
    fn system_language_from_the_environment() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        assert_eq!(from_env(env(&[("LANG", "fr_FR.UTF-8")])), Lang::Fr);
        assert_eq!(
            from_env(env(&[
                ("LANG", "fr_FR.UTF-8"),
                ("LC_MESSAGES", "en_GB.UTF-8")
            ])),
            Lang::En
        );
        assert_eq!(
            from_env(env(&[("LANG", "en_US.UTF-8"), ("LC_ALL", "fr_FR.UTF-8")])),
            Lang::Fr
        );
        assert_eq!(
            from_env(env(&[("LC_ALL", ""), ("LANG", "fr_FR.UTF-8")])),
            Lang::Fr
        );
        assert_eq!(from_env(env(&[("LANG", "es_ES.UTF-8")])), Lang::En);
        assert_eq!(from_env(env(&[])), Lang::En);
    }

    #[test]
    fn values_fill_the_markers_in_order_or_by_rank() {
        assert_eq!(fill("{} sur {}", &[&3, &"eth0"]), "3 sur eth0");
        assert_eq!(fill("{1} : {0}", &[&"a", &"b"]), "b : a");
        assert_eq!(fill("{{}} {}", &[&1]), "{} 1");
        assert_eq!(fill("{} {}", &[&1]), "1 {}");
        assert_eq!(fill("{nom}", &[&1]), "{nom}");
        assert_eq!(placeholders("{} et {}"), [0, 1]);
        assert_eq!(placeholders("{1} puis {0}"), [0, 1]);
        assert_eq!(placeholders("{{}} {nom}"), Vec::<usize>::new());
    }

    #[test]
    fn installer_marker_gives_the_installed_language() {
        let dir = crate::store::testing::TempDir::new("langue-installee");
        assert_eq!(installed_in(&dir.0), None);
        for (text, lang) in [
            ("en", Some(Lang::En)),
            ("fr\r\n", Some(Lang::Fr)),
            ("de", None),
            ("", None),
        ] {
            std::fs::write(dir.0.join(INSTALLER_MARKER), text).unwrap();
            assert_eq!(installed_in(&dir.0), lang, "{text:?}");
        }
    }

    #[test]
    fn plurals_follow_the_language() {
        let _fr = scoped(Lang::Fr);
        assert_eq!(plural(0, "{} sonde", "{} sondes"), "0 sonde");
        assert_eq!(plural(2, "{} sonde", "{} sondes"), "2 sondes");
        assert_eq!(
            pluralf(1, "{} sonde vers {}", "{} sondes vers {}", &[&"a.csv"]),
            "1 sonde vers a.csv"
        );
        let _en = scoped(Lang::En);
        assert_eq!(
            plural(0, "{} essai", "{} essais"),
            "0 essais",
            "pluriel à 0 en anglais (texte hors catalogue, resté en français)"
        );
    }

    #[test]
    fn decimals_follow_the_language() {
        let _fr = scoped(Lang::Fr);
        assert_eq!(decimal("12.5"), "12,5");
        let _en = scoped(Lang::En);
        assert_eq!(decimal("12.5"), "12.5");
    }

    #[test]
    fn po_entries_with_continuations_plurals_and_escapes() {
        let text = r#"# en-tête
msgid ""
msgstr ""
"Content-Type: text/plain; charset=UTF-8\n"

#: src/a.rs:1
msgid "Scan de "
"{} adresses"
msgstr "Scan of {} addresses"

msgctxt "Menu"
msgid "Fichier"
msgstr "File"

msgid "{n} appareil"
msgid_plural "{n} appareils"
msgstr[0] "{n} device"
msgstr[1] "{n} devices"

msgid "Ligne\t« guillemets » \"x\"\n"
msgstr ""
"Line\t\"x\"\n"
"#;
        let entries = po::parse(text).unwrap();
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0].msgid, "");
        assert_eq!(entries[1].msgid, "Scan de {} adresses");
        assert_eq!(entries[1].msgstr, ["Scan of {} addresses"]);
        assert_eq!(entries[2].msgctxt.as_deref(), Some("Menu"));
        assert_eq!(entries[3].msgid_plural.as_deref(), Some("{n} appareils"));
        assert_eq!(entries[3].msgstr, ["{n} device", "{n} devices"]);
        assert_eq!(entries[4].msgid, "Ligne\t« guillemets » \"x\"\n");
        assert_eq!(entries[4].msgstr, ["Line\t\"x\"\n"]);
        assert_eq!(
            po::parse("msgid \"a\"\n").unwrap_err().message,
            "msgid sans msgstr"
        );
        assert_eq!(
            po::parse("msgid \"a\\q\"\nmsgstr \"\"").unwrap_err().line,
            1
        );
        assert_eq!(
            po::parse("msgstr \"a\"").unwrap_err().message,
            "msgstr sans msgid"
        );
    }

    #[test]
    fn the_thread_language_is_restored_after_the_guard() {
        let _fr = scoped(Lang::Fr);
        assert_eq!(tr("texte absent du catalogue"), "texte absent du catalogue");
        {
            let _en = scoped(Lang::En);
            assert_eq!(current(), Lang::En);
            assert_eq!(tr("texte absent du catalogue"), "texte absent du catalogue");
        }
        assert_eq!(current(), Lang::Fr, "langue rétablie à la fin de la garde");
    }

    #[test]
    fn a_catalog_keeps_only_translated_entries() {
        let catalog = Catalog::from_po(
            "msgid \"\"\nmsgstr \"Language: en\\n\"\n\nmsgid \"Fichier\"\nmsgstr \"File\"\n\nmsgid \"Vide\"\nmsgstr \"\"\n",
        )
        .unwrap();
        assert_eq!(catalog.get("Fichier"), Some("File"));
        assert_eq!(catalog.get("Vide"), None);
        assert_eq!(catalog.get(""), None);
    }

    #[test]
    fn the_embedded_catalog_is_valid() {
        let entries = po::parse(EN_PO).unwrap();
        assert_eq!(entries[0].msgid, "", "en-tête");
        assert!(entries[0].msgstr[0].contains("charset=UTF-8"));
    }
}
