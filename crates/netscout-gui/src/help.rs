//! Menu Aide : nouveautés (lues dans `CHANGELOG.md`, en anglais, ou `CHANGELOG.fr.md`, intégrés
//! au binaire) et à propos.

use netscout_core::i18n::{self, Lang, tr, trf};
use netscout_core::settings::Settings;
use slint::{ModelRc, SharedString, VecModel};

use crate::ui::{AppWindow, ReleaseNotes};

const CHANGELOG_EN: &str = include_str!("../../../CHANGELOG.md");
const CHANGELOG_FR: &str = include_str!("../../../CHANGELOG.fr.md");
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Journal dans la langue de l'interface.
fn changelog() -> &'static str {
    match i18n::current() {
        Lang::Fr => CHANGELOG_FR,
        Lang::En => CHANGELOG_EN,
    }
}

/// Une version du journal : son titre et ses changements.
#[derive(Debug, PartialEq, Eq)]
struct Release {
    title: String,
    items: Vec<String>,
}

/// Un titre « ## » par version, puis une ligne « - » par changement ; le reste est ignoré.
/// Une ligne qui suit un changement sans marqueur le prolonge (texte replié à la main). Les
/// accents graves du Markdown (`code`) sont retirés : le dialogue affiche du texte brut.
fn parse(text: &str) -> Vec<Release> {
    let mut releases: Vec<Release> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(title) = trimmed.strip_prefix("## ") {
            releases.push(Release {
                title: title.trim().to_owned(),
                items: Vec::new(),
            });
            continue;
        }
        let Some(release) = releases.last_mut() else {
            continue;
        };
        if let Some(item) = trimmed.strip_prefix("- ") {
            release.items.push(item.trim().replace('`', ""));
        } else if !trimmed.is_empty()
            && line.starts_with(' ')
            && let Some(last) = release.items.last_mut()
        {
            last.push(' ');
            last.push_str(&trimmed.replace('`', ""));
        }
    }
    releases
}

/// Nombres en tête d'un titre, révision du paquet comprise : « 0.1.0-3 — … » donne
/// `[0, 1, 0, 3]`, « 0.1.0 pour Windows » `[0, 1, 0]`.
fn version_key(title: &str) -> Vec<u64> {
    title
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .split(['.', '-'])
        .map_while(|part| part.parse().ok())
        .collect()
}

/// Nouveautés à annoncer au lancement : chaque version publiée après `seen`, jusqu'à `current`
/// comprise. Rien au premier lancement, ni si la version vue est déjà celle-ci.
fn announcement(
    changelog: &str,
    seen: Option<&str>,
    existing_user: bool,
    current: &str,
) -> Option<Vec<Release>> {
    if seen == Some(current) || (seen.is_none() && !existing_user) {
        return None;
    }
    let current = version_key(current);
    let seen = seen.map(version_key);
    let releases: Vec<Release> = parse(changelog)
        .into_iter()
        .filter(|release| {
            let key = version_key(&release.title);
            key <= current && seen.as_ref().is_none_or(|seen| key > *seen)
        })
        .collect();
    (!releases.is_empty()).then_some(releases)
}

/// Au lancement : les nouveautés depuis la version vue, ou `None`. `seen_version` n'est écrit
/// ici que s'il n'y a rien à annoncer ; sinon il l'est à la fermeture du dialogue
/// ([`seen`]), pour qu'un lancement que personne n'a regardé ne fasse pas perdre l'annonce.
fn begin(
    settings: &mut Settings,
    existing_user: bool,
    changelog: &str,
    current: &str,
) -> Option<Vec<Release>> {
    if settings.seen_version.as_deref() == Some(current) {
        return None;
    }
    let releases = announcement(
        changelog,
        settings.seen_version.as_deref(),
        existing_user,
        current,
    );
    if releases.is_none() {
        settings.seen_version = Some(current.to_owned());
    }
    releases
}

/// Les nouveautés ont été affichées : la version est vue. Vrai si `seen_version` a changé.
fn seen(settings: &mut Settings, current: &str) -> bool {
    if settings.seen_version.as_deref() == Some(current) {
        return false;
    }
    settings.seen_version = Some(current.to_owned());
    true
}

/// Après une mise à jour, ouvre les nouveautés de chaque version depuis celle vue. Vrai si
/// `seen_version` a changé et doit être enregistré.
pub(crate) fn announce(window: &AppWindow, settings: &mut Settings, existing_user: bool) -> bool {
    let before = settings.seen_version.clone();
    let Some(releases) = begin(settings, existing_user, changelog(), VERSION) else {
        return settings.seen_version != before;
    };
    window.set_changelog_intro(
        match &before {
            Some(seen) => trf("Ce qui a changé depuis la version {} :", &[seen]),
            None => tr("Ce qui a changé :").to_owned(),
        }
        .into(),
    );
    show(window, releases);
    window.set_changelog_open(true);
    false
}

/// Dialogue des nouveautés fermé : une annonce en cours est vue, et le menu retrouve le journal
/// complet. Vrai si `seen_version` a changé et doit être enregistré.
pub(crate) fn changelog_closed(window: &AppWindow, settings: &mut Settings) -> bool {
    window.set_changelog_open(false);
    if !seen(settings, VERSION) {
        return false;
    }
    window.set_changelog_intro(SharedString::new());
    fill(window);
    true
}

/// Remplit le dialogue des nouveautés avec tout le journal, et le numéro de version.
pub(crate) fn fill(window: &AppWindow) {
    show(window, parse(changelog()));
    window.set_version(VERSION.into());
}

fn show(window: &AppWindow, releases: Vec<Release>) {
    let releases: Vec<ReleaseNotes> = releases
        .into_iter()
        .map(|release| ReleaseNotes {
            title: release.title.into(),
            items: ModelRc::new(VecModel::from(
                release
                    .items
                    .into_iter()
                    .map(SharedString::from)
                    .collect::<Vec<_>>(),
            )),
        })
        .collect();
    window.set_releases(ModelRc::new(VecModel::from(releases)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changelog_parses_versions_and_items() {
        let text = "# Titre\n\nIntro ignorée.\n\n## 1.1 — hier\n\n- Premier `--lang en`\n- Second,\n  suite `crash.log`\n\n## 1.0\n- Début\n";
        assert_eq!(
            parse(text),
            [
                Release {
                    title: "1.1 — hier".into(),
                    items: vec!["Premier --lang en".into(), "Second, suite crash.log".into()],
                },
                Release {
                    title: "1.0".into(),
                    items: vec!["Début".into()],
                },
            ]
        );
    }

    #[test]
    fn bundled_news_show_no_markdown_backticks() {
        for changelog in [CHANGELOG_EN, CHANGELOG_FR] {
            assert!(
                changelog.contains('`'),
                "le journal emploie des accents graves"
            );
            let releases = parse(changelog);
            let items = releases.iter().flat_map(|release| &release.items);
            assert!(items.clone().all(|item| !item.contains('`')));
            assert!(items.clone().any(|item| item.contains("--lang en")));
        }
    }

    #[test]
    fn bundled_changelog_starts_with_this_version() {
        for (name, text) in [
            ("CHANGELOG.md", CHANGELOG_EN),
            ("CHANGELOG.fr.md", CHANGELOG_FR),
        ] {
            let releases = parse(text);
            assert!(releases.iter().all(|release| !release.items.is_empty()));
            let first = releases.first().map(|release| release.title.as_str());
            assert!(
                first.is_some_and(|title| title.starts_with(VERSION)),
                "{name} doit commencer par la version {VERSION}, pas {first:?}"
            );
        }
    }

    /// Les deux journaux disent la même chose : mêmes versions, même nombre de changements.
    #[test]
    fn english_and_french_changelogs_match() {
        let shape = |text| {
            parse(text)
                .into_iter()
                .map(|release| {
                    let version = release
                        .title
                        .split_whitespace()
                        .next()
                        .unwrap_or_default()
                        .to_owned();
                    (version, release.items.len())
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(shape(CHANGELOG_EN), shape(CHANGELOG_FR));
    }

    #[test]
    fn whats_new_follows_the_language() {
        let _en = i18n::scoped(Lang::En);
        assert!(changelog().starts_with("# What's new in NetScout"));
        let _fr = i18n::scoped(Lang::Fr);
        assert!(changelog().starts_with("# Nouveautés de NetScout"));
    }

    const HISTORY: &str = "# Nouveautés\n\n## 0.5.1 — 3 décembre\n- Cinq-un\n\n## 0.5.0 — 1er décembre\n- Cinq\n\n## 0.4.0 — 1er décembre\n- Quatre\n\n## 0.3.1 — 13 novembre\n- Trois-un\n\n## 0.3.0 — 10 novembre\n- Trois\n\n## 0.1.0-3 — 9 novembre\n- Paquet\n\n## 0.1.0 pour Windows — 6 novembre\n- Windows\n";

    fn titles(releases: &[Release]) -> Vec<&str> {
        releases
            .iter()
            .map(|release| release.title.split_whitespace().next().unwrap_or_default())
            .collect()
    }

    /// Avant, le dialogue montrait tout le journal ; et `seen_version` était écrit au lancement,
    /// avant que quiconque ait vu l'annonce.
    #[test]
    fn announce_every_release_since_the_seen_one_then_mark_it_seen() {
        for (from, expected) in [
            ("0.3.0", vec!["0.5.1", "0.5.0", "0.4.0", "0.3.1"]),
            ("0.5.0", vec!["0.5.1"]),
        ] {
            let mut settings = Settings {
                seen_version: Some(from.into()),
                ..Settings::default()
            };
            let releases = begin(&mut settings, true, HISTORY, "0.5.1").unwrap();
            assert_eq!(titles(&releases), expected, "depuis {from}");
            assert_eq!(
                settings.seen_version.as_deref(),
                Some(from),
                "écrit trop tôt"
            );
            assert!(seen(&mut settings, "0.5.1"));
            assert_eq!(settings.seen_version.as_deref(), Some("0.5.1"));
            assert!(begin(&mut settings, true, HISTORY, "0.5.1").is_none());
            assert!(!seen(&mut settings, "0.5.1"));
        }
    }

    #[test]
    fn nothing_to_announce_on_a_first_launch() {
        let mut settings = Settings::default();
        assert!(begin(&mut settings, false, HISTORY, "0.5.1").is_none());
        assert_eq!(settings.seen_version.as_deref(), Some("0.5.1"));
        // Réglages d'avant seen_version : tout le journal jusqu'à cette version.
        let mut old = Settings::default();
        let releases = begin(&mut old, true, HISTORY, "0.5.0").unwrap();
        assert_eq!(titles(&releases)[0], "0.5.0");
        assert_eq!(releases.len(), 6);
        assert_eq!(old.seen_version, None);
    }

    #[test]
    fn package_revisions_compare_after_their_version() {
        assert!(version_key("0.1.0-3 — 9 novembre") > version_key("0.1.0"));
        assert!(version_key("0.1.0 pour Windows") < version_key("0.2.0"));
        assert!(version_key("0.10.0") > version_key("0.9.1"));
    }
}
