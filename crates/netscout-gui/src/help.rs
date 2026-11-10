//! Menu Aide : nouveautés (lues dans `CHANGELOG.md`, intégré au binaire) et à propos.

use slint::{ModelRc, SharedString, VecModel};

use crate::ui::{AppWindow, ReleaseNotes};

const CHANGELOG: &str = include_str!("../../../CHANGELOG.md");
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Une version du journal : son titre et ses changements.
#[derive(Debug, PartialEq, Eq)]
struct Release {
    title: String,
    items: Vec<String>,
}

/// Un titre « ## » par version, puis une ligne « - » par changement ; le reste est ignoré.
/// Une ligne qui suit un changement sans marqueur le prolonge (texte replié à la main).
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
            release.items.push(item.trim().to_owned());
        } else if !trimmed.is_empty()
            && line.starts_with(' ')
            && let Some(last) = release.items.last_mut()
        {
            last.push(' ');
            last.push_str(trimmed);
        }
    }
    releases
}

/// Remplit le dialogue des nouveautés et le numéro de version.
pub(crate) fn fill(window: &AppWindow) {
    let releases: Vec<ReleaseNotes> = parse(CHANGELOG)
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
    window.set_version(VERSION.into());
}

/// Les nouveautés s'ouvrent seules une fois après une mise à jour, pas au premier lancement.
/// `seen` est la dernière version vue ; `existing_user` dit si des réglages existaient déjà.
pub(crate) fn should_announce(seen: Option<&str>, existing_user: bool) -> bool {
    match seen {
        Some(seen) => seen != VERSION,
        None => existing_user,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changelog_parses_versions_and_items() {
        let text = "# Titre\n\nIntro ignorée.\n\n## 1.1 — hier\n\n- Premier\n- Second,\n  suite\n\n## 1.0\n- Début\n";
        assert_eq!(
            parse(text),
            [
                Release {
                    title: "1.1 — hier".into(),
                    items: vec!["Premier".into(), "Second, suite".into()],
                },
                Release {
                    title: "1.0".into(),
                    items: vec!["Début".into()],
                },
            ]
        );
    }

    #[test]
    fn bundled_changelog_starts_with_this_version() {
        let releases = parse(CHANGELOG);
        assert!(releases.iter().all(|release| !release.items.is_empty()));
        let first = releases.first().map(|release| release.title.as_str());
        assert!(
            first.is_some_and(|title| title.starts_with(VERSION)),
            "CHANGELOG.md doit commencer par la version {VERSION}, pas {first:?}"
        );
    }

    #[test]
    fn announce_only_after_an_update() {
        assert!(!should_announce(None, false));
        assert!(should_announce(None, true));
        assert!(should_announce(Some("0.0.1"), true));
        assert!(!should_announce(Some(VERSION), true));
    }
}
