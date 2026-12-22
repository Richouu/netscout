//! Annonce d'une version plus récente : bandeau et réglage.
//!
//! La lecture, les contrôles et la mémoire sont dans la crate `update-notice`. Sans vraie clé
//! publique dans `packaging/update-notice.conf`, rien n'est affiché et aucune requête ne part.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use netscout_core::actions;
use netscout_core::history;
use netscout_core::i18n::{tr, trf};
use netscout_core::settings::Settings;
use netscout_core::store::Paths;
use slint::{ComponentHandle, Timer, TimerMode};
use update_notice::{Checker, Error, Program, Status, Trigger, Version};

use crate::app::{UiState, append_notice};
use crate::engine::{self, UiMessage};
use crate::help::VERSION;
use crate::ui::AppWindow;

const CONFIG: &str = include_str!("../../../packaging/update-notice.conf");
/// Rythme auquel une fenêtre restée ouverte regarde si la vérification du jour est à faire.
const TICK: Duration = Duration::from_secs(15 * 60);

const PROGRAM: Program = Program {
    config: CONFIG,
    installed: VERSION,
};

#[derive(Default)]
pub(crate) struct UpdateState {
    /// `None` sans clé publique ou sans dossier de données : la fonction est inactive.
    checker: Option<Arc<Checker>>,
    checking: bool,
    /// Version du bandeau.
    announced: Option<Version>,
    /// Réponse à « Vérifier maintenant », montrée jusqu'à la prochaine réussite.
    failure: Option<Error>,
    /// La case a changé dans cette fenêtre et n'est pas encore enregistrée.
    pub(crate) choice: Cell<bool>,
    /// Case montrée à l'ouverture des Réglages.
    pub(crate) shown: Cell<bool>,
}

impl UpdateState {
    pub(crate) fn new(paths: Option<&Paths>) -> Self {
        let checker = paths
            .and_then(|paths| Checker::new(PROGRAM, paths.data.join("avis.json")))
            .map(Arc::new);
        Self {
            checker,
            ..Self::default()
        }
    }
}

/// Montre ce qui est déjà connu, puis fait la vérification du jour. `None` si la fonction est
/// inactive.
pub(crate) fn start(window: &AppWindow, state: &Rc<RefCell<UiState>>) -> Option<Timer> {
    state.borrow().updates.checker.as_ref()?;
    window.set_update_active(true);
    refresh(window, &mut state.borrow_mut());
    daily(window, &mut state.borrow_mut());
    let timer = Timer::default();
    let weak = window.as_weak();
    let state = Rc::clone(state);
    timer.start(TimerMode::Repeated, TICK, move || {
        if let Some(window) = weak.upgrade()
            && let Ok(mut state) = state.try_borrow_mut()
        {
            daily(&window, &mut state);
        }
    });
    Some(timer)
}

/// Fait la vérification du jour, si elle est permise et reste à faire.
pub(crate) fn daily(window: &AppWindow, state: &mut UiState) {
    let due = state
        .updates
        .checker
        .as_ref()
        .is_some_and(|checker| checker.due(now()));
    if !state.settings.update_check || !due {
        return;
    }
    state.settings.update_check = allowed(state);
    if state.settings.update_check {
        check(window, state, Trigger::Daily);
    }
}

/// Choix en vigueur, relu dans le fichier : une autre fenêtre a pu le changer. Celui fait ici et
/// pas encore enregistré passe devant.
pub(crate) fn allowed(state: &UiState) -> bool {
    if state.updates.choice.get() {
        return state.settings.update_check;
    }
    state
        .paths
        .as_ref()
        .and_then(|paths| Settings::stored_update_check(&paths.settings_file()))
        .unwrap_or(state.settings.update_check)
}

/// Réglages › « Vérifier maintenant ».
pub(crate) fn check_now(window: &AppWindow, state: &mut UiState) {
    check(window, state, Trigger::Manual);
}

fn check(window: &AppWindow, state: &mut UiState, trigger: Trigger) {
    let Some(checker) = state.updates.checker.clone() else {
        return;
    };
    if std::mem::replace(&mut state.updates.checking, true) {
        return;
    }
    window.set_update_checking(true);
    engine::spawn_update_check(&state.handle, checker, now(), trigger, state.ui_tx.clone());
}

/// Une vérification automatique qui échoue ne dit rien ; seule celle demandée par
/// l'utilisateur affiche son échec, dans les réglages.
pub(crate) fn checked(
    window: &AppWindow,
    state: &mut UiState,
    trigger: Trigger,
    result: Result<Status, Error>,
) {
    state.updates.checking = false;
    window.set_update_checking(false);
    match result {
        Ok(_) => state.updates.failure = None,
        Err(error) => {
            tracing::info!(%error, "recherche d'une nouvelle version");
            if trigger == Trigger::Manual {
                state.updates.failure = Some(error);
            }
        }
    }
    refresh(window, state);
}

/// Bandeau et réglages, dans la langue courante.
pub(crate) fn refresh(window: &AppWindow, state: &mut UiState) {
    let Some(checker) = &state.updates.checker else {
        return;
    };
    let status = checker.status();
    state.updates.announced = status.announced.as_ref().map(|notice| notice.version);
    window.set_update_banner(
        status
            .announced
            .as_ref()
            .map(|notice| announcement(notice.version))
            .unwrap_or_default()
            .into(),
    );
    window.set_update_status(status_text(&status, state.updates.failure.as_ref()).into());
}

/// Bandeau › « Voir la version » : la page exacte de cette version.
pub(crate) fn open(state: &UiState) {
    let (Some(checker), Some(version)) = (&state.updates.checker, state.updates.announced) else {
        return;
    };
    match actions::open_url(&state.details.tools, checker.page(version)) {
        Ok(launch) => engine::spawn_page(&state.handle, launch, state.ui_tx.clone()),
        Err(error) => {
            let text = crate::app::capitalize(&error.to_string());
            let _ = state.ui_tx.send(UiMessage::Notice(text));
        }
    }
}

/// Bandeau › « Ignorer cette version ».
pub(crate) fn ignore(window: &AppWindow, state: &mut UiState) {
    let (Some(checker), Some(version)) = (&state.updates.checker, state.updates.announced) else {
        return;
    };
    if !checker.ignore(version).is_ok_and(|status| status.saved) {
        append_notice(window, tr("Choix non enregistré."));
    }
    refresh(window, state);
}

fn now() -> u64 {
    history::now_millis() / 1000
}

fn announcement(version: Version) -> String {
    trf("Mise à jour disponible : NetScout {}", &[&version])
}

/// Résultat de la recherche, vide avant la première. Jamais « vous êtes à jour » : une annonce
/// peut manquer.
fn status_text(status: &Status, failure: Option<&Error>) -> String {
    match (failure, &status.latest) {
        (Some(Error::NoClient), _) => {
            tr("Vérification impossible : NetScout ne trouve pas curl.").to_owned()
        }
        (Some(_), _) => tr("Vérification impossible.").to_owned(),
        (None, None) => String::new(),
        (None, Some(notice))
            if Version::parse(VERSION).is_some_and(|here| notice.version > here) =>
        {
            announcement(notice.version)
        }
        (None, Some(_)) => tr("Aucune nouvelle version trouvée.").to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netscout_core::i18n::{self, Lang};

    #[test]
    fn the_announcement_is_short() {
        let version = Version::parse("0.9.0").unwrap();
        let _fr = i18n::scoped(Lang::Fr);
        assert_eq!(
            announcement(version),
            "Mise à jour disponible : NetScout 0.9.0"
        );
        let _en = i18n::scoped(Lang::En);
        assert_eq!(announcement(version), "Update available: NetScout 0.9.0");
    }

    #[test]
    fn the_status_says_nothing_before_the_first_check() {
        let _fr = i18n::scoped(Lang::Fr);
        let status = Status {
            announced: None,
            latest: None,
            checked_at: None,
            saved: true,
        };
        assert_eq!(status_text(&status, None), "");
        assert_eq!(
            status_text(&status, Some(&Error::Unreachable)),
            "Vérification impossible."
        );
    }

    /// La ligne intégrée n'a pas de clé, ou en a une que le module accepte :
    /// une clé abîmée ou la clé d'essai laisserait la fonction inactive sans le dire.
    #[test]
    fn the_embedded_key_is_absent_or_usable() {
        let dir = std::env::temp_dir().join("netscout-cle");
        let active = Checker::new(PROGRAM, dir.join("avis.json")).is_some();
        assert!(CONFIG.contains("\nupdate-notice product=netscout channel=stable "));
        assert_eq!(active, !CONFIG.trim_end().ends_with("key="));
    }
}
