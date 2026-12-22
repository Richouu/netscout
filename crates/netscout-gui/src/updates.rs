//! Annonce d'une version plus récente : bandeau, réglage et explication du premier lancement.
//!
//! La lecture, les contrôles et la mémoire sont dans la crate `update-notice`. Sans vraie clé
//! publique dans `packaging/update-notice.conf`, rien n'est affiché et aucune requête ne part.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use netscout_core::actions;
use netscout_core::history;
use netscout_core::i18n::{tr, trf};
use netscout_core::store::Paths;
use slint::{ComponentHandle, Timer, TimerMode};
use update_notice::{Checker, Date, Error, Program, Status, Trigger, Version};

use crate::app::{UiState, append_notice};
use crate::engine::{self, UiMessage};
use crate::help::VERSION;
use crate::library;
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
    /// Explication affichée, sans réponse : rien ne part tout seul pendant cette session.
    waiting: bool,
    /// Version du bandeau.
    announced: Option<Version>,
    /// Réponse à « Vérifier maintenant », montrée jusqu'à la prochaine réussite.
    failure: Option<Error>,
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

/// Montre ce qui est déjà connu, puis fait la vérification du jour ; au premier lancement,
/// l'explication d'abord. `None` si la fonction est inactive.
pub(crate) fn start(window: &AppWindow, state: &Rc<RefCell<UiState>>) -> Option<Timer> {
    let checker = state.borrow().updates.checker.clone()?;
    window.set_update_active(true);
    let intro = state.borrow().settings.update_check && !checker.explained();
    state.borrow_mut().updates.waiting = intro;
    window.set_update_intro(intro);
    // Affichée une fois : au lancement suivant, la vérification est active. Si cela ne peut pas
    // être noté, l'explication revient.
    if intro && let Err(error) = checker.set_explained() {
        tracing::warn!(%error, "explication non notée");
    }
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

fn daily(window: &AppWindow, state: &mut UiState) {
    let due = state
        .updates
        .checker
        .as_ref()
        .is_some_and(|checker| checker.due(now()));
    if state.settings.update_check && !state.updates.waiting && due {
        check(window, state, Trigger::Daily);
    }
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
            .map(|notice| announcement(notice.version, notice.date))
            .unwrap_or_default()
            .into(),
    );
    window.set_update_status(status_text(&status).into());
    window.set_update_failure(
        state
            .updates
            .failure
            .as_ref()
            .map_or("", failure_text)
            .into(),
    );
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

/// Réponse à l'explication du premier lancement : gardée, la vérification du jour part.
pub(crate) fn answer_intro(window: &AppWindow, state: &mut UiState, keep: bool) {
    if !keep {
        state.settings.update_check = false;
        library::save_settings_file(window, state);
    }
    explained(window, state);
}

/// Réglages enregistrés : cocher la case, à côté de son explication, vaut réponse.
pub(crate) fn setting_saved(window: &AppWindow, state: &mut UiState, before: bool) {
    if state.settings.update_check != before {
        explained(window, state);
    }
}

fn explained(window: &AppWindow, state: &mut UiState) {
    let Some(checker) = &state.updates.checker else {
        return;
    };
    window.set_update_intro(false);
    state.updates.waiting = false;
    if checker.set_explained().is_err() {
        append_notice(window, tr("Choix non enregistré."));
    }
    daily(window, state);
}

fn now() -> u64 {
    history::now_millis() / 1000
}

fn announcement(version: Version, date: Date) -> String {
    trf(
        "NetScout {} a été annoncé le {}.",
        &[&version, &long_date(date)],
    )
}

/// Jamais « vous êtes à jour » : une annonce peut manquer.
fn status_text(status: &Status) -> String {
    let latest = match &status.latest {
        None => tr("Aucune annonce reçue pour l'instant.").to_owned(),
        Some(notice) if Version::parse(VERSION).is_some_and(|here| notice.version > here) => {
            announcement(notice.version, notice.date)
        }
        Some(notice) => trf(
            "La dernière annonce reçue ne signale pas de version plus récente : {}, le {}.",
            &[&notice.version, &long_date(notice.date)],
        ),
    };
    let mut lines = vec![latest];
    if let Some(at) = status.checked_at {
        let at = history::format_timestamp(at.saturating_mul(1000));
        lines.push(trf("Dernière vérification réussie : {}.", &[&at]));
        if !status.saved {
            lines.push(tr("Ce résultat n'a pas pu être enregistré.").to_owned());
        }
    }
    lines.join("\n")
}

fn failure_text(error: &Error) -> &'static str {
    match error {
        Error::NoClient => tr("Vérification impossible : NetScout ne trouve pas curl."),
        _ => tr("Vérification impossible."),
    }
}

/// « 12 janvier 2027 », « 12 January 2027 ».
fn long_date(date: Date) -> String {
    let month = match date.month {
        1 => tr("janvier"),
        2 => tr("février"),
        3 => tr("mars"),
        4 => tr("avril"),
        5 => tr("mai"),
        6 => tr("juin"),
        7 => tr("juillet"),
        8 => tr("août"),
        9 => tr("septembre"),
        10 => tr("octobre"),
        11 => tr("novembre"),
        _ => tr("décembre"),
    };
    let day = match date.day {
        1 => tr("1er").to_owned(),
        day => day.to_string(),
    };
    format!("{day} {month} {}", date.year)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netscout_core::i18n::{self, Lang};

    fn date(month: u8, day: u8) -> Date {
        Date {
            year: 2027,
            month,
            day,
        }
    }

    #[test]
    fn the_announcement_gives_the_version_and_its_date() {
        let version = Version::parse("0.9.0").unwrap();
        let _fr = i18n::scoped(Lang::Fr);
        assert_eq!(
            announcement(version, date(1, 12)),
            "NetScout 0.9.0 a été annoncé le 12 janvier 2027."
        );
        assert_eq!(long_date(date(8, 1)), "1er août 2027");
        let _en = i18n::scoped(Lang::En);
        assert_eq!(long_date(date(12, 1)), "1 December 2027");
        assert!(announcement(version, date(1, 12)).contains("12 January 2027"));
    }

    #[test]
    fn the_status_never_claims_to_be_up_to_date() {
        let _fr = i18n::scoped(Lang::Fr);
        let status = Status {
            announced: None,
            latest: None,
            checked_at: None,
            saved: true,
        };
        assert_eq!(status_text(&status), "Aucune annonce reçue pour l'instant.");
        assert!(!status_text(&status).contains("à jour"));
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
