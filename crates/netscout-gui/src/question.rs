//! Questions posées au centre de la fenêtre avant un geste définitif (effacer l'historique,
//! oublier un réseau, retirer un favori nommé, redémarrer ou éteindre un appareil) ou avant de
//! fermer un formulaire modifié.

use std::net::Ipv4Addr;

use slint::Model;

use crate::app::UiState;
use crate::details;
use crate::library;
use crate::ui::{AppWindow, Question};
use crate::watch;

/// Pose la question ; `target` est l'adresse IP ou le réseau visé.
pub fn ask(window: &AppWindow, question: Question, target: &str) {
    window.set_question_target(target.into());
    window.set_question(question);
}

pub fn cancel(window: &AppWindow) {
    window.set_question(Question::None);
}

/// L'appareil visé n'est plus affiché : la question de l'éteindre ou de le redémarrer tombe.
pub fn cancel_power(window: &AppWindow) {
    if matches!(window.get_question(), Question::Reboot | Question::Shutdown) {
        cancel(window);
    }
}

pub fn accept(window: &AppWindow, state: &mut UiState) {
    let question = window.get_question();
    let ip = window.get_question_target().parse::<Ipv4Addr>().ok();
    cancel(window);
    match question {
        Question::None => {}
        Question::ClearHistory => library::clear_history(window, state),
        Question::ForgetNetwork => library::save_network(window, state, false),
        Question::RemoveFavorite => {
            if let Some(ip) = ip.filter(|ip| state.favorites.contains(*ip)) {
                library::toggle_favorite(window, state, ip);
            }
        }
        Question::Reboot | Question::Shutdown => {
            if let Some(ip) = ip {
                details::power(window, state, ip, question == Question::Reboot);
            }
        }
        // Une saisie refusée laisse le formulaire ouvert, avec son erreur.
        Question::SaveSettings => library::save_settings(window, state),
        Question::SaveWatch => {
            if watch::save(window, state) {
                watch::close(window, state);
            }
        }
        Question::SaveNetwork => library::save_network(window, state, true),
    }
}

/// « Ne pas enregistrer » : ferme le formulaire et oublie la saisie.
pub fn discard(window: &AppWindow, state: &mut UiState) {
    let question = window.get_question();
    cancel(window);
    match question {
        Question::SaveSettings => window.set_settings_open(false),
        Question::SaveWatch => watch::close(window, state),
        Question::SaveNetwork => window.set_network_open(false),
        _ => {}
    }
}

pub fn dismiss_settings(window: &AppWindow, state: &UiState) {
    if window.get_settings_form() == library::settings_form(&state.settings) {
        window.set_settings_open(false);
    } else {
        ask(window, Question::SaveSettings, "");
    }
}

pub fn dismiss_watch(window: &AppWindow, state: &mut UiState) {
    let form = window.get_watch_form();
    let mut saved = watch::form(&state.settings.watch, state.watch.background());
    if window.get_watch_busy() {
        // Tâche de fond en cours d'activation ou de retrait : déjà enregistrée.
        saved.background = form.background;
    }
    if form == saved {
        watch::close(window, state);
    } else {
        ask(window, Question::SaveWatch, "");
    }
}

pub fn dismiss_network(window: &AppWindow, state: &UiState) {
    let network = library::current_network(state);
    let (name, note) = network.map_or(("", ""), |network| (&network.name, &network.note));
    if !window.get_network_can_name()
        || (window.get_network_name() == name && window.get_network_note() == note)
    {
        window.set_network_open(false);
    } else {
        ask(window, Question::SaveNetwork, "");
    }
}

/// « Effacer l'historique ».
pub fn clear_history(window: &AppWindow) {
    if !window.get_history_loading() && window.get_history_entries().row_count() > 0 {
        ask(window, Question::ClearHistory, "");
    }
}

/// « Oublier ce réseau » : sans nom enregistré, rien n'est perdu et rien n'est demandé.
pub fn forget_network(window: &AppWindow, state: &mut UiState) {
    match library::current_network(state).map(|network| network.name.clone()) {
        Some(name) => ask(window, Question::ForgetNetwork, &name),
        None => library::save_network(window, state, false),
    }
}

/// Ajoute ou retire un favori ; la question n'est posée que s'il a un nom ou une note à perdre.
pub fn toggle_favorite(window: &AppWindow, state: &mut UiState, ip: Ipv4Addr) {
    let named = state
        .favorites
        .get(ip)
        .is_some_and(|favorite| !favorite.label.is_empty() || !favorite.note.is_empty());
    if named {
        ask(window, Question::RemoveFavorite, &ip.to_string());
    } else {
        library::toggle_favorite(window, state, ip);
    }
}
