//! Questions posées au centre de la fenêtre avant un geste définitif (effacer l'historique,
//! oublier un réseau, retirer un favori nommé, redémarrer ou éteindre un appareil) ou avant de
//! fermer un formulaire modifié.

use std::net::Ipv4Addr;

use netscout_core::i18n::tr;
use netscout_core::networks::Network;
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
        Question::SaveNetwork => save_network(window, state),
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
    let mut opened = library::settings_form(&state.settings);
    opened.update_check = state.updates.shown.get();
    if window.get_settings_form() == opened {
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

/// Ce que devient le réseau quand on enregistre sa fiche.
#[derive(Debug, PartialEq, Eq)]
enum NetworkSave {
    Store,
    /// Nom effacé : l'enregistrer oublierait le réseau et sa note.
    Forget,
    /// Note sans nom : le carnet ne sait pas la garder.
    NameMissing,
}

fn network_save(saved: Option<&Network>, name: &str, note: &str) -> NetworkSave {
    if !name.trim().is_empty() {
        NetworkSave::Store
    } else if saved.is_some() {
        NetworkSave::Forget
    } else if note.trim().is_empty() {
        NetworkSave::Store
    } else {
        NetworkSave::NameMissing
    }
}

/// « Enregistrer » du réseau du client.
pub fn save_network(window: &AppWindow, state: &mut UiState) {
    let (name, note) = (window.get_network_name(), window.get_network_note());
    match network_save(library::current_network(state), &name, &note) {
        NetworkSave::Store => library::save_network(window, state, true),
        NetworkSave::Forget => forget_network(window, state),
        NetworkSave::NameMissing => {
            window.set_network_error(tr("Donnez un nom à ce réseau pour garder la note.").into())
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use netscout_core::mac::MacAddr;
    use netscout_core::networks::Networks;

    #[test]
    fn an_empty_name_never_loses_a_network_or_a_note_silently() {
        let mac = MacAddr::new([0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);
        let mut networks = Networks::default();
        networks.name(mac, "Cabinet Dupont", "box au 1er", None, 1);
        let saved = networks.get(mac);
        for name in ["", "  "] {
            assert_eq!(network_save(saved, name, "box au 1er"), NetworkSave::Forget);
            assert_eq!(network_save(saved, name, ""), NetworkSave::Forget);
            assert_eq!(network_save(None, name, "box"), NetworkSave::NameMissing);
            assert_eq!(network_save(None, name, " "), NetworkSave::Store);
        }
        assert_eq!(network_save(saved, "Durand", ""), NetworkSave::Store);
        assert_eq!(network_save(None, "Durand", "box"), NetworkSave::Store);
    }
}
