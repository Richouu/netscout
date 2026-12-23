//! Dialogue « Test de débit » : attendre un test d'un autre PC (à la demande, code à 6
//! chiffres, arrêt automatique) ou en lancer un vers un PC qui attend.

use std::net::Ipv4Addr;

use netscout_core::i18n::{pluralf, tr, trf};
use netscout_core::iface;
use netscout_core::speedtest::{self, ListenEvent, SpeedResult};
use slint::SharedString;
use tokio_util::sync::CancellationToken;

use crate::app::{UiState, capitalize};
use crate::engine;
use crate::library::unbroken_speeds;
use crate::ui::AppWindow;

#[derive(Default)]
pub(crate) struct SpeedState {
    session: u64,
    cancel: Option<CancellationToken>,
}

impl SpeedState {
    fn stop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
    }

    fn next(&mut self) -> (u64, CancellationToken) {
        self.stop();
        self.session += 1;
        let cancel = CancellationToken::new();
        self.cancel = Some(cancel.clone());
        (self.session, cancel)
    }
}

/// Ce que le moteur renvoie pendant et à la fin d'un test.
#[derive(Debug)]
pub enum SpeedUpdate {
    Listen(ListenEvent),
    Done(Result<SpeedResult, String>),
}

pub fn show(window: &AppWindow) {
    window.set_speed_intro(
        trf(
            "Mesure le débit entre ce PC et un autre PC du réseau local qui a NetScout, dans les \
             deux sens ({} s chacun). Sur un des deux PC, choisissez « Attendre un test » : il \
             écoute sur le port TCP {} de son adresse locale, avec un code à 6 chiffres, et \
             s'arrête après un test, après 2 minutes ou après {} codes faux.",
            &[
                &speedtest::DURATION.as_secs(),
                &speedtest::PORT,
                &speedtest::MAX_FAILURES,
            ],
        )
        .into(),
    );
    window.set_speed_open(true);
}

pub fn close(window: &AppWindow, state: &mut UiState) {
    state.speed.stop();
    window.set_speed_running(false);
    window.set_speed_code(SharedString::new());
    window.set_speed_open(false);
}

pub fn stop(window: &AppWindow, state: &mut UiState) {
    state.speed.stop();
    window.set_speed_running(false);
    window.set_speed_code(SharedString::new());
    window.set_speed_status(tr("Test arrêté.").into());
}

/// Attendre un test sur l'adresse de l'interface active.
pub fn receive(window: &AppWindow, state: &mut UiState) {
    let Some(address) = iface::pick_active(&state.details.interfaces)
        .and_then(|interface| interface.networks.first())
        .map(|network| network.addr())
    else {
        window.set_speed_status(tr("Aucune interface active.").into());
        return;
    };
    let (session, cancel) = state.speed.next();
    let code = speedtest::new_code();
    window.set_speed_code(format!("{} {}", &code[..3], &code[3..]).into());
    window.set_speed_running(true);
    window.set_speed_status(
        trf(
            "En attente sur {0}. Sur l'autre PC : « Test de débit », adresse {0}, code \
             ci-dessus. Si l'autre PC ne peut pas se connecter, vérifiez si le pare-feu de ce PC \
             bloque le port TCP {1}. Si c'est le cas, autorisez NetScout sur le réseau privé.",
            &[&address, &speedtest::PORT],
        )
        .into(),
    );
    engine::spawn_speed_listen(
        &state.handle,
        address,
        code,
        session,
        cancel,
        state.ui_tx.clone(),
    );
}

/// Lancer un test vers le PC qui attend.
pub fn send(window: &AppWindow, state: &mut UiState) {
    let target = window.get_speed_target();
    let Ok(target) = target.trim().parse::<Ipv4Addr>() else {
        window
            .set_speed_status(trf("« {} » n'est pas une adresse IPv4.", &[&target.trim()]).into());
        return;
    };
    let code: String = window
        .get_speed_input_code()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        window.set_speed_status(tr("Le code a 6 chiffres.").into());
        return;
    }
    let (session, cancel) = state.speed.next();
    window.set_speed_code(SharedString::new());
    window.set_speed_running(true);
    window.set_speed_status(
        trf(
            "Test vers {} : {} s dans chaque sens…",
            &[&target, &speedtest::DURATION.as_secs()],
        )
        .into(),
    );
    engine::spawn_speed_send(
        &state.handle,
        target,
        code,
        session,
        cancel,
        state.ui_tx.clone(),
    );
}

pub fn update(window: &AppWindow, state: &mut UiState, session: u64, update: SpeedUpdate) {
    if session != state.speed.session {
        return;
    }
    match update {
        SpeedUpdate::Listen(ListenEvent::Refused { peer, left }) => window.set_speed_status(
            pluralf(
                u64::from(left),
                "Code faux venant de {1} : encore {0} essai avant l'arrêt.",
                "Code faux venant de {1} : encore {0} essais avant l'arrêt.",
                &[&peer],
            )
            .into(),
        ),
        SpeedUpdate::Listen(ListenEvent::Testing { peer }) => {
            window.set_speed_code(SharedString::new());
            window.set_speed_status(trf("Test en cours avec {}…", &[&peer]).into());
        }
        SpeedUpdate::Done(result) => {
            state.speed.cancel = None;
            window.set_speed_running(false);
            window.set_speed_code(SharedString::new());
            window.set_speed_status(
                match result {
                    Ok(result) => unbroken_speeds(&result.summary()),
                    Err(error) => capitalize(&error),
                }
                .into(),
            );
        }
    }
}
