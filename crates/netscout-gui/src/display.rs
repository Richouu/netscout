//! Zoom de l'interface et redessin complet de la fenêtre quand le système a jeté son contenu.
//!
//! Le zoom multiplie le facteur d'échelle de Slint : tout grandit (textes, marges, colonnes),
//! comme le ferait un écran plus dense. Le facteur du système vient de winit, relu à chaque
//! événement qui peut le changer, puisque winit le réimpose (changement d'écran, par exemple).

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use slint::platform::WindowEvent as SlintEvent;
use slint::winit_030::winit::event::{MouseScrollDelta, WindowEvent};
use slint::winit_030::{EventResult, WinitWindowAccessor};
use slint::{ComponentHandle, Weak};

use crate::ui::AppWindow;

/// Zoom voulu, partagé entre le thread UI et le filtre des événements de winit.
#[derive(Clone)]
pub(crate) struct Zoom(Rc<Cell<u16>>);

impl Zoom {
    pub(crate) fn percent(&self) -> u16 {
        self.0.get()
    }

    /// Change le zoom et l'applique tout de suite.
    pub(crate) fn set(&self, window: &AppWindow, percent: u16) {
        self.0.set(percent);
        window.set_zoom_percent(i32::from(percent));
        ensure_scale(window.window(), percent);
    }
}

/// Branche le filtre des événements ; le zoom est appliqué dès que la fenêtre existe.
pub(crate) fn install(window: &AppWindow, percent: u16) -> Zoom {
    let zoom = Zoom(Rc::new(Cell::new(percent)));
    window.set_zoom_percent(i32::from(percent));

    let weak = window.as_weak();
    let shared = zoom.clone();
    let control = Cell::new(false);
    window.window().on_winit_window_event(move |_, event| {
        match event {
            WindowEvent::ModifiersChanged(modifiers) => {
                control.set(modifiers.state().control_key());
            }
            // Ctrl + molette : zoom, comme dans un navigateur.
            WindowEvent::MouseWheel { delta, .. } if control.get() => {
                let up = match delta {
                    MouseScrollDelta::LineDelta(_, y) => *y > 0.0,
                    MouseScrollDelta::PixelDelta(position) => position.y > 0.0,
                };
                if let Some(window) = weak.upgrade() {
                    window.invoke_zoom(if up { 1 } else { -1 });
                }
                return EventResult::PreventDefault;
            }
            // Fenêtre rouverte après réduction (Windows : redimensionnée à 0, puis à sa taille),
            // ou de nouveau visible : son contenu a été jeté, mais le rendu logiciel de Slint
            // croit l'image précédente toujours affichée et ne redessine que ce qui a changé,
            // c'est-à-dire rien. D'où l'écran noir. On force un redessin complet.
            WindowEvent::Resized(size) if size.width > 0 && size.height > 0 => {
                after_slint(&weak, &shared, true);
            }
            WindowEvent::Occluded(false) | WindowEvent::Focused(true) => {
                after_slint(&weak, &shared, true);
            }
            // winit réimpose le facteur du système : réappliquer le zoom par-dessus.
            WindowEvent::ScaleFactorChanged { .. } => after_slint(&weak, &shared, false),
            _ => {}
        }
        EventResult::Propagate
    });

    // La fenêtre winit n'existe qu'une fois la boucle d'événements lancée.
    let weak = window.as_weak();
    let shared = zoom.clone();
    let started = slint::spawn_local(async move {
        let Some(window) = weak.upgrade() else { return };
        if window.window().winit_window().await.is_ok() {
            ensure_scale(window.window(), shared.percent());
        }
    });
    if let Err(error) = started {
        tracing::warn!(%error, "zoom initial non appliqué");
    }
    zoom
}

/// Le filtre passe avant Slint : attendre qu'il ait traité l'événement.
fn after_slint(weak: &Weak<AppWindow>, zoom: &Zoom, repaint: bool) {
    let weak = weak.clone();
    let zoom = zoom.clone();
    slint::Timer::single_shot(Duration::ZERO, move || {
        let Some(window) = weak.upgrade() else { return };
        ensure_scale(window.window(), zoom.percent());
        if repaint {
            window.set_repaint_tick(!window.get_repaint_tick());
        }
    });
}

/// Facteur d'échelle du système : `SLINT_SCALE_FACTOR` s'il est imposé, sinon celui de winit.
fn system_scale(window: &slint::Window) -> Option<f32> {
    if let Some(forced) = std::env::var("SLINT_SCALE_FACTOR")
        .ok()
        .and_then(|value| value.parse::<f32>().ok())
        .filter(|value| *value > 0.0)
    {
        return Some(forced);
    }
    #[allow(clippy::cast_possible_truncation)]
    window.with_winit_window(|winit| winit.scale_factor() as f32)
}

/// Applique `système × zoom` si ce n'est pas déjà le facteur de la fenêtre.
fn ensure_scale(window: &slint::Window, percent: u16) {
    let Some(system) = system_scale(window) else {
        return;
    };
    let target = system * f32::from(percent) / 100.0;
    if (window.scale_factor() - target).abs() < 0.001 {
        return;
    }
    // La taille physique ne bouge pas : seule la taille logique change, sinon Slint
    // agrandirait la fenêtre pour garder sa taille logique.
    let physical = window.size();
    window.dispatch_event(SlintEvent::ScaleFactorChanged {
        scale_factor: target,
    });
    window.dispatch_event(SlintEvent::Resized {
        size: physical.to_logical(target),
    });
}
