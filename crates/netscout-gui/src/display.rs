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
            fit_to_screen(window.window());
        }
    });
    if let Err(error) = started {
        tracing::warn!(%error, "zoom initial non appliqué");
    }
    zoom
}

/// Part de l'écran que la fenêtre peut occuper à l'ouverture : la barre des tâches et les
/// bordures doivent rester visibles.
const SCREEN_SHARE: f64 = 0.9;

/// À l'ouverture, une fenêtre plus grande que l'écran (1024 × 768, par exemple) est réduite à
/// 90 % de celui-ci et centrée. Sous Wayland, l'écran est inconnu : rien ne change.
fn fit_to_screen(window: &slint::Window) {
    let screen = window
        .with_winit_window(|winit| {
            winit
                .current_monitor()
                .or_else(|| winit.primary_monitor())
                .map(|monitor| (monitor.position(), monitor.size()))
        })
        .flatten();
    let Some((origin, screen)) = screen else {
        return;
    };
    let size = window.size();
    let Some((position, fitted)) = fitted_geometry(
        (size.width, size.height),
        (origin.x, origin.y),
        (screen.width, screen.height),
    ) else {
        return;
    };
    window.set_size(slint::PhysicalSize::new(fitted.0, fitted.1));
    window.set_position(slint::PhysicalPosition::new(position.0, position.1));
}

/// Position et taille, en pixels physiques, d'une fenêtre `size` qui dépasse `SCREEN_SHARE` de
/// l'écran : réduite à cette part et centrée. `None` si elle tient déjà.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn fitted_geometry(
    size: (u32, u32),
    origin: (i32, i32),
    screen: (u32, u32),
) -> Option<((i32, i32), (u32, u32))> {
    let limit = |side: u32| (f64::from(side) * SCREEN_SHARE) as u32;
    let fitted = (size.0.min(limit(screen.0)), size.1.min(limit(screen.1)));
    if fitted == size || fitted.0 == 0 || fitted.1 == 0 {
        return None;
    }
    let centre = |origin: i32, screen: u32, side: u32| {
        origin.saturating_add(i32::try_from((screen - side) / 2).unwrap_or(0))
    };
    let position = (
        centre(origin.0, screen.0, fitted.0),
        centre(origin.1, screen.1, fitted.1),
    );
    Some((position, fitted))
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Sur un écran de 1024 × 768, la fenêtre de 1560 × 780 dépassait à droite et en bas.
    #[test]
    fn a_window_larger_than_the_screen_is_shrunk_and_centred() {
        assert_eq!(
            fitted_geometry((1560, 780), (0, 0), (1024, 768)),
            Some(((51, 38), (921, 691)))
        );
        // Second écran, à droite du premier.
        assert_eq!(
            fitted_geometry((1560, 780), (1920, 0), (1024, 768)),
            Some(((1971, 38), (921, 691)))
        );
        // Seule la hauteur dépasse.
        assert_eq!(
            fitted_geometry((1200, 1000), (0, 0), (1920, 1080)),
            Some(((360, 54), (1200, 972)))
        );
        assert_eq!(fitted_geometry((1560, 780), (0, 0), (1920, 1080)), None);
        assert_eq!(fitted_geometry((1560, 780), (0, 0), (0, 0)), None);
    }
}
