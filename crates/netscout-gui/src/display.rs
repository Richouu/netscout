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
use slint::winit_030::winit::monitor::MonitorHandle;
use slint::winit_030::{EventResult, WinitWindowAccessor};
use slint::{ComponentHandle, Weak};

use crate::ui::{AppWindow, Pointer};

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
        if let Some(touch) = is_touch(event)
            && let Some(window) = weak.upgrade()
        {
            window.global::<Pointer>().set_touch(touch);
        }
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
            WindowEvent::ScaleFactorChanged { .. } => {
                after_slint(&weak, &shared, false);
                #[cfg(windows)]
                sharpen_icons(&weak);
            }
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
            #[cfg(windows)]
            sharpen_icons(&weak);
        }
    });
    if let Err(error) = started {
        tracing::warn!(%error, "zoom initial non appliqué");
    }
    zoom
}

/// Doigt (`true`) ou souris, avant que Slint ne reçoive l'événement ; `None` pour tout le reste.
fn is_touch(event: &WindowEvent) -> Option<bool> {
    match event {
        WindowEvent::Touch(_) => Some(true),
        WindowEvent::CursorMoved { .. }
        | WindowEvent::MouseInput { .. }
        | WindowEvent::MouseWheel { .. } => Some(false),
        _ => None,
    }
}

/// Dessins de `netscout.ico`, en pixels.
#[cfg_attr(not(windows), allow(dead_code))]
const ICON_SIZES: [u32; 5] = [16, 24, 32, 48, 64];

/// Le plus petit dessin de l'icône qui couvre `side` pixels à 100 %.
#[cfg_attr(not(windows), allow(dead_code))]
fn icon_size(side: f64, scale: f64) -> u32 {
    ICON_SIZES
        .into_iter()
        .find(|size| f64::from(*size) >= side * scale)
        .unwrap_or(64)
}

/// Slint donne à Windows un seul dessin de 64 pixels, flou une fois réduit dans le titre et la
/// barre des tâches : prendre à la place, dans `netscout.ico`, ceux qui sont faits pour ces tailles.
#[cfg(windows)]
fn sharpen_icons(weak: &Weak<AppWindow>) {
    use slint::winit_030::winit::dpi::PhysicalSize;
    use slint::winit_030::winit::platform::windows::{IconExtWindows, WindowExtWindows};
    use slint::winit_030::winit::window::Icon;

    let weak = weak.clone();
    slint::Timer::single_shot(Duration::ZERO, move || {
        let Some(window) = weak.upgrade() else { return };
        window.window().with_winit_window(|winit| {
            let load = |side: f64| {
                let size = icon_size(side, winit.scale_factor());
                Icon::from_resource(1, Some(PhysicalSize::new(size, size))).ok()
            };
            if let (Some(title), Some(taskbar)) = (load(16.0), load(TASKBAR_ICON)) {
                winit.set_window_icon(Some(title));
                winit.set_taskbar_icon(Some(taskbar));
            }
        });
    });
}

/// Côté de l'icône dans la barre des tâches de Windows, à 100 %.
#[cfg(windows)]
const TASKBAR_ICON: f64 = 24.0;

/// Part de la zone de travail que la fenêtre peut occuper à l'ouverture. Ailleurs que sous
/// Windows, cette zone est l'écran entier : la marge laisse la place des barres du bureau.
const SCREEN_SHARE: f64 = if cfg!(windows) { 0.96 } else { 0.9 };

/// Rectangle de l'écran : coin, puis largeur et hauteur, en pixels physiques.
type Area = ((i32, i32), (u32, u32));

/// À l'ouverture, une fenêtre plus grande que l'écran (1024 × 768, par exemple) est réduite,
/// bordures comprises, et centrée au-dessus de la barre des tâches. Sous Wayland, l'écran est
/// inconnu : rien ne change.
fn fit_to_screen(window: &slint::Window) {
    let measured = window
        .with_winit_window(|winit| {
            let monitor = winit
                .current_monitor()
                .or_else(|| winit.primary_monitor())?;
            let (inner, outer) = (winit.inner_size(), winit.outer_size());
            let frame = (
                outer.width.saturating_sub(inner.width),
                outer.height.saturating_sub(inner.height),
            );
            Some((work_area(&monitor), frame))
        })
        .flatten();
    let Some((area, frame)) = measured else {
        return;
    };
    let size = window.size();
    let Some((position, fitted)) =
        fitted_geometry((size.width, size.height), frame, area, SCREEN_SHARE)
    else {
        return;
    };
    window.set_size(slint::PhysicalSize::new(fitted.0, fitted.1));
    window.set_position(slint::PhysicalPosition::new(position.0, position.1));
}

/// Zone de l'écran que la barre des tâches laisse libre ; l'écran entier si elle est inconnue.
#[cfg(windows)]
fn work_area(monitor: &MonitorHandle) -> Area {
    use slint::winit_030::winit::platform::windows::MonitorHandleExtWindows;
    use windows_sys::Win32::Graphics::Gdi::{GetMonitorInfoW, MONITORINFO};

    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..MONITORINFO::default()
    };
    // SAFETY : `info` annonce sa propre taille et vit pendant tout l'appel.
    let known = unsafe { GetMonitorInfoW(monitor.hmonitor() as _, &raw mut info) } != 0;
    let work = info.rcWork;
    match (
        u32::try_from(work.right - work.left),
        u32::try_from(work.bottom - work.top),
    ) {
        (Ok(width), Ok(height)) if known => ((work.left, work.top), (width, height)),
        _ => whole_screen(monitor),
    }
}

#[cfg(not(windows))]
fn work_area(monitor: &MonitorHandle) -> Area {
    whole_screen(monitor)
}

fn whole_screen(monitor: &MonitorHandle) -> Area {
    let (origin, size) = (monitor.position(), monitor.size());
    ((origin.x, origin.y), (size.width, size.height))
}

/// Position et taille intérieure, en pixels physiques, d'une fenêtre `size` qui dépasse `share`
/// de la zone avec ses bordures `frame` : réduite à cette part et centrée. `None` si elle tient
/// déjà.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn fitted_geometry(
    size: (u32, u32),
    frame: (u32, u32),
    (origin, room): Area,
    share: f64,
) -> Option<Area> {
    let limit = |side: u32, frame: u32| ((f64::from(side) * share) as u32).saturating_sub(frame);
    let fitted = (
        size.0.min(limit(room.0, frame.0)),
        size.1.min(limit(room.1, frame.1)),
    );
    if fitted == size || fitted.0 == 0 || fitted.1 == 0 {
        return None;
    }
    let centre = |origin: i32, room: u32, side: u32| {
        origin.saturating_add(i32::try_from(room.saturating_sub(side) / 2).unwrap_or(0))
    };
    let position = (
        centre(origin.0, room.0, fitted.0 + frame.0),
        centre(origin.1, room.1, fitted.1 + frame.1),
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

    #[test]
    fn a_finger_and_a_mouse_are_told_apart() {
        use slint::winit_030::winit::dpi::PhysicalPosition;
        use slint::winit_030::winit::event::{DeviceId, Touch, TouchPhase};

        let device_id = DeviceId::dummy();
        let position = PhysicalPosition::new(10.0, 10.0);
        let touch = WindowEvent::Touch(Touch {
            device_id,
            phase: TouchPhase::Started,
            location: position,
            force: None,
            id: 1,
        });
        assert_eq!(is_touch(&touch), Some(true));
        // La molette suffit à rendre la main à la souris, même si elle n'a pas bougé.
        let wheel = WindowEvent::MouseWheel {
            device_id,
            delta: MouseScrollDelta::LineDelta(0.0, -1.0),
            phase: TouchPhase::Moved,
        };
        assert_eq!(is_touch(&wheel), Some(false));
        let moved = WindowEvent::CursorMoved {
            device_id,
            position,
        };
        assert_eq!(is_touch(&moved), Some(false));
        assert_eq!(is_touch(&WindowEvent::Focused(true)), None);
    }

    /// Chaque taille demandée existe dans l'icône du programme : Windows n'a rien à réduire.
    #[test]
    fn window_icons_come_from_the_program_icon() {
        let icon = include_bytes!("../../../packaging/windows/netscout.ico");
        let count = usize::from(icon[4]);
        for size in ICON_SIZES {
            assert!(
                (0..count).any(|n| u32::from(icon[6 + 16 * n]) == size),
                "{size}"
            );
        }
        assert_eq!(icon_size(16.0, 1.0), 16);
        assert_eq!(icon_size(24.0, 1.0), 24);
        assert_eq!(icon_size(16.0, 1.25), 24);
        assert_eq!(icon_size(24.0, 2.0), 48);
        assert_eq!(icon_size(24.0, 4.0), 64);
    }

    /// Sur un écran de 1024 × 768, la fenêtre de 1560 × 780 dépassait à droite et en bas.
    #[test]
    fn a_window_larger_than_the_screen_is_shrunk_and_centred() {
        let fitted_geometry =
            |size, origin, screen| fitted_geometry(size, (0, 0), (origin, screen), 0.9);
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

    /// Windows Server en 1024 × 768 : la barre des tâches prend 40 pixels, la barre de titre et
    /// le menu 60. Le bas de la fenêtre passait dessous.
    #[test]
    fn borders_and_taskbar_are_counted() {
        let area = ((0, 0), (1024, 728));
        let frame = (16, 60);
        let Some((position, size)) = fitted_geometry((1560, 780), frame, area, 0.96) else {
            panic!("la fenêtre dépasse");
        };
        assert_eq!((position, size), ((20, 15), (967, 638)));
        assert!(position.1 as u32 + size.1 + frame.1 <= 728);
        // Barre des tâches en haut : la zone de travail commence sous elle.
        let below = fitted_geometry((1560, 780), frame, ((0, 40), (1024, 728)), 0.96);
        assert_eq!(below, Some(((20, 55), (967, 638))));
        // La taille intérieure tient, pas les bordures.
        assert!(fitted_geometry((900, 690), frame, area, 0.96).is_some());
    }
}
