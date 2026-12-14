//! Notifications du bureau : D-Bus (`org.freedesktop.Notifications`) sous Linux, bulle de la
//! zone de notification sous Windows, que Windows 10 et 11 affichent comme un toast. La
//! bulle ne demande pas d'AppUserModelID, donc marche aussi pour la version portable.

use thiserror::Error;

use super::{Event, WatchSettings, format_duration};
use crate::i18n::{tr, trf};

/// Au-delà de ce nombre d'événements dans un même passage, une seule notification les regroupe.
pub const MAX_SEPARATE_NOTICES: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub title: String,
    pub body: String,
    pub sound: bool,
}

#[derive(Debug, Error)]
#[error("{}", trf("notification impossible : {}", &[.0]))]
pub struct NotifyError(String);

/// Envoi d'une notification, remplaçable dans les tests.
pub trait Notifier: Send + Sync + 'static {
    fn notify(&self, notice: &Notice) -> Result<(), NotifyError>;
}

/// Notifications à envoyer pour les événements d'un passage, selon les réglages.
pub fn notices(events: &[Event], settings: &WatchSettings) -> Vec<Notice> {
    if !settings.notify {
        return Vec::new();
    }
    let wanted: Vec<&Event> = events
        .iter()
        .filter(|event| match event {
            Event::Arrived { unknown, .. } => *unknown || !settings.unknown_only,
            Event::Left { .. } | Event::IpChanged { .. } | Event::Unstable { .. } => {
                !settings.unknown_only
            }
            Event::Started { .. } | Event::Stopped => false,
        })
        .collect();
    if wanted.len() > MAX_SEPARATE_NOTICES {
        let others = wanted.len() - MAX_SEPARATE_NOTICES;
        let mut lines: Vec<String> = wanted
            .iter()
            .take(MAX_SEPARATE_NOTICES)
            .map(|event| event.describe())
            .collect();
        lines.push(crate::i18n::plural(
            others as u64,
            "… et {} autre",
            "… et {} autres",
        ));
        return vec![Notice {
            title: trf("NetScout : {} changements sur le réseau", &[&wanted.len()]),
            body: lines.join("\n"),
            sound: settings.sound,
        }];
    }
    wanted
        .into_iter()
        .filter_map(|event| {
            let (title, body) = match event {
                Event::Arrived {
                    device,
                    unknown: true,
                } => (tr("Appareil jamais vu sur le réseau"), device.label()),
                Event::Arrived { device, .. } => (tr("Appareil connecté"), device.label()),
                Event::Left {
                    device,
                    absent_secs,
                } => (
                    tr("Appareil hors-ligne"),
                    trf(
                        "{}\nPlus de réponse depuis {}",
                        &[
                            &device.label(),
                            &format_duration(std::time::Duration::from_secs(*absent_secs)),
                        ],
                    ),
                ),
                Event::IpChanged { device, previous } => (
                    tr("Changement d'adresse IP"),
                    trf("{}\nAncienne adresse : {}", &[&device.label(), previous]),
                ),
                Event::Unstable {
                    device,
                    outages,
                    window_secs,
                    ..
                } => (
                    tr("Appareil instable"),
                    trf(
                        "{}\n{} micro-coupures en {}",
                        &[
                            &device.label(),
                            outages,
                            &format_duration(std::time::Duration::from_secs(*window_secs)),
                        ],
                    ),
                ),
                Event::Started { .. } | Event::Stopped => return None,
            };
            Some(Notice {
                title: title.to_owned(),
                body,
                sound: settings.sound,
            })
        })
        .collect()
}

/// Le corps d'une notification D-Bus peut contenir du balisage : un nom venu du réseau ne
/// doit pas pouvoir en injecter.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn escape_markup(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(target_os = "linux")]
pub use linux::DesktopNotifier;
#[cfg(windows)]
pub use windows::DesktopNotifier;

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;

    use zbus::zvariant::Value;

    use super::{Notice, Notifier, NotifyError, escape_markup};

    const APP_ID: &str = "org.netscout.NetScout";
    /// Son du thème freedesktop, joué par le serveur de notifications.
    const SOUND: &str = "message-new-instant";

    impl From<zbus::Error> for NotifyError {
        fn from(error: zbus::Error) -> Self {
            Self(error.to_string())
        }
    }

    /// Serveur de notifications du bus de session.
    #[derive(Default)]
    pub struct DesktopNotifier {
        /// Bus à utiliser au lieu de celui de la session (tests).
        address: Option<String>,
    }

    impl DesktopNotifier {
        pub fn new() -> Self {
            Self::default()
        }

        #[cfg(test)]
        pub(super) fn on_bus(address: String) -> Self {
            Self {
                address: Some(address),
            }
        }
    }

    impl Notifier for DesktopNotifier {
        fn notify(&self, notice: &Notice) -> Result<(), NotifyError> {
            let connection = match &self.address {
                Some(address) => {
                    zbus::blocking::connection::Builder::address(address.as_str())?.build()?
                }
                None => zbus::blocking::Connection::session()?,
            };
            let mut hints: HashMap<&str, Value> = HashMap::new();
            hints.insert("desktop-entry", Value::from(APP_ID));
            if notice.sound {
                hints.insert("sound-name", Value::from(SOUND));
            } else {
                hints.insert("suppress-sound", Value::from(true));
            }
            let body = escape_markup(&notice.body);
            connection.call_method(
                Some("org.freedesktop.Notifications"),
                "/org/freedesktop/Notifications",
                Some("org.freedesktop.Notifications"),
                "Notify",
                &(
                    "NetScout",
                    0u32,
                    APP_ID,
                    notice.title.as_str(),
                    body.as_str(),
                    Vec::<&str>::new(),
                    hints,
                    -1i32,
                ),
            )?;
            Ok(())
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        NIF_ICON, NIF_INFO, NIF_TIP, NIIF_INFO, NIIF_NOSOUND, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
        Shell_NotifyIconW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, DispatchMessageW, IDI_INFORMATION, LoadIconW, MSG,
        PM_REMOVE, PeekMessageW, TranslateMessage,
    };

    use super::{Notice, Notifier, NotifyError};

    /// Durée de vie de l'icône : la retirer plus tôt effacerait la bulle.
    const ICON_LIFETIME: Duration = Duration::from_secs(10);
    static NEXT_ID: AtomicU32 = AtomicU32::new(1);

    /// Bulle de la zone de notification.
    #[derive(Default)]
    pub struct DesktopNotifier;

    impl DesktopNotifier {
        pub fn new() -> Self {
            Self
        }
    }

    impl Notifier for DesktopNotifier {
        /// Affiche la bulle depuis un fil à part, qui garde l'icône quelques secondes puis la
        /// retire ; ne rend la main qu'une fois la bulle acceptée ou refusée par Windows.
        fn notify(&self, notice: &Notice) -> Result<(), NotifyError> {
            let notice = notice.clone();
            let (shown_tx, shown) = mpsc::channel();
            std::thread::spawn(move || balloon(&notice, &shown_tx));
            shown
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| NotifyError("la zone de notification ne répond pas".into()))?
        }
    }

    /// Copie `text` dans un tampon UTF-16 terminé par un zéro, coupé si besoin.
    fn fill(buffer: &mut [u16], text: &str) {
        let room = buffer.len().saturating_sub(1);
        for (slot, unit) in buffer.iter_mut().zip(text.encode_utf16().take(room)) {
            *slot = unit;
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    fn balloon(notice: &Notice, shown: &mpsc::Sender<Result<(), NotifyError>>) {
        let class = wide("STATIC");
        let title = wide("NetScout");
        // SAFETY : fenêtre invisible de classe système, détruite à la fin de ce fil ; les
        // chaînes passées vivent jusqu'au retour des appels.
        let window = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                GetModuleHandleW(std::ptr::null()),
                std::ptr::null(),
            )
        };
        if window.is_null() {
            let _ = shown.send(Err(NotifyError(format!(
                "fenêtre impossible à créer ({})",
                std::io::Error::last_os_error()
            ))));
            return;
        }
        // SAFETY : icône de l'exécutable (ressource 1, celle de netscout.exe), sinon
        // l'icône « information » du système ; aucune des deux n'est à libérer.
        let icon = unsafe {
            let own = LoadIconW(GetModuleHandleW(std::ptr::null()), 1 as _);
            if own.is_null() {
                LoadIconW(std::ptr::null_mut(), IDI_INFORMATION)
            } else {
                own
            }
        };
        let mut data = NOTIFYICONDATAW {
            cbSize: u32::try_from(std::mem::size_of::<NOTIFYICONDATAW>()).unwrap_or(0),
            hWnd: window,
            uID: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            uFlags: NIF_ICON | NIF_TIP | NIF_INFO,
            hIcon: icon,
            dwInfoFlags: NIIF_INFO | if notice.sound { 0 } else { NIIF_NOSOUND },
            ..NOTIFYICONDATAW::default()
        };
        fill(&mut data.szTip, "NetScout");
        fill(&mut data.szInfoTitle, &notice.title);
        fill(&mut data.szInfo, &notice.body);
        // SAFETY : `data` est complet et vit jusqu'au retour de l'appel.
        let added = unsafe { Shell_NotifyIconW(NIM_ADD, &data) } != 0;
        let _ = shown.send(if added {
            Ok(())
        } else {
            Err(NotifyError("Windows a refusé la bulle".into()))
        });
        if added {
            let until = Instant::now() + ICON_LIFETIME;
            while Instant::now() < until {
                // SAFETY : file de messages de ce fil, `message` initialisé à zéro.
                unsafe {
                    let mut message: MSG = std::mem::zeroed();
                    while PeekMessageW(&mut message, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                        TranslateMessage(&message);
                        DispatchMessageW(&message);
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            // SAFETY : même icône que celle ajoutée.
            unsafe { Shell_NotifyIconW(NIM_DELETE, &data) };
        }
        // SAFETY : fenêtre créée par ce fil.
        unsafe { DestroyWindow(window) };
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::watch::Sighting;

    fn device(last: u8, name: &str) -> Sighting {
        Sighting {
            ip: Ipv4Addr::new(192, 168, 1, last),
            mac: None,
            name: Some(name.to_owned()),
            vendor: None,
        }
    }

    fn arrived(last: u8, unknown: bool) -> Event {
        Event::Arrived {
            device: device(last, "pc"),
            unknown,
        }
    }

    #[test]
    fn default_is_one_notice_per_event() {
        let events = [
            Event::Started {
                network: "x".into(),
                present: 1,
            },
            arrived(2, false),
            Event::Left {
                device: device(3, "tv"),
                absent_secs: 300,
            },
        ];
        let notices = notices(&events, &WatchSettings::default());
        assert_eq!(
            notices,
            [
                Notice {
                    title: "Appareil connecté".into(),
                    body: "pc (192.168.1.2)".into(),
                    sound: false,
                },
                Notice {
                    title: "Appareil hors-ligne".into(),
                    body: "tv (192.168.1.3)\nPlus de réponse depuis 5 min".into(),
                    sound: false,
                },
            ]
        );
    }

    #[test]
    fn options_filter_and_add_sound() {
        let events = [arrived(2, false), arrived(3, true), Event::Stopped];
        let settings = WatchSettings {
            unknown_only: true,
            sound: true,
            ..WatchSettings::default()
        };
        let notices = notices(&events, &settings);
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].title, "Appareil jamais vu sur le réseau");
        assert!(notices[0].sound);
        let silent = WatchSettings {
            notify: false,
            ..WatchSettings::default()
        };
        assert!(super::notices(&events, &silent).is_empty());
    }

    #[test]
    fn unstable_devices_follow_the_same_options() {
        let events = [Event::Unstable {
            device: device(7, "box"),
            outages: 3,
            window_secs: 600,
            quality: None,
        }];
        assert_eq!(
            notices(&events, &WatchSettings::default()),
            [Notice {
                title: "Appareil instable".into(),
                body: "box (192.168.1.7)\n3 micro-coupures en 10 min".into(),
                sound: false,
            }]
        );
        let sound = WatchSettings {
            sound: true,
            ..WatchSettings::default()
        };
        assert!(notices(&events, &sound)[0].sound);
        for settings in [
            WatchSettings {
                notify: false,
                ..WatchSettings::default()
            },
            WatchSettings {
                unknown_only: true,
                ..WatchSettings::default()
            },
        ] {
            assert!(notices(&events, &settings).is_empty());
        }
    }

    #[test]
    fn more_than_three_events_are_grouped() {
        let events: Vec<Event> = (1..=5).map(|last| arrived(last, false)).collect();
        let notices = notices(&events, &WatchSettings::default());
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].title, "NetScout : 5 changements sur le réseau");
        let lines: Vec<&str> = notices[0].body.lines().collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0], "Arrivée : pc (192.168.1.1)");
        assert_eq!(lines[3], "… et 2 autres");
        let four: Vec<Event> = (1..=4).map(|last| arrived(last, false)).collect();
        assert!(
            super::notices(&four, &WatchSettings::default())[0]
                .body
                .ends_with("… et 1 autre")
        );
        let three: Vec<Event> = (1..=3).map(|last| arrived(last, false)).collect();
        assert_eq!(super::notices(&three, &WatchSettings::default()).len(), 3);
    }

    #[test]
    fn markup_from_the_network_is_escaped() {
        assert_eq!(
            escape_markup("<b>pc</b> & co"),
            "&lt;b&gt;pc&lt;/b&gt; &amp; co"
        );
    }

    /// Affiche une vraie bulle : joué dans la VM Windows par `run-tests.ps1`.
    #[cfg(windows)]
    #[test]
    #[ignore = "affiche une vraie notification sur le bureau"]
    fn windows_balloon_is_accepted() {
        DesktopNotifier::new()
            .notify(&Notice {
                title: "Appareil connecté".into(),
                body: "test (192.168.1.2)".into(),
                sound: false,
            })
            .unwrap();
    }

    /// Envoie une vraie notification à un faux serveur, sur un bus D-Bus privé.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_notification_reaches_the_server_with_its_hints() {
        use std::collections::HashMap;
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
        use std::sync::{Arc, Mutex};

        use zbus::zvariant::OwnedValue;

        type Received = Arc<Mutex<Vec<(String, String, HashMap<String, OwnedValue>)>>>;

        struct FakeServer(Received);

        #[zbus::interface(name = "org.freedesktop.Notifications")]
        impl FakeServer {
            #[allow(clippy::too_many_arguments)]
            fn notify(
                &self,
                _app_name: &str,
                _replaces_id: u32,
                _app_icon: &str,
                summary: &str,
                body: &str,
                _actions: Vec<String>,
                hints: HashMap<String, OwnedValue>,
                _expire_timeout: i32,
            ) -> u32 {
                self.0
                    .lock()
                    .unwrap()
                    .push((summary.to_owned(), body.to_owned(), hints));
                1
            }
        }

        let Ok(mut daemon) = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--nopidfile", "--print-address=1"])
            .stdout(Stdio::piped())
            .spawn()
        else {
            eprintln!("dbus-daemon absent : test ignoré");
            return;
        };
        let mut address = String::new();
        BufReader::new(daemon.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        let address = address.trim().to_owned();
        let received = Received::default();
        let _server = zbus::blocking::connection::Builder::address(address.as_str())
            .unwrap()
            .name("org.freedesktop.Notifications")
            .unwrap()
            .serve_at(
                "/org/freedesktop/Notifications",
                FakeServer(Arc::clone(&received)),
            )
            .unwrap()
            .build()
            .unwrap();

        let notifier = DesktopNotifier::on_bus(address.clone());
        let notice = Notice {
            title: "Appareil connecté".into(),
            body: "<i>pc</i> (192.168.1.2)".into(),
            sound: true,
        };
        notifier.notify(&notice).unwrap();
        notifier
            .notify(&Notice {
                sound: false,
                ..notice
            })
            .unwrap();
        let _ = daemon.kill();
        let _ = daemon.wait();

        let received = received.lock().unwrap();
        assert_eq!(received.len(), 2);
        let (summary, body, hints) = &received[0];
        assert_eq!(summary, "Appareil connecté");
        assert_eq!(body, "&lt;i&gt;pc&lt;/i&gt; (192.168.1.2)");
        assert_eq!(
            String::try_from(hints["sound-name"].try_clone().unwrap()).unwrap(),
            "message-new-instant"
        );
        assert_eq!(
            String::try_from(hints["desktop-entry"].try_clone().unwrap()).unwrap(),
            "org.netscout.NetScout"
        );
        let (_, _, hints) = &received[1];
        assert!(!hints.contains_key("sound-name"));
        assert!(bool::try_from(hints["suppress-sound"].try_clone().unwrap()).unwrap());
    }
}
