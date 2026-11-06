//! Écho ICMP sans privilège : socket SOCK_DGRAM sous Linux (`net.ipv4.ping_group_range`),
//! `IcmpSendEcho` d'IP Helper sous Windows.

use std::net::Ipv4Addr;
use std::time::Duration;

use thiserror::Error;

const PAYLOAD: [u8; 32] = [0x4E; 32];

#[derive(Debug, Error)]
pub enum IcmpError {
    #[error("ping ICMP indisponible : {0}")]
    Unavailable(String),
    #[error("échec de l'envoi ICMP : {0}")]
    Send(String),
}

/// Réponse à un écho envoyé avec une durée de vie limitée (traceroute).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Hop {
    /// La destination a répondu.
    Reached(Ipv4Addr, Duration),
    /// Un routeur a signalé l'expiration du paquet.
    Router(Ipv4Addr, Duration),
    /// Personne n'a répondu dans le délai.
    Silent,
}

/// Client ICMP partagé par toutes les sondes d'un scan.
pub struct IcmpClient {
    #[cfg(target_os = "linux")]
    client: surge_ping::Client,
}

impl IcmpClient {
    /// Doit être appelé depuis un runtime tokio.
    pub fn new() -> Result<Self, IcmpError> {
        Self::open()
    }

    /// Un écho : `Ok(Some(rtt))` s'il répond, `Ok(None)` s'il se tait dans le délai.
    pub async fn echo(
        &self,
        ip: Ipv4Addr,
        sequence: u16,
        timeout: Duration,
    ) -> Result<Option<Duration>, IcmpError> {
        self.send(ip, sequence, timeout).await
    }
}

#[cfg(target_os = "linux")]
mod system {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use surge_ping::{Client, Config, ICMP, PingIdentifier, PingSequence, SurgeError};

    use super::{IcmpClient, IcmpError, PAYLOAD};

    impl IcmpClient {
        pub(super) fn open() -> Result<Self, IcmpError> {
            let config = Config::builder().kind(ICMP::V4).build();
            let client =
                Client::new(&config).map_err(|error| IcmpError::Unavailable(error.to_string()))?;
            Ok(Self { client })
        }

        pub(super) async fn send(
            &self,
            ip: Ipv4Addr,
            sequence: u16,
            timeout: Duration,
        ) -> Result<Option<Duration>, IcmpError> {
            // Sur un socket SOCK_DGRAM le noyau réécrit l'identifiant ; il ne compte qu'en mode brut.
            let identifier = PingIdentifier(u32::from(ip) as u16);
            let mut pinger = self.client.pinger(IpAddr::V4(ip), identifier).await;
            pinger.timeout(timeout);
            match pinger.ping(PingSequence(sequence), &PAYLOAD).await {
                Ok((_, rtt)) => Ok(Some(rtt)),
                Err(SurgeError::Timeout { .. }) => Ok(None),
                Err(error) => Err(IcmpError::Send(error.to_string())),
            }
        }
    }
}

#[cfg(windows)]
mod system {
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
    };

    use super::{IcmpClient, IcmpError, PAYLOAD};

    /// Codes `IP_*` d'IP Helper : à partir de 11000, l'hôte n'a simplement pas répondu.
    const IP_STATUS_BASE: u32 = 11_000;
    const IP_SUCCESS: u32 = 0;
    /// Échos simultanés : chacun occupe un thread bloquant de tokio (512 au plus) le temps du
    /// délai ; on en laisse pour la table des voisins, `SendARP` et le reste du programme.
    const PARALLEL: usize = 192;
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(PARALLEL);

    impl IcmpClient {
        pub(super) fn open() -> Result<Self, IcmpError> {
            // Vérifie dès maintenant que le service ICMP répond, comme la socket sous Linux.
            let handle = Handle::open()?;
            drop(handle);
            Ok(Self {})
        }

        pub(super) async fn send(
            &self,
            ip: Ipv4Addr,
            _sequence: u16,
            timeout: Duration,
        ) -> Result<Option<Duration>, IcmpError> {
            let _slot = SLOTS
                .acquire()
                .await
                .map_err(|error| IcmpError::Send(error.to_string()))?;
            tokio::task::spawn_blocking(move || echo_blocking(ip, timeout))
                .await
                .map_err(|error| IcmpError::Send(error.to_string()))?
        }
    }

    /// Poignée ICMP fermée à la fin de l'écho.
    struct Handle(windows_sys::Win32::Foundation::HANDLE);

    impl Handle {
        fn open() -> Result<Self, IcmpError> {
            // SAFETY: appel sans argument ; la poignée est fermée par `Drop`.
            let handle = unsafe { IcmpCreateFile() };
            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                // SAFETY: lit l'erreur du thread courant, sans argument.
                let code = unsafe { GetLastError() };
                return Err(IcmpError::Unavailable(format!(
                    "IcmpCreateFile : code {code}"
                )));
            }
            Ok(Self(handle))
        }
    }

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: la poignée vient de `IcmpCreateFile` et n'est fermée qu'ici.
            unsafe { IcmpCloseHandle(self.0) };
        }
    }

    /// Codes d'IP Helper pour une réponse de routeur intermédiaire.
    const IP_TTL_EXPIRED_TRANSIT: u32 = 11_013;

    impl IcmpClient {
        /// Écho dont le paquet meurt après `ttl` routeurs : base du traceroute.
        pub async fn hop(
            &self,
            ip: Ipv4Addr,
            ttl: u8,
            timeout: Duration,
        ) -> Result<super::Hop, IcmpError> {
            let _slot = SLOTS
                .acquire()
                .await
                .map_err(|error| IcmpError::Send(error.to_string()))?;
            tokio::task::spawn_blocking(move || hop_blocking(ip, ttl, timeout))
                .await
                .map_err(|error| IcmpError::Send(error.to_string()))?
        }
    }

    fn hop_blocking(ip: Ipv4Addr, ttl: u8, timeout: Duration) -> Result<super::Hop, IcmpError> {
        let Some((answer, elapsed)) = send_blocking(ip, Some(ttl), timeout)? else {
            return Ok(super::Hop::Silent);
        };
        let from = Ipv4Addr::from(u32::from_be(answer.Address));
        Ok(match answer.Status {
            IP_SUCCESS => super::Hop::Reached(from, elapsed),
            IP_TTL_EXPIRED_TRANSIT => super::Hop::Router(from, elapsed),
            _ => super::Hop::Silent,
        })
    }

    /// Bloque le thread : à lancer avec `spawn_blocking`.
    fn echo_blocking(ip: Ipv4Addr, timeout: Duration) -> Result<Option<Duration>, IcmpError> {
        let Some((answer, elapsed)) = send_blocking(ip, None, timeout)? else {
            return Ok(None);
        };
        if answer.Status != IP_SUCCESS || answer.Address != u32::from(ip).to_be() {
            return Ok(None);
        }
        Ok(Some(elapsed))
    }

    /// Un écho, avec une durée de vie choisie ; `None` si rien n'est revenu dans le délai.
    fn send_blocking(
        ip: Ipv4Addr,
        ttl: Option<u8>,
        timeout: Duration,
    ) -> Result<Option<(ICMP_ECHO_REPLY, Duration)>, IcmpError> {
        let handle = Handle::open()?;
        // Réponse, données renvoyées et marge pour une erreur ICMP, comme l'exige la doc.
        let mut reply = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + PAYLOAD.len() + 8 + 16];
        let timeout_ms = u32::try_from(timeout.as_millis())
            .unwrap_or(u32::MAX)
            .max(1);
        let options = ttl.map(|ttl| IP_OPTION_INFORMATION {
            Ttl: ttl,
            ..IP_OPTION_INFORMATION::default()
        });
        let options_ptr = options
            .as_ref()
            .map_or(std::ptr::null(), std::ptr::from_ref);
        let started = Instant::now();
        // SAFETY: `PAYLOAD`, `reply` et `options` vivent pendant l'appel, avec les tailles
        // passées ; l'adresse est en ordre réseau comme l'attend l'API.
        let count = unsafe {
            IcmpSendEcho(
                handle.0,
                u32::from(ip).to_be(),
                PAYLOAD.as_ptr().cast(),
                PAYLOAD.len() as u16,
                options_ptr,
                reply.as_mut_ptr().cast(),
                reply.len() as u32,
                timeout_ms,
            )
        };
        let elapsed = started.elapsed();
        if count == 0 {
            // SAFETY: lit l'erreur du thread courant, juste après l'appel.
            let code = unsafe { GetLastError() };
            return if code >= IP_STATUS_BASE {
                Ok(None)
            } else {
                Err(IcmpError::Send(format!("IcmpSendEcho : code {code}")))
            };
        }
        // SAFETY: au moins une réponse a été écrite en tête du tampon, qui est assez grand ;
        // lecture non alignée car le tampon est un `Vec<u8>`.
        let answer = unsafe { std::ptr::read_unaligned(reply.as_ptr().cast::<ICMP_ECHO_REPLY>()) };
        Ok(Some((answer, elapsed)))
    }
}
