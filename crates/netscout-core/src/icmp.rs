//! Écho ICMP sans privilège : socket SOCK_DGRAM sous Linux (`net.ipv4.ping_group_range`),
//! `IcmpSendEcho` d'IP Helper sous Windows.

use std::net::Ipv4Addr;
use std::time::Duration;

use thiserror::Error;

use crate::i18n::trf;

const PAYLOAD: [u8; 32] = [0x4E; 32];

#[derive(Debug, Error)]
pub enum IcmpError {
    #[error("{}", trf("ping ICMP indisponible : {}", &[.0]))]
    Unavailable(String),
    #[error("{}", trf("échec de l'envoi ICMP : {}", &[.0]))]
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

/// Durée de vie (TTL) de la réponse à un écho, indice grossier de la famille du système.
pub async fn reply_ttl(ip: Ipv4Addr, timeout: Duration) -> Option<u8> {
    tokio::task::spawn_blocking(move || system::ttl_blocking(ip, timeout))
        .await
        .ok()
        .flatten()
}

#[cfg(target_os = "linux")]
mod system {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use surge_ping::{Client, Config, ICMP, IcmpPacket, PingIdentifier, PingSequence, SurgeError};

    use super::{IcmpClient, IcmpError, PAYLOAD};

    /// Écho sur un socket SOCK_DGRAM à part : `surge-ping` n'y expose pas le TTL, que le noyau
    /// ne donne qu'en message auxiliaire (`IP_RECVTTL`). Bloque le thread.
    pub(super) fn ttl_blocking(ip: Ipv4Addr, timeout: Duration) -> Option<u8> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        // SAFETY: appel sans pointeur ; le descripteur est aussitôt confié à `OwnedFd`.
        let raw = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                libc::IPPROTO_ICMP,
            )
        };
        if raw < 0 {
            return None;
        }
        // SAFETY: `raw` est un descripteur valide qui n'appartient à personne d'autre.
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        let fd = socket.as_raw_fd();
        let enable: libc::c_int = 1;
        let wait = libc::timeval {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_usec: libc::suseconds_t::from(timeout.subsec_micros() as i32),
        };
        let mut address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        address.sin_family = libc::AF_INET as libc::sa_family_t;
        address.sin_addr.s_addr = u32::from(ip).to_be();
        // Type 8 (écho) ; le noyau remplit l'identifiant et la somme de contrôle.
        let request = [8u8, 0, 0, 0, 0, 0, 0, 1];
        // SAFETY: chaque pointeur désigne une valeur vivante, de la taille passée ; `connect`
        // garantit que seules les réponses de `ip` arrivent.
        let sent = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_RECVTTL,
                (&raw const enable).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0
                && libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&raw const wait).cast(),
                    std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                ) == 0
                && libc::connect(
                    fd,
                    (&raw const address).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                ) == 0
                && libc::send(fd, request.as_ptr().cast(), request.len(), 0) > 0
        };
        if !sent {
            return None;
        }
        let mut data = [0u8; 256];
        let mut control = [0u64; 8];
        let mut vector = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: data.len(),
        };
        // SAFETY: `msghdr` accepte des zéros pour les champs inutilisés.
        let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
        header.msg_iov = &raw mut vector;
        header.msg_iovlen = 1;
        header.msg_control = control.as_mut_ptr().cast();
        header.msg_controllen = std::mem::size_of_val(&control) as _;
        // SAFETY: `header` désigne des tampons vivants pendant l'appel.
        if unsafe { libc::recvmsg(fd, &raw mut header, 0) } < 0 {
            return None;
        }
        // SAFETY: parcours des messages auxiliaires écrits par le noyau dans `control`.
        unsafe {
            let mut message = libc::CMSG_FIRSTHDR(&raw const header);
            while !message.is_null() {
                if (*message).cmsg_level == libc::IPPROTO_IP && (*message).cmsg_type == libc::IP_TTL
                {
                    let value = std::ptr::read_unaligned(libc::CMSG_DATA(message).cast::<i32>());
                    return u8::try_from(value).ok();
                }
                message = libc::CMSG_NXTHDR(&raw const header, message);
            }
        }
        None
    }

    /// Seule une réponse d'écho prouve que l'hôte est là : surge-ping rend aussi, rangées sous
    /// l'adresse visée, les erreurs ICMP qui citent notre requête (« hôte injoignable » envoyé
    /// par un routeur ou par la machine elle-même quand l'ARP n'aboutit pas).
    pub(super) fn is_echo_reply(packet: &IcmpPacket) -> bool {
        match packet {
            IcmpPacket::V4(packet) => packet.get_icmp_type().0 == 0,
            IcmpPacket::V6(packet) => packet.get_icmpv6_type().0 == 129,
        }
    }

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
                Ok((packet, rtt)) => Ok(is_echo_reply(&packet).then_some(rtt)),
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

    pub(super) fn ttl_blocking(ip: Ipv4Addr, timeout: Duration) -> Option<u8> {
        let (answer, _) = send_blocking(ip, None, timeout).ok()??;
        (answer.Status == IP_SUCCESS).then_some(answer.Options.Ttl)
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::net::Ipv4Addr;

    use socket2::Type;
    use surge_ping::{IcmpPacket, Icmpv4Packet, SurgeError};

    use super::system::is_echo_reply;

    const ME: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const TARGET: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);

    /// Message ICMP tel que le rend un socket SOCK_DGRAM, sans en-tête IP.
    fn decode(icmp: &[u8], from: Ipv4Addr) -> Result<IcmpPacket, SurgeError> {
        Icmpv4Packet::decode(icmp, Type::DGRAM, from, ME).map(IcmpPacket::V4)
    }

    #[test]
    fn echo_reply_proves_the_host_is_up() {
        let reply = [0, 0, 0, 0, 0x12, 0x34, 0, 7, 0x4E, 0x4E];
        assert!(is_echo_reply(&decode(&reply, TARGET).unwrap()));
    }

    #[test]
    fn host_unreachable_about_the_target_is_not_a_reply() {
        // « Hôte injoignable » envoyé par la machine locale quand l'ARP n'aboutit pas : il cite
        // l'en-tête de la requête vers TARGET, et surge-ping le range sous TARGET.
        let mut error = vec![3, 1, 0, 0, 0, 0, 0, 0];
        error.extend([0x45, 0, 0, 60, 0, 0, 0x40, 0, 64, 1, 0, 0]);
        error.extend(ME.octets());
        error.extend(TARGET.octets());
        error.extend([8, 0, 0, 0, 0x12, 0x34, 0, 7]);
        let packet = decode(&error, ME).unwrap();
        assert!(matches!(&packet, IcmpPacket::V4(v4) if v4.get_real_dest() == TARGET));
        assert!(!is_echo_reply(&packet));
    }
}
