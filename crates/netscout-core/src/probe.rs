//! Sondes de présence sans privilège : ping ICMP, puis repli sur des connexions TCP.

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::host::Detection;
use crate::icmp::IcmpClient;

/// Preuve qu'un hôte répond.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Alive {
    pub detection: Detection,
    pub rtt: Duration,
}

/// Paramètres communs aux sondes d'un scan.
#[derive(Clone, Debug)]
pub struct ProbeContext {
    pub timeout: Duration,
    pub icmp_attempts: u8,
    pub tcp_ports: Arc<[u16]>,
    /// Limite les connexions TCP simultanées de tout le scan.
    pub sockets: Arc<Semaphore>,
}

/// Sonde d'un hôte, remplaçable dans les tests.
pub trait Prober: Send + Sync + 'static {
    fn probe(&self, ip: Ipv4Addr, ctx: &ProbeContext)
    -> impl Future<Output = Option<Alive>> + Send;
}

/// Sonde réelle du système.
pub struct SystemProber {
    icmp: Option<IcmpClient>,
}

impl SystemProber {
    /// Doit être appelé depuis un runtime tokio. Si le ping est interdit
    /// (`net.ipv4.ping_group_range` sous Linux), seules les sondes TCP restent actives.
    pub fn new() -> Self {
        let icmp = match IcmpClient::new() {
            Ok(client) => Some(client),
            Err(error) => {
                tracing::warn!(%error, "repli sur les sondes TCP");
                None
            }
        };
        Self { icmp }
    }

    pub fn icmp_available(&self) -> bool {
        self.icmp.is_some()
    }

    async fn ping(&self, ip: Ipv4Addr, ctx: &ProbeContext) -> Option<Alive> {
        let client = self.icmp.as_ref()?;
        for attempt in 0..ctx.icmp_attempts {
            match client.echo(ip, u16::from(attempt), ctx.timeout).await {
                Ok(Some(rtt)) => {
                    return Some(Alive {
                        detection: Detection::Icmp,
                        rtt,
                    });
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::debug!(%ip, %error, "ping");
                    return None;
                }
            }
        }
        None
    }
}

impl Default for SystemProber {
    fn default() -> Self {
        Self::new()
    }
}

impl Prober for SystemProber {
    async fn probe(&self, ip: Ipv4Addr, ctx: &ProbeContext) -> Option<Alive> {
        match self.ping(ip, ctx).await {
            Some(alive) => Some(alive),
            None => tcp_probe(ip, ctx).await,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TcpVerdict {
    Open,
    /// Le port est fermé, mais le refus vient bien de l'hôte : il est vivant.
    Refused,
    /// Le noyau sait que l'hôte est injoignable, inutile d'essayer d'autres ports.
    Unreachable,
    Inconclusive,
}

pub(crate) fn classify_connect<T>(result: &io::Result<T>) -> TcpVerdict {
    match result {
        Ok(_) => TcpVerdict::Open,
        Err(error) => match error.kind() {
            io::ErrorKind::ConnectionRefused => TcpVerdict::Refused,
            io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => {
                TcpVerdict::Unreachable
            }
            _ => TcpVerdict::Inconclusive,
        },
    }
}

/// Connexion d'une sonde. Windows renvoie le SYN après un refus (RST), quatre fois à 500 ms
/// d'écart : un port fermé n'y était signalé qu'au bout de 2 s, après le délai de la sonde, et
/// l'hôte qui refuse la connexion passait pour muet. Sans ces nouvelles tentatives, comme le
/// font libuv et Chromium, le refus arrive aussitôt.
pub(crate) async fn connect(address: SocketAddr) -> io::Result<TcpStream> {
    let socket = TcpSocket::new_v4()?;
    #[cfg(windows)]
    no_syn_retransmissions(&socket);
    socket.connect(address).await
}

#[cfg(windows)]
fn no_syn_retransmissions(socket: &TcpSocket) {
    use std::os::windows::io::AsRawSocket;

    use windows_sys::Win32::Networking::WinSock::{
        SIO_TCP_INITIAL_RTO, TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS, TCP_INITIAL_RTO_PARAMETERS,
        WSAIoctl,
    };

    let parameters = TCP_INITIAL_RTO_PARAMETERS {
        Rtt: TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS,
        // Même valeur, réduite à un octet comme dans libuv (le champ est un UCHAR).
        MaxSynRetransmissions: 0xFE,
    };
    let mut returned = 0u32;
    // SAFETY : socket ouverte ; `parameters` et `returned` vivent pendant l'appel synchrone.
    let status = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_TCP_INITIAL_RTO,
            std::ptr::from_ref(&parameters).cast(),
            std::mem::size_of::<TCP_INITIAL_RTO_PARAMETERS>() as u32,
            std::ptr::null_mut(),
            0,
            &raw mut returned,
            std::ptr::null_mut(),
            None,
        )
    };
    if status != 0 {
        tracing::debug!("SIO_TCP_INITIAL_RTO refusé : refus TCP détectés plus lentement");
    }
}

/// Essaie les ports en parallèle et s'arrête dès la première réponse ;
/// quitter la fonction annule les connexions restantes.
pub(crate) async fn tcp_probe(ip: Ipv4Addr, ctx: &ProbeContext) -> Option<Alive> {
    let mut attempts = JoinSet::new();
    for &port in ctx.tcp_ports.iter() {
        let sockets = Arc::clone(&ctx.sockets);
        let timeout = ctx.timeout;
        attempts.spawn(async move {
            let _permit = sockets.acquire_owned().await.ok()?;
            let started = Instant::now();
            let address = SocketAddr::from((ip, port));
            let result = tokio::time::timeout(timeout, connect(address)).await.ok()?;
            Some((classify_connect(&result), port, started.elapsed()))
        });
    }
    while let Some(attempt) = attempts.join_next().await {
        match attempt {
            Ok(Some((verdict @ (TcpVerdict::Open | TcpVerdict::Refused), port, rtt))) => {
                return Some(Alive {
                    detection: Detection::Tcp {
                        port,
                        open: verdict == TcpVerdict::Open,
                    },
                    rtt,
                });
            }
            Ok(Some((TcpVerdict::Unreachable, ..))) => return None,
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn context(ports: &[u16]) -> ProbeContext {
        ProbeContext {
            timeout: Duration::from_millis(500),
            icmp_attempts: 1,
            tcp_ports: ports.into(),
            sockets: Arc::new(Semaphore::new(16)),
        }
    }

    #[test]
    fn classifies_connect_errors() {
        let verdict = |kind: io::ErrorKind| classify_connect::<()>(&Err(kind.into()));
        assert_eq!(classify_connect(&Ok(())), TcpVerdict::Open);
        assert_eq!(
            verdict(io::ErrorKind::ConnectionRefused),
            TcpVerdict::Refused
        );
        assert_eq!(
            verdict(io::ErrorKind::HostUnreachable),
            TcpVerdict::Unreachable
        );
        assert_eq!(
            verdict(io::ErrorKind::NetworkUnreachable),
            TcpVerdict::Unreachable
        );
        assert_eq!(
            verdict(io::ErrorKind::PermissionDenied),
            TcpVerdict::Inconclusive
        );
    }

    #[tokio::test]
    async fn open_port_means_alive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let alive = tcp_probe(Ipv4Addr::LOCALHOST, &context(&[port]))
            .await
            .unwrap();
        assert_eq!(alive.detection, Detection::Tcp { port, open: true });
    }

    #[tokio::test]
    async fn refused_port_means_alive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let alive = tcp_probe(Ipv4Addr::LOCALHOST, &context(&[port]))
            .await
            .unwrap();
        assert_eq!(alive.detection, Detection::Tcp { port, open: false });
    }

    #[tokio::test]
    async fn no_ports_means_unknown() {
        assert!(
            tcp_probe(Ipv4Addr::LOCALHOST, &context(&[]))
                .await
                .is_none()
        );
    }
}
