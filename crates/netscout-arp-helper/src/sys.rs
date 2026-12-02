//! Appels système : interface, socket AF_PACKET et abandon des privilèges.

use std::ffi::{CStr, CString};
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use super::frame::Mac;
use super::targets::LocalNet;

/// Ce que l'helper doit savoir de l'interface.
pub struct Interface {
    pub index: u32,
    pub mac: Mac,
    pub networks: Vec<LocalNet>,
}

pub fn interface(name: &str) -> Result<Interface, String> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.contains(['/', '\0']) {
        return Err(format!("nom d'interface invalide : {name}"));
    }
    let c_name = CString::new(name).map_err(|_| format!("nom d'interface invalide : {name}"))?;
    // SAFETY: `c_name` est une chaîne C valide terminée par zéro.
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if index == 0 {
        return Err(format!("interface inconnue : {name}"));
    }

    let mut mac = None;
    let mut networks = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` remplit `list`, libérée plus bas par `freeifaddrs`.
    if unsafe { libc::getifaddrs(&raw mut list) } != 0 {
        return Err(format!(
            "liste des interfaces illisible : {}",
            io::Error::last_os_error()
        ));
    }
    let mut cursor = list;
    while !cursor.is_null() {
        // SAFETY: `cursor` parcourt la liste chaînée renvoyée par `getifaddrs`, encore valide.
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        // SAFETY: `ifa_name` est une chaîne C valide pour toute entrée de la liste.
        let entry_name = unsafe { CStr::from_ptr(entry.ifa_name) };
        if entry_name.to_bytes() != name.as_bytes() || entry.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: `ifa_addr` est non nul ; on lit seulement la famille, commune à tous les sockaddr.
        let family = i32::from(unsafe { (*entry.ifa_addr).sa_family });
        if family == libc::AF_PACKET {
            // SAFETY: la famille AF_PACKET garantit une structure `sockaddr_ll`.
            let link = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_ll>() };
            if link.sll_halen == 6 {
                let mut bytes = [0u8; 6];
                bytes.copy_from_slice(&link.sll_addr[..6]);
                mac = Some(bytes);
            }
        } else if family == libc::AF_INET && !entry.ifa_netmask.is_null() {
            // SAFETY: la famille AF_INET garantit des structures `sockaddr_in`.
            let (address, mask) = unsafe {
                (
                    &*entry.ifa_addr.cast::<libc::sockaddr_in>(),
                    &*entry.ifa_netmask.cast::<libc::sockaddr_in>(),
                )
            };
            networks.push(LocalNet {
                address: Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)),
                prefix: u32::from_be(mask.sin_addr.s_addr).count_ones() as u8,
            });
        }
    }
    // SAFETY: `list` vient de `getifaddrs` et n'est plus utilisée après.
    unsafe { libc::freeifaddrs(list) };

    let mac = mac
        .filter(|mac| *mac != [0; 6])
        .ok_or_else(|| format!("{name} n'a pas d'adresse MAC (interface non Ethernet)"))?;
    if networks.is_empty() {
        return Err(format!("{name} n'a pas d'adresse IPv4"));
    }
    Ok(Interface {
        index,
        mac,
        networks,
    })
}

/// Socket brute AF_PACKET (ARP, ou IPv4 pour DHCP) liée à l'interface, non bloquante.
pub struct ArpSocket {
    fd: OwnedFd,
}

/// L'ouverture a échoué faute de `CAP_NET_RAW`.
pub fn is_permission_error(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EPERM | libc::EACCES))
}

impl ArpSocket {
    pub fn open(index: Option<u32>, ethertype: u16) -> io::Result<Self> {
        let protocol = i32::from(ethertype.to_be());
        // SAFETY: appel système sans pointeur ; le descripteur est aussitôt confié à `OwnedFd`.
        let raw = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                protocol,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` est un descripteur valide qui n'appartient à personne d'autre.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        if let Some(index) = index {
            // SAFETY: `sockaddr_ll` est une structure C pour laquelle des zéros sont valides.
            let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            address.sll_family = libc::AF_PACKET as u16;
            address.sll_protocol = ethertype.to_be();
            address.sll_ifindex =
                i32::try_from(index).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            // SAFETY: `address` vit pendant l'appel et la taille passée est la sienne.
            let result = unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&raw const address).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
                )
            };
            if result != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self { fd })
    }

    pub fn send(&self, frame: &[u8]) -> io::Result<()> {
        // SAFETY: `frame` est valide en lecture sur toute sa longueur pendant l'appel.
        let sent =
            unsafe { libc::send(self.fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Une trame reçue, ou `None` s'il n'y en a pas en attente.
    pub fn receive(&self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
        // SAFETY: `buffer` est valide en écriture sur toute sa longueur pendant l'appel.
        let len = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
            )
        };
        if len < 0 {
            let error = io::Error::last_os_error();
            return match error.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(None),
                _ => Err(error),
            };
        }
        Ok(Some(len as usize))
    }

    /// Attend qu'une trame arrive, au plus `timeout`.
    pub fn wait(&self, timeout: Duration) -> io::Result<()> {
        let mut poll = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        // SAFETY: `poll` pointe sur une seule structure valide pendant l'appel.
        let result = unsafe { libc::poll(&raw mut poll, 1, millis) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        Ok(())
    }
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

/// Abandonne toutes les capacités et interdit d'en regagner : une fois la socket ouverte,
/// l'helper n'a plus aucun privilège.
pub fn drop_privileges() -> io::Result<()> {
    // SAFETY: `prctl` avec des arguments entiers, sans pointeur.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [CapData::default(); 2];
    // SAFETY: `header` et `data` ont la disposition attendue par `capset` (version 3 : deux
    // blocs de données) et vivent pendant l'appel.
    let result = unsafe { libc::syscall(libc::SYS_capset, &raw mut header, data.as_ptr()) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
