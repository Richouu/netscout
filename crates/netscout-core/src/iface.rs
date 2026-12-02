//! Interfaces réseau locales et choix de l'interface active.

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use serde::Serialize;

use crate::mac::MacAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceKind {
    Loopback,
    Ethernet,
    Wifi,
    /// Pont, conteneur, machine virtuelle ou VPN.
    Virtual,
}

#[derive(Clone, Debug, Serialize)]
pub struct NetInterface {
    pub name: String,
    pub index: u32,
    pub kind: InterfaceKind,
    pub mac: Option<MacAddr>,
    /// Adresses de l'interface, avec leur préfixe (`192.168.1.73/24`).
    pub networks: Vec<Ipv4Net>,
    pub gateway: Option<Ipv4Addr>,
    pub is_up: bool,
    pub is_default: bool,
}

impl NetInterface {
    /// Réseau à proposer dans la barre de saisie.
    pub fn suggested_network(&self) -> Option<Ipv4Net> {
        self.networks.first().map(Ipv4Net::trunc)
    }
}

/// Adresse de cet ordinateur sur l'une de ses interfaces.
pub fn is_local_address(interfaces: &[NetInterface], ip: Ipv4Addr) -> bool {
    interfaces
        .iter()
        .flat_map(|interface| &interface.networks)
        .any(|network| network.addr() == ip)
}

/// Liste les interfaces du système.
pub fn list_interfaces() -> Vec<NetInterface> {
    netdev::get_interfaces()
        .into_iter()
        .map(|interface| {
            let kind = kind_of(&interface);
            NetInterface {
                index: interface.index,
                kind,
                mac: interface
                    .mac_addr
                    .map(|mac| MacAddr::new(mac.octets()))
                    .filter(|mac| !mac.is_zero()),
                networks: interface.ipv4.clone(),
                gateway: interface
                    .gateway
                    .as_ref()
                    .and_then(|gateway| gateway.ipv4.first().copied()),
                is_up: interface.is_up() && interface.is_running(),
                is_default: interface.default,
                // Sous Windows, `name` est un GUID : on montre « Ethernet », « Wi-Fi »…
                name: interface.friendly_name.unwrap_or(interface.name),
            }
        })
        .collect()
}

/// Choisit l'interface à scanner par défaut, ou `None` s'il n'y en a aucune d'active.
///
/// Une interface physique passe avant un VPN qui porterait la route par défaut : c'est le
/// réseau local que l'on veut explorer, pas le tunnel.
pub fn pick_active(interfaces: &[NetInterface]) -> Option<&NetInterface> {
    interfaces
        .iter()
        .filter(|i| i.is_up && !i.networks.is_empty() && i.kind != InterfaceKind::Loopback)
        .max_by_key(|i| {
            let physical = i.kind != InterfaceKind::Virtual;
            (physical && i.gateway.is_some(), i.is_default, physical)
        })
}

#[cfg(not(windows))]
fn kind_of(interface: &netdev::Interface) -> InterfaceKind {
    classify(
        &interface.name,
        interface.is_loopback(),
        interface.is_point_to_point(),
    )
}

/// Sous Windows le nom ne dit rien du type : on lit le type d'adaptateur et sa description
/// (« Hyper-V Virtual Ethernet Adapter », « VirtualBox Host-Only »…).
#[cfg(windows)]
fn kind_of(interface: &netdev::Interface) -> InterfaceKind {
    use netdev::interface::types::InterfaceType;
    const VIRTUAL_HINTS: [&str; 8] = [
        "virtual",
        "hyper-v",
        "vethernet",
        "vmware",
        "virtualbox",
        "tap-",
        "wireguard",
        "tailscale",
    ];
    let description = interface
        .description
        .as_deref()
        .unwrap_or_default()
        .to_lowercase();
    let friendly = interface
        .friendly_name
        .as_deref()
        .unwrap_or_default()
        .to_lowercase();
    if interface.is_loopback() || interface.if_type == InterfaceType::Loopback {
        InterfaceKind::Loopback
    } else if matches!(
        interface.if_type,
        InterfaceType::Tunnel | InterfaceType::Ppp | InterfaceType::ProprietaryVirtual
    ) || VIRTUAL_HINTS
        .iter()
        .any(|hint| description.contains(hint) || friendly.contains(hint))
    {
        InterfaceKind::Virtual
    } else if interface.if_type == InterfaceType::Wireless80211 {
        InterfaceKind::Wifi
    } else {
        InterfaceKind::Ethernet
    }
}

#[cfg_attr(windows, allow(dead_code))]
fn classify(name: &str, is_loopback: bool, is_point_to_point: bool) -> InterfaceKind {
    const VIRTUAL_PREFIXES: [&str; 13] = [
        "docker",
        "br-",
        "veth",
        "virbr",
        "vmnet",
        "vboxnet",
        "tun",
        "tap",
        "wg",
        "tailscale",
        "zt",
        "ppp",
        "podman",
    ];
    if is_loopback {
        InterfaceKind::Loopback
    } else if is_point_to_point || VIRTUAL_PREFIXES.iter().any(|p| name.starts_with(p)) {
        InterfaceKind::Virtual
    } else if name.starts_with("wl") {
        InterfaceKind::Wifi
    } else {
        InterfaceKind::Ethernet
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interface(name: &str, kind: InterfaceKind, gateway: bool, default: bool) -> NetInterface {
        NetInterface {
            name: name.to_owned(),
            index: 1,
            kind,
            mac: None,
            networks: vec!["192.168.1.73/24".parse().unwrap()],
            gateway: gateway.then_some(Ipv4Addr::new(192, 168, 1, 254)),
            is_up: true,
            is_default: default,
        }
    }

    #[test]
    fn classifies_by_name() {
        assert_eq!(classify("lo", true, false), InterfaceKind::Loopback);
        assert_eq!(classify("enp6s0", false, false), InterfaceKind::Ethernet);
        assert_eq!(classify("wlan0", false, false), InterfaceKind::Wifi);
        assert_eq!(classify("docker0", false, false), InterfaceKind::Virtual);
        assert_eq!(classify("anything", false, true), InterfaceKind::Virtual);
    }

    #[test]
    fn prefers_physical_interface_over_vpn_default_route() {
        let interfaces = [
            interface("wg0", InterfaceKind::Virtual, true, true),
            interface("enp6s0", InterfaceKind::Ethernet, true, false),
            interface("docker0", InterfaceKind::Virtual, false, false),
        ];
        assert_eq!(pick_active(&interfaces).unwrap().name, "enp6s0");
    }

    #[test]
    fn ignores_loopback_down_and_addressless() {
        let mut down = interface("enp1s0", InterfaceKind::Ethernet, true, true);
        down.is_up = false;
        let mut bare = interface("enp2s0", InterfaceKind::Ethernet, false, false);
        bare.networks.clear();
        let interfaces = [
            down,
            bare,
            interface("lo", InterfaceKind::Loopback, false, false),
        ];
        assert!(pick_active(&interfaces).is_none());
    }

    #[test]
    fn suggested_network_clears_host_bits() {
        let eth = interface("enp6s0", InterfaceKind::Ethernet, true, true);
        assert_eq!(
            eth.suggested_network().unwrap().to_string(),
            "192.168.1.0/24"
        );
    }
}
