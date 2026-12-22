//! Fiche du réseau de l'interface active : passerelle, DNS, serveur DHCP, débit du lien et
//! Wi-Fi. Tout est lu sur cet ordinateur, sans rien envoyer sur le réseau, sauf l'IP publique
//! ([`public_ip`]), demandée seulement quand l'utilisateur l'a activée.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use ipnet::Ipv4Net;
use serde::Serialize;

use crate::i18n::{self, tr, trf};
use crate::iface::{InterfaceKind, NetInterface};
use crate::mac::MacAddr;

/// Délai de chaque programme interrogé (nmcli, iw, resolvectl) et de la requête d'IP publique.
const TIMEOUT: Duration = Duration::from_secs(3);

/// Serveur DNS qui répond à `myip.opendns.com` par l'adresse publique de celui qui demande.
pub const PUBLIC_IP_RESOLVER: Ipv4Addr = Ipv4Addr::new(208, 67, 222, 222);

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NetworkSheet {
    pub interface: String,
    pub kind: InterfaceKind,
    pub address: Option<Ipv4Net>,
    pub gateway: Option<Ipv4Addr>,
    pub gateway_mac: Option<MacAddr>,
    pub dns: Vec<IpAddr>,
    pub dhcp: Dhcp,
    /// Débit négocié du lien, en bit/s.
    pub link_bps: Option<u64>,
    pub wifi: Option<WifiLink>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "mode", content = "server")]
pub enum Dhcp {
    Server(Ipv4Addr),
    /// Adresse configurée à la main.
    Static,
    Unknown,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct WifiLink {
    pub ssid: Option<String>,
    /// Linux donne le signal en dBm, Windows en pourcentage.
    pub signal_dbm: Option<i32>,
    pub signal_percent: Option<u8>,
}

impl WifiLink {
    /// « −56 dBm, bon » ou « 78 %, bon ».
    pub fn signal_label(&self) -> Option<String> {
        let (value, quality) = match (self.signal_dbm, self.signal_percent) {
            (Some(dbm), _) => (
                format!("{} dBm", dbm.to_string().replace('-', "−")),
                match dbm {
                    -55.. => tr("excellent"),
                    -67..=-56 => tr("bon"),
                    -75..=-68 => tr("moyen"),
                    _ => tr("faible"),
                },
            ),
            (None, Some(percent)) => (
                format!("{percent} %"),
                match percent {
                    80.. => tr("excellent"),
                    60..=79 => tr("bon"),
                    40..=59 => tr("moyen"),
                    _ => tr("faible"),
                },
            ),
            (None, None) => return None,
        };
        Some(format!("{value}, {quality}"))
    }
}

impl NetworkSheet {
    /// Lignes de la fiche, dans l'ordre d'affichage, avec « inconnu » pour ce qui manque.
    pub fn rows(&self) -> Vec<(&'static str, String)> {
        let unknown = || tr("inconnu").to_owned();
        let kind = match self.kind {
            InterfaceKind::Ethernet => "Ethernet",
            InterfaceKind::Wifi => "Wi-Fi",
            InterfaceKind::Virtual => tr("virtuelle"),
            InterfaceKind::Loopback => tr("boucle locale"),
        };
        let mut rows = vec![
            (tr("Interface"), format!("{} ({kind})", self.interface)),
            (
                tr("Adresse"),
                self.address
                    .map_or_else(unknown, |address| address.to_string()),
            ),
            (
                tr("Passerelle"),
                match (self.gateway, self.gateway_mac) {
                    (Some(gateway), Some(mac)) => format!("{gateway} ({mac})"),
                    (Some(gateway), None) => gateway.to_string(),
                    (None, _) => tr("aucune").to_owned(),
                },
            ),
            (
                "DNS",
                if self.dns.is_empty() {
                    unknown()
                } else {
                    let dns: Vec<String> = self.dns.iter().map(ToString::to_string).collect();
                    dns.join(", ")
                },
            ),
            (
                tr("Serveur DHCP"),
                match self.dhcp {
                    Dhcp::Server(server) => server.to_string(),
                    Dhcp::Static => tr("aucun (adresse fixe)").to_owned(),
                    Dhcp::Unknown => unknown(),
                },
            ),
            (
                tr("Débit du lien"),
                self.link_bps.map_or_else(unknown, format_speed),
            ),
        ];
        if let Some(wifi) = &self.wifi {
            let ssid = wifi.ssid.as_ref().map_or_else(
                || tr("réseau inconnu").to_owned(),
                |ssid| trf("« {} »", &[ssid]),
            );
            let signal = wifi.signal_label().map_or_else(
                || tr("signal inconnu").to_owned(),
                |signal| trf("signal {}", &[&signal]),
            );
            rows.push(("Wi-Fi", format!("{ssid}, {signal}")));
        }
        rows
    }
}

/// « 100 Mbit/s », « 1 Gbit/s », « 2,5 Gbit/s », « 867 Mbit/s ».
pub fn format_speed(bps: u64) -> String {
    let mbps = bps as f64 / 1e6;
    if mbps >= 1000.0 {
        let gbps = format!("{:.1}", mbps / 1000.0);
        let gbps = i18n::decimal(gbps.strip_suffix(".0").unwrap_or(&gbps));
        format!("{gbps} Gbit/s")
    } else {
        format!("{mbps:.0} Mbit/s")
    }
}

/// Lit la fiche de l'interface. Ne bloque jamais plus de quelques secondes.
pub async fn read(interface: &NetInterface) -> NetworkSheet {
    let index = interface.index;
    let system = tokio::task::spawn_blocking(move || {
        netdev::get_interfaces()
            .into_iter()
            .find(|candidate| candidate.index == index)
    })
    .await
    .ok()
    .flatten();
    let mut sheet = NetworkSheet {
        interface: interface.name.clone(),
        kind: interface.kind,
        address: interface.networks.first().copied(),
        gateway: interface.gateway,
        gateway_mac: None,
        dns: Vec::new(),
        dhcp: Dhcp::Unknown,
        link_bps: None,
        wifi: None,
    };
    let mut system_name = interface.name.clone();
    if let Some(system) = system {
        sheet.gateway_mac = system
            .gateway
            .as_ref()
            .map(|gateway| MacAddr::new(gateway.mac_addr.octets()))
            .filter(|mac| !mac.is_zero());
        sheet.dns = system.dns_servers.clone();
        sheet.link_bps = system
            .transmit_speed
            .or(system.receive_speed)
            .filter(|bps| *bps > 0);
        system_name = system.name;
    }
    sys::complete(&mut sheet, &system_name, index).await;
    sheet
}

/// Adresse publique, demandée à un serveur DNS d'OpenDNS : une seule requête DNS sur internet.
pub async fn public_ip() -> Result<Ipv4Addr, String> {
    use hickory_resolver::Resolver;
    use hickory_resolver::config::{NameServerConfig, ResolverConfig};
    use hickory_resolver::net::runtime::TokioRuntimeProvider;
    use hickory_resolver::proto::rr::{RData, RecordType};

    let config = ResolverConfig::from_name_servers(vec![NameServerConfig::udp(IpAddr::V4(
        PUBLIC_IP_RESOLVER,
    ))]);
    let mut builder = Resolver::builder_with_config(config, TokioRuntimeProvider::default());
    builder.options_mut().attempts = 1;
    builder.options_mut().cache_size = 0;
    let resolver = builder
        .build()
        .map_err(|error| trf("résolveur indisponible : {}", &[&error]))?;
    let lookup = tokio::time::timeout(TIMEOUT, resolver.lookup("myip.opendns.com.", RecordType::A))
        .await
        .map_err(|_| tr("pas de réponse d'internet").to_owned())?
        .map_err(|error| trf("échec de la requête : {}", &[&error]))?;
    lookup
        .answers()
        .iter()
        .find_map(|record| match &record.data {
            RData::A(address) => Some(address.0),
            _ => None,
        })
        .ok_or_else(|| tr("réponse sans adresse").to_owned())
}

/// Lance un programme et rend sa sortie, ou `None` s'il manque, échoue ou dépasse le délai.
#[cfg(target_os = "linux")]
async fn output(program: &str, args: &[&str]) -> Option<String> {
    let path = which::which(program).ok()?;
    let child = tokio::process::Command::new(path)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(TIMEOUT, child).await.ok()?.ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(target_os = "linux")]
mod sys {
    use super::{NetworkSheet, WifiLink, output};
    use crate::iface::InterfaceKind;

    /// NetworkManager d'abord (DNS réels et bail DHCP) ; sinon systemd-resolved et le bail de
    /// systemd-networkd. Le Wi-Fi vient de `iw`, ou à défaut de /proc/net/wireless.
    pub(super) async fn complete(sheet: &mut NetworkSheet, name: &str, index: u32) {
        let nm = output(
            "nmcli",
            &[
                "-t",
                "-f",
                "IP4.ADDRESS,IP4.DNS,DHCP4.OPTION",
                "device",
                "show",
                name,
            ],
        )
        .await
        .map(|text| super::parse_nmcli(&text));
        if let Some(nm) = nm.filter(|nm| nm.addressed) {
            if !nm.dns.is_empty() {
                sheet.dns = nm.dns;
            }
            sheet.dhcp = nm.dhcp;
        } else {
            if let Some(dns) = output("resolvectl", &["dns", name])
                .await
                .map(|text| super::parse_resolvectl(&text))
                .filter(|dns| !dns.is_empty())
            {
                sheet.dns = dns;
            }
            if let Ok(lease) = std::fs::read_to_string(format!("/run/systemd/netif/leases/{index}"))
            {
                sheet.dhcp = super::parse_networkd_lease(&lease);
            }
        }
        sheet.dns.retain(|dns| !dns.is_loopback());
        if sheet.kind != InterfaceKind::Wifi {
            return;
        }
        let iw = output("iw", &["dev", name, "link"])
            .await
            .and_then(|text| super::parse_iw_link(&text));
        sheet.wifi = match iw {
            Some((wifi, bps)) => {
                sheet.link_bps = bps.or(sheet.link_bps);
                Some(wifi)
            }
            None => std::fs::read_to_string("/proc/net/wireless")
                .ok()
                .and_then(|text| super::parse_proc_wireless(&text, name))
                .map(|signal_dbm| WifiLink {
                    signal_dbm: Some(signal_dbm),
                    ..WifiLink::default()
                }),
        };
    }
}

#[cfg(windows)]
mod sys {
    use std::ffi::c_void;
    use std::mem::transmute;
    use std::net::Ipv4Addr;
    use std::sync::OnceLock;

    use windows_sys::Win32::Foundation::{HANDLE, HMODULE};
    use windows_sys::Win32::NetworkManagement::WiFi::{
        WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST, WLAN_INTF_OPCODE,
        WLAN_OPCODE_VALUE_TYPE, wlan_intf_opcode_current_connection,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows_sys::core::{GUID, PCSTR, PCWSTR};
    use windows_sys::{s, w};

    use super::{Dhcp, NetworkSheet, WifiLink};
    use crate::iface::InterfaceKind;

    pub(super) async fn complete(sheet: &mut NetworkSheet, name: &str, index: u32) {
        let name = name.to_owned();
        let wifi = sheet.kind == InterfaceKind::Wifi;
        let read = tokio::task::spawn_blocking(move || {
            (dhcp(index), if wifi { wlan(&name) } else { None })
        })
        .await;
        if let Ok((dhcp, wlan)) = read {
            sheet.dhcp = dhcp;
            sheet.wifi = wlan;
        }
    }

    /// Serveur DHCP de l'adaptateur, d'après GetAdaptersAddresses.
    fn dhcp(index: u32) -> Dhcp {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
            IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_DHCP_ENABLED,
        };
        use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

        let mut size: u32 = 16 * 1024;
        let mut buffer: Vec<u64> = Vec::new();
        for _ in 0..3 {
            buffer = vec![0; (size as usize).div_ceil(8)];
            // SAFETY: le tampon, aligné sur 8 octets, fait `size` octets.
            let status = unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_INET),
                    GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                    std::ptr::null(),
                    buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &mut size,
                )
            };
            match status {
                0 => break,
                111 => continue,
                _ => return Dhcp::Unknown,
            }
        }
        let mut adapter = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: liste chaînée écrite par GetAdaptersAddresses dans `buffer`, encore vivant.
        unsafe {
            while !adapter.is_null() {
                let current = &*adapter;
                if current.Anonymous1.Anonymous.IfIndex == index {
                    if current.Anonymous2.Flags & IP_ADAPTER_DHCP_ENABLED == 0 {
                        return Dhcp::Static;
                    }
                    let server = current.Dhcpv4Server.lpSockaddr;
                    if server.is_null() || (*server).sa_family != AF_INET {
                        return Dhcp::Unknown;
                    }
                    let server = &*server.cast::<SOCKADDR_IN>();
                    let address = Ipv4Addr::from(u32::from_be(server.sin_addr.S_un.S_addr));
                    return if address.is_unspecified() {
                        Dhcp::Unknown
                    } else {
                        Dhcp::Server(address)
                    };
                }
                adapter = current.Next;
            }
        }
        Dhcp::Unknown
    }

    /// Adresse rendue par GetProcAddress, avant conversion vers la vraie signature.
    type Symbol = unsafe extern "system" fn() -> isize;
    type OpenHandle = unsafe extern "system" fn(u32, *const c_void, *mut u32, *mut HANDLE) -> u32;
    type CloseHandle = unsafe extern "system" fn(HANDLE, *const c_void) -> u32;
    type EnumInterfaces =
        unsafe extern "system" fn(HANDLE, *const c_void, *mut *mut WLAN_INTERFACE_INFO_LIST) -> u32;
    type QueryInterface = unsafe extern "system" fn(
        HANDLE,
        *const GUID,
        WLAN_INTF_OPCODE,
        *const c_void,
        *mut u32,
        *mut *mut c_void,
        *mut WLAN_OPCODE_VALUE_TYPE,
    ) -> u32;
    type FreeMemory = unsafe extern "system" fn(*const c_void);

    /// Fonctions de wlanapi.dll, ouverte à la demande : un Windows Server sans la fonctionnalité
    /// « Service de réseau local sans fil » n'a pas ce fichier, et NetScout ne démarrerait pas
    /// s'il y était lié.
    struct WlanApi {
        open_handle: OpenHandle,
        close_handle: CloseHandle,
        enum_interfaces: EnumInterfaces,
        query_interface: QueryInterface,
        free_memory: FreeMemory,
    }

    impl WlanApi {
        /// `None` quand Windows n'a pas wlanapi.dll.
        fn get() -> Option<&'static Self> {
            static API: OnceLock<Option<WlanApi>> = OnceLock::new();
            API.get_or_init(|| Self::load(w!("wlanapi.dll"))).as_ref()
        }

        fn load(name: PCWSTR) -> Option<Self> {
            let dll = system_library(name)?;
            // SAFETY: `dll` est valide, et chaque fonction est convertie vers sa signature
            // documentée.
            unsafe {
                let symbol = |name: PCSTR| GetProcAddress(dll, name);
                Some(Self {
                    open_handle: transmute::<Symbol, OpenHandle>(symbol(s!("WlanOpenHandle"))?),
                    close_handle: transmute::<Symbol, CloseHandle>(symbol(s!("WlanCloseHandle"))?),
                    enum_interfaces: transmute::<Symbol, EnumInterfaces>(symbol(s!(
                        "WlanEnumInterfaces"
                    ))?),
                    query_interface: transmute::<Symbol, QueryInterface>(symbol(s!(
                        "WlanQueryInterface"
                    ))?),
                    free_memory: transmute::<Symbol, FreeMemory>(symbol(s!("WlanFreeMemory"))?),
                })
            }
        }
    }

    /// Ouvre une DLL de System32, jamais une DLL posée à côté de NetScout ou dans le `PATH`.
    /// Elle reste ouverte jusqu'à la fin du programme, comme les fonctions prises dedans.
    fn system_library(name: PCWSTR) -> Option<HMODULE> {
        // SAFETY: `name` est une chaîne UTF-16 terminée par un zéro.
        let dll =
            unsafe { LoadLibraryExW(name, std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        (!dll.is_null()).then_some(dll)
    }

    /// Réseau et signal de la carte Wi-Fi `name` (GUID de l'adaptateur), par wlanapi.
    fn wlan(name: &str) -> Option<WifiLink> {
        let api = WlanApi::get()?;
        let mut version = 0;
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: appels wlanapi documentés ; chaque mémoire rendue est libérée par
        // WlanFreeMemory et la poignée fermée avant de sortir.
        unsafe {
            if (api.open_handle)(2, std::ptr::null(), &mut version, &mut handle) != 0 {
                return None;
            }
            let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
            let mut found = None;
            if (api.enum_interfaces)(handle, std::ptr::null(), &mut list) == 0 && !list.is_null() {
                let count = (*list).dwNumberOfItems as usize;
                let infos = std::slice::from_raw_parts((*list).InterfaceInfo.as_ptr(), count);
                for info in infos {
                    if !format_guid(&info.InterfaceGuid).eq_ignore_ascii_case(name) {
                        continue;
                    }
                    let mut size = 0;
                    let mut data: *mut c_void = std::ptr::null_mut();
                    if (api.query_interface)(
                        handle,
                        &info.InterfaceGuid,
                        wlan_intf_opcode_current_connection,
                        std::ptr::null(),
                        &mut size,
                        &mut data,
                        std::ptr::null_mut(),
                    ) == 0
                        && !data.is_null()
                    {
                        let attributes = &*data.cast::<WLAN_CONNECTION_ATTRIBUTES>();
                        let association = &attributes.wlanAssociationAttributes;
                        let length = (association.dot11Ssid.uSSIDLength as usize).min(32);
                        let ssid = String::from_utf8_lossy(&association.dot11Ssid.ucSSID[..length]);
                        found = Some(WifiLink {
                            ssid: crate::names::clean(&ssid),
                            signal_dbm: None,
                            signal_percent: u8::try_from(association.wlanSignalQuality.min(100))
                                .ok(),
                        });
                        (api.free_memory)(data);
                    }
                }
                (api.free_memory)(list.cast());
            }
            (api.close_handle)(handle, std::ptr::null());
            found
        }
    }

    fn format_guid(guid: &GUID) -> String {
        format!(
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            guid.data1,
            guid.data2,
            guid.data3,
            guid.data4[0],
            guid.data4[1],
            guid.data4[2],
            guid.data4[3],
            guid.data4[4],
            guid.data4[5],
            guid.data4[6],
            guid.data4[7]
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_missing_wlan_dll_only_removes_the_wifi_details() {
            assert!(WlanApi::load(w!("netscout-dll-absente.dll")).is_none());
            // DLL présente mais sans les fonctions Wi-Fi.
            assert!(WlanApi::load(w!("version.dll")).is_none());
            assert_eq!(
                WlanApi::get().is_some(),
                system32().join("wlanapi.dll").exists()
            );
            assert_eq!(wlan("{00000000-0000-0000-0000-000000000000}"), None);
        }

        /// Une DLL posée à côté de l'exécutable n'est jamais chargée.
        #[test]
        fn dlls_come_from_system32_only() {
            let beside = std::env::current_exe()
                .unwrap()
                .with_file_name("netscout-essai.dll");
            std::fs::copy(system32().join("version.dll"), &beside).unwrap();
            let loaded = system_library(w!("netscout-essai.dll")).is_some();
            let _ = std::fs::remove_file(&beside);
            assert!(!loaded);
            assert!(system_library(w!("version.dll")).is_some());
        }

        fn system32() -> std::path::PathBuf {
            std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32")
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod sys {
    use super::NetworkSheet;

    pub(super) async fn complete(_sheet: &mut NetworkSheet, _name: &str, _index: u32) {}
}

/// Ce que NetworkManager sait de l'interface (`nmcli -t -f IP4.ADDRESS,IP4.DNS,DHCP4.OPTION`).
#[derive(Debug, PartialEq, Eq)]
struct NmDevice {
    /// L'interface a une adresse IPv4 : sans elle, NetworkManager ne gère pas ce réseau.
    addressed: bool,
    dns: Vec<IpAddr>,
    dhcp: Dhcp,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_nmcli(text: &str) -> NmDevice {
    let mut device = NmDevice {
        addressed: false,
        dns: Vec::new(),
        dhcp: Dhcp::Static,
    };
    let mut dhcp_seen = false;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.split('[').next().unwrap_or(key);
        match key {
            "IP4.ADDRESS" => device.addressed = true,
            "IP4.DNS" => device.dns.extend(value.trim().parse::<IpAddr>().ok()),
            "DHCP4.OPTION" => {
                dhcp_seen = true;
                if let Some(server) = value
                    .split_once('=')
                    .filter(|(name, _)| name.trim() == "dhcp_server_identifier")
                    .and_then(|(_, server)| server.trim().parse().ok())
                {
                    device.dhcp = Dhcp::Server(server);
                }
            }
            _ => {}
        }
    }
    if dhcp_seen && device.dhcp == Dhcp::Static {
        device.dhcp = Dhcp::Unknown;
    }
    device
}

/// `resolvectl dns eth0` : « Link 4 (eth0): 1.1.1.1 9.9.9.9 ».
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_resolvectl(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| line.split_once("):"))
        .flat_map(|(_, servers)| servers.split_whitespace())
        .filter_map(|server| server.split('#').next()?.parse().ok())
        .collect()
}

/// Bail de systemd-networkd (/run/systemd/netif/leases/<index>).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_networkd_lease(text: &str) -> Dhcp {
    text.lines()
        .find_map(|line| line.strip_prefix("SERVER_ADDRESS="))
        .and_then(|server| server.trim().parse().ok())
        .map_or(Dhcp::Unknown, Dhcp::Server)
}

/// `iw dev wlan0 link` : réseau, signal et débit d'émission.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_iw_link(text: &str) -> Option<(WifiLink, Option<u64>)> {
    if !text.trim_start().starts_with("Connected to") {
        return None;
    }
    let mut wifi = WifiLink::default();
    let mut bps = None;
    for line in text.lines().map(str::trim) {
        if let Some(ssid) = line.strip_prefix("SSID: ") {
            wifi.ssid = crate::names::clean(ssid);
        } else if let Some(signal) = line.strip_prefix("signal: ") {
            wifi.signal_dbm = signal
                .split_whitespace()
                .next()
                .and_then(|dbm| dbm.parse().ok());
        } else if let Some(rate) = line.strip_prefix("tx bitrate: ") {
            bps = rate
                .split_whitespace()
                .next()
                .and_then(|mbps| mbps.parse::<f64>().ok())
                .map(|mbps| (mbps * 1e6) as u64);
        }
    }
    Some((wifi, bps))
}

/// /proc/net/wireless : niveau du signal (dBm) de l'interface.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_wireless(text: &str, name: &str) -> Option<i32> {
    text.lines().find_map(|line| {
        let (interface, rest) = line.trim().split_once(':')?;
        if interface != name {
            return None;
        }
        let level: f64 = rest
            .split_whitespace()
            .nth(2)?
            .trim_end_matches('.')
            .parse()
            .ok()?;
        (level < 0.0).then_some(level as i32)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sheet() -> NetworkSheet {
        NetworkSheet {
            interface: "eth0".to_owned(),
            kind: InterfaceKind::Ethernet,
            address: Some("192.168.1.73/24".parse().unwrap()),
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            gateway_mac: Some(MacAddr::new([0x10, 0x20, 0x30, 0x40, 0x50, 0x60])),
            dns: vec!["1.1.1.1".parse().unwrap(), "9.9.9.9".parse().unwrap()],
            dhcp: Dhcp::Server(Ipv4Addr::new(192, 168, 1, 1)),
            link_bps: Some(1_000_000_000),
            wifi: None,
        }
    }

    #[test]
    fn speeds_read_like_a_network_card() {
        assert_eq!(format_speed(100_000_000), "100 Mbit/s");
        assert_eq!(format_speed(1_000_000_000), "1 Gbit/s");
        assert_eq!(format_speed(2_500_000_000), "2,5 Gbit/s");
        assert_eq!(format_speed(10_000_000_000), "10 Gbit/s");
        assert_eq!(format_speed(866_700_000), "867 Mbit/s");
    }

    #[test]
    fn signal_has_a_plain_quality() {
        let dbm = |dbm| WifiLink {
            signal_dbm: Some(dbm),
            ..WifiLink::default()
        };
        assert_eq!(dbm(-48).signal_label().unwrap(), "−48 dBm, excellent");
        assert_eq!(dbm(-60).signal_label().unwrap(), "−60 dBm, bon");
        assert_eq!(dbm(-72).signal_label().unwrap(), "−72 dBm, moyen");
        assert_eq!(dbm(-84).signal_label().unwrap(), "−84 dBm, faible");
        let percent = WifiLink {
            signal_percent: Some(78),
            ..WifiLink::default()
        };
        assert_eq!(percent.signal_label().unwrap(), "78 %, bon");
        assert_eq!(WifiLink::default().signal_label(), None);
    }

    #[test]
    fn rows_name_every_field() {
        let rows = sheet().rows();
        let text: Vec<String> = rows.iter().map(|(k, v)| format!("{k} : {v}")).collect();
        assert_eq!(
            text,
            [
                "Interface : eth0 (Ethernet)",
                "Adresse : 192.168.1.73/24",
                "Passerelle : 192.168.1.1 (10:20:30:40:50:60)",
                "DNS : 1.1.1.1, 9.9.9.9",
                "Serveur DHCP : 192.168.1.1",
                "Débit du lien : 1 Gbit/s",
            ]
        );
        let mut wifi = sheet();
        wifi.kind = InterfaceKind::Wifi;
        wifi.dhcp = Dhcp::Static;
        wifi.dns.clear();
        wifi.wifi = Some(WifiLink {
            ssid: Some("Maison".to_owned()),
            signal_dbm: Some(-56),
            signal_percent: None,
        });
        let rows = wifi.rows();
        assert_eq!(rows[3].1, "inconnu");
        assert_eq!(rows[4].1, "aucun (adresse fixe)");
        assert_eq!(
            rows[6],
            ("Wi-Fi", "« Maison », signal −56 dBm, bon".to_owned())
        );
    }

    #[test]
    fn reads_networkmanager() {
        let dhcp = "IP4.ADDRESS[1]:192.168.1.73/24\nIP4.DNS[1]:192.168.1.1\nIP4.DNS[2]:1.1.1.1\n\
            DHCP4.OPTION[1]:broadcast_address = 192.168.1.255\n\
            DHCP4.OPTION[2]:dhcp_server_identifier = 192.168.1.1\n";
        assert_eq!(
            parse_nmcli(dhcp),
            NmDevice {
                addressed: true,
                dns: vec!["192.168.1.1".parse().unwrap(), "1.1.1.1".parse().unwrap()],
                dhcp: Dhcp::Server(Ipv4Addr::new(192, 168, 1, 1)),
            }
        );
        let fixed = parse_nmcli("IP4.ADDRESS[1]:192.168.1.73/24\nIP4.DNS[1]:1.1.1.1\n");
        assert_eq!(fixed.dhcp, Dhcp::Static);
        assert!(!parse_nmcli("").addressed);
        let no_id = parse_nmcli("IP4.ADDRESS[1]:10.0.0.2/24\nDHCP4.OPTION[1]:expiry = 1\n");
        assert_eq!(no_id.dhcp, Dhcp::Unknown);
    }

    #[test]
    fn reads_resolved_and_networkd() {
        assert_eq!(
            parse_resolvectl("Link 4 (eth0): 1.1.1.1 9.9.9.9#dns.quad9.net\n"),
            vec![
                "1.1.1.1".parse::<IpAddr>().unwrap(),
                "9.9.9.9".parse::<IpAddr>().unwrap()
            ]
        );
        assert!(parse_resolvectl("Link 4 (eth0):\n").is_empty());
        assert_eq!(
            parse_networkd_lease(
                "# This is private data.\nADDRESS=10.0.0.5\nSERVER_ADDRESS=10.0.0.1\n"
            ),
            Dhcp::Server(Ipv4Addr::new(10, 0, 0, 1))
        );
        assert_eq!(parse_networkd_lease("ADDRESS=10.0.0.5\n"), Dhcp::Unknown);
    }

    #[test]
    fn reads_wifi_link() {
        let iw = "Connected to aa:bb:cc:dd:ee:ff (on wlan0)\n\tSSID: Maison 5G\n\tfreq: 5180\n\
            \tsignal: -56 dBm\n\ttx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2\n";
        let (wifi, bps) = parse_iw_link(iw).unwrap();
        assert_eq!(wifi.ssid.as_deref(), Some("Maison 5G"));
        assert_eq!(wifi.signal_dbm, Some(-56));
        assert_eq!(bps, Some(866_700_000));
        assert!(parse_iw_link("Not connected.\n").is_none());
        let proc = "Inter-| sta-|   Quality        |   Discarded packets\n \
            face | tus | link level noise |  nwid  crypt\n\
            wlan0: 0000   54.  -56.  -256        0      0      0      0     12        0\n";
        assert_eq!(parse_proc_wireless(proc, "wlan0"), Some(-56));
        assert_eq!(parse_proc_wireless(proc, "wlan1"), None);
        // Le nom du réseau Wi-Fi est choisi par n'importe quel point d'accès voisin.
        let hostile =
            "Connected to aa:bb:cc:dd:ee:ff (on wlan0)\n\tSSID: Box\u{1b}[31m\u{202E}Wifi\n";
        let (wifi, _) = parse_iw_link(hostile).unwrap();
        assert_eq!(wifi.ssid.as_deref(), Some("Box[31mWifi"));
    }
}
