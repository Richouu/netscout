//! `netscout-arp-helper` : balayage ARP d'un réseau local.
//!
//! Seul binaire de NetScout à porter `cap_net_raw` (`setcap cap_net_raw+ep`). Il ouvre sa socket,
//! abandonne aussitôt tout privilège, puis envoie des requêtes ARP aux seules adresses des
//! réseaux de l'interface indiquée. Chaque réponse sort sur stdout, une ligne JSON par hôte :
//! `{"ip":"192.168.1.10","mac":"aa:bb:cc:dd:ee:ff","rtt_us":412}`.
//!
//! Usage :
//!   netscout-arp-helper --check
//!   netscout-arp-helper --interface enp6s0 [--timeout-ms 1000] 192.168.1.1-192.168.1.254 …
//!
//! Codes de sortie : 0 réussite, 1 erreur d'usage ou réseau, 2 privilège `CAP_NET_RAW` absent.

#[cfg(target_os = "linux")]
mod helper;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    helper::main()
}

/// Ailleurs que sous Linux, le mode ARP passe par le système (`SendARP` sous Windows).
#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("netscout-arp-helper ne sert que sous Linux.");
    std::process::ExitCode::FAILURE
}
