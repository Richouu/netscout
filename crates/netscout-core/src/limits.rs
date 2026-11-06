//! Limite de descripteurs de fichiers du processus.

/// Descripteurs gardés en réserve pour le reste du processus.
#[cfg(unix)]
const RESERVED_DESCRIPTORS: u64 = 64;

/// Windows ne limite pas les sockets par un nombre de descripteurs : seule la concurrence
/// réglée borne le scan.
#[cfg(windows)]
pub fn raise_socket_budget() -> u64 {
    4096
}

/// Relève la limite souple au niveau de la limite dure et renvoie le nombre de sockets
/// utilisables en parallèle. La valeur souple habituelle (1024) briderait un scan rapide.
#[cfg(unix)]
pub fn raise_socket_budget() -> u64 {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` est un `rlimit` valide et exclusif pendant l'appel.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } != 0 {
        return 1024 - RESERVED_DESCRIPTORS;
    }
    if limit.rlim_cur < limit.rlim_max {
        let raised = libc::rlimit {
            rlim_cur: limit.rlim_max,
            rlim_max: limit.rlim_max,
        };
        // SAFETY: `raised` est un `rlimit` valide, seulement lu pendant l'appel.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const raised) } == 0 {
            limit = raised;
        }
    }
    limit.rlim_cur.saturating_sub(RESERVED_DESCRIPTORS).max(16)
}
