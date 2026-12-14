//! Les dates affichées par la CLI sont à l'heure locale, pas en UTC.

#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn watch_prints_local_time() {
    let home = std::env::temp_dir().join(format!("netscout-local-time-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    // Fuseau fixe UTC+14, sans heure d'été : jamais confondu avec UTC.
    let mut child = Command::new(env!("CARGO_BIN_EXE_netscout-cli"))
        .args(["watch", "127.0.0.1/32", "--lang", "fr"])
        .env("TZ", "UTC-14")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let line = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .find(|line| line.contains("démarrée"));
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&home);

    let line = line.expect("ligne de démarrage");
    let clock = line.split_whitespace().nth(1).expect("date puis heure");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expected = i64::try_from((now / 60 + 14 * 60) % (24 * 60)).unwrap();
    let (hours, minutes) = clock.split_once(':').expect("heure HH:MM");
    let shown = hours.parse::<i64>().unwrap() * 60 + minutes.parse::<i64>().unwrap();
    let gap = (shown - expected).rem_euclid(24 * 60);
    assert!(
        gap <= 1 || gap == 24 * 60 - 1,
        "{line} : attendu {expected} min après minuit"
    );
}
