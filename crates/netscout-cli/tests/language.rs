//! La CLI parle la langue demandée par `--lang`, sinon celle choisie dans les réglages de
//! NetScout, sinon celle du système.

#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;

/// Lance la CLI avec un dossier personnel vide (ou des réglages `settings`) et la locale
/// `locale` ; rend la sortie standard et la sortie d'erreur.
fn run(home: &Path, locale: &str, settings: Option<&str>, args: &[&str]) -> (String, String) {
    let config = home.join("config");
    let _ = std::fs::remove_dir_all(home);
    if let Some(settings) = settings {
        std::fs::create_dir_all(config.join("netscout")).unwrap();
        std::fs::write(config.join("netscout").join("settings.toml"), settings).unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_netscout-cli"))
        .args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", &config)
        .env("XDG_DATA_HOME", home.join("data"))
        .env("LC_ALL", locale)
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .output()
        .unwrap();
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn option_then_settings_then_system_choose_the_language() {
    let home = std::env::temp_dir().join(format!("netscout-cli-language-{}", std::process::id()));
    let refused = ["ports", "0.0.0.0", "--ports", "1"];
    let error = |locale, settings, lang: Option<&str>| {
        let mut args = refused.to_vec();
        if let Some(lang) = lang {
            args.extend(["--lang", lang]);
        }
        run(&home, locale, settings, &args).1
    };

    let english = error("C", None, None);
    assert!(english.starts_with("Error: "), "{english}");
    let french = error("fr_FR.UTF-8", None, None);
    assert!(french.starts_with("Erreur : "), "{french}");
    assert_eq!(error("fr_FR.UTF-8", None, Some("en")), english);
    assert_eq!(error("C", None, Some("FR")), french);
    assert_eq!(error("C", Some("language = \"fr\"\n"), None), french);
    assert_eq!(
        error("fr_FR.UTF-8", Some("language = \"en\"\n"), None),
        english
    );
    assert_eq!(error("C", Some("language = \"system\"\n"), None), english);
    assert_eq!(error("C", Some("language = \"fr\"\n"), Some("en")), english);

    let (help, _) = run(&home, "C", None, &["watch", "--help"]);
    assert!(help.contains("low-traffic (every 5 min)"), "{help}");
    let (aide, _) = run(&home, "C", None, &["watch", "--help", "--lang", "fr"]);
    assert!(aide.contains("discret (toutes les 5 min)"), "{aide}");
    let french_settings = Some("language = \"fr\"\n");
    let (help, _) = run(
        &home,
        "C",
        french_settings,
        &["--lang", "en", "watch", "--help"],
    );
    assert!(help.contains("low-traffic (every 5 min)"), "{help}");
    let mut first = vec!["--lang", "en"];
    first.extend(refused);
    assert_eq!(run(&home, "C", french_settings, &first).1, english);
    let (_, unknown) = run(&home, "C", None, &["--lang", "de"]);
    assert!(unknown.contains("--lang"), "{unknown}");
    let _ = std::fs::remove_dir_all(&home);
}

/// `--lang` donné avant et après la sous-commande est refusé, comme deux fois au même niveau :
/// clap en gardait une valeur sans le signaler, et la CLI parlait la langue des réglages.
#[test]
fn repeated_language_option_is_refused() {
    let home = std::env::temp_dir().join(format!("netscout-cli-lang-twice-{}", std::process::id()));
    let config = home.join("config");
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(config.join("netscout")).unwrap();
    std::fs::write(
        config.join("netscout").join("settings.toml"),
        "language = \"fr\"\n",
    )
    .unwrap();
    for args in [
        &[
            "--lang",
            "en",
            "watch",
            "--lang",
            "en",
            "--background",
            "status",
        ][..],
        &["--lang", "en", "--lang", "en", "--interfaces"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_netscout-cli"))
            .args(args)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &config)
            .env("XDG_DATA_HOME", home.join("data"))
            .env("LC_ALL", "C")
            .env_remove("LC_MESSAGES")
            .env_remove("LANG")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?} {stderr}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(stderr.contains("--lang"), "{args:?} {stderr}");
    }
    let _ = std::fs::remove_dir_all(&home);
}
