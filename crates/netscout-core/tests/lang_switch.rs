//! Changement de la langue de toute l'application : processus de test à part, pour ne pas
//! changer la langue des autres tests pendant qu'ils s'exécutent.

use netscout_core::i18n::{self, Lang};

#[test]
fn setting_the_language_applies_to_every_thread() {
    assert_eq!(i18n::current(), Lang::Fr, "français par défaut");
    i18n::set(Lang::En);
    assert_eq!(i18n::current(), Lang::En);
    let other = std::thread::spawn(i18n::current).join().unwrap();
    assert_eq!(other, Lang::En);
    {
        let _fr = i18n::scoped(Lang::Fr);
        assert_eq!(i18n::current(), Lang::Fr, "la langue du thread passe avant");
    }
    assert_eq!(i18n::current(), Lang::En);
    i18n::set(Lang::Fr);
    assert_eq!(i18n::current(), Lang::Fr);
}
