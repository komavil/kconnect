//! Langue de l'interface de kconnect : français ou anglais, choisie une fois pour tout le processus.
//!
//! - [`tr`] : texte fixe (`tr("Ouvrir", "Open")`) ;
//! - [`tf!`] : texte formaté (`tf!("{n} fichiers", "{n} files")`, arguments nommés ou capturés) ;
//! - [`system`] : langue du système (français si la locale commence par `fr`, sinon anglais).

use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Fr,
    En,
}

static EN: AtomicBool = AtomicBool::new(false);

/// Pose la langue de l'interface (tout le processus).
pub fn set(lang: Lang) {
    EN.store(lang == Lang::En, Ordering::Relaxed);
}

pub fn lang() -> Lang {
    if is_en() { Lang::En } else { Lang::Fr }
}

pub fn is_en() -> bool {
    EN.load(Ordering::Relaxed)
}

/// Texte fixe dans la langue courante.
pub fn tr(fr: &'static str, en: &'static str) -> &'static str {
    if is_en() { en } else { fr }
}

/// Texte formaté dans la langue courante (renvoie un `String`).
#[macro_export]
macro_rules! tf {
    ($fr:literal, $en:literal $(, $($arg:tt)*)?) => {
        if $crate::is_en() { format!($en $(, $($arg)*)?) } else { format!($fr $(, $($arg)*)?) }
    };
}

/// Langue d'une étiquette de locale (`fr-FR`, `fr_CA.UTF-8`, `en-US`, `de-DE`…) : français pour `fr*`,
/// anglais pour tout le reste.
pub fn from_locale(tag: &str) -> Lang {
    if tag.trim().to_ascii_lowercase().starts_with("fr") { Lang::Fr } else { Lang::En }
}

/// Langue du système : variables `LC_ALL`, `LC_MESSAGES`, `LANG` d'abord (Linux), sinon la langue de
/// l'utilisateur annoncée par le système (Windows : langue d'affichage). Aucune information = anglais.
pub fn system() -> Lang {
    let env = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty() && v != "C" && v != "POSIX"));
    match env.or_else(sys_locale::get_locale) {
        Some(tag) => from_locale(&tag),
        None => Lang::En,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locales() {
        assert_eq!(from_locale("fr_FR.UTF-8"), Lang::Fr);
        assert_eq!(from_locale("fr-CA"), Lang::Fr);
        assert_eq!(from_locale("FR"), Lang::Fr);
        assert_eq!(from_locale("en_US.UTF-8"), Lang::En);
        assert_eq!(from_locale("en-GB"), Lang::En);
        assert_eq!(from_locale("de-DE"), Lang::En);
        assert_eq!(from_locale(""), Lang::En);
    }

    #[test]
    fn bascule() {
        let n = 3;
        set(Lang::En);
        assert_eq!(tr("Ouvrir", "Open"), "Open");
        assert_eq!(tf!("{n} fichiers", "{n} files"), "3 files");
        assert_eq!(tf!("{} sur {}", "{} of {}", 1, 2), "1 of 2");
        set(Lang::Fr);
        assert_eq!(tr("Ouvrir", "Open"), "Ouvrir");
        assert_eq!(tf!("{n} fichiers", "{n} files"), "3 fichiers");
        assert_eq!(lang(), Lang::Fr);
    }
}
