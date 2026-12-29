//! Dossier de données et mode portable.
//!
//! Ordre de détection :
//! 1. variable `KCONNECT_DATA_DIR` (tests, usages avancés) ;
//! 2. **portable** : un dossier `kconnect-data/` ou un fichier `kconnect.portable` à côté de
//!    l'exécutable → toutes les données vont dans `<dossier de l'exe>/kconnect-data/` ;
//! 3. **installé** : dossier de données de l'utilisateur
//!    (`~/.local/share/kconnect` sous Linux, `%APPDATA%\kconnect\data` sous Windows).
//!
//! En mode portable, rien n'est écrit dans le registre ni dans le profil : le coffre
//! chiffré remplace le trousseau du système, et toutes les écritures passent par
//! [`DataDir`]. Le format des fichiers est identique sous Linux et Windows (JSON UTF-8,
//! séparateurs `/` dans les chemins relatifs), si bien qu'une clé USB sert aux deux.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Portable,
    Installed,
    Explicit,
}

#[derive(Debug, Clone)]
pub struct DataDir {
    pub root: PathBuf,
    pub mode: Mode,
}

pub const PORTABLE_DIR: &str = "kconnect-data";
pub const PORTABLE_MARKER: &str = "kconnect.portable";

impl DataDir {
    /// Détecte le dossier de données pour l'exécutable courant.
    pub fn detect() -> std::io::Result<Self> {
        let exe = std::env::current_exe()?;
        Self::detect_for(&exe, std::env::var_os("KCONNECT_DATA_DIR").map(PathBuf::from))
    }

    pub fn detect_for(exe: &Path, explicit: Option<PathBuf>) -> std::io::Result<Self> {
        if let Some(p) = explicit.filter(|p| !p.as_os_str().is_empty()) {
            return Ok(Self { root: p, mode: Mode::Explicit });
        }
        // AppImage : l'exécutable réel est dans un montage temporaire ; $APPIMAGE donne le fichier.
        let exe = std::env::var_os("APPIMAGE").map(PathBuf::from).unwrap_or_else(|| exe.to_path_buf());
        let dir = exe.parent().map(Path::to_path_buf).unwrap_or_default();
        if dir.join(PORTABLE_DIR).is_dir() || dir.join(PORTABLE_MARKER).exists() {
            return Ok(Self { root: dir.join(PORTABLE_DIR), mode: Mode::Portable });
        }
        let base = directories::ProjectDirs::from("", "", "kconnect")
            .map(|d| d.data_dir().to_path_buf())
            .ok_or_else(|| std::io::Error::other(kconnect_i18n::tr("dossier utilisateur introuvable", "user folder not found")))?;
        Ok(Self { root: base, mode: Mode::Installed })
    }

    pub fn portable(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into(), mode: Mode::Portable }
    }

    pub fn ensure(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.root)?;
        std::fs::create_dir_all(self.logs())?;
        Ok(())
    }

    pub fn is_portable(&self) -> bool {
        self.mode == Mode::Portable
    }
    pub fn connections(&self) -> PathBuf {
        self.root.join("connections.json")
    }
    pub fn settings(&self) -> PathBuf {
        self.root.join("settings.json")
    }
    pub fn vault(&self) -> PathBuf {
        self.root.join("vault.kcv")
    }
    pub fn known_hosts(&self) -> PathBuf {
        self.root.join("known_hosts")
    }
    /// Empreintes des certificats TLS (FTPS) acceptées par l'utilisateur.
    pub fn known_certs(&self) -> PathBuf {
        self.root.join("known_certs")
    }
    pub fn logs(&self) -> PathBuf {
        self.root.join("logs")
    }
    pub fn ui_state(&self) -> PathBuf {
        self.root.join("ui-state.json")
    }
}

/// Réglages de l'application (`settings.json`).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Settings {
    /// `vault` (coffre chiffré, obligatoire en portable) ou `keyring` (trousseau système).
    pub secret_backend: SecretBackendKind,
    /// Verrouillage automatique du coffre, en minutes (0 = jamais).
    pub auto_lock_minutes: u32,
    pub terminal_font_size: f32,
    pub scrollback_lines: usize,
    pub confirm_on_close: bool,
    /// Client Pangolin : serveur (`https://…`), identifiant du client machine, organisation.
    /// Le secret du client est dans le coffre / trousseau (`pangolin:secret`).
    #[serde(default)]
    pub pangolin_url: String,
    #[serde(default)]
    pub pangolin_olm_id: String,
    #[serde(default)]
    pub pangolin_org: String,
    /// Interface TUN système (Linux, CAP_NET_ADMIN) ; vide = espace utilisateur sans droits.
    #[serde(default)]
    pub pangolin_tun: String,
    /// Thème de l'interface : `auto` (suit le système, en direct), `light` ou `dark`.
    #[serde(default)]
    pub theme: ThemeChoice,
    /// Langue de l'interface : `auto` (langue du système), `fr` ou `en`.
    #[serde(default)]
    pub language: LanguageChoice,
    /// Sauvegarde de l'application (fichier `.kbak`, distinct de l'export du coffre) : planification,
    /// destination, rétention et dernier état.
    #[serde(default)]
    pub backup: crate::appbackup::BackupSettings,
    /// Recherche des mises à jour sur les releases GitHub : `None` = pas encore demandé (aucune requête),
    /// `Some(true)` = autorisée au démarrage puis toutes les 24 h, `Some(false)` = refusée (bouton seulement).
    #[serde(default)]
    pub update_check: Option<bool>,
    /// Dernière recherche de mise à jour (secondes Unix, 0 = jamais).
    #[serde(default)]
    pub update_last_check: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LanguageChoice {
    #[default]
    Auto,
    Fr,
    En,
}

impl LanguageChoice {
    /// Langue effective : en Auto, celle du système.
    pub fn resolve(self) -> kconnect_i18n::Lang {
        match self {
            LanguageChoice::Auto => kconnect_i18n::system(),
            LanguageChoice::Fr => kconnect_i18n::Lang::Fr,
            LanguageChoice::En => kconnect_i18n::Lang::En,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeChoice {
    #[default]
    Auto,
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SecretBackendKind {
    Vault,
    Keyring,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            secret_backend: SecretBackendKind::Vault,
            auto_lock_minutes: 15,
            terminal_font_size: 14.0,
            scrollback_lines: 10_000,
            confirm_on_close: true,
            pangolin_url: String::new(),
            pangolin_olm_id: String::new(),
            pangolin_org: String::new(),
            pangolin_tun: String::new(),
            theme: ThemeChoice::Auto,
            language: LanguageChoice::Auto,
            backup: crate::appbackup::BackupSettings::default(),
            update_check: None,
            update_last_check: 0,
        }
    }
}

impl Settings {
    pub fn load(dd: &DataDir) -> Self {
        let mut s: Settings = std::fs::read(dd.settings()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        if dd.is_portable() {
            s.secret_backend = SecretBackendKind::Vault;
        }
        s
    }
    pub fn save(&self, dd: &DataDir) -> std::io::Result<()> {
        let b = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        crate::vault::atomic_write(&dd.settings(), &b).map_err(std::io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_detection() {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("kconnect.exe");
        std::fs::write(&exe, b"").unwrap();
        // sans marqueur : installé (hors du dossier de l'exe)
        let dd = DataDir::detect_for(&exe, None).unwrap();
        assert_eq!(dd.mode, Mode::Installed);
        assert!(!dd.root.starts_with(d.path()));
        // avec marqueur : portable, dans le dossier de l'exe
        std::fs::write(d.path().join(PORTABLE_MARKER), b"").unwrap();
        let dd = DataDir::detect_for(&exe, None).unwrap();
        assert_eq!(dd.mode, Mode::Portable);
        assert_eq!(dd.root, d.path().join(PORTABLE_DIR));
        // explicite
        let dd = DataDir::detect_for(&exe, Some(d.path().join("x"))).unwrap();
        assert_eq!(dd.mode, Mode::Explicit);
    }

    /// `settings.json` écrit par kconnect 0.2.5 (sans les champs de mise à jour) : relu tel quel, recherche des
    /// mises à jour ni autorisée ni refusée (aucune requête avant la réponse de l'utilisateur) ; un fichier 0.2.6
    /// reste lisible par une version précédente (champs inconnus ignorés par serde).
    #[test]
    fn reglages_0_2_5_relus() {
        let d = tempfile::tempdir().unwrap();
        let dd = DataDir::portable(d.path());
        dd.ensure().unwrap();
        let ancien = r#"{"secret_backend":"Vault","auto_lock_minutes":5,"terminal_font_size":15.0,"scrollback_lines":2000,
            "confirm_on_close":true,"pangolin_url":"","pangolin_olm_id":"","pangolin_org":"","pangolin_tun":"",
            "theme":"light","language":"en"}"#;
        std::fs::write(dd.settings(), ancien).unwrap();
        let s = Settings::load(&dd);
        assert_eq!(s.auto_lock_minutes, 5);
        assert_eq!(s.theme, ThemeChoice::Light);
        assert_eq!(s.update_check, None);
        assert_eq!(s.update_last_check, 0);
        Settings { update_check: Some(true), update_last_check: 42, ..s }.save(&dd).unwrap();
        let relu = Settings::load(&dd);
        assert_eq!((relu.update_check, relu.update_last_check, relu.auto_lock_minutes), (Some(true), 42, 5));
        // lecture par un modèle 0.2.5 (sans les nouveaux champs) : pas d'erreur
        #[derive(serde::Deserialize)]
        #[allow(dead_code)]
        struct V025 {
            auto_lock_minutes: u32,
            theme: ThemeChoice,
        }
        let v: V025 = serde_json::from_slice(&std::fs::read(dd.settings()).unwrap()).unwrap();
        assert_eq!(v.auto_lock_minutes, 5);
    }

    #[test]
    fn portable_forces_vault() {
        let d = tempfile::tempdir().unwrap();
        let dd = DataDir::portable(d.path());
        dd.ensure().unwrap();
        Settings { secret_backend: SecretBackendKind::Keyring, ..Default::default() }.save(&dd).unwrap();
        assert_eq!(Settings::load(&dd).secret_backend, SecretBackendKind::Vault);
    }

    #[test]
    fn dossier_installe_sans_editeur() {
        // mode installé : <données utilisateur>/kconnect (Linux ~/.local/share/kconnect, Windows %APPDATA%\kconnect\data)
        let d = tempfile::tempdir().unwrap();
        let dd = DataDir::detect_for(&d.path().join("kconnect"), None).unwrap();
        assert_eq!(dd.mode, Mode::Installed);
        #[cfg(target_os = "linux")]
        assert_eq!(dd.root.file_name().unwrap(), "kconnect");
        #[cfg(windows)]
        assert!(dd.root.ends_with("kconnect\\data"));
        assert_eq!(dd.root.components().filter(|c| c.as_os_str() == "kconnect").count(), 1);
    }

    #[test]
    fn langue_enregistree() {
        let d = tempfile::tempdir().unwrap();
        let dd = DataDir::portable(d.path());
        dd.ensure().unwrap();
        assert_eq!(Settings::load(&dd).language, LanguageChoice::Auto);
        Settings { language: LanguageChoice::En, ..Default::default() }.save(&dd).unwrap();
        assert_eq!(Settings::load(&dd).language, LanguageChoice::En);
        assert!(std::fs::read_to_string(dd.settings()).unwrap().contains("\"language\": \"en\""));
        assert_eq!(LanguageChoice::Fr.resolve(), kconnect_i18n::Lang::Fr);
        assert_eq!(LanguageChoice::En.resolve(), kconnect_i18n::Lang::En);
    }
}
