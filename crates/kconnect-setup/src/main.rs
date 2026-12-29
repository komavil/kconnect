//! Installateur Windows de kconnect, par utilisateur (aucun droit administrateur) :
//! copie dans `%LOCALAPPDATA%\Programs\kconnect`, raccourci du menu Démarrer, entrée
//! « Applications et fonctionnalités » (HKCU) avec désinstallation.
//!
//! `kconnect-setup.exe`            installe (fenêtre de confirmation)
//! `kconnect-setup.exe /S`         installe sans question
//! `kconnect-setup.exe /uninstall [/S]`  désinstalle (copie installée de l'installateur)

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod win;

static PAYLOAD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/payload.bin"));
/// Fichiers posés à côté de kconnect.exe (wintun.dll + licence, runtime Visual C++) : voir build.rs.
static EXTRA: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/extra.bin"));

fn main() {
    #[cfg(windows)]
    std::process::exit(win::run(PAYLOAD, EXTRA));
    #[cfg(not(windows))]
    {
        let _ = (PAYLOAD, EXTRA);
        eprintln!("kconnect-setup : installateur pour Windows uniquement");
        std::process::exit(2);
    }
}
