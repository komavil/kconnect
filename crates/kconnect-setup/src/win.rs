use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use kconnect_i18n::tf;
use winreg::RegKey;
use winreg::enums::HKEY_CURRENT_USER;

const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\kconnect";
const VERSION: &str = env!("CARGO_PKG_VERSION");

#[link(name = "user32")]
unsafe extern "system" {
    fn MessageBoxW(hwnd: *mut core::ffi::c_void, text: *const u16, caption: *const u16, utype: u32) -> i32;
}

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Boîte de dialogue ; `true` si l'utilisateur répond Oui/OK. Muette en mode silencieux.
fn ask(silent: bool, text: &str, yes_no: bool) -> bool {
    if silent {
        return true;
    }
    const MB_OK: u32 = 0x0;
    const MB_YESNO: u32 = 0x4;
    const IDYES: i32 = 6;
    const IDOK: i32 = 1;
    let r = unsafe { MessageBoxW(std::ptr::null_mut(), wide(text).as_ptr(), wide("kconnect").as_ptr(), if yes_no { MB_YESNO } else { MB_OK }) };
    r == IDYES || r == IDOK
}

fn install_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\kconnect"));
    base.join("Programs").join("kconnect")
}

fn start_menu_link() -> Option<PathBuf> {
    let appdata = std::env::var_os("APPDATA")?;
    Some(PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs").join("kconnect.lnk"))
}

pub fn run(payload: &[u8], extra: &[u8]) -> i32 {
    kconnect_i18n::set(kconnect_i18n::system());
    let args: Vec<String> = std::env::args().skip(1).map(|a| a.to_ascii_lowercase()).collect();
    let silent = args.iter().any(|a| a == "/s" || a == "--silent");
    let result = if args.iter().any(|a| a == "/uninstall" || a == "--uninstall") { uninstall(silent) } else { install(payload, extra, silent) };
    match result {
        Ok(Some(msg)) => {
            if !silent {
                ask(false, &msg, false);
            }
            println!("{msg}");
            0
        }
        Ok(None) => 1,
        Err(e) => {
            let msg = tf!("Échec : {e}", "Failed: {e}");
            if !silent {
                ask(false, &msg, false);
            }
            eprintln!("{msg}");
            3
        }
    }
}

fn install(payload: &[u8], extra: &[u8], silent: bool) -> std::io::Result<Option<String>> {
    if payload.is_empty() {
        return Err(std::io::Error::other(kconnect_i18n::tr("installateur construit sans kconnect.exe (KCONNECT_PAYLOAD)", "installer built without kconnect.exe (KCONNECT_PAYLOAD)")));
    }
    let dir = install_dir();
    if !ask(silent, &tf!("Installer kconnect {VERSION} dans\n{}\n(pour l'utilisateur courant) ?", "Install kconnect {VERSION} in\n{}\n(for the current user)?", dir.display()), true) {
        return Ok(None);
    }
    std::fs::create_dir_all(&dir)?;
    let exe = dir.join("kconnect.exe");
    std::fs::write(&exe, payload)?;
    let mut names = Vec::new();
    for (name, data) in extra_files(extra)? {
        std::fs::write(dir.join(name), data)?;
        names.push(name.to_string());
    }
    // liste des fichiers posés, relue par la désinstallation
    std::fs::write(dir.join("kconnect-files.txt"), names.join("\r\n"))?;
    // copie de l'installateur : sert de désinstallateur
    let uninst = dir.join("kconnect-uninstall.exe");
    std::fs::copy(std::env::current_exe()?, &uninst)?;
    if let Some(lnk) = start_menu_link() {
        if let Some(parent) = lnk.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let sl = mslnk::ShellLink::new(&exe).map_err(|e| std::io::Error::other(e.to_string()))?;
        sl.create_lnk(&lnk).map_err(|e| std::io::Error::other(e.to_string()))?;
    }
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(UNINSTALL_KEY)?;
    key.set_value("DisplayName", &"kconnect")?;
    key.set_value("DisplayVersion", &VERSION)?;
    key.set_value("Publisher", &"kconnect")?;
    key.set_value("InstallLocation", &dir.display().to_string())?;
    key.set_value("DisplayIcon", &exe.display().to_string())?;
    key.set_value("UninstallString", &format!("\"{}\" /uninstall", uninst.display()))?;
    key.set_value("QuietUninstallString", &format!("\"{}\" /uninstall /S", uninst.display()))?;
    key.set_value("NoModify", &1u32)?;
    key.set_value("NoRepair", &1u32)?;
    Ok(Some(tf!("kconnect {VERSION} installé dans {}", "kconnect {VERSION} installed in {}", dir.display())))
}

fn uninstall(silent: bool) -> std::io::Result<Option<String>> {
    let dir = install_dir();
    if !ask(silent, kconnect_i18n::tr("Désinstaller kconnect ?\n(vos connexions et votre coffre sont conservés)", "Uninstall kconnect?\n(your connections and vault are kept)"), true) {
        return Ok(None);
    }
    let _ = std::fs::remove_file(dir.join("kconnect.exe"));
    if let Ok(list) = std::fs::read_to_string(dir.join("kconnect-files.txt")) {
        for n in list.lines().map(str::trim).filter(|n| !n.is_empty() && !n.contains(['/', '\\', ':'])) {
            let _ = std::fs::remove_file(dir.join(n));
        }
    }
    let _ = std::fs::remove_file(dir.join("kconnect-files.txt"));
    if let Some(lnk) = start_menu_link() {
        let _ = std::fs::remove_file(lnk);
    }
    let _ = RegKey::predef(HKEY_CURRENT_USER).delete_subkey_all(UNINSTALL_KEY);
    // l'exécutable en cours ne peut pas s'effacer lui-même : suppression différée par cmd
    let me = std::env::current_exe()?;
    if me.parent() == Some(dir.as_path()) {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "ping", "-n", "3", "127.0.0.1", ">NUL", "&", "del", "/Q"])
            .arg(&me)
            .args(["&", "rmdir"])
            .arg(&dir)
            .spawn();
    } else {
        remove_dir_if_empty(&dir);
    }
    Ok(Some(kconnect_i18n::tr("kconnect désinstallé", "kconnect uninstalled").into()))
}

fn remove_dir_if_empty(d: &Path) {
    let _ = std::fs::remove_dir(d);
}

/// Découpe le paquet de fichiers annexes (format écrit par build.rs). Noms sans chemin.
fn extra_files(mut b: &[u8]) -> std::io::Result<Vec<(&str, &[u8])>> {
    let bad = || std::io::Error::other(kconnect_i18n::tr("installateur endommagé (fichiers annexes)", "damaged installer (additional files)"));
    let mut v = Vec::new();
    while !b.is_empty() {
        let n = u16::from_le_bytes(b.get(..2).ok_or_else(bad)?.try_into().unwrap()) as usize;
        let name = std::str::from_utf8(b.get(2..2 + n).ok_or_else(bad)?).map_err(|_| bad())?;
        let len = u64::from_le_bytes(b.get(2 + n..10 + n).ok_or_else(bad)?.try_into().unwrap()) as usize;
        let data = b.get(10 + n..10 + n + len).ok_or_else(bad)?;
        if name.is_empty() || name.contains(['/', '\\', ':']) || name == ".." {
            return Err(bad());
        }
        v.push((name, data));
        b = &b[10 + n + len..];
    }
    Ok(v)
}
