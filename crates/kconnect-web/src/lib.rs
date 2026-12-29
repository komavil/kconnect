//! Onglet Web de kconnect : la page est affichée par le moteur web du système (WebView2 sous
//! Windows, WebKitGTK 4.1 sous Linux), dans un processus d'aide séparé, `kconnect-webview`
//! (crate du même nom, bibliothèque wry). L'aide pose sa vue comme fenêtre enfant de la fenêtre
//! de kconnect (X11 ou Win32), au rectangle que l'onglet lui indique ; sans fenêtre parente
//! utilisable (Wayland natif), elle ouvre sa propre fenêtre.
//!
//! Pourquoi un processus d'aide (2026-12-06) : wry/webkit2gtk-rs et WebView2 lient le moteur au
//! chargement ; dans le même exécutable, l'absence de libwebkit2gtk-4.1 empêcherait kconnect de
//! démarrer. Séparé, kconnect démarre toujours, et l'onglet Web affiche la commande
//! d'installation si l'aide ne peut pas démarrer. Un plantage du moteur ne ferme pas non plus les
//! sessions SSH/RDP ouvertes.
//!
//! Protocole : une ligne JSON par message ; commandes [`WebCmd`] sur stdin, événements
//! [`HelperEvent`] sur stdout. Fin de stdin = l'aide se ferme.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

/// Commande de kconnect vers l'aide.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum WebCmd {
    Load { url: String },
    Back,
    Forward,
    Reload,
    /// Rectangle de la vue en pixels physiques, relatif à la zone client de la fenêtre parente.
    Bounds { x: i32, y: i32, w: u32, h: u32 },
    Visible { visible: bool },
    Focus,
    Close,
}

/// Événement de l'aide vers kconnect.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
pub enum HelperEvent {
    /// Vue créée ; `engine` = moteur et version (ex. « WebKitGTK 2.50.1 »).
    Ready { engine: String, embedded: bool },
    Title { title: String },
    Url { url: String },
    Loading { loading: bool },
    Error { message: String },
}

/// Événement remonté à l'onglet.
#[derive(Debug, Clone, PartialEq)]
pub enum WebEvent {
    Ready { engine: String, embedded: bool },
    Title(String),
    Url(String),
    Loading(bool),
    /// Erreur ; l'onglet Web est inutilisable (moteur absent, aide arrêtée…).
    Error(String),
}

/// Fenêtre de kconnect qui accueille la vue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Parent {
    #[default]
    None,
    X11(u64),
    Win32(isize),
}

static PARENT: Mutex<Parent> = Mutex::new(Parent::None);

/// Fenêtre parente des vues (appelé par l'interface à chaque image, valeur mémorisée).
pub fn set_parent(p: Parent) {
    if let Ok(mut g) = PARENT.lock() {
        *g = p;
    }
}

pub fn parent() -> Parent {
    PARENT.lock().map(|g| *g).unwrap_or_default()
}

/// Nom de l'exécutable d'aide.
pub const HELPER: &str = if cfg!(windows) { "kconnect-webview.exe" } else { "kconnect-webview" };

/// Chemin de l'aide : `KCONNECT_WEBVIEW`, sinon à côté de l'exécutable de kconnect, sous le nom
/// `kconnect-webview` ou sous le nom de l'exécutable où « kconnect » devient « kconnect-webview »
/// (binaires seuls de dist/ : `kconnect-0.1.0-linux-arm64` -> `kconnect-webview-0.1.0-linux-arm64`).
pub fn helper_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("KCONNECT_WEBVIEW") {
        return Some(PathBuf::from(p));
    }
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let plain = dir.join(HELPER);
    if plain.exists() {
        return Some(plain);
    }
    let name = exe.file_name()?.to_string_lossy().to_string();
    if let Some(rest) = name.strip_prefix("kconnect") {
        let sib = dir.join(format!("kconnect-webview{rest}"));
        if sib.exists() {
            return Some(sib);
        }
    }
    Some(plain)
}

/// Comment installer le moteur web du système.
pub fn install_hint() -> &'static str {
    if cfg!(windows) {
        kconnect_i18n::tr(
            "installer le runtime WebView2 Evergreen : https://developer.microsoft.com/microsoft-edge/webview2/",
            "install the WebView2 Evergreen runtime: https://developer.microsoft.com/microsoft-edge/webview2/",
        )
    } else {
        kconnect_i18n::tr("installer WebKitGTK 4.1 : sudo apt install libwebkit2gtk-4.1-0", "install WebKitGTK 4.1: sudo apt install libwebkit2gtk-4.1-0")
    }
}

/// Message d'erreur lisible à partir de la sortie d'erreur d'une aide qui n'a pas démarré.
pub fn diagnose(stderr: &str, code: Option<i32>) -> String {
    let s = stderr.trim();
    if s.contains("libwebkit2gtk") || s.contains("libjavascriptcoregtk") || s.contains("libgtk-3") || s.contains("libsoup-3") {
        return kconnect_i18n::tf!("Moteur web absent (WebKitGTK 4.1) : {}. Pour l'onglet Web : {}", "Web engine missing (WebKitGTK 4.1): {}. For the Web tab: {}", s.lines().next().unwrap_or(s), install_hint());
    }
    if s.contains("error while loading shared libraries") {
        return kconnect_i18n::tf!("Bibliothèque manquante pour l'onglet Web : {s}. {}", "Missing library for the Web tab: {s}. {}", install_hint());
    }
    let last = s.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("");
    match code {
        Some(c) => kconnect_i18n::tf!("aide {HELPER} arrêtée (code {c}) {last}", "helper {HELPER} stopped (code {c}) {last}").trim().to_string(),
        None => kconnect_i18n::tf!("aide {HELPER} arrêtée (signal) {last}", "helper {HELPER} stopped (signal) {last}").trim().to_string(),
    }
}

/// Saisie d'adresse : URL complète, nom d'hôte (https:// ajouté) ou recherche refusée.
pub fn normalize_url(input: &str) -> Result<url::Url, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err(kconnect_i18n::tr("adresse vide", "empty address").into());
    }
    if let Ok(u) = url::Url::parse(s)
        && matches!(u.scheme(), "http" | "https" | "data" | "file" | "about") {
            return Ok(u);
        }
    if !s.contains(' ') && (s.contains('.') || s.starts_with("localhost") || s.contains(':')) {
        return url::Url::parse(&format!("https://{s}")).map_err(|e| format!("{s} : {e}"));
    }
    Err(kconnect_i18n::tf!("adresse invalide : {s}", "invalid address: {s}"))
}

/// Une vue web (un processus d'aide).
pub struct WebHandle {
    stdin: Option<ChildStdin>,
    child: Arc<Mutex<Option<Child>>>,
    pub events: Receiver<WebEvent>,
}

/// Paramètres d'ouverture.
pub struct OpenOptions<'a> {
    pub url: &'a str,
    pub parent: Parent,
    pub bounds: (i32, i32, u32, u32),
    /// Dossier des données du moteur (cookies, cache) : dans le dossier de données de kconnect.
    pub data_dir: Option<PathBuf>,
}

impl WebHandle {
    /// Lance l'aide. Ne panique jamais : toute impossibilité arrive en `WebEvent::Error`.
    pub fn open(o: OpenOptions) -> WebHandle {
        let (tx, rx) = mpsc::channel();
        let child = Arc::new(Mutex::new(None));
        let url = match normalize_url(o.url) {
            Ok(u) => u.to_string(),
            Err(e) => {
                let _ = tx.send(WebEvent::Error(e));
                return WebHandle { stdin: None, child, events: rx };
            }
        };
        let Some(path) = helper_path().filter(|p| p.exists()) else {
            let _ = tx.send(WebEvent::Error(kconnect_i18n::tf!("{HELPER} introuvable à côté de kconnect : onglet Web indisponible (paquet incomplet)", "{HELPER} not found next to kconnect: Web tab unavailable (incomplete package)")));
            return WebHandle { stdin: None, child, events: rx };
        };
        let mut cmd = Command::new(&path);
        // langue des messages de l'aide = celle de l'interface
        cmd.env("KCONNECT_LANG", if kconnect_i18n::is_en() { "en" } else { "fr" });
        cmd.arg("--url").arg(&url);
        let (x, y, w, h) = o.bounds;
        cmd.arg("--bounds").arg(format!("{x},{y},{w},{h}"));
        match o.parent {
            Parent::X11(id) => {
                cmd.arg("--x11-parent").arg(id.to_string());
            }
            Parent::Win32(hwnd) => {
                cmd.arg("--win32-parent").arg(hwnd.to_string());
            }
            Parent::None => {}
        }
        if let Some(d) = &o.data_dir {
            cmd.arg("--data").arg(d);
        }
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(windows::Win32::System::Threading::CREATE_NO_WINDOW.0);
        }
        let mut c = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = tx.send(WebEvent::Error(format!("{} : {e}", path.display())));
                return WebHandle { stdin: None, child, events: rx };
            }
        };
        let stdin = c.stdin.take();
        let stdout = c.stdout.take();
        let stderr = c.stderr.take();
        *child.lock().unwrap() = Some(c);
        let err_buf = Arc::new(Mutex::new(String::new()));
        if let Some(mut e) = stderr {
            let buf = err_buf.clone();
            std::thread::spawn(move || {
                let mut s = String::new();
                let _ = e.read_to_string(&mut s);
                if let Ok(mut b) = buf.lock() {
                    // garder la fin (les avertissements GTK peuvent être longs)
                    let start = s.len().saturating_sub(4000);
                    let start = (start..s.len()).find(|i| s.is_char_boundary(*i)).unwrap_or(s.len());
                    b.push_str(&s[start..]);
                }
            });
        }
        let ch = child.clone();
        std::thread::Builder::new()
            .name("kconnect-webview".into())
            .spawn(move || reader(stdout, tx, ch, err_buf))
            .ok();
        WebHandle { stdin, child, events: rx }
    }

    pub fn send(&mut self, c: WebCmd) {
        let Some(s) = &mut self.stdin else { return };
        let mut line = serde_json::to_string(&c).unwrap_or_default();
        line.push('\n');
        if s.write_all(line.as_bytes()).and_then(|_| s.flush()).is_err() {
            self.stdin = None;
        }
    }
}

fn reader(stdout: Option<std::process::ChildStdout>, tx: Sender<WebEvent>, child: Arc<Mutex<Option<Child>>>, err: Arc<Mutex<String>>) {
    let mut ready = false;
    let mut error_sent = false;
    if let Some(out) = stdout {
        for line in BufReader::new(out).lines() {
            let Ok(line) = line else { break };
            let ev = match serde_json::from_str::<HelperEvent>(&line) {
                Ok(HelperEvent::Ready { engine, embedded }) => {
                    ready = true;
                    WebEvent::Ready { engine, embedded }
                }
                Ok(HelperEvent::Title { title }) => WebEvent::Title(title),
                Ok(HelperEvent::Url { url }) => WebEvent::Url(url),
                Ok(HelperEvent::Loading { loading }) => WebEvent::Loading(loading),
                Ok(HelperEvent::Error { message }) => {
                    error_sent = true;
                    WebEvent::Error(message)
                }
                Err(_) => continue, // ligne parasite (bibliothèque qui écrit sur stdout)
            };
            if tx.send(ev).is_err() {
                return;
            }
        }
    }
    let status = child.lock().ok().and_then(|mut g| g.as_mut().and_then(|c| c.wait().ok()));
    std::thread::sleep(std::time::Duration::from_millis(100)); // fin de lecture de stderr
    let code = status.and_then(|s| s.code());
    if error_sent || (ready && code == Some(0)) {
        return;
    }
    let e = err.lock().map(|g| g.clone()).unwrap_or_default();
    let _ = tx.send(WebEvent::Error(diagnose(&e, code)));
}

impl Drop for WebHandle {
    fn drop(&mut self) {
        self.send(WebCmd::Close);
        self.stdin = None;
        let child = self.child.clone();
        std::thread::spawn(move || {
            for _ in 0..20 {
                if let Ok(mut g) = child.lock() {
                    match g.as_mut().map(|c| c.try_wait()) {
                        Some(Ok(Some(_))) | None => return,
                        _ => {}
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            if let Ok(mut g) = child.lock()
                && let Some(c) = g.as_mut() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocole_json() {
        let c = WebCmd::Bounds { x: 1, y: 2, w: 3, h: 4 };
        let s = serde_json::to_string(&c).unwrap();
        assert_eq!(s, r#"{"cmd":"bounds","x":1,"y":2,"w":3,"h":4}"#);
        assert_eq!(serde_json::from_str::<WebCmd>(&s).unwrap(), c);
        let e: HelperEvent = serde_json::from_str(r#"{"ev":"title","title":"t"}"#).unwrap();
        assert_eq!(e, HelperEvent::Title { title: "t".into() });
        assert_eq!(serde_json::to_string(&WebCmd::Close).unwrap(), r#"{"cmd":"close"}"#);
    }

    #[test]
    fn diagnostic_webkit_absent() {
        let m = diagnose("kconnect-webview: error while loading shared libraries: libwebkit2gtk-4.1.so.0: cannot open shared object file", Some(127));
        assert!(m.contains("apt install libwebkit2gtk-4.1-0"), "{m}");
        assert!(diagnose("", Some(3)).contains("code 3"));
    }

    #[test]
    fn aide_absente_message() {
        // SAFETY (test) : variable lue seulement par helper_path dans ce processus de test
        unsafe { std::env::set_var("KCONNECT_WEBVIEW", "/nonexistent/kconnect-webview") };
        let h = WebHandle::open(OpenOptions { url: "http://127.0.0.1/", parent: Parent::None, bounds: (0, 0, 10, 10), data_dir: None });
        match h.events.recv().unwrap() {
            WebEvent::Error(m) => assert!(m.contains("introuvable"), "{m}"),
            e => panic!("{e:?}"),
        }
        unsafe { std::env::remove_var("KCONNECT_WEBVIEW") };
    }

    #[test]
    fn adresses() {
        assert_eq!(normalize_url("intranet.example.org").unwrap().as_str(), "https://intranet.example.org/");
        assert!(normalize_url("deux mots").is_err());
        assert!(normalize_url("javascript:alert(1)").is_err());
    }
}
