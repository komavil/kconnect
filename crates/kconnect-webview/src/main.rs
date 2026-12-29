//! `kconnect-webview` : aide de l'onglet Web de kconnect. Affiche une page avec le moteur web du
//! système par la bibliothèque **wry** : WebView2 (Edge Chromium) sous Windows, WebKitGTK 4.1 sous
//! Linux. JavaScript moderne, vidéo matérielle, mots de passe et certificats : ceux du moteur.
//!
//! Lancé par kconnect (`kconnect-web`), une aide par onglet :
//!   kconnect-webview --url <URL> [--bounds x,y,l,h] [--x11-parent <XID> | --win32-parent <HWND>]
//!                    [--data <dossier>] [--probe <secondes>]
//! Commandes JSON sur stdin, événements JSON sur stdout (`kconnect_web::{WebCmd, HelperEvent}`).
//! Avec une fenêtre parente, la vue est une fenêtre enfant posée au rectangle donné ; sinon
//! (Wayland natif, essai) l'aide ouvre sa propre fenêtre.
//! `--probe` (tests) : à la fin du chargement, écrit sur stderr `PROBE {json}` (titre, couleur de
//! fond, taille du texte de la page) puis s'arrête après le délai.
//! Écrit le 2026-12-06 (remplace le moteur Servo intégré).
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use kconnect_web::{HelperEvent, WebCmd};
use raw_window_handle::{HandleError, HasWindowHandle, RawWindowHandle, WindowHandle};
use wry::{PageLoadEvent, Rect, WebContext, WebView, WebViewBuilder};

#[derive(Default)]
struct Args {
    url: String,
    bounds: (i32, i32, u32, u32),
    x11: Option<u64>,
    win32: Option<isize>,
    data: Option<PathBuf>,
    probe: Option<u64>,
}

fn args() -> Result<Args, String> {
    let mut a = Args { url: "about:blank".into(), bounds: (0, 0, 800, 600), ..Default::default() };
    let mut it = std::env::args_os().skip(1);
    while let Some(k) = it.next() {
        let k = k.to_string_lossy().to_string();
        if k == "--version" {
            println!("kconnect-webview {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        let v = it.next().ok_or(kconnect_i18n::tf!("{k} : valeur manquante", "{k}: missing value"))?;
        let s = v.to_string_lossy().to_string();
        match k.as_str() {
            "--url" => a.url = s,
            "--bounds" => {
                let p: Vec<i64> = s.split(',').map(|x| x.trim().parse::<i64>().map_err(|e| format!("--bounds : {e}"))).collect::<Result<_, _>>()?;
                if p.len() != 4 {
                    return Err("--bounds x,y,l,h".into());
                }
                a.bounds = (p[0] as i32, p[1] as i32, p[2].max(1) as u32, p[3].max(1) as u32);
            }
            "--x11-parent" => a.x11 = Some(s.parse().map_err(|e| format!("--x11-parent : {e}"))?),
            "--win32-parent" => a.win32 = Some(s.parse().map_err(|e| format!("--win32-parent : {e}"))?),
            "--data" => a.data = Some(PathBuf::from(v)),
            "--probe" => a.probe = Some(s.parse().map_err(|e| format!("--probe : {e}"))?),
            _ => return Err(kconnect_i18n::tf!("option inconnue : {k}", "unknown option: {k}")),
        }
    }
    Ok(a)
}

fn emit(e: &HelperEvent) {
    let mut o = std::io::stdout().lock();
    let _ = serde_json::to_writer(&mut o, e);
    let _ = o.write_all(b"\n");
    let _ = o.flush();
}

/// Fenêtre de kconnect (autre processus) vue comme parent par wry.
struct Foreign(RawWindowHandle);
impl HasWindowHandle for Foreign {
    fn window_handle(&self) -> Result<WindowHandle<'_>, HandleError> {
        // SAFETY : la fenêtre appartient à kconnect, qui ferme l'aide avant de la détruire.
        Ok(unsafe { WindowHandle::borrow_raw(self.0) })
    }
}

fn rect(b: (i32, i32, u32, u32)) -> Rect {
    Rect { position: dpi::PhysicalPosition::new(b.0, b.1).into(), size: dpi::PhysicalSize::new(b.2, b.3).into() }
}

/// Lecture de stdin dans un fil ; `None` = stdin fermé (kconnect parti).
fn commands() -> mpsc::Receiver<Option<WebCmd>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            match serde_json::from_str::<WebCmd>(&line) {
                Ok(c) => {
                    if tx.send(Some(c)).is_err() {
                        return;
                    }
                }
                Err(e) => eprintln!("commande illisible ({e}) : {line}"),
            }
        }
        let _ = tx.send(None);
    });
    rx
}

const PROBE_JS: &str = "JSON.stringify({title: document.title, bg: getComputedStyle(document.body).backgroundColor, text: (document.body.innerText||'').length, ua: navigator.userAgent})";

fn builder<'a>(a: &Args, ctx: &'a mut WebContext) -> WebViewBuilder<'a> {
    let probe = a.probe.is_some();
    WebViewBuilder::new_with_web_context(ctx)
        .with_url(a.url.clone())
        .with_bounds(rect(a.bounds))
        .with_document_title_changed_handler(|t| emit(&HelperEvent::Title { title: t }))
        .with_on_page_load_handler(move |ev, url| match ev {
            PageLoadEvent::Started => {
                emit(&HelperEvent::Loading { loading: true });
                emit(&HelperEvent::Url { url });
            }
            PageLoadEvent::Finished => {
                emit(&HelperEvent::Loading { loading: false });
                emit(&HelperEvent::Url { url });
                if probe {
                    PROBE_PENDING.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
        })
}

static PROBE_PENDING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Applique une commande ; `false` = fermer l'aide.
fn apply(wv: &WebView, c: WebCmd) -> bool {
    let r = match c {
        WebCmd::Load { url } => match kconnect_web::normalize_url(&url) {
            Ok(u) => wv.load_url(u.as_str()),
            Err(e) => {
                emit(&HelperEvent::Error { message: e });
                Ok(())
            }
        },
        WebCmd::Back => wv.evaluate_script("history.back()"),
        WebCmd::Forward => wv.evaluate_script("history.forward()"),
        WebCmd::Reload => wv.reload(),
        WebCmd::Bounds { x, y, w, h } => wv.set_bounds(rect((x, y, w.max(1), h.max(1)))),
        WebCmd::Visible { visible } => wv.set_visible(visible),
        WebCmd::Focus => wv.focus(),
        WebCmd::Close => return false,
    };
    if let Err(e) = r {
        eprintln!("commande : {e}");
    }
    true
}

/// Lecture de la page pour `--probe`.
fn probe(wv: &WebView) {
    if PROBE_PENDING.swap(false, std::sync::atomic::Ordering::SeqCst) {
        let _ = wv.evaluate_script_with_callback(PROBE_JS, |r| eprintln!("PROBE {r}"));
    }
}

fn main() {
    // langue des messages renvoyés à kconnect : posée par kconnect-web (KCONNECT_LANG), sinon celle du système
    kconnect_i18n::set(match std::env::var("KCONNECT_LANG").as_deref() {
        Ok("en") => kconnect_i18n::Lang::En,
        Ok("fr") => kconnect_i18n::Lang::Fr,
        _ => kconnect_i18n::system(),
    });
    let a = match args() {
        Ok(a) => a,
        Err(e) => {
            emit(&HelperEvent::Error { message: e });
            std::process::exit(2);
        }
    };
    if let Err(e) = run(a) {
        emit(&HelperEvent::Error { message: e });
        std::process::exit(3);
    }
}

#[cfg(target_os = "linux")]
fn run(a: Args) -> Result<(), String> {
    use gtk::prelude::*;
    use wry::WebViewBuilderExtUnix;
    if a.x11.is_some() {
        // fenêtre enfant d'une fenêtre X11 : GDK doit parler X11 (même sous XWayland)
        // SAFETY : avant toute création de fil et l'initialisation de GTK.
        unsafe { std::env::set_var("GDK_BACKEND", "x11") };
    }
    gtk::init().map_err(|e| kconnect_i18n::tf!("GTK : {e} (affichage indisponible ?)", "GTK: {e} (no display?)"))?;
    let engine = wry::webview_version().map(|v| format!("WebKitGTK {v}")).unwrap_or_else(|_| "WebKitGTK".into());
    let mut ctx = WebContext::new(a.data.clone());
    let embedded = a.x11.is_some();
    let window;
    let wv = match a.x11 {
        Some(xid) => {
            let raw = RawWindowHandle::Xlib(raw_window_handle::XlibWindowHandle::new(xid as _));
            builder(&a, &mut ctx).build_as_child(&Foreign(raw)).map_err(|e| kconnect_i18n::tf!("vue enfant X11 : {e}", "X11 child view: {e}"))?
        }
        None => {
            window = gtk::Window::new(gtk::WindowType::Toplevel);
            window.set_title("kconnect — Web");
            window.set_default_size(a.bounds.2 as i32, a.bounds.3 as i32);
            let wv = builder(&a, &mut ctx).build_gtk(&window).map_err(|e| kconnect_i18n::tf!("vue : {e}", "view: {e}"))?;
            window.show_all();
            window.connect_delete_event(|_, _| {
                gtk::main_quit();
                gtk::glib::Propagation::Proceed
            });
            wv
        }
    };
    emit(&HelperEvent::Ready { engine, embedded });
    let rx = commands();
    let start = Instant::now();
    let limit = a.probe.map(Duration::from_secs);
    gtk::glib::timeout_add_local(Duration::from_millis(15), move || {
        probe(&wv);
        while let Ok(c) = rx.try_recv() {
            match c {
                Some(c) => {
                    if !apply(&wv, c) {
                        gtk::main_quit();
                        return gtk::glib::ControlFlow::Break;
                    }
                }
                // stdin fermé : kconnect est parti (en mode --probe, stdin peut être vide : on ignore)
                None if limit.is_some() => {}
                None => {
                    gtk::main_quit();
                    return gtk::glib::ControlFlow::Break;
                }
            }
        }
        if limit.is_some_and(|l| start.elapsed() > l) {
            gtk::main_quit();
            return gtk::glib::ControlFlow::Break;
        }
        gtk::glib::ControlFlow::Continue
    });
    gtk::main();
    Ok(())
}

#[cfg(windows)]
fn run(a: Args) -> Result<(), String> {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx};
    use windows::Win32::UI::WindowsAndMessaging::*;
    // SAFETY : initialisation COM du fil principal (WebView2 exige un STA).
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
    }
    let engine = match wry::webview_version() {
        Ok(v) => format!("WebView2 {v}"),
        Err(e) => return Err(kconnect_i18n::tf!("runtime WebView2 absent ({e}). Pour l'onglet Web : {}", "WebView2 runtime missing ({e}). For the Web tab: {}", kconnect_web::install_hint())),
    };
    let data = a.data.clone().or_else(|| std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("kconnect").join("webview")));
    let mut ctx = WebContext::new(data);
    let own;
    let parent = match a.win32 {
        Some(h) => h,
        None => {
            // fenêtre propre (essai sans kconnect) : une fenêtre de premier niveau simple
            own = top_window(a.bounds.2 as i32, a.bounds.3 as i32)?;
            own.0 as isize
        }
    };
    let raw = RawWindowHandle::Win32(raw_window_handle::Win32WindowHandle::new(std::num::NonZeroIsize::new(parent).ok_or("HWND nul")?));
    let wv = builder(&a, &mut ctx).build_as_child(&Foreign(raw)).map_err(|e| format!("WebView2 : {e}"))?;
    emit(&HelperEvent::Ready { engine, embedded: a.win32.is_some() });
    let rx = commands();
    let start = Instant::now();
    let limit = a.probe.map(Duration::from_secs);
    let mut msg = MSG::default();
    loop {
        // SAFETY : boucle de messages Win32 classique du fil qui possède la vue.
        unsafe {
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                if msg.message == WM_QUIT {
                    return Ok(());
                }
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        probe(&wv);
        while let Ok(c) = rx.try_recv() {
            match c {
                Some(c) => {
                    if !apply(&wv, c) {
                        return Ok(());
                    }
                }
                None if limit.is_some() => {}
                None => return Ok(()),
            }
        }
        if limit.is_some_and(|l| start.elapsed() > l) {
            return Ok(());
        }
        if a.win32.is_some_and(|h| unsafe { !IsWindow(Some(HWND(h as _))).as_bool() }) {
            return Ok(()); // fenêtre de kconnect détruite
        }
        // SAFETY : attente d'un message ou 15 ms.
        unsafe {
            MsgWaitForMultipleObjects(None, false, 15, QS_ALLINPUT);
        }
    }
}

#[cfg(windows)]
fn top_window(w: i32, h: i32) -> Result<windows::Win32::Foundation::HWND, String> {
    use windows::Win32::Foundation::*;
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::*;
    use windows::core::w;
    unsafe extern "system" fn proc_(h: HWND, m: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        if m == WM_DESTROY {
            // SAFETY : fin de la boucle de messages
            unsafe { PostQuitMessage(0) };
            return LRESULT(0);
        }
        // SAFETY : traitement par défaut
        unsafe { DefWindowProcW(h, m, wp, lp) }
    }
    // SAFETY : enregistrement d'une classe et création d'une fenêtre de premier niveau.
    unsafe {
        let inst = GetModuleHandleW(None).map_err(|e| e.to_string())?;
        let wc = WNDCLASSW { lpfnWndProc: Some(proc_), hInstance: inst.into(), lpszClassName: w!("kconnect-webview"), ..Default::default() };
        RegisterClassW(&wc);
        CreateWindowExW(Default::default(), w!("kconnect-webview"), w!("kconnect — Web"), WS_OVERLAPPEDWINDOW | WS_VISIBLE, CW_USEDEFAULT, CW_USEDEFAULT, w, h, None, None, Some(inst.into()), None)
            .map_err(|e| e.to_string())
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn run(_a: Args) -> Result<(), String> {
    Err(kconnect_i18n::tr("système non pris en charge", "unsupported system").into())
}
