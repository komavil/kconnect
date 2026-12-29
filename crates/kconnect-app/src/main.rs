//! kconnect — client unifié SSH / Telnet / SFTP / FTP(S) / RDP, en Rust.
#![cfg_attr(windows, windows_subsystem = "windows")]

use kconnect_ui::app;

use kconnect_core::paths::DataDir;

struct KApp(app::App);

impl eframe::App for KApp {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        #[cfg(feature = "web")]
        {
            // fenêtre parente des vues de l'onglet Web (aide kconnect-webview)
            use raw_window_handle::{HasWindowHandle, RawWindowHandle};
            let p = match frame.window_handle().map(|h| h.as_raw()) {
                // `c_ulong` : 64 bits sous Linux, 32 bits sous Windows (la conversion y est nécessaire)
                #[allow(clippy::unnecessary_cast)]
                Ok(RawWindowHandle::Xlib(x)) => kconnect_ui::kconnect_web::Parent::X11(x.window as u64),
                Ok(RawWindowHandle::Xcb(x)) => kconnect_ui::kconnect_web::Parent::X11(x.window.get() as u64),
                Ok(RawWindowHandle::Win32(w)) => kconnect_ui::kconnect_web::Parent::Win32(w.hwnd.get()),
                _ => kconnect_ui::kconnect_web::Parent::None,
            };
            kconnect_ui::kconnect_web::set_parent(p);
        }
        #[cfg(not(feature = "web"))]
        let _ = frame;
        self.0.frame(ui);
    }
}

fn main() -> eframe::Result<()> {
    kconnect_rdp::install_crypto();
    if std::env::args().any(|a| a == "--version") {
        println!("kconnect {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    // fichiers *.old laissés par une mise à jour Windows (exécutable remplacé pendant qu'il tournait)
    #[cfg(windows)]
    kconnect_ui::update::cleanup_old_files();
    let dd = DataDir::detect().expect("dossier de données");
    if dd.is_portable() {
        // Mode portable : les caches des pilotes graphiques (Mesa) vont sur la clé,
        // jamais dans ~/.cache. Fait avant tout thread et toute initialisation GL.
        let cache = dd.root.join("cache");
        let _ = std::fs::create_dir_all(&cache);
        // SAFETY : appelé au tout début de main, avant la création d'autres threads.
        unsafe {
            std::env::set_var("MESA_SHADER_CACHE_DIR", &cache);
            std::env::set_var("MESA_GLSL_CACHE_DIR", &cache);
            std::env::set_var("__GL_SHADER_DISK_CACHE_PATH", &cache);
        }
    }
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("runtime tokio");
    let handle = rt.handle().clone();
    let options = eframe::NativeOptions {
        // icône de la fenêtre et de la barre des tâches (logo direction A, variante icône) : sans elle, eframe pose
        // l'icône par défaut d'egui ; app_id = nom du .desktop (Wayland / WM_CLASS X11) pour l'icône du bureau
        viewport: egui::ViewportBuilder::default()
            .with_title("kconnect")
            .with_app_id("kconnect")
            .with_icon(eframe::icon_data::from_png_bytes(include_bytes!("../../../packaging/kconnect.png")).expect("packaging/kconnect.png"))
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([800.0, 500.0]),
        // aucune persistance eframe dans le profil : tout l'état vit dans le dossier de données
        persist_window: false,
        persistence_path: None,
        ..Default::default()
    };
    let reglages = kconnect_core::paths::Settings::load(&dd);
    let res = eframe::run_native("kconnect", options, Box::new(move |cc| {
        // thème posé avant la première image : pas d'éclair sombre au démarrage en thème clair ; sous Linux, le
        // thème du bureau est lu tout de suite (puis surveillé) quand winit ne l'annonce pas
        kconnect_ui::theme::surveiller_bureau(cc.egui_ctx.clone());
        let dark = kconnect_ui::theme::resolve(reglages.theme, cc.egui_ctx.system_theme());
        kconnect_ui::theme::apply(&cc.egui_ctx, reglages.terminal_font_size, dark);
        Ok(Box::new(KApp(app::App::new(dd, handle))))
    }));
    drop(rt);
    res
}
