//! Thèmes clair et sombre sobres.
//!
//! Le thème actif est choisi par le réglage `Settings::theme` : `Auto` suit le thème du système (lu par eframe/winit
//! et mis à jour en direct quand le système bascule ; système muet = sombre), `Light` / `Dark` l'imposent. Les
//! couleurs sont des fonctions (`text()`, `card()`…) qui rendent la valeur du thème actif. Contrastes du texte sur
//! ses fonds >= 4,5:1 dans les deux thèmes, aucun gris foncé sur fond sombre ni gris clair sur fond clair.

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use egui::{Color32, CornerRadius, FontFamily, FontId, Stroke, TextStyle, Visuals};
use kconnect_core::paths::ThemeChoice;

static SOMBRE: AtomicBool = AtomicBool::new(true);
/// Thème lu sur le bureau Linux quand winit n'en annonce pas (X11) : 0 = inconnu, 1 = clair, 2 = sombre.
static BUREAU: AtomicU8 = AtomicU8::new(0);

/// Le thème actif est-il le sombre ?
pub fn is_dark() -> bool {
    SOMBRE.load(Ordering::Relaxed)
}

/// Thème à afficher pour un réglage donné et le thème annoncé par le système (winit, sinon le bureau Linux ;
/// inconnu -> sombre).
pub fn resolve(choice: ThemeChoice, system: Option<egui::Theme>) -> bool {
    match choice {
        ThemeChoice::Dark => true,
        ThemeChoice::Light => false,
        ThemeChoice::Auto => system.or_else(bureau) != Some(egui::Theme::Light),
    }
}

fn bureau() -> Option<egui::Theme> {
    match BUREAU.load(Ordering::Relaxed) {
        1 => Some(egui::Theme::Light),
        2 => Some(egui::Theme::Dark),
        _ => None,
    }
}

/// Interprète les réglages du bureau : schéma de couleurs freedesktop (`prefer-dark` / `prefer-light`), sinon nom
/// du thème GTK (GNOME) ou XSettings (Xfce) : « dark » dans le nom = sombre, autre nom = clair.
pub fn theme_bureau(color_scheme: Option<&str>, nom_theme: Option<&str>) -> Option<egui::Theme> {
    let cs = color_scheme.map(|v| v.trim().trim_matches('\'').to_ascii_lowercase());
    match cs.as_deref() {
        Some("prefer-dark") => return Some(egui::Theme::Dark),
        Some("prefer-light") => return Some(egui::Theme::Light),
        _ => {}
    }
    let n = nom_theme.map(|v| v.trim().trim_matches('\'').to_ascii_lowercase()).filter(|v| !v.is_empty())?;
    Some(if n.contains("dark") { egui::Theme::Dark } else { egui::Theme::Light })
}

/// Linux : winit n'annonce pas le thème sous X11. Un fil relit les réglages du bureau toutes les 2 s
/// (`gsettings`, puis `xfconf-query` pour Xfce) et redemande une image quand ils changent (suivi en direct).
#[cfg(target_os = "linux")]
pub fn surveiller_bureau(ctx: egui::Context) {
    fn lire(prog: &str, args: &[&str]) -> Option<String> {
        let o = std::process::Command::new(prog).args(args).stderr(std::process::Stdio::null()).output().ok()?;
        o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
    }
    fn mesure() -> Option<egui::Theme> {
        let cs = lire("gsettings", &["get", "org.gnome.desktop.interface", "color-scheme"]);
        let nom = lire("xfconf-query", &["-c", "xsettings", "-p", "/Net/ThemeName"])
            .or_else(|| lire("gsettings", &["get", "org.gnome.desktop.interface", "gtk-theme"]));
        theme_bureau(cs.as_deref(), nom.as_deref())
    }
    fn code() -> u8 {
        match mesure() {
            Some(egui::Theme::Light) => 1,
            Some(egui::Theme::Dark) => 2,
            None => 0,
        }
    }
    // première lecture avant la première image (pas d'éclair), puis surveillance
    BUREAU.store(code(), Ordering::Relaxed);
    let _ = std::thread::Builder::new().name("theme-bureau".into()).spawn(move || {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let v = code();
            if BUREAU.swap(v, Ordering::Relaxed) != v {
                ctx.request_repaint();
            }
        }
    });
}

#[cfg(not(target_os = "linux"))]
pub fn surveiller_bureau(_ctx: egui::Context) {}

macro_rules! couleur {
    ($nom:ident, $sombre:expr, $clair:expr) => {
        pub fn $nom() -> Color32 {
            let (s, c): ([u8; 3], [u8; 3]) = ($sombre, $clair);
            let v = if is_dark() { s } else { c };
            Color32::from_rgb(v[0], v[1], v[2])
        }
    };
}

couleur!(header, [0x0b, 0x0f, 0x12], [0xdd, 0xe5, 0xeb]);
couleur!(nav, [0x17, 0x24, 0x2b], [0xe9, 0xee, 0xf2]);
couleur!(panel, [0x1b, 0x2a, 0x32], [0xf5, 0xf7, 0xf9]);
couleur!(card, [0x21, 0x33, 0x3b], [0xff, 0xff, 0xff]);
couleur!(card_hi, [0x2b, 0x40, 0x4a], [0xe3, 0xea, 0xef]);
couleur!(selected, [0x32, 0x4f, 0x61], [0xc7, 0xe3, 0xf3]);
// Accent utilisé en trait et en texte (lien, dossier).
couleur!(accent, [0x49, 0xaf, 0xd9], [0x00, 0x6a, 0x9e]);
// Fond des boutons principaux (texte normal par-dessus).
couleur!(accent_dark, [0x00, 0x66, 0x99], [0xa9, 0xd8, 0xf2]);
couleur!(text, [0xe9, 0xec, 0xef], [0x14, 0x21, 0x2b]);
couleur!(text_dim, [0xad, 0xbb, 0xc4], [0x44, 0x53, 0x5f]);
couleur!(ok, [0x5e, 0xc2, 0x6a], [0x1d, 0x75, 0x31]);
couleur!(warn, [0xf2, 0xc0, 0x4c], [0x8a, 0x5a, 0x00]);
couleur!(err, [0xf2, 0x7a, 0x6e], [0xb3, 0x26, 0x1e]);
couleur!(bord, [0x3a, 0x51, 0x5c], [0x8a, 0x9a, 0xa6]);
couleur!(bord_doux, [0x34, 0x4a, 0x55], [0xc4, 0xcf, 0xd7]);
couleur!(extreme, [0x12, 0x1d, 0x23], [0xff, 0xff, 0xff]);
// Icônes de l'arbre des connexions : RDP (violet), dossiers (remplissage, bord, volet ouvert).
couleur!(violet, [0xb8, 0xa4, 0xf4], [0x6b, 0x3f, 0xc4]);
couleur!(folder, [0x6f, 0x8f, 0xa3], [0xa9, 0xc4, 0xd6]);
couleur!(folder_edge, [0xa9, 0xc4, 0xd6], [0x4a, 0x6b, 0x80]);
couleur!(folder_open, [0x8f, 0xab, 0xbd], [0xc9, 0xdc, 0xe8]);
// Fond des boutons de suppression (texte blanc par-dessus).
couleur!(danger, [0xb3, 0x26, 0x1e], [0xb3, 0x26, 0x1e]);


/// Palette du terminal du thème actif.
pub fn term_palette() -> kconnect_term::Palette {
    if is_dark() { kconnect_term::Palette::default() } else { kconnect_term::Palette::light() }
}

/// Fond du terminal du thème actif.
pub fn term_bg() -> Color32 {
    let b = term_palette().bg;
    Color32::from_rgb(b[0], b[1], b[2])
}

/// Pose le thème (`dark`) et les tailles de police sur le contexte egui.
pub fn apply(ctx: &egui::Context, font_size: f32, dark: bool) {
    SOMBRE.store(dark, Ordering::Relaxed);
    ctx.set_theme(if dark { egui::Theme::Dark } else { egui::Theme::Light });
    let mut v = if dark { Visuals::dark() } else { Visuals::light() };
    v.override_text_color = Some(text());
    v.panel_fill = panel();
    v.window_fill = card();
    v.extreme_bg_color = extreme();
    v.faint_bg_color = if dark { card() } else { nav() };
    v.hyperlink_color = accent();
    v.selection.bg_fill = selected();
    v.selection.stroke = Stroke::new(1.0, accent());
    v.window_stroke = Stroke::new(1.0, bord());
    v.window_corner_radius = CornerRadius::same(3);
    v.menu_corner_radius = CornerRadius::same(3);
    for w in [&mut v.widgets.noninteractive, &mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open] {
        w.corner_radius = CornerRadius::same(3);
        w.fg_stroke.color = text();
    }
    v.widgets.noninteractive.bg_fill = card();
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, bord_doux());
    v.widgets.inactive.bg_fill = card_hi();
    v.widgets.inactive.weak_bg_fill = card_hi();
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, if dark { Color32::TRANSPARENT } else { bord_doux() });
    v.widgets.hovered.bg_fill = selected();
    v.widgets.hovered.weak_bg_fill = selected();
    v.widgets.active.bg_fill = accent_dark();
    v.widgets.active.weak_bg_fill = accent_dark();
    ctx.set_visuals(v);
    ctx.global_style_mut(|s| {
        s.text_styles.insert(TextStyle::Body, FontId::new(14.0, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Button, FontId::new(14.0, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Heading, FontId::new(20.0, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Small, FontId::new(12.0, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Monospace, FontId::new(font_size, FontFamily::Monospace));
        s.spacing.item_spacing = egui::vec2(8.0, 6.0);
        s.spacing.button_padding = egui::vec2(10.0, 4.0);
    });
}

/// Petit titre de section en majuscules (style « CONNECTIVITÉ »).
pub fn section(ui: &mut egui::Ui, text: &str) {
    ui.label(egui::RichText::new(text.to_uppercase()).size(12.0).color(text_dim()));
}

/// Libellés du réglage de thème, en français ou en anglais.
pub fn libelles(en: bool) -> (&'static str, [&'static str; 3]) {
    if en { ("Theme", ["Auto (system)", "Light", "Dark"]) } else { ("Thème", ["Auto (système)", "Clair", "Sombre"]) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lum(c: Color32) -> f64 {
        let f = |v: u8| {
            let s = v as f64 / 255.0;
            if s <= 0.03928 { s / 12.92 } else { ((s + 0.055) / 1.055).powf(2.4) }
        };
        0.2126 * f(c.r()) + 0.7152 * f(c.g()) + 0.0722 * f(c.b())
    }

    fn contraste(a: Color32, b: Color32) -> f64 {
        let (x, y) = (lum(a), lum(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    /// Texte, texte atténué et couleurs d'état lisibles (>= 4,5:1) sur tous les fonds, dans les deux thèmes ;
    /// palette ANSI du terminal lisible sur son fond (hors noir sur fond noir / blanc sur fond blanc).
    #[test]
    fn contrastes_des_deux_themes() {
        for dark in [true, false] {
            SOMBRE.store(dark, Ordering::Relaxed);
            for fond in [header(), nav(), panel(), card(), card_hi(), selected(), accent_dark()] {
                for (nom, t) in [("texte", text()), ("atténué", text_dim())] {
                    if nom == "atténué" && (fond == selected() || fond == accent_dark()) {
                        continue;
                    }
                    assert!(contraste(t, fond) >= 4.5, "{nom} {t:?} sur {fond:?} (sombre={dark}) : {:.2}", contraste(t, fond));
                }
            }
            for fond in [panel(), card(), nav()] {
                for c in [accent(), ok(), warn(), err(), violet()] {
                    assert!(contraste(c, fond) >= 4.5, "{c:?} sur {fond:?} (sombre={dark}) : {:.2}", contraste(c, fond));
                }
            }
            // bord des icônes de dossier (élément graphique, WCAG 1.4.11 : >= 3:1) ; bouton danger : texte blanc
            for fond in [nav(), selected(), card()] {
                assert!(contraste(folder_edge(), fond) >= 3.0, "bord de dossier sur {fond:?} (sombre={dark}) : {:.2}", contraste(folder_edge(), fond));
            }
            assert!(contraste(Color32::WHITE, danger()) >= 4.5);
            let p = term_palette();
            let bg = Color32::from_rgb(p.bg[0], p.bg[1], p.bg[2]);
            assert!(contraste(Color32::from_rgb(p.fg[0], p.fg[1], p.fg[2]), bg) >= 7.0);
            for (i, c) in p.ansi.iter().enumerate() {
                if (dark && (i == 0 || i == 8)) || (!dark && (i == 7 || i == 15)) {
                    continue;
                }
                let c = Color32::from_rgb(c[0], c[1], c[2]);
                assert!(contraste(c, bg) >= 4.5, "ANSI {i} {c:?} (sombre={dark}) : {:.2}", contraste(c, bg));
            }
        }
        SOMBRE.store(true, Ordering::Relaxed);
    }

    #[test]
    fn lecture_du_theme_du_bureau() {
        assert_eq!(theme_bureau(Some("'prefer-dark'"), Some("'Adwaita'")), Some(egui::Theme::Dark));
        assert_eq!(theme_bureau(Some("'prefer-light'"), Some("Adwaita-dark")), Some(egui::Theme::Light));
        assert_eq!(theme_bureau(Some("'default'"), Some("Xfce")), Some(egui::Theme::Light));
        assert_eq!(theme_bureau(Some("'default'"), Some("Greybird-dark")), Some(egui::Theme::Dark));
        assert_eq!(theme_bureau(None, None), None);
    }

    #[test]
    fn reglage_auto_suit_le_systeme() {
        assert!(resolve(ThemeChoice::Auto, None));
        assert!(resolve(ThemeChoice::Auto, Some(egui::Theme::Dark)));
        assert!(!resolve(ThemeChoice::Auto, Some(egui::Theme::Light)));
        assert!(!resolve(ThemeChoice::Light, Some(egui::Theme::Dark)));
        assert!(resolve(ThemeChoice::Dark, Some(egui::Theme::Light)));
    }
}
