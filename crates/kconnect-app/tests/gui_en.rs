//! Interface en anglais et bascule de langue (headless, egui_kittest).
//! Un seul test dans ce binaire : la langue est globale au processus (les tests français sont dans `gui.rs`).

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use kconnect_core::paths::{DataDir, LanguageChoice, Settings};
use kconnect_ui::app::{App, View};

fn harness(app: App) -> Harness<'static, App> {
    Harness::builder().with_size(egui::vec2(1280.0, 800.0)).build_ui_state(|ui, app: &mut App| app.frame(ui), app)
}

fn new_app(dir: &std::path::Path, rt: &tokio::runtime::Runtime, lang: Option<LanguageChoice>) -> App {
    let dd = DataDir::portable(dir.join("kconnect-data"));
    if let Some(language) = lang {
        let _ = dd.ensure();
        Settings { language, ..Default::default() }.save(&dd).unwrap();
    }
    App::new(dd, rt.handle().clone())
}

fn settings_json(dir: &std::path::Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(dir.join("kconnect-data/settings.json")).unwrap()).unwrap()
}

#[test]
fn interface_anglaise_puis_bascule_francais_et_retour() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    // mot de passe maître éphémère, propre à ce test
    let maitre = format!("kc-{}-{}", std::process::id(), tmp.path().display().to_string().len());
    let mut h = harness(new_app(tmp.path(), &rt, Some(LanguageChoice::En)));
    h.step();
    // écran du coffre en anglais, message d'erreur compris
    h.get_by_label("Create vault").click();
    h.state_mut().lock.password = "short".into();
    h.state_mut().lock.confirm = "short".into();
    h.get_by_label("Create vault").click();
    h.step();
    h.step();
    assert_eq!(h.state().lock.error.as_deref(), Some("8 characters minimum"));
    h.state_mut().lock.password = maitre.clone();
    h.state_mut().lock.confirm = maitre.clone();
    h.get_by_label("Create vault").click();
    h.step();
    h.step();
    assert!(h.state().lock.error.is_none());
    // navigation en anglais, aucun libellé français
    for l in ["SSH keys", "Credentials", "Import", "Settings", "Ports", "About", "Lock"] {
        h.get_by_label(l);
    }
    assert!(h.query_by_label("Paramètres").is_none());
    assert!(h.query_by_label("Clés SSH").is_none());

    // Settings › Language › Français : toute l'interface passe en français et le choix est enregistré
    h.state_mut().view = View::Settings;
    h.step();
    h.get_by_label("LANGUAGE");
    h.get_by_label("Français").click();
    h.step();
    h.step();
    for l in ["Clés SSH", "Identifiants", "Importer", "Paramètres", "À propos", "LANGUE"] {
        assert!(h.query_all_by_label(l).count() >= 1, "{l} absent");
    }
    assert_eq!(h.query_all_by_label("Settings").count(), 0);
    assert_eq!(h.query_all_by_label("LANGUAGE").count(), 0);
    assert_eq!(settings_json(tmp.path())["language"], "fr");

    // une nouvelle instance relit le choix
    drop(h);
    let mut h = harness(new_app(tmp.path(), &rt, None));
    h.step();
    h.get_by_label("Déverrouiller");

    // bouton EN de la page À propos : bascule de toute l'interface (le coffre est verrouillé : on le rouvre)
    h.state_mut().lock.password = maitre.clone();
    h.get_by_label("Déverrouiller").click();
    h.step();
    h.step();
    h.state_mut().view = View::About;
    h.step();
    h.get_by_label("EN").click();
    h.step();
    h.step();
    h.get_by_label("Settings");
    h.get_by_label("SSH keys");
    assert_eq!(h.query_all_by_label("Paramètres").count(), 0);
    assert_eq!(settings_json(tmp.path())["language"], "en");
}
