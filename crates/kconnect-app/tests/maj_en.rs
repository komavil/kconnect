// SPDX-License-Identifier: AGPL-3.0-or-later
//! Section Mise à jour, interface en anglais : question de consentement posée aux données 0.2.5, aucune requête
//! sans accord, refus enregistré. Test headless egui_kittest, sans réseau.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use kconnect_core::model::{Connection, Protocol, Store};
use kconnect_core::paths::{DataDir, LanguageChoice, Settings};
use kconnect_ui::app::App;

fn harness(app: App) -> Harness<'static, App> {
    Harness::builder().with_size(egui::vec2(1280.0, 800.0)).build_ui_state(|ui, app: &mut App| app.frame(ui), app)
}

/// Données au format 0.2.5 (connections.json + settings.json sans les champs 0.2.6), sans coffre (trousseau).
fn app(dir: &std::path::Path, rt: &tokio::runtime::Runtime, lang: LanguageChoice) -> (App, Store) {
    let dd = DataDir::portable(dir.join("kconnect-data"));
    dd.ensure().unwrap();
    let mut s = Store::default();
    let prod = s.ensure_folder_path(None, &["prod".into()]).unwrap();
    let linux = s.ensure_folder_path(None, &["prod".into(), "linux".into()]).unwrap();
    let mut a = Connection::new("web01", Protocol::Ssh, "192.0.2.10");
    a.folder = Some(linux);
    let mut b = Connection::new("dc01", Protocol::Rdp, "192.0.2.20");
    b.folder = Some(prod);
    let c = Connection::new("switch", Protocol::Telnet, "192.0.2.30");
    s.connections.extend([a, b, c]);
    s.save(&dd.connections()).unwrap();
    Settings { language: lang, ..Default::default() }.save(&dd).unwrap();
    // coffre déjà créé : on le déverrouille directement (le test porte sur l'arbre)
    let mut app = App::new(dd, rt.handle().clone());
    if let kconnect_core::secrets::Secrets::Vault(v) = &mut app.secrets {
        v.create("motdepasse-test").unwrap();
    }
    (app, s)
}

#[test]
fn mise_a_jour_consentement_sans_requete() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let (a, _) = app(tmp.path(), &rt, LanguageChoice::En);
    let mut h = harness(a);
    h.run_steps(3);
    // 0.2.5 -> 0.2.6 : question posée, rien de recherché tant qu'elle n'a pas de réponse
    assert_eq!(h.state().settings.update_check, None);
    assert!(!h.state().updater.busy());
    h.get_by_label("No thanks").click();
    h.run_steps(2);
    assert_eq!(h.state().settings.update_check, Some(false));
    assert!(h.query_by_label("No thanks").is_none(), "bandeau retiré");
    assert_eq!(Settings::load(&h.state().dd).update_check, Some(false));
    assert!(!h.state().updater.busy(), "refus : aucune recherche");
    // section Mise à jour
    h.get_by_label("Updates").click();
    h.run_steps(2);
    h.get_by_label("Installed version");
    h.get_by_label(env!("CARGO_PKG_VERSION"));
    h.get_by_label("Check now");
    h.get_by_label("Check automatically at startup and every 24 hours");
}
