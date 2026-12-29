// SPDX-License-Identifier: AGPL-3.0-or-later
//! Panneau des connexions façon inventaire : souris + clavier, confirmation de suppression, état déplié gardé à part,
//! recherche. Tests headless egui_kittest, sans réseau, interface en français (anglais : `tests/maj_en.rs`, binaire
//! séparé car la langue vaut pour tout le processus).

use egui::Role;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use kconnect_core::model::{Connection, Protocol, Store};
use kconnect_core::paths::{DataDir, LanguageChoice, Settings};
use kconnect_ui::app::{App, Sel, View};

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

fn id(s: &Store, name: &str) -> uuid::Uuid {
    s.connections.iter().find(|c| c.name == name).map(|c| c.id).or_else(|| s.folders.iter().find(|f| f.name == name).map(|f| f.id)).unwrap()
}

#[test]
fn arbre_souris_clavier_suppression_confirmee() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let (a, s) = app(tmp.path(), &rt, LanguageChoice::Fr);
    let mut h = harness(a);
    h.state_mut().view = View::Sessions;
    h.run_steps(3);
    // premier niveau déplié par défaut (comme 0.2.5) : prod/ ouvert, linux/ replié
    assert!(h.query_by_role_and_label(Role::TreeItem, "dc01").is_some(), "dc01 visible sous prod");
    assert!(h.query_by_role_and_label(Role::TreeItem, "web01").is_none(), "web01 caché (linux replié)");

    // clic -> sélection et focus ; Haut -> linux (dossiers avant connexions) ; Droite -> déplié ; Bas -> web01
    h.get_by_role_and_label(Role::TreeItem, "dc01").click();
    h.run_steps(2);
    assert_eq!(h.state().sel, Some(Sel::Conn(id(&s, "dc01"))));
    h.key_press(egui::Key::ArrowUp);
    h.run_steps(2);
    assert_eq!(h.state().sel, Some(Sel::Folder(id(&s, "linux"))));
    h.key_press(egui::Key::ArrowRight);
    h.run_steps(2);
    assert!(h.state().tree.expanded.contains(&id(&s, "linux")));
    assert!(h.query_by_role_and_label(Role::TreeItem, "web01").is_some());
    h.key_press(egui::Key::ArrowDown);
    h.run_steps(2);
    assert_eq!(h.state().sel, Some(Sel::Conn(id(&s, "web01"))));
    // Gauche sur une connexion -> dossier parent
    h.key_press(egui::Key::ArrowLeft);
    h.run_steps(2);
    assert_eq!(h.state().sel, Some(Sel::Folder(id(&s, "linux"))));

    // état déplié gardé dans ui-state.json, connections.json inchangé dans sa forme
    let ui = std::fs::read_to_string(tmp.path().join("kconnect-data/ui-state.json")).unwrap();
    assert!(ui.contains(&id(&s, "linux").to_string()), "{ui}");
    let relu = Store::load(&tmp.path().join("kconnect-data/connections.json")).unwrap();
    assert_eq!((relu.folders, relu.connections), (s.folders.clone(), s.connections.clone()));

    // Suppr -> confirmation qui nomme l'objet ; Annuler garde, Supprimer retire
    h.get_by_role_and_label(Role::TreeItem, "switch").click();
    h.run_steps(2);
    h.key_press(egui::Key::Delete);
    h.run_steps(2);
    h.get_by_label("Supprimer la connexion ?");
    h.get_by_label("switch (Telnet 192.0.2.30:23)");
    h.get_by_label("Annuler").click();
    h.run_steps(2);
    assert!(h.state().store.connection(id(&s, "switch")).is_some());
    h.get_by_role_and_label(Role::TreeItem, "switch").click();
    h.run_steps(2);
    h.key_press(egui::Key::Delete);
    h.run_steps(2);
    h.get_by_label("Supprimer").click();
    h.run_steps(2);
    assert!(h.state().store.connection(id(&s, "switch")).is_none());
    assert!(Store::load(&tmp.path().join("kconnect-data/connections.json")).unwrap().connection(id(&s, "switch")).is_none());

    // recherche : chemin ouvert jusqu'au résultat, puis vidée
    h.state_mut().tree.expanded.clear();
    h.state_mut().filter = "web".into();
    h.run_steps(2);
    assert!(h.query_by_role_and_label(Role::TreeItem, "web01").is_some());
    assert!(h.query_by_role_and_label(Role::TreeItem, "dc01").is_none());
    h.state_mut().filter.clear();
    h.run_steps(2);
    assert!(h.query_by_role_and_label(Role::TreeItem, "web01").is_none());
}
