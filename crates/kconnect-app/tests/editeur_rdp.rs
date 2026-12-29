//! Éditeur de connexion RDP : pas de champ « clé SSH » (sans objet en RDP), en français et en anglais ;
//! un fichier de connexions existant qui porte une clé sur une connexion RDP se lit toujours.
//! Un seul test dans ce binaire : la langue de l'interface est globale au processus.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use kconnect_core::model::{Connection, KeyEntry, Protocol, Store};
use kconnect_core::paths::{DataDir, LanguageChoice, Settings};
use kconnect_ui::app::{App, ConnEditor, View};

fn harness(app: App) -> Harness<'static, App> {
    Harness::builder().with_size(egui::vec2(1280.0, 800.0)).build_ui_state(|ui, app: &mut App| app.frame(ui), app)
}

fn new_app(dd: &DataDir, rt: &tokio::runtime::Runtime, language: LanguageChoice) -> App {
    Settings { language, ..Default::default() }.save(dd).unwrap();
    App::new(dd.clone(), rt.handle().clone())
}

fn open_editor(h: &mut Harness<'static, App>, name: &str) {
    let conn = h.state().store.connections.iter().find(|c| c.name == name).cloned().unwrap();
    h.state_mut().conn_editor = Some(ConnEditor { conn, is_new: false, fw_text: String::new() });
    h.step();
    h.step();
}

fn close_editor(h: &mut Harness<'static, App>) {
    h.state_mut().conn_editor = None;
    h.step();
}

#[test]
fn editeur_rdp_sans_champ_cle_ssh() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    // mot de passe maître éphémère, propre à ce test
    let maitre = format!("kc-rdp-{}", std::process::id());
    let dd = DataDir::portable(tmp.path().join("kconnect-data"));
    dd.ensure().unwrap();

    // fichier de connexions « ancien » : une clé associée à une connexion RDP (possible jusqu'en 0.2.0)
    let key = KeyEntry {
        id: uuid::Uuid::new_v4(),
        name: "cle-demo".into(),
        algorithm: "ssh-ed25519".into(),
        fingerprint: "SHA256:demo".into(),
        public_line: "ssh-ed25519 AAAA demo".into(),
        comment: String::new(),
        external_path: None,
    };
    let mut rdp = Connection::new("rdp-demo", Protocol::Rdp, "192.0.2.10");
    rdp.key = Some(key.id);
    let ssh = Connection::new("ssh-demo", Protocol::Ssh, "192.0.2.11");
    let store = Store { keys: vec![key.clone()], connections: vec![rdp, ssh], ..Default::default() };
    store.save(&dd.connections()).unwrap();

    for (lang, field, create, rdp_title) in [
        (LanguageChoice::Fr, "Clé SSH (priorité)", "Créer le coffre", "RDP"),
        (LanguageChoice::En, "SSH key (overrides)", "Create vault", "RDP"),
    ] {
        let mut h = harness(new_app(&dd, &rt, lang));
        h.step();
        // relecture du fichier existant : la clé de la connexion RDP est conservée telle quelle
        let r = h.state().store.connections.iter().find(|c| c.name == "rdp-demo").cloned().expect("connexion RDP relue");
        assert_eq!(r.key, Some(key.id));
        if h.query_by_label(create).is_some() {
            h.state_mut().lock.password = maitre.clone();
            h.state_mut().lock.confirm = maitre.clone();
            h.get_by_label(create).click();
        } else {
            h.state_mut().lock.password = maitre.clone();
            h.get_by_label(if lang == LanguageChoice::Fr { "Déverrouiller" } else { "Unlock" }).click();
        }
        h.step();
        h.step();
        h.state_mut().view = View::Sessions;
        h.step();

        // SSH : le champ clé est là
        open_editor(&mut h, "ssh-demo");
        assert!(h.query_by_label(field).is_some(), "{lang:?} : champ « {field} » absent de l'éditeur SSH");
        close_editor(&mut h);

        // RDP : section RDP affichée, aucun champ clé SSH
        open_editor(&mut h, "rdp-demo");
        assert!(h.query_all_by_label(rdp_title).count() >= 1, "{lang:?} : section RDP absente");
        assert!(h.query_by_label(field).is_none(), "{lang:?} : champ « {field} » encore présent dans l'éditeur RDP");
        assert!(h.query_by_label_contains("cle-demo").is_none(), "{lang:?} : la clé est encore proposée ou affichée dans l'éditeur RDP");

        // enregistrer sans toucher : le fichier reste lisible et la donnée n'est pas perdue
        h.get_by_label(if lang == LanguageChoice::Fr { "Enregistrer" } else { "Save" }).click();
        h.step();
        h.step();
        let relu = Store::load(&dd.connections()).unwrap();
        assert_eq!(relu.connections.iter().find(|c| c.name == "rdp-demo").unwrap().key, Some(key.id));
    }
}
