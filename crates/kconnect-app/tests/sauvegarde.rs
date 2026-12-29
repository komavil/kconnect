//! Sauvegarde de l'application dans l'interface (egui_kittest, headless) : phrase de passe enregistrée,
//! sauvegarde manuelle vers un dossier, modification de l'état, aperçu, restauration (avec sauvegarde préalable),
//! coffre restauré, puis sauvegarde planifiée « au démarrage » d'une nouvelle instance.

use std::time::{Duration, Instant};

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use kconnect_core::model::{Connection, Protocol};
use kconnect_core::paths::DataDir;
use kconnect_ui::app::{App, View};

fn harness(app: App) -> Harness<'static, App> {
    // fenêtre haute : toute la vue Paramètres tient sans défilement
    Harness::builder().with_size(egui::vec2(1400.0, 3200.0)).build_ui_state(|ui, app: &mut App| app.frame(ui), app)
}

fn pump(h: &mut Harness<'static, App>, secs: u64, mut cond: impl FnMut(&mut App) -> bool) -> bool {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(secs) {
        h.step();
        if cond(h.state_mut()) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    false
}

fn new_app(data: &std::path::Path, rt: &tokio::runtime::Runtime) -> App {
    let dd = DataDir::portable(data);
    let _ = dd.ensure();
    let mut s = kconnect_core::paths::Settings::load(&dd);
    s.language = kconnect_core::paths::LanguageChoice::Fr;
    s.save(&dd).unwrap();
    App::new(dd, rt.handle().clone())
}

fn msg(a: &App) -> String {
    a.backupf.message.as_ref().map(|m| m.0.clone()).unwrap_or_default()
}

#[test]
fn sauvegarde_puis_restauration_dans_l_interface() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("kconnect-data");
    // mot de passe maître et phrase de passe tirés au hasard à chaque test
    let master = format!("m-{}", uuid::Uuid::new_v4().simple());
    let phrase = format!("p-{}", uuid::Uuid::new_v4().simple());
    let nas = tmp.path().join("nas/kconnect");
    let mut h = harness(new_app(&data, &rt));
    h.step();
    h.state_mut().lock.password = master.clone();
    h.state_mut().lock.confirm = master.clone();
    h.get_by_label("Créer le coffre").click();
    h.step();
    h.step();
    // état de départ : une connexion et un secret dans le coffre
    {
        let a = h.state_mut();
        a.store.connections.push(Connection::new("serveur-a", Protocol::Ssh, "192.0.2.10"));
        a.save_store();
        a.secrets.set("pangolin:secret", "secret-a").unwrap();
    }
    h.get_by_label("Paramètres").click();
    h.step();
    h.get_by_label("Sauvegarde de l'application".to_uppercase().as_str());
    h.state_mut().settings.backup.folder = nas.display().to_string();
    // phrase de passe enregistrée pour les planifiées
    h.state_mut().backupf.passphrase = phrase.clone();
    h.state_mut().backupf.passphrase2 = phrase.clone();
    h.get_by_label("Enregistrer pour les planifiées").click();
    h.step();
    h.step();
    assert!(h.state().settings.backup.has_passphrase, "{}", msg(h.state()));
    assert_eq!(h.state_mut().secrets.get("backup:passphrase").unwrap().as_deref(), Some(phrase.as_str()));
    assert!(h.state().backupf.passphrase.is_empty(), "phrase effacée du formulaire");
    // tester la destination
    h.get_by_label("Tester la destination").click();
    assert!(pump(&mut h, 20, |a| msg(a).contains("inscriptible")), "{}", msg(h.state()));
    // sauvegarde manuelle (phrase enregistrée)
    h.get_by_label("Sauvegarder maintenant").click();
    assert!(pump(&mut h, 60, |a| a.settings.backup.last_success.is_some()), "{}", msg(h.state()));
    let files: Vec<_> = std::fs::read_dir(&nas).unwrap().flatten().map(|e| e.path()).collect();
    assert_eq!(files.len(), 1, "{files:?}");
    let kbak = files[0].clone();
    let name = kbak.file_name().unwrap().to_string_lossy().to_string();
    assert!(name.starts_with("kconnect-") && name.ends_with(&format!("-v{}.kbak", env!("CARGO_PKG_VERSION"))), "{name}");
    assert_eq!(&std::fs::read(&kbak).unwrap()[..6], b"KBAK1\n");
    h.get_by_label_contains("Dernière réussite");

    // l'état change après la sauvegarde
    {
        let a = h.state_mut();
        a.store.connections.clear();
        a.store.connections.push(Connection::new("serveur-b", Protocol::Rdp, "192.0.2.20"));
        a.save_store();
        a.secrets.set("pangolin:secret", "secret-b").unwrap();
    }
    std::fs::write(data.join("en-trop.json"), b"{}").unwrap();

    // aperçu : phrase fausse refusée, puis bonne phrase
    h.state_mut().backupf.restore_path = kbak.display().to_string();
    h.state_mut().backupf.restore_pass = "phrase-fausse".into();
    h.get_by_label("Vérifier et afficher l'aperçu").click();
    assert!(pump(&mut h, 30, |a| msg(a).contains("phrase de passe incorrecte")), "{}", msg(h.state()));
    assert!(h.state().backupf.preview.is_none());
    h.state_mut().backupf.restore_pass = phrase.clone();
    h.get_by_label("Vérifier et afficher l'aperçu").click();
    assert!(pump(&mut h, 30, |a| a.backupf.preview.is_some()), "{}", msg(h.state()));
    let s = h.state().backupf.preview.as_ref().unwrap().1.clone();
    assert_eq!((s.app.as_str(), s.connections, s.vault), ("kconnect", 1, true));
    h.step();
    h.get_by_label_contains("Sauvegarde valide");
    // restauration : case de confirmation puis bouton
    h.get_by_label("Je remplace l'état actuel de kconnect").click();
    h.step();
    h.get_by_label("Restaurer").click();
    assert!(pump(&mut h, 60, |a| msg(a).contains("Restauration terminée")), "{}", msg(h.state()));
    // sauvegarde préalable de l'état courant
    let pre: Vec<_> = std::fs::read_dir(data.join("appbackup-pre-restore")).unwrap().flatten().collect();
    assert_eq!(pre.len(), 1);
    assert!(!data.join("en-trop.json").exists(), "fichier absent de la sauvegarde supprimé");
    // coffre restauré, verrouillé : mot de passe maître de la sauvegarde
    h.step();
    h.get_by_label("Déverrouiller");
    h.state_mut().lock.password = master.clone();
    h.get_by_label("Déverrouiller").click();
    h.step();
    h.step();
    assert!(h.state().lock.error.is_none(), "{:?}", h.state().lock.error);
    assert_eq!(h.state().view, View::Settings);
    let names: Vec<String> = h.state().store.connections.iter().map(|c| c.name.clone()).collect();
    assert_eq!(names, ["serveur-a"]);
    assert_eq!(h.state_mut().secrets.get("pangolin:secret").unwrap().as_deref(), Some("secret-a"));
    // la sauvegarde préalable se restaure aussi (retour à l'état « b »)
    let pre_path = pre[0].path();
    let d = kconnect_core::appbackup::decode(&std::fs::read(&pre_path).unwrap(), &phrase, kconnect_core::appbackup::VERSION).unwrap();
    assert_eq!(d.summary().connections, 1);
    assert!(d.data_files().iter().any(|f| f.0 == "en-trop.json"));
    drop(h);

    // nouvelle instance : sauvegarde planifiée au démarrage, après déverrouillage
    {
        let dd = DataDir::portable(&data);
        let mut st = kconnect_core::paths::Settings::load(&dd);
        st.backup.on_start = true;
        st.backup.retention = 1;
        st.save(&dd).unwrap();
    }
    let mut h = harness(new_app(&data, &rt));
    h.step();
    h.step();
    assert!(!h.state().backupf.busy(), "rien avant le déverrouillage");
    h.state_mut().lock.password = master.clone();
    h.get_by_label("Déverrouiller").click();
    let before = h.state().settings.backup.last_success.clone();
    assert!(pump(&mut h, 60, |a| a.settings.backup.last_success != before && a.settings.backup.last_success.is_some()), "{}", msg(h.state()));
    assert!(h.state().settings.backup.last_run.is_some());
    // rétention 1 : seule la plus récente reste
    let files: Vec<_> = std::fs::read_dir(&nas).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
    assert_eq!(files.len(), 1, "{files:?}");
}
