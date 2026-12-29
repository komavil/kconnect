//! Essai réel de la sauvegarde de l'application vers un vrai serveur SFTP (NAS), par l'interface (egui_kittest) :
//! poste A (installation neuve) : coffre, connexions, secret, destination SFTP, clé d'hôte acceptée, mot de passe
//! enregistré, sauvegarde ; poste B (autre installation neuve) : même destination, liste, aperçu, restauration ;
//! le dossier de données de B est alors identique à celui de A (hors historique de sauvegarde du poste).
//!
//! Ignoré par défaut (il faut un serveur). Lancement :
//!   KBAK_NAS_HOST=… KBAK_NAS_USER=… KBAK_NAS_PASSWORD=… [KBAK_NAS_DIR=sftp/kconnect] \
//!   cargo test -p kconnect --test sauvegarde_nas -- --ignored --nocapture

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use kconnect_core::appbackup::DestKind;
use kconnect_core::model::{Connection, Protocol};
use kconnect_core::paths::DataDir;
use kconnect_ui::app::App;

fn harness(app: App) -> Harness<'static, App> {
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

fn new_app(data: &Path, rt: &tokio::runtime::Runtime) -> App {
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

/// Fichiers du dossier de données (chemin relatif → contenu), sans ce qui n'est pas sauvegardé.
fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, d: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            let p = e.path();
            let rel = p.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
            if p.is_dir() {
                walk(root, &p, out);
            } else if !kconnect_core::appbackup::is_excluded(&rel) && !rel.starts_with("appbackup-pre-restore/") && rel != "settings.json" {
                out.insert(rel, std::fs::read(&p).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// settings.json sans l'historique de sauvegarde du poste (conservé par la restauration, voulu).
fn settings_without_backup(root: &Path) -> serde_json::Value {
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(root.join("settings.json")).unwrap()).unwrap();
    v.as_object_mut().unwrap().remove("backup");
    v
}

fn configure_sftp(h: &mut Harness<'static, App>, host: &str, user: &str, pw: &str, dir: &str) {
    h.get_by_label("Paramètres").click();
    h.step();
    {
        let b = &mut h.state_mut().settings.backup;
        b.dest = DestKind::Sftp;
        b.sftp_host = host.into();
        b.sftp_user = user.into();
        b.sftp_dir = dir.into();
    }
    h.step();
    h.state_mut().backupf.sftp_password = pw.into();
    h.get_by_label("Enregistrer le mot de passe").click();
    h.step();
    assert!(h.state().settings.backup.sftp_has_password, "{}", msg(h.state()));
}

#[test]
#[ignore]
fn essai_reel_sftp_sauvegarde_puis_restauration_sur_installation_neuve() {
    let host = std::env::var("KBAK_NAS_HOST").expect("KBAK_NAS_HOST");
    let user = std::env::var("KBAK_NAS_USER").expect("KBAK_NAS_USER");
    let pw = std::env::var("KBAK_NAS_PASSWORD").expect("KBAK_NAS_PASSWORD");
    let dir = std::env::var("KBAK_NAS_DIR").unwrap_or_else(|_| "sftp/kconnect".into());
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let master = format!("m-{}", uuid::Uuid::new_v4().simple());
    let phrase = format!("p-{}", uuid::Uuid::new_v4().simple());

    // ---------------- poste A
    let data_a = tmp.path().join("poste-a/kconnect-data");
    let mut h = harness(new_app(&data_a, &rt));
    h.step();
    h.state_mut().lock.password = master.clone();
    h.state_mut().lock.confirm = master.clone();
    h.get_by_label("Créer le coffre").click();
    h.step();
    h.step();
    {
        let a = h.state_mut();
        a.store.connections.push(Connection::new("essai-nas-ssh", Protocol::Ssh, "192.0.2.10"));
        a.store.connections.push(Connection::new("essai-nas-rdp", Protocol::Rdp, "192.0.2.11"));
        a.save_store();
        a.secrets.set("pangolin:secret", "secret-essai-nas").unwrap();
    }
    configure_sftp(&mut h, &host, &user, &pw, &dir);
    h.get_by_label("Tester la destination").click();
    assert!(pump(&mut h, 30, |a| !a.hostkeys.is_empty() || msg(a).contains("inscriptible")), "{}", msg(h.state()));
    if !h.state().hostkeys.is_empty() {
        h.step();
        h.get_by_label("Accepter et enregistrer").click();
    }
    assert!(pump(&mut h, 60, |a| msg(a).contains("inscriptible")), "{}", msg(h.state()));
    h.state_mut().backupf.passphrase = phrase.clone();
    h.state_mut().backupf.passphrase2 = phrase.clone();
    h.get_by_label("Enregistrer pour les planifiées").click();
    h.step();
    h.step();
    assert!(h.state().settings.backup.has_passphrase, "{}", msg(h.state()));
    h.get_by_label("Sauvegarder maintenant").click();
    assert!(pump(&mut h, 120, |a| a.settings.backup.last_success.is_some() || a.settings.backup.last_error.is_some()), "{}", msg(h.state()));
    assert!(h.state().settings.backup.last_error.is_none(), "{:?}", h.state().settings.backup.last_error);
    let location = h.state().settings.backup.last_success_file.clone().unwrap();
    eprintln!("poste A : sauvegarde déposée : {location}");
    let file = location.rsplit('/').next().unwrap().to_string();
    drop(h);
    let state_a = tree(&data_a);
    let settings_a = settings_without_backup(&data_a);

    // ---------------- poste B : installation neuve, restauration depuis le NAS par l'interface
    let data_b = tmp.path().join("poste-b/kconnect-data");
    let mut h = harness(new_app(&data_b, &rt));
    h.step();
    let other = format!("autre-{}", uuid::Uuid::new_v4().simple());
    h.state_mut().lock.password = other.clone();
    h.state_mut().lock.confirm = other;
    h.get_by_label("Créer le coffre").click();
    h.step();
    h.step();
    configure_sftp(&mut h, &host, &user, &pw, &dir);
    h.get_by_label("Lister la destination").click();
    assert!(pump(&mut h, 30, |a| !a.hostkeys.is_empty() || !a.backupf.listed.is_empty()), "{}", msg(h.state()));
    if !h.state().hostkeys.is_empty() {
        h.step();
        h.get_by_label("Accepter et enregistrer").click();
    }
    assert!(pump(&mut h, 60, |a| a.backupf.listed.iter().any(|l| l.name == file)), "{}", msg(h.state()));
    eprintln!("poste B : destination listée : {:?}", h.state().backupf.listed.iter().map(|l| l.name.clone()).collect::<Vec<_>>());
    h.state_mut().backupf.restore_pass = phrase.clone();
    // bouton « Aperçu » de la ligne du fichier
    let idx = h.state().backupf.listed.iter().position(|l| l.name == file).unwrap();
    h.step();
    h.get_all_by_label("Aperçu").nth(idx).unwrap().click();
    assert!(pump(&mut h, 60, |a| a.backupf.preview.is_some()), "{}", msg(h.state()));
    let s = h.state().backupf.preview.as_ref().unwrap().1.clone();
    assert_eq!((s.app.as_str(), s.connections, s.vault), ("kconnect", 2, true));
    h.step();
    h.get_by_label("Je remplace l'état actuel de kconnect").click();
    h.step();
    h.get_by_label("Restaurer").click();
    assert!(pump(&mut h, 120, |a| msg(a).contains("Restauration terminée")), "{}", msg(h.state()));
    h.step();
    h.state_mut().lock.password = master.clone();
    h.get_by_label("Déverrouiller").click();
    h.step();
    h.step();
    assert!(h.state().lock.error.is_none(), "{:?}", h.state().lock.error);
    let names: Vec<String> = h.state().store.connections.iter().map(|c| c.name.clone()).collect();
    assert_eq!(names, ["essai-nas-ssh", "essai-nas-rdp"]);
    assert_eq!(h.state_mut().secrets.get("pangolin:secret").unwrap().as_deref(), Some("secret-essai-nas"));
    drop(h);
    let state_b = tree(&data_b);
    assert_eq!(state_a, state_b, "dossier de données de B = A");
    assert_eq!(settings_a, settings_without_backup(&data_b), "réglages de B = A");
    eprintln!("poste B : {} fichiers identiques octet pour octet à A, réglages identiques, coffre rouvert", state_b.len());
    for (k, v) in &state_b {
        eprintln!("  {k} ({} octets)", v.len());
    }
}
