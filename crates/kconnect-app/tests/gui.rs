//! Tests d'interface headless (egui_kittest) : coffre, clés, connexion SSH réelle
//! vers un sshd local lancé sans droits root, terminal, invite de clé d'hôte.

#[path = "../../kconnect-net/tests/common/mod.rs"]
mod common;

use std::time::{Duration, Instant};

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use kconnect_core::model::{Connection, Protocol};
use kconnect_core::paths::DataDir;
use kconnect_ui::app::{App, View};

fn harness(app: App) -> Harness<'static, App> {
    Harness::builder().with_size(egui::vec2(1280.0, 800.0)).build_ui_state(|ui, app: &mut App| app.frame(ui), app)
}

/// Fait tourner l'interface jusqu'à ce que `cond` soit vraie (frames + attente réelle).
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

/// Application de test en français (les libellés cherchés sont les français ; l'anglais : `tests/gui_en.rs`).
fn new_app(dir: &std::path::Path, rt: &tokio::runtime::Runtime) -> App {
    let dd = DataDir::portable(dir.join("kconnect-data"));
    let _ = dd.ensure();
    let s = kconnect_core::paths::Settings { language: kconnect_core::paths::LanguageChoice::Fr, ..Default::default() };
    s.save(&dd).unwrap();
    App::new(dd, rt.handle().clone())
}

#[test]
fn coffre_creation_mauvais_mot_de_passe_deverrouillage() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mut h = harness(new_app(tmp.path(), &rt));
    h.step();
    // premier lancement : écran de création
    h.get_by_label("Créer le coffre").click();
    h.state_mut().lock.password = "court".into();
    h.state_mut().lock.confirm = "court".into();
    h.get_by_label("Créer le coffre").click();
    h.step();
    h.step();
    assert_eq!(h.state().lock.error.as_deref(), Some("8 caractères minimum"));
    h.state_mut().lock.password = "maitre-de-test-1".into();
    h.state_mut().lock.confirm = "maitre-de-test-1".into();
    h.get_by_label("Créer le coffre").click();
    h.step();
    h.step();
    assert!(h.state().lock.error.is_none());
    assert!(tmp.path().join("kconnect-data/vault.kcv").exists());
    // la navigation est visible une fois déverrouillé
    h.get_by_label("Clés SSH");
    // verrouillage manuel
    h.get_by_label("Verrouiller").click();
    h.step();
    h.step();
    h.get_by_label("Déverrouiller");
    // mauvais mot de passe
    h.state_mut().lock.password = "faux-mot-de-passe".into();
    h.get_by_label("Déverrouiller").click();
    h.step();
    h.step();
    assert!(h.state().lock.error.is_some(), "un mauvais mot de passe doit être refusé");
    // bon mot de passe
    h.state_mut().lock.password = "maitre-de-test-1".into();
    h.get_by_label("Déverrouiller").click();
    h.step();
    h.step();
    assert!(h.state().lock.error.is_none());
    h.get_by_label("Identifiants");
    // une nouvelle instance relit le même coffre
    drop(h);
    let mut h2 = harness(new_app(tmp.path(), &rt));
    h2.step();
    h2.get_by_label("Déverrouiller");
}

#[test]
fn generation_cle_connexion_ssh_terminal() {
    let Some(sshd) = common::start_sshd() else {
        eprintln!("sshd absent : test ignoré");
        return;
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mut h = harness(new_app(tmp.path(), &rt));
    h.step();
    h.state_mut().lock.password = "maitre-de-test-2".into();
    h.state_mut().lock.confirm = "maitre-de-test-2".into();
    h.get_by_label("Créer le coffre").click();
    h.step();
    h.step();

    // générer une clé Ed25519 depuis l'écran « Clés SSH »
    h.get_by_label("Clés SSH").click();
    h.step();
    h.state_mut().keyf.name = "cle-gui".into();
    h.get_by_label("Générer dans le coffre").click();
    h.step();
    h.step();
    let key = h.state().store.keys.first().cloned().expect("clé générée");
    assert!(key.public_line.starts_with("ssh-ed25519 "));
    // la clé privée est dans le coffre, pas dans connections.json
    let json = std::fs::read_to_string(tmp.path().join("kconnect-data/connections.json")).unwrap();
    assert!(!json.contains("PRIVATE KEY"));
    sshd.authorize(&key.public_line);

    // connexion SSH associée à la clé
    let mut c = Connection::new("sshd-local", Protocol::Ssh, "127.0.0.1");
    c.port = sshd.port;
    c.username = Some(sshd.user.clone());
    c.key = Some(key.id);
    let cid = c.id;
    h.state_mut().store.connections.push(c);
    h.state_mut().view = View::Sessions;
    h.state_mut().open_connection(cid, Default::default());

    // invite de clé d'hôte inconnue → accepter et enregistrer
    assert!(pump(&mut h, 15, |a| !a.hostkeys.is_empty()), "l'invite de clé d'hôte n'est pas apparue");
    let fp = h.state().hostkeys.front().unwrap().fingerprint.clone();
    assert_eq!(fp, sshd.host_fingerprint);
    h.step();
    h.get_by_label("Accepter et enregistrer").click();
    assert!(
        pump(&mut h, 20, |a| a.tabs.first().is_some_and(|t| *t.status() == kconnect_ui::term_tab::Status::Connected)),
        "session non établie : {:?}",
        h.state().tabs.first().map(|t| t.status().clone())
    );
    let kh = std::fs::read_to_string(tmp.path().join("kconnect-data/known_hosts")).unwrap();
    assert!(kh.contains("ssh-ed25519"), "known_hosts non écrit : {kh}");

    // saisie clavier dans le terminal → commande exécutée sur le serveur
    pump(&mut h, 2, |_| false);
    h.event(egui::Event::Text("echo kc-$((6*7))".into()));
    h.key_press(egui::Key::Enter);
    assert!(
        pump(&mut h, 15, |a| a.tabs[0].as_term().unwrap().term.screen().text().contains("kc-42")),
        "sortie attendue absente :\n{}",
        h.state().tabs[0].as_term().unwrap().term.screen().text()
    );
    // redimensionnement transmis au PTY distant
    h.event(egui::Event::Text("stty size\n".into()));
    let (cols, rows) = h.state().tabs[0].as_term().unwrap().term.size();
    let expect = format!("{rows} {cols}");
    assert!(pump(&mut h, 15, |a| a.tabs[0].as_term().unwrap().term.screen().text().contains(&expect)), "stty size ≠ {expect}");

    // seconde connexion : la clé d'hôte est connue, aucune invite
    h.state_mut().open_connection(cid, Default::default());
    assert!(pump(&mut h, 20, |a| a.tabs.len() == 2 && *a.tabs[1].status() == kconnect_ui::term_tab::Status::Connected));
    assert!(h.state().hostkeys.is_empty());

    // SFTP depuis la session SSH : bouton « Ouvrir les fichiers » de l'onglet terminal actif
    h.step();
    h.get_by_label("Ouvrir les fichiers").click();
    assert!(pump(&mut h, 20, |a| a.tabs.len() == 3 && *a.tabs[2].status() == kconnect_ui::term_tab::Status::Connected), "SFTP non ouvert");
    let ldir = tempfile::tempdir().unwrap();
    let rdir = tempfile::tempdir().unwrap();
    let payload = common::data(1_500_000, 42);
    std::fs::write(ldir.path().join("payload.bin"), &payload).unwrap();
    let rpath = rdir.path().display().to_string();
    {
        let f = h.state_mut().tabs[2].as_files_mut().unwrap();
        f.set_local_dir(ldir.path().to_path_buf());
        f.refresh_remote(rpath.clone());
    }
    assert!(pump(&mut h, 10, |a| a.tabs[2].as_files().unwrap().remote_dir == rpath));
    h.get_by_label("payload.bin").click();
    h.step();
    h.get_by_label("Envoyer ->").click();
    assert!(
        pump(&mut h, 20, |_| std::fs::read(rdir.path().join("payload.bin")).ok().as_deref() == Some(&payload[..])),
        "envoi SFTP depuis l'interface non constaté : {:?}",
        h.state().tabs[2].as_files().unwrap().debug_state()
    );
    // réception vers un autre dossier local
    let ldir2 = tempfile::tempdir().unwrap();
    h.state_mut().tabs[2].as_files_mut().unwrap().set_local_dir(ldir2.path().to_path_buf());
    assert!(pump(&mut h, 10, |a| a.tabs[2].as_files().unwrap().remote_entries.iter().any(|e| e.name == "payload.bin")));
    h.get_by_label("payload.bin").click();
    h.step();
    h.get_by_label("<- Recevoir").click();
    assert!(
        pump(&mut h, 20, |_| std::fs::read(ldir2.path().join("payload.bin")).ok().as_deref() == Some(&payload[..])),
        "réception SFTP depuis l'interface non constatée"
    );
    for t in &mut h.state_mut().tabs {
        t.close();
    }
}

#[test]
fn ftpes_interface_certificat_identifiant_depot() {
    let Some(d) = common::start_ftpd("explicit") else {
        eprintln!("pyftpdlib absent : test ignoré");
        return;
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mut h = harness(new_app(tmp.path(), &rt));
    h.step();
    h.state_mut().lock.password = "maitre-de-test-4".into();
    h.state_mut().lock.confirm = "maitre-de-test-4".into();
    h.get_by_label("Créer le coffre").click();
    h.step();
    h.step();
    // identifiant créé depuis l'écran « Identifiants »
    h.get_by_label("Identifiants").click();
    h.step();
    h.state_mut().credf.name = "ftp-test".into();
    h.state_mut().credf.username = common::FTP_USER.into();
    h.state_mut().credf.password = d.password();
    h.get_by_label("Enregistrer").click();
    h.step();
    let cred = h.state().store.credentials.first().cloned().expect("identifiant créé");
    assert!(cred.has_password);
    let json = std::fs::read_to_string(tmp.path().join("kconnect-data/connections.json")).unwrap();
    assert!(!json.contains(&d.password()), "mot de passe en clair dans connections.json");

    // connexion FTPES rattachée à l'identifiant
    let mut c = Connection::new("ftpes-local", Protocol::FtpsExplicit, "127.0.0.1");
    c.port = d.port;
    c.credential = kconnect_core::model::CredRef::Credential(cred.id);
    let cid = c.id;
    h.state_mut().store.connections.push(c);
    h.state_mut().open_connection(cid, Default::default());
    assert!(pump(&mut h, 15, |a| a.tabs.first().and_then(|t| t.as_files()).is_some_and(|f| f.cert_prompt.is_some())), "pas d'invite de certificat");
    let fp = h.state().tabs[0].as_files().unwrap().cert_prompt.clone().unwrap().fingerprint;
    assert_eq!(Some(fp.clone()), d.cert_fp);
    h.step();
    h.get_by_label("Faire confiance et enregistrer").click();
    assert!(pump(&mut h, 15, |a| *a.tabs[0].status() == kconnect_ui::term_tab::Status::Connected), "FTPES non connecté : {:?}", h.state().tabs[0].status());
    let kc = std::fs::read_to_string(tmp.path().join("kconnect-data/known_certs")).unwrap();
    assert!(kc.contains(&fp));
    // dépôt de fichiers comme depuis le gestionnaire de fichiers du système
    let src = tmp.path().join("depot.txt");
    std::fs::write(&src, "contenu déposé").unwrap();
    assert!(pump(&mut h, 10, |a| a.tabs[0].as_files().unwrap().remote_dir == "/"));
    h.state_mut().tabs[0].as_files_mut().unwrap().upload_paths(&[src]);
    assert!(pump(&mut h, 15, |_| std::fs::read_to_string(d.root.path().join("depot.txt")).ok().as_deref() == Some("contenu déposé")));
    assert!(pump(&mut h, 10, |a| a.tabs[0].as_files().unwrap().remote_entries.iter().any(|e| e.name == "depot.txt")), "liste distante non rafraîchie");
    for t in &mut h.state_mut().tabs {
        t.close();
    }
}

#[test]
fn import_putty_puis_arbre() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mut h = harness(new_app(tmp.path(), &rt));
    h.step();
    h.state_mut().lock.password = "maitre-de-test-3".into();
    h.state_mut().lock.confirm = "maitre-de-test-3".into();
    h.get_by_label("Créer le coffre").click();
    h.step();
    h.step();
    h.get_by_label("Importer").click();
    h.step();
    h.state_mut().importf.kind = 2;
    h.state_mut().importf.path = common::fixture("import/sitemanager.xml").display().to_string();
    h.get_by_label("Analyser").click();
    h.step();
    h.step();
    let n = h.state().importf.report.as_ref().map(|r| r.items.len()).unwrap_or(0);
    assert_eq!(n, 6);
    // le bouton « Importer » du rapport est le second libellé « Importer » (le 1er est l'onglet)
    let btns: Vec<_> = h.query_all_by_label("Importer").collect();
    btns.last().unwrap().click();
    h.step();
    h.step();
    assert_eq!(h.state().store.connections.len(), 6);
    assert_eq!(h.state().view, View::Sessions);
    // le dossier FileZilla apparaît dans l'arbre
    h.step();
    assert!(h.query_all_by_label_contains("FileZilla").count() >= 1);
    // les mots de passe importés sont dans le coffre, pas en clair
    let json = std::fs::read_to_string(tmp.path().join("kconnect-data/connections.json")).unwrap();
    assert!(!json.to_lowercase().contains("\"password\":\""));
    let vault = std::fs::read(tmp.path().join("kconnect-data/vault.kcv")).unwrap();
    assert!(!String::from_utf8_lossy(&vault).contains("anonymous"));
}

/// Onglet RDP de bout en bout dans l'interface, contre le serveur IronRDP de test local :
/// identifiant du coffre, certificat validé par clic, image, souris, clavier, presse-papiers
/// dans les deux sens, redimensionnement dynamique à la taille de l'onglet, plein écran.
#[test]
fn rdp_onglet_image_entrees_presse_papiers_plein_ecran() {
    use kconnect_rdp::test_server::{self as ts, Seen};
    let pw = format!("rdp-{}", std::process::id());
    let Some(mut srv) = ts::start_server(&pw) else {
        eprintln!("openssl absent : test ignoré");
        return;
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mut h = harness(new_app(tmp.path(), &rt));
    h.step();
    h.state_mut().lock.password = "maitre-de-test-5".into();
    h.state_mut().lock.confirm = "maitre-de-test-5".into();
    h.get_by_label("Créer le coffre").click();
    h.step();
    h.step();
    h.get_by_label("Identifiants").click();
    h.step();
    h.state_mut().credf.name = "rdp-test".into();
    h.state_mut().credf.username = ts::USER.into();
    h.state_mut().credf.password = pw.clone();
    h.get_by_label("Enregistrer").click();
    h.step();
    let cred = h.state().store.credentials.first().cloned().expect("identifiant créé");

    let mut c = Connection::new("rdp-local", Protocol::Rdp, "127.0.0.1");
    c.port = srv.port;
    c.rdp.nla = false;
    c.credential = kconnect_core::model::CredRef::Credential(cred.id);
    let cid = c.id;
    h.state_mut().store.connections.push(c);
    h.state_mut().open_connection(cid, Default::default());
    assert!(pump(&mut h, 15, |a| a.tabs.first().and_then(|t| t.as_rdp()).is_some_and(|r| r.cert_prompt.is_some())), "pas d'invite de certificat");
    assert_eq!(h.state().tabs[0].as_rdp().unwrap().cert_prompt.as_ref().unwrap().fingerprint, srv.fp);
    h.step();
    h.get_by_label("Faire confiance et enregistrer").click();
    assert!(
        pump(&mut h, 15, |a| *a.tabs[0].status() == kconnect_ui::term_tab::Status::Connected),
        "RDP non connecté : {:?}",
        h.state().tabs[0].status()
    );
    assert!(std::fs::read_to_string(tmp.path().join("kconnect-data/known_certs")).unwrap().contains(&srv.fp));

    // redimensionnement dynamique : l'onglet est plus large que 800x600 -> nouvelle taille demandée
    let mut layout = None;
    assert!(
        pump(&mut h, 15, |_| {
            while let Ok(s) = srv.seen.try_recv() {
                if let Seen::Layout(w, hh) = s {
                    layout = Some((w, hh));
                }
            }
            layout.is_some()
        }),
        "aucune demande de redimensionnement"
    );
    let (lw, lh) = layout.unwrap();
    assert!(lw > 800 && lw % 2 == 0, "largeur demandée {lw}");
    assert!(pump(&mut h, 15, |a| a.tabs[0].as_rdp().unwrap().remote_size == (lw as u16, lh as u16)), "taille non appliquée");

    // image : couleur connue sur tout l'écran
    let color_ok = |a: &mut App| {
        let r = a.tabs[0].as_rdp().unwrap();
        r.pixel(5, 5).is_some_and(|p| p[..3].iter().zip(ts::COLOR).all(|(x, y)| x.abs_diff(y) <= 8))
    };
    assert!(
        pump(&mut h, 20, |a| {
            if !color_ok(a) {
                ts::push(&srv.upd, ts::bitmap(lw as u16, lh as u16));
            }
            color_ok(a)
        }),
        "image non reçue"
    );

    // souris : clic au centre de l'image affichée
    let shown = h.state().tabs[0].as_rdp().unwrap().shown_rect().expect("image affichée");
    let p = shown.center();
    h.event(egui::Event::PointerMoved(p));
    h.event(egui::Event::PointerButton { pos: p, button: egui::PointerButton::Primary, pressed: true, modifiers: Default::default() });
    h.event(egui::Event::PointerButton { pos: p, button: egui::PointerButton::Primary, pressed: false, modifiers: Default::default() });
    let (mut moved, mut clicked) = (None, false);
    assert!(
        pump(&mut h, 10, |_| {
            while let Ok(s) = srv.seen.try_recv() {
                match s {
                    Seen::Move(x, y) => moved = Some((x, y)),
                    Seen::Button(true) => clicked = true,
                    _ => {}
                }
            }
            clicked
        }),
        "clic non reçu"
    );
    let (mx, my) = moved.expect("position reçue");
    assert!((mx as i32 - lw as i32 / 2).abs() <= 3 && (my as i32 - lh as i32 / 2).abs() <= 3, "position {mx},{my} pour {lw}x{lh}");

    // clavier : touche « a » (code 0x1E)
    h.key_press(egui::Key::A);
    let mut key = false;
    assert!(
        pump(&mut h, 10, |_| {
            while let Ok(s) = srv.seen.try_recv() {
                key |= s == Seen::Key(0x1E, true);
            }
            key
        }),
        "touche non reçue"
    );

    // presse-papiers local -> distant (Ctrl+V dans l'onglet)
    h.event(egui::Event::Paste("collé depuis kconnect".into()));
    let mut pasted = None;
    assert!(
        pump(&mut h, 10, |_| {
            while let Ok(s) = srv.seen.try_recv() {
                if let Seen::ClientClipboard(t) = s {
                    pasted = Some(t);
                }
            }
            pasted.is_some()
        }),
        "presse-papiers non transmis"
    );
    assert_eq!(pasted.as_deref(), Some("collé depuis kconnect"));
    // distant -> local : le texte arrive dans le presse-papiers du système (commande egui)
    let sender = srv.ev.lock().unwrap().clone().unwrap();
    sender
        .send(ts::ServerEvent::Clipboard(ts::ClipboardMessage::SendInitiateCopy(vec![ts::ClipboardFormat::new(ts::ClipboardFormatId::CF_UNICODETEXT)])))
        .unwrap();
    let mut copied = false;
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(10) && !copied {
        h.step();
        copied = h.output().platform_output.commands.iter().any(|c| matches!(c, egui::OutputCommand::CopyText(s) if s == "texte copié sur le serveur"));
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(copied, "texte du serveur non copié localement");

    // plein écran : le bouton masque l'arbre ; « Quitter le plein écran » le rétablit
    h.get_by_label("Plein écran").click();
    h.step();
    h.step();
    assert!(h.state().tabs[0].as_rdp().unwrap().fullscreen);
    assert!(h.query_by_label("Clés SSH").is_none() && h.query_by_label("Plein écran").is_none(), "interface encore visible en plein écran");
    h.get_by_label("Quitter le plein écran").click();
    h.step();
    h.step();
    assert!(!h.state().tabs[0].as_rdp().unwrap().fullscreen);
    assert!(h.query_by_label("Plein écran").is_some());

    for t in &mut h.state_mut().tabs {
        t.close();
    }
    let _ = srv.quit.send(ts::ServerEvent::Quit("fin".into()));
}

/// Client Pangolin depuis les Paramètres (serveur Pangolin de test local), puis connexion Telnet
/// « via Pangolin » vers l'écho du site (alias `echo.kctest`, joint par le mandataire SOCKS5).
#[test]
fn pangolin_parametres_puis_connexion_via_tunnel() {
    use kconnect_pangolin::test_support as tp;
    let fake = tp::start_thread();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mut h = harness(new_app(tmp.path(), &rt));
    h.step();
    h.state_mut().lock.password = "maitre-de-test-6".into();
    h.state_mut().lock.confirm = "maitre-de-test-6".into();
    h.get_by_label("Créer le coffre").click();
    h.step();
    h.step();

    // sans client connecté : refus explicite
    let mut c = Connection::new("echo-pangolin", Protocol::Telnet, "echo.kctest");
    c.port = 7;
    c.via_pangolin = true;
    let cid = c.id;
    h.state_mut().store.connections.push(c);
    h.state_mut().open_connection(cid, Default::default());
    h.step();
    assert!(h.state().tabs.is_empty());
    assert!(h.state().toasts.iter().any(|t| t.0.contains("client Pangolin n'est pas connecté")));

    h.state_mut().view = View::Settings;
    h.step();
    h.state_mut().settings.pangolin_url = fake.url.clone();
    h.state_mut().settings.pangolin_olm_id = tp::OLM.into();
    h.state_mut().setf.pangolin_secret = tp::SECRET.into();
    h.get_by_label("Enregistrer le secret").click();
    h.step();
    assert!(h.state().setf.pangolin_secret.is_empty());
    h.get_by_label("Connecter").click();
    assert!(
        pump(&mut h, 20, |a| a.pangolin.as_ref().is_some_and(|p| p.socks.is_some() && p.up.contains(&3))),
        "client Pangolin non relié : {:?}",
        h.state().pangolin.as_ref().map(|p| p.status.clone())
    );
    // le secret est dans le coffre, pas dans settings.json
    let settings = std::fs::read_to_string(tmp.path().join("kconnect-data/settings.json")).unwrap_or_default();
    assert!(!settings.contains(tp::SECRET));
    h.step();
    let _ = h.get_by_label("Déconnecter");

    h.state_mut().open_connection(cid, Default::default());
    assert!(
        pump(&mut h, 15, |a| a.tabs.first().is_some_and(|t| *t.status() == kconnect_ui::term_tab::Status::Connected)),
        "Telnet via Pangolin non connecté : {:?}",
        h.state().tabs.first().map(|t| t.status().clone())
    );
    pump(&mut h, 1, |_| false);
    h.event(egui::Event::Text("tunnel-ok-42".into()));
    assert!(
        pump(&mut h, 15, |a| a.tabs[0].as_term().unwrap().term.screen().text().contains("tunnel-ok-42")),
        "écho absent :\n{}",
        h.state().tabs[0].as_term().unwrap().term.screen().text()
    );
    h.state_mut().tabs[0].close();
    h.state_mut().pangolin_disconnect();
}

/// Onglet Web (fonction `web`) : une connexion « Web » vers un serveur HTTP local est affichée par
/// le moteur du système (aide kconnect-webview, WebKitGTK/WebView2) ; titre de la page remonté,
/// navigation par la barre d'adresse vers une seconde page, puis « précédent ».
/// Lancement : `KCONNECT_WEBVIEW=<target>/kconnect-webview cargo test -p kconnect --test gui web_`
/// avec un affichage (Xvfb) et WebKitGTK 4.1 ; sans WebKitGTK installé (VM sans root) :
/// `KCONNECT_WEBVIEW=$PWD/scripts/webview-sysroot.sh` ; sans `KCONNECT_WEBVIEW`, test ignoré.
#[cfg(feature = "web")]
#[test]
fn web_onglet_moteur_systeme_page_locale() {
    use std::io::{Read, Write};
    // aide réelle exigée : absente (ou chemin factice posé par web_aide_absente_message_clair, qui tourne
    // dans le même processus) = test ignoré. Sur une machine sans WebKitGTK 4.1 installé :
    // KCONNECT_WEBVIEW=scripts/webview-sysroot.sh (WebKitGTK de la racine Debian, sans root).
    match std::env::var_os("KCONNECT_WEBVIEW").map(std::path::PathBuf::from) {
        Some(p) if p.is_file() => {}
        _ => {
            eprintln!("KCONNECT_WEBVIEW absent ou introuvable : test ignoré");
            return;
        }
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut b = [0u8; 2048];
            let n = s.read(&mut b).unwrap_or(0);
            let req = String::from_utf8_lossy(&b[..n]).to_string();
            let body = if req.starts_with("GET /deux") {
                "<html><head><title>page deux</title></head><body style='margin:0;background:#0000ff'></body></html>"
            } else {
                "<html><head><title>kconnect web</title></head><body style='margin:0;background:#00ff00'><h1>moteur du systeme</h1></body></html>"
            };
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        }
    });
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mut h = harness(new_app(tmp.path(), &rt));
    h.step();
    h.state_mut().lock.password = "maitre-de-test-7".into();
    h.state_mut().lock.confirm = "maitre-de-test-7".into();
    h.get_by_label("Créer le coffre").click();
    h.step();
    h.step();
    let mut c = Connection::new("page-locale", Protocol::Web, &format!("http://127.0.0.1:{port}/"));
    c.port = port;
    let cid = c.id;
    h.state_mut().store.connections.push(c);
    h.state_mut().open_connection(cid, Default::default());
    assert!(
        pump(&mut h, 90, |a| a.tabs.first().and_then(|t| t.as_web()).is_some_and(|w| w.page_title == "kconnect web")),
        "page non chargée : {:?}",
        h.state().tabs.first().and_then(|t| t.as_web()).map(|w| (w.status.clone(), w.page_title.clone(), w.engine.clone()))
    );
    let w = h.state().tabs[0].as_web().unwrap();
    eprintln!("moteur : {} (intégré : {})", w.engine, w.embedded);
    assert!(!w.engine.is_empty());
    h.state_mut().tabs[0].as_web_mut().unwrap().address = format!("http://127.0.0.1:{port}/deux");
    h.step();
    h.get_by_label("Aller").click();
    assert!(
        pump(&mut h, 60, |a| a.tabs[0].as_web().is_some_and(|w| w.page_title == "page deux" && w.address.ends_with("/deux"))),
        "navigation non constatée : {:?}",
        h.state().tabs[0].as_web().map(|w| (w.page_title.clone(), w.address.clone()))
    );
    h.get_by_label("<").click();
    assert!(pump(&mut h, 60, |a| a.tabs[0].as_web().is_some_and(|w| w.page_title == "kconnect web")), "retour arrière non constaté");
    h.state_mut().tabs[0].close();
}

/// Aide absente : l'onglet Web s'ouvre en erreur avec un message, kconnect continue.
#[cfg(feature = "web")]
#[test]
fn web_aide_absente_message_clair() {
    // SAFETY (test) : seul ce processus de test lit cette variable ; les deux tests web la posent
    // ou la lisent, mais celui-ci s'exécute dans son propre processus (cargo test --test gui web_aide)
    if std::env::var_os("KCONNECT_WEBVIEW").is_some() {
        return;
    }
    unsafe { std::env::set_var("KCONNECT_WEBVIEW", "/nonexistent/kconnect-webview") };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mut h = harness(new_app(tmp.path(), &rt));
    h.step();
    h.state_mut().lock.password = "maitre-de-test-7".into();
    h.state_mut().lock.confirm = "maitre-de-test-7".into();
    h.get_by_label("Créer le coffre").click();
    h.step();
    h.step();
    let c = Connection::new("sans-moteur", Protocol::Web, "http://127.0.0.1:9/");
    let cid = c.id;
    h.state_mut().store.connections.push(c);
    h.state_mut().open_connection(cid, Default::default());
    assert!(
        pump(&mut h, 20, |a| a.tabs.first().and_then(|t| t.as_web()).is_some_and(|w| matches!(&w.status, kconnect_ui::term_tab::Status::Error(m) if m.contains("introuvable")))),
        "{:?}",
        h.state().tabs.first().and_then(|t| t.as_web()).map(|w| w.status.clone())
    );
    unsafe { std::env::remove_var("KCONNECT_WEBVIEW") };
}

/// Souris sur un bureau retaillé par EGFX (`ResetGraphics` seul, comme Windows avec le pipeline
/// graphique) à 150 % : le clic sur un point de l'image affichée arrive sur ce pixel du serveur.
/// En 0.2.1 la taille restait l'ancienne : image écrasée et souris décalée (bornée à 1279x799).
#[test]
fn rdp_souris_apres_redimensionnement_egfx_a_150_pourcent() {
    use kconnect_rdp::test_server::{self as ts, Seen};
    let pw = format!("rdp-gfx-{}", std::process::id());
    let Some(mut srv) = ts::start_server(&pw) else {
        eprintln!("openssl absent : test ignoré");
        return;
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let app = new_app(tmp.path(), &rt);
    let mut h = Harness::builder().with_size(egui::vec2(1700.0, 1000.0)).with_pixels_per_point(1.5).build_ui_state(|ui, app: &mut App| app.frame(ui), app);
    h.step();
    h.state_mut().lock.password = "maitre-de-test-6".into();
    h.state_mut().lock.confirm = "maitre-de-test-6".into();
    h.get_by_label("Créer le coffre").click();
    h.step();
    h.step();
    std::fs::write(tmp.path().join("kconnect-data/known_certs"), format!("127.0.0.1:{} {}\n", srv.port, srv.fp)).unwrap();
    let mut c = Connection::new("rdp-gfx", Protocol::Rdp, "127.0.0.1");
    c.port = srv.port;
    c.rdp.nla = false;
    c.rdp.gfx = true;
    c.rdp.dynamic_resize = false;
    c.username = Some(ts::USER.into());
    let cid = c.id;
    h.state_mut().store.connections.push(c);
    let answers = kconnect_ui::session::Answers { password: Some(zeroize::Zeroizing::new(pw.clone())), ..Default::default() };
    h.state_mut().open_connection(cid, answers);
    assert!(
        pump(&mut h, 15, |a| a.tabs.first().is_some_and(|t| *t.status() == kconnect_ui::term_tab::Status::Connected)),
        "RDP non connecté : {:?}",
        h.state().tabs.first().map(|t| t.status().clone())
    );

    // Windows avec EGFX : `ResetGraphics` seul, puis l'image arrive par le pipeline graphique
    let (nw, nh) = (2400u16, 1312u16);
    let target = (2000u16, 1100u16);
    let t = Instant::now();
    while let Err(e) = srv.gfx_resize(nw, nh) {
        assert!(t.elapsed() < Duration::from_secs(15), "EGFX : {e}");
        h.step();
        std::thread::sleep(Duration::from_millis(50));
    }
    // fond gris en haut à gauche, carré rouge de 32 px centré sur la cible
    let gris = [128u8, 128, 128].repeat(64 * 48);
    let rouge = [220u8, 0, 0].repeat(32 * 32);
    srv.gfx_rgb(0, 0, 64, 48, &gris).expect("EGFX");
    srv.gfx_rgb(target.0 - 16, target.1 - 16, 32, 32, &rouge).expect("EGFX");
    assert!(
        pump(&mut h, 15, |a| a.tabs[0].as_rdp().unwrap().framebuffer_info().is_some_and(|(w, hh, _)| (w, hh) == (nw, nh))),
        "image locale non retaillée"
    );
    h.step();
    h.step();
    let r = h.state().tabs[0].as_rdp().unwrap();
    let (fw, fh, _) = r.framebuffer_info().unwrap();
    let shown = r.shown_rect().expect("image affichée");
    // l'utilisateur clique là où le carré rouge est dessiné à l'écran : pixel `target` de l'image
    // affichée (texture de `fw`x`fh` étirée sur `shown`)
    let p = egui::pos2(shown.min.x + (target.0 as f32 + 0.5) / fw as f32 * shown.width(), shown.min.y + (target.1 as f32 + 0.5) / fh as f32 * shown.height());
    while srv.seen.try_recv().is_ok() {}
    h.event(egui::Event::PointerMoved(p));
    h.event(egui::Event::PointerButton { pos: p, button: egui::PointerButton::Primary, pressed: true, modifiers: Default::default() });
    h.event(egui::Event::PointerButton { pos: p, button: egui::PointerButton::Primary, pressed: false, modifiers: Default::default() });
    let (mut moved, mut clicked) = (None, false);
    assert!(
        pump(&mut h, 10, |_| {
            while let Ok(s) = srv.seen.try_recv() {
                match s {
                    Seen::Move(x, y) if !clicked => moved = Some((x, y)),
                    Seen::Button(true) => clicked = true,
                    _ => {}
                }
            }
            clicked
        }),
        "clic non reçu"
    );
    let (mx, my) = moved.expect("position reçue");
    let (dx, dy) = (mx as i32 - target.0 as i32, my as i32 - target.1 as i32);
    assert!(
        dx.abs() <= 2 && dy.abs() <= 2,
        "clic sur le carré rouge en {target:?} (image {fw}x{fh}), reçu par le serveur en ({mx},{my}) : décalage de {:.0} pixels du bureau",
        ((dx * dx + dy * dy) as f32).sqrt()
    );
    // proportions de l'image affichée = celles du bureau distant
    let ratio = (shown.width() / shown.height()) / (nw as f32 / nh as f32);
    assert!((ratio - 1.0).abs() < 0.01, "image déformée : {shown:?} pour {nw}x{nh}");

    for t in &mut h.state_mut().tabs {
        t.close();
    }
    let _ = srv.quit.send(ts::ServerEvent::Quit("fin".into()));
}
