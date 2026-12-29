//! Tests de bout en bout des transferts : SFTP (sshd local), FTP, FTPES, FTPS implicite
//! (pyftpdlib local, certificat auto-signé), reprise, annulation, file de transferts.
//! Aucun serveur distant : tout écoute sur 127.0.0.1.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use kconnect_core::keys::{self, KeyKind};
use kconnect_net::files::{self, CertPolicy, FsError, FtpFs, FtpSecurity, FtpTarget, Progress, RemoteFs, SftpFs};
use kconnect_net::queue::{Direction, FsFactory, JobStatus, Queue};
use kconnect_net::ssh::{AuthMethod, HostKeyPolicy, SshSession, SshTarget};
use zeroize::Zeroizing;

async fn ssh(sshd: &common::Sshd) -> Arc<SshSession> {
    let k = keys::generate(KeyKind::Ed25519, "files-e2e").unwrap();
    sshd.authorize(&keys::public_line(&k).unwrap());
    let t = SshTarget {
        host: "127.0.0.1".into(),
        port: sshd.port,
        username: sshd.user.clone(),
        auth: vec![AuthMethod::Key(Arc::new(k))],
        policy: HostKeyPolicy::Fingerprint(sshd.host_fingerprint.clone()),
        keepalive: None,
        forward_agent: None,
        proxy: None,
    };
    Arc::new(SshSession::connect(&t).await.unwrap())
}

/// Scénario commun à tous les protocoles : dossier, envoi, liste, réception, reprise,
/// annulation, renommage, suppression. `remote_root` est vu par le serveur ; `disk_root`
/// est le même dossier vu localement (les serveurs de test tournent sur cette machine).
async fn scenario(fs: &mut dyn RemoteFs, remote_root: &str, disk_root: &Path, work: &Path) {
    let dir = files::join(remote_root, "kc-test");
    fs.mkdir(&dir).await.unwrap();
    let big = data(3 * 1024 * 1024 + 123, 7);
    let src = work.join("source.bin");
    std::fs::write(&src, &big).unwrap();

    // envoi complet
    let p = Progress::new();
    let rpath = files::join(&dir, "gros.bin");
    let n = fs.upload(&src, &rpath, false, &p).await.unwrap();
    assert_eq!(n, big.len() as u64);
    assert_eq!(p.done.load(Ordering::Relaxed), big.len() as u64);
    assert_eq!(std::fs::read(disk_root.join("kc-test/gros.bin")).unwrap(), big, "{} : envoi corrompu", fs.kind());

    // liste
    let l = fs.list(&dir).await.unwrap();
    let e = l.iter().find(|e| e.name == "gros.bin").expect("fichier listé");
    assert_eq!(e.size, big.len() as u64);
    assert!(!e.is_dir);
    assert_eq!(fs.size(&rpath).await.unwrap(), Some(big.len() as u64));
    assert_eq!(fs.size(&files::join(&dir, "absent")).await.unwrap(), None);

    // réception complète
    let dst = work.join("recu.bin");
    let p = Progress::new();
    fs.download(&rpath, &dst, false, &p).await.unwrap();
    assert_eq!(std::fs::read(&dst).unwrap(), big, "{} : réception corrompue", fs.kind());

    // reprise de réception : on tronque le fichier local puis on reprend
    std::fs::write(&dst, &big[..1_000_000]).unwrap();
    let p = Progress::new();
    let n = fs.download(&rpath, &dst, true, &p).await.unwrap();
    assert_eq!(n, big.len() as u64);
    assert_eq!(std::fs::read(&dst).unwrap(), big, "{} : reprise de réception corrompue", fs.kind());

    // reprise d'envoi : fichier distant tronqué, puis reprise
    std::fs::write(disk_root.join("kc-test/gros.bin"), &big[..777_777]).unwrap();
    let p = Progress::new();
    fs.upload(&src, &rpath, true, &p).await.unwrap();
    assert_eq!(std::fs::read(disk_root.join("kc-test/gros.bin")).unwrap(), big, "{} : reprise d'envoi corrompue", fs.kind());

    // annulation
    let p = Progress::new();
    p.cancel.store(true, Ordering::Relaxed);
    let r = fs.upload(&src, &files::join(&dir, "annule.bin"), false, &p).await;
    assert!(matches!(r, Err(FsError::Cancelled)), "{r:?}");

    // renommage, suppression
    fs.rename(&rpath, &files::join(&dir, "renomme.bin")).await.unwrap();
    assert!(disk_root.join("kc-test/renomme.bin").exists());
    fs.remove_file(&files::join(&dir, "renomme.bin")).await.unwrap();
    let _ = fs.remove_file(&files::join(&dir, "annule.bin")).await;
    fs.remove_dir(&dir).await.unwrap();
    assert!(!disk_root.join("kc-test").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sftp_scenario_et_file_de_transferts() {
    let Some(sshd) = common::start_sshd() else { return };
    let s = ssh(&sshd).await;
    let mut fs = SftpFs::open(s.clone()).await.unwrap();
    let home = fs.home().await.unwrap();
    assert!(home.starts_with('/'));
    let root = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    let rroot = root.path().display().to_string();
    scenario(&mut fs, &rroot, root.path(), work.path()).await;

    // file de transferts : envoi d'une arborescence par 2 travailleurs sur la même session SSH
    let tree = work.path().join("arbre");
    std::fs::create_dir_all(tree.join("a/b")).unwrap();
    for (i, f) in ["x.txt", "a/y.bin", "a/b/z.bin"].iter().enumerate() {
        std::fs::write(tree.join(f), data(200_000 * (i + 1), i as u64 + 3)).unwrap();
    }
    let s2 = s.clone();
    let factory: FsFactory = Arc::new(move || {
        let s = s2.clone();
        Box::pin(async move { Ok(Box::new(SftpFs::open(s).await?) as Box<dyn RemoteFs>) })
    });
    let q = Queue::start(factory, 2);
    q.push(Direction::Upload, tree.clone(), files::join(&rroot, "arbre"), true, false);
    wait_idle(&q).await;
    for j in q.jobs() {
        assert!(matches!(j.status(), JobStatus::Done(_)), "{:?} {:?}", j.remote, j.status());
    }
    for f in ["x.txt", "a/y.bin", "a/b/z.bin"] {
        assert_eq!(std::fs::read(root.path().join("arbre").join(f)).unwrap(), std::fs::read(tree.join(f)).unwrap());
    }
    // et réception de l'arborescence
    let back = work.path().join("retour");
    q.push(Direction::Download, back.clone(), files::join(&rroot, "arbre"), true, false);
    wait_idle(&q).await;
    for f in ["x.txt", "a/y.bin", "a/b/z.bin"] {
        assert_eq!(std::fs::read(back.join(f)).unwrap(), std::fs::read(tree.join(f)).unwrap());
    }
    // échec puis reprise : source absente -> Failed ; on la crée, retry -> Done
    let missing = work.path().join("plus-tard.bin");
    let j = q.push(Direction::Upload, missing.clone(), files::join(&rroot, "plus-tard.bin"), false, false);
    wait_idle(&q).await;
    assert!(matches!(j.status(), JobStatus::Failed(_)), "{:?}", j.status());
    std::fs::write(&missing, data(50_000, 9)).unwrap();
    q.retry(j.id);
    wait_idle(&q).await;
    assert_eq!(j.status(), JobStatus::Done(50_000));
    fs.close().await;
}

async fn wait_idle(q: &Queue) {
    for _ in 0..600 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if q.is_idle() {
            return;
        }
    }
    panic!("file de transferts bloquée : {:?}", q.jobs().iter().map(|j| (j.remote.clone(), j.status())).collect::<Vec<_>>());
}

// ------------------------------------------------------------------ FTP ---

use common::{Ftpd, start_ftpd, FTP_USER, data};

fn ftp_target(d: &Ftpd, security: FtpSecurity, cert: CertPolicy) -> FtpTarget {
    let pw = d.password();
    FtpTarget { host: "127.0.0.1".into(), port: d.port, security, username: FTP_USER.into(), password: Zeroizing::new(pw), cert, passive: true }
}

async fn ftp_case(tls: &str, sec: FtpSecurity) {
    let Some(d) = start_ftpd(tls) else {
        eprintln!("pyftpdlib absent : test ignoré");
        return;
    };
    let work = tempfile::tempdir().unwrap();
    let store = work.path().join("known_certs");
    let target = if sec == FtpSecurity::Plain {
        ftp_target(&d, sec, CertPolicy::Store(store.clone()))
    } else {
        // 1er contact : certificat auto-signé inconnu -> refus avec son empreinte
        let r = FtpFs::connect(ftp_target(&d, sec, CertPolicy::Store(store.clone()))).await;
        let fp = match r {
            Err(FsError::CertUnknown { fingerprint, .. }) => fingerprint,
            Err(e) => panic!("attendu CertUnknown, obtenu {e}"),
            Ok(_) => panic!("certificat auto-signé accepté sans validation"),
        };
        assert_eq!(Some(fp.clone()), d.cert_fp, "empreinte différente de celle d'openssl");
        // l'utilisateur accepte : enregistrement puis reconnexion
        files::remember_cert(&store, "127.0.0.1", d.port, &fp).unwrap();
        // une empreinte fausse est refusée comme « changée »
        let bad = FtpFs::connect(ftp_target(&d, sec, CertPolicy::Pinned("sha256:00".into()))).await;
        assert!(matches!(bad, Err(FsError::CertChanged { .. })), "{:?}", bad.err());
        ftp_target(&d, sec, CertPolicy::Store(store.clone()))
    };
    let mut fs = FtpFs::connect(target.clone()).await.unwrap();
    assert_eq!(fs.home().await.unwrap(), "/");
    scenario(&mut fs, "/", d.root.path(), work.path()).await;
    // mauvais mot de passe refusé
    let mut bad = target.clone();
    bad.password = Zeroizing::new("faux".into());
    assert!(FtpFs::connect(bad).await.is_err());
    fs.close().await;
}

#[tokio::test]
async fn ftp_clair() {
    ftp_case("none", FtpSecurity::Plain).await;
}

#[tokio::test]
async fn ftpes_explicite() {
    ftp_case("explicit", FtpSecurity::Explicit).await;
}

#[tokio::test]
async fn ftps_implicite() {
    ftp_case("implicit", FtpSecurity::Implicit).await;
}
