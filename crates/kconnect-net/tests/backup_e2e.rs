//! Destination SFTP des sauvegardes de l'application, contre le sshd local (127.0.0.1, sans root) :
//! clé d'hôte inconnue refusée sans confirmation (planifiées), test, dépôt atomique, rétention, liste,
//! relecture et déchiffrement du `.kbak` déposé.

mod common;

use std::sync::Arc;

use kconnect_core::appbackup::{self, Item, Meta};
use kconnect_core::keys::{self, KeyKind};
use kconnect_net::backup_dest::Dest;
use kconnect_net::ssh::{AuthMethod, HostKeyPolicy, SshError, SshSession, SshTarget};

#[tokio::test(flavor = "multi_thread")]
async fn sftp_depot_retention_et_relecture() {
    let Some(sshd) = common::start_sshd() else {
        eprintln!("sshd absent : test ignoré");
        return;
    };
    let k = keys::generate(KeyKind::Ed25519, "backup-e2e").unwrap();
    sshd.authorize(&keys::public_line(&k).unwrap());
    let mut target = SshTarget {
        host: "127.0.0.1".into(),
        port: sshd.port,
        username: sshd.user.clone(),
        auth: vec![AuthMethod::Key(Arc::new(k))],
        policy: HostKeyPolicy::KnownOnly { known_hosts: sshd.known_hosts() },
        keepalive: None,
        forward_agent: None,
        proxy: None,
    };
    // tâche planifiée : clé d'hôte inconnue = refus, sans invite
    match SshSession::connect(&target).await {
        Err(SshError::HostKeyUnknown(h)) => assert_eq!(h, format!("127.0.0.1:{}", sshd.port)),
        Err(e) => panic!("attendu HostKeyUnknown, obtenu {e}"),
        Ok(_) => panic!("attendu HostKeyUnknown, connexion acceptée"),
    }
    // « Tester la destination » : la clé est acceptée et enregistrée (ici TOFU, dans l'appli : invite)
    let remote_dir = sshd.dir.path().join("nas/sauvegardes/kconnect");
    let dir = remote_dir.display().to_string();
    target.policy = HostKeyPolicy::TrustOnFirstUse { known_hosts: sshd.known_hosts() };
    let dest = Dest::Sftp { target: target.clone(), dir: dir.clone() };
    assert_eq!(dest.test().await.unwrap(), 0);
    assert!(remote_dir.is_dir(), "dossier distant créé avec ses parents");
    // ensuite la tâche planifiée passe (clé connue)
    target.policy = HostKeyPolicy::KnownOnly { known_hosts: sshd.known_hosts() };
    let dest = Dest::Sftp { target, dir };

    let items = vec![Item { path: "data/files/connections.json".into(), bytes: b"{\"connections\":[]}".to_vec() }];
    let mut last = None;
    for day in 1..=4 {
        let meta = Meta { version: appbackup::VERSION.into(), created: format!("2026-12-{day:02}T02:00:00+01:00"), host: "poste01".into() };
        let bytes = appbackup::encode(&items, &meta, "phrase").unwrap();
        let dep = dest.deposit(&meta.file_name(), bytes.clone(), "poste01", 2).await.unwrap();
        assert!(dep.location.starts_with("sftp://"), "{}", dep.location);
        last = Some((meta.file_name(), bytes));
    }
    let l = dest.list().await.unwrap();
    assert_eq!(l.len(), 2, "rétention 2 : {l:?}");
    let (name, bytes) = last.unwrap();
    assert_eq!(l[0].name, name);
    assert_eq!(l[0].size, bytes.len() as u64);
    assert!(!std::fs::read_dir(&remote_dir).unwrap().flatten().any(|e| e.file_name().to_string_lossy().ends_with(".part")));
    let back = dest.fetch(&name).await.unwrap();
    assert_eq!(back, bytes, "octets relus identiques");
    let d = appbackup::decode(&back, "phrase", appbackup::VERSION).unwrap();
    assert_eq!(d.items, items);
}
