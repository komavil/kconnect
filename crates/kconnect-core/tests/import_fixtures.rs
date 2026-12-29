//! Import des fixtures réalistes (format établi par l'analyse REA, docs/analyse-rea.md).

use std::path::PathBuf;

use kconnect_core::import::{self, apply};
use kconnect_core::model::{CredRef, ForwardKind, ProxyKind, Protocol, Store};

fn fx(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/import").join(rel)
}

fn check_putty_reg(bytes: &[u8]) {
    let r = import::import_putty_reg(bytes).unwrap();
    let names: Vec<_> = r.items.iter().map(|i| i.connection.name.as_str()).collect();
    assert_eq!(names, ["web prod*01 (test)", "bastion-tunnels", "routeur-telnet"]);
    assert_eq!(r.skipped.len(), 1, "{:?}", r.skipped);
    assert_eq!(r.skipped[0].0, "console-serie");

    let web = &r.items[0].connection;
    assert_eq!((web.host.as_str(), web.port, web.protocol), ("web01.exemple.test", 22, Protocol::Ssh));
    assert_eq!(r.items[0].username.as_deref(), Some("deploy"));
    let p = web.proxy.as_ref().unwrap();
    assert_eq!((p.kind, p.host.as_str(), p.port), (ProxyKind::Http, "proxy.exemple.test", 3128));
    assert_eq!(web.ssh.term_type, "xterm-256color");
    assert!(web.ssh.compression);
    assert_eq!(web.ssh.keepalive_secs, 60);
    assert!(r.items[0].key_file.is_none());

    let b = &r.items[1];
    assert_eq!((b.connection.host.as_str(), b.connection.port), ("bastion.exemple.test", 2200));
    assert_eq!(b.username.as_deref(), Some("admin-test"));
    assert_eq!(b.key_file.as_deref(), Some("C:\\Users\\test\\.ssh\\ed25519-v3-nopass.ppk"));
    assert!(b.connection.ssh.agent_forwarding);
    assert!(b.connection.proxy.is_none());
    let f = &b.connection.ssh.forwards;
    assert_eq!(f.len(), 4);
    assert_eq!((f[0].kind, f[0].bind_port, f[0].dest_host.as_str(), f[0].dest_port), (ForwardKind::Local, 8080, "intranet.exemple.test", 80));
    assert_eq!((f[1].bind_addr.as_str(), f[1].bind_port, f[1].dest_host.as_str()), ("127.0.0.1", 5432, "192.0.2.20"));
    assert_eq!((f[2].kind, f[2].bind_port, f[2].dest_host.as_str(), f[2].dest_port), (ForwardKind::Remote, 2222, "localhost", 22));
    assert_eq!((f[3].kind, f[3].bind_port), (ForwardKind::Dynamic, 1080));

    let t = &r.items[2].connection;
    assert_eq!((t.protocol, t.port, t.ssh.term_type.as_str()), (Protocol::Telnet, 23, "vt100"));
}

#[test]
fn putty_reg_utf16_and_utf8() {
    let b16 = std::fs::read(fx("putty-sessions.reg")).unwrap();
    assert_eq!(&b16[..2], &[0xFF, 0xFE], "fixture UTF-16 LE avec BOM");
    check_putty_reg(&b16);
    check_putty_reg(&std::fs::read(fx("putty-sessions-utf8.reg")).unwrap());
}

#[test]
fn putty_linux_sessions() {
    let r = import::import_putty_dir(&fx("putty-linux-sessions")).unwrap();
    assert_eq!(r.items.len(), 2);
    let db = r.items.iter().find(|i| i.connection.name == "srv-linux db").unwrap();
    assert_eq!((db.connection.host.as_str(), db.connection.port), ("db01.exemple.test", 2201));
    assert_eq!(db.username.as_deref(), Some("dba"));
    assert_eq!(db.key_file.as_deref(), Some("/home/test/.ssh/rsa3072-v3-pass.ppk"));
    let p = db.connection.proxy.as_ref().unwrap();
    assert_eq!((p.kind, p.host.as_str(), p.port), (ProxyKind::Socks5, "192.0.2.50", 1080));
    assert_eq!(db.connection.ssh.forwards.len(), 1);
    assert_eq!(db.connection.ssh.forwards[0].bind_port, 15432);
    let b = r.items.iter().find(|i| i.connection.name == "sftp-backup").unwrap();
    assert_eq!((b.connection.host.as_str(), b.connection.port), ("192.0.2.30", 22));
    assert!(b.key_file.is_none() && b.connection.proxy.is_none() && b.connection.ssh.forwards.is_empty());
}

#[test]
fn filezilla_sitemanager() {
    let r = import::import_filezilla(&std::fs::read(fx("sitemanager.xml")).unwrap()).unwrap();
    assert_eq!(r.items.len(), 6, "{:?}", r.skipped);
    let get = |n: &str| r.items.iter().find(|i| i.connection.name == n).unwrap_or_else(|| panic!("{n}"));

    let s = get("sftp-web01");
    assert_eq!(s.folder_path, ["FileZilla", "Production", "Web & API"]);
    assert_eq!((s.connection.protocol, s.connection.host.as_str(), s.connection.port), (Protocol::Sftp, "web01.exemple.test", 22));
    assert_eq!(s.key_file.as_deref(), Some("/home/test/.ssh/ed25519-v3-nopass.ppk"));
    assert_eq!(s.connection.ftp.remote_dir, "/var/www");
    assert_eq!(s.connection.ftp.local_dir, "/home/test/www");
    assert!(!s.connection.notes.is_empty());

    let e = get("ftps-explicite");
    assert_eq!(e.connection.protocol, Protocol::FtpsExplicit);
    assert_eq!(e.password.as_deref(), Some("MotDePasse-Test-1"));
    assert!(e.connection.ftp.passive);

    let i = get("ftps-implicite");
    assert_eq!((i.connection.protocol, i.connection.port), (Protocol::FtpsImplicit, 990));
    assert_eq!(i.folder_path, ["FileZilla", "Production"]);
    assert!(i.password.is_none());
    assert_eq!(i.connection.credential, CredRef::Ask);

    let c = get("ftp-clair");
    assert_eq!(c.password.as_deref(), Some("test123!"));
    assert!(!c.connection.ftp.passive, "mode actif");
    assert_eq!(c.connection.ftp.remote_dir, "/pub");

    let k = get("sftp-interactif");
    assert_eq!((k.connection.port, k.connection.credential.clone()), (2222, CredRef::Ask));
    assert!(k.password.is_none());

    let a = get("ftp-anonyme");
    assert_eq!(a.connection.protocol, Protocol::Ftp);
    assert_eq!(a.username.as_deref(), Some("anonymous"));
    assert!(a.folder_path == ["FileZilla"]);

    // insertion : les mots de passe partent vers le coffre, pas dans connections.json
    let mut store = Store::default();
    let applied = apply(&mut store, &r);
    assert_eq!(applied.connections, 6);
    assert_eq!(applied.secrets.len(), 2);
    let json = serde_json::to_string(&store).unwrap();
    assert!(!json.contains("MotDePasse-Test-1") && !json.contains("test123!"));
    assert_eq!(store.keys.len(), 1);
}

#[test]
fn filezilla_crypt_and_unknown_protocol() {
    let xml = r#"<FileZilla3><Servers>
<Server><Host>192.0.2.40</Host><Port>21</Port><Protocol>4</Protocol><User>u</User><Pass encoding="crypt" pubkey="abc">zzz</Pass><Logontype>1</Logontype><Name>chiffre</Name></Server>
<Server><Host>s3.exemple.test</Host><Port>443</Port><Protocol>7</Protocol><Logontype>1</Logontype><Name>s3</Name></Server>
</Servers></FileZilla3>"#;
    let r = import::import_filezilla(xml.as_bytes()).unwrap();
    assert_eq!(r.items.len(), 1);
    assert!(r.items[0].password.is_none());
    assert_eq!(r.skipped.len(), 1);
    assert_eq!(r.skipped[0].0, "s3");
}
