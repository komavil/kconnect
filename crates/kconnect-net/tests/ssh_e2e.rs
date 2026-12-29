//! Tests de bout en bout SSH contre un vrai OpenSSH sshd (lancé en utilisateur sur 127.0.0.1).

mod common;

use std::sync::Arc;
use std::time::Duration;

use kconnect_core::keys::{self, KeyKind};
use kconnect_core::model::{Forward, ForwardKind};
use kconnect_net::agent::AgentHub;
use kconnect_net::forward;
use kconnect_net::ssh::{AuthMethod, HostKeyDecision, HostKeyPolicy, ShellEvent, ShellInput, SshError, SshSession, SshTarget};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

macro_rules! sshd_or_skip {
    () => {
        match common::start_sshd() {
            Some(s) => s,
            None => {
                eprintln!("sshd absent : test ignoré");
                return;
            }
        }
    };
}

fn target(s: &common::Sshd, auth: Vec<AuthMethod>) -> SshTarget {
    SshTarget {
        host: "127.0.0.1".into(),
        port: s.port,
        username: s.user.clone(),
        auth,
        policy: HostKeyPolicy::TrustOnFirstUse { known_hosts: s.known_hosts() },
        keepalive: Some(Duration::from_secs(30)),
        forward_agent: None,
        proxy: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_auth_known_hosts_shell_exec() {
    let s = sshd_or_skip!();
    let k = keys::generate(KeyKind::Ed25519, "e2e").unwrap();
    s.authorize(&keys::public_line(&k).unwrap());
    let t = target(&s, vec![AuthMethod::Key(Arc::new(k))]);

    // 1re connexion : TOFU écrit known_hosts avec l'empreinte du serveur
    let sess = SshSession::connect(&t).await.unwrap();
    assert_eq!(keys::fingerprint(sess.server_key.as_ref().unwrap()), s.host_fingerprint);
    let kh = std::fs::read_to_string(s.known_hosts()).unwrap();
    assert!(kh.contains(&format!("[127.0.0.1]:{}", s.port)), "known_hosts : {kh}");

    // exécution de commande
    let (code, out, _) = sess.exec("echo kconnect-$((6*7))").await.unwrap();
    assert_eq!(code, 0);
    assert_eq!(String::from_utf8_lossy(&out).trim(), "kconnect-42");
    let (code, _, _) = sess.exec("exit 3").await.unwrap();
    assert_eq!(code, 3);

    // shell interactif avec PTY
    let mut sh = sess.open_shell("xterm-256color", 100, 30).await.unwrap();
    sh.input.send(ShellInput::Resize { cols: 120, rows: 40 }).unwrap();
    sh.input.send(ShellInput::Data(b"stty size; echo marqueur-$((40+2)); exit\n".to_vec())).unwrap();
    let mut all = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        match tokio::time::timeout_at(deadline, sh.output.recv()).await {
            Ok(Some(ShellEvent::Data(d))) => all.extend_from_slice(&d),
            Ok(Some(ShellEvent::Exit(_))) => {}
            Ok(Some(ShellEvent::Closed)) | Ok(None) => break,
            Err(_) => panic!("délai dépassé, reçu : {}", String::from_utf8_lossy(&all)),
        }
    }
    let text = String::from_utf8_lossy(&all);
    assert!(text.contains("marqueur-42"), "{text}");
    assert!(text.contains("40 120"), "taille PTY après redimensionnement : {text}");
    sess.disconnect().await;

    // 2e connexion avec la politique « Ask » : clé connue, aucune question posée
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut t2 = t.clone();
    t2.policy = HostKeyPolicy::Ask { known_hosts: s.known_hosts(), prompts: tx };
    SshSession::connect(&t2).await.unwrap().disconnect().await;
    assert!(rx.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_key_prompt_reject_and_changed_key() {
    let s = sshd_or_skip!();
    let k = keys::generate(KeyKind::EcdsaP256, "e2e").unwrap();
    s.authorize(&keys::public_line(&k).unwrap());
    // clé inconnue : l'interface reçoit l'empreinte et refuse
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut t = target(&s, vec![AuthMethod::Key(Arc::new(k.clone()))]);
    t.policy = HostKeyPolicy::Ask { known_hosts: s.known_hosts(), prompts: tx };
    let fp = s.host_fingerprint.clone();
    let answer = tokio::spawn(async move {
        let p = rx.recv().await.unwrap();
        assert_eq!(p.fingerprint, fp);
        assert_eq!(p.algorithm, "ssh-ed25519");
        p.reply.send(HostKeyDecision::Reject).unwrap();
    });
    let r = SshSession::connect(&t).await;
    answer.await.unwrap();
    assert!(matches!(r, Err(SshError::HostKeyRejected)), "{:?}", r.err().map(|e| e.to_string()));
    assert!(!s.known_hosts().exists());

    // clé enregistrée différente : connexion refusée (attaque de l'homme du milieu)
    let other = keys::generate(KeyKind::Ed25519, "autre").unwrap();
    std::fs::write(s.known_hosts(), format!("[127.0.0.1]:{} {}\n", s.port, keys::public_line(&other).unwrap())).unwrap();
    let t = target(&s, vec![AuthMethod::Key(Arc::new(k))]);
    let r = SshSession::connect(&t).await;
    assert!(matches!(r, Err(SshError::HostKeyChanged { .. })), "{:?}", r.err().map(|e| e.to_string()));

    // empreinte imposée
    let mut t3 = t.clone();
    t3.policy = HostKeyPolicy::Fingerprint(s.host_fingerprint.clone());
    SshSession::connect(&t3).await.unwrap().disconnect().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generated_key_deployed_with_copy_id_then_used() {
    let s = sshd_or_skip!();
    let admin = keys::generate(KeyKind::Ed25519, "admin").unwrap();
    s.authorize(&keys::public_line(&admin).unwrap());
    let sess = SshSession::connect(&target(&s, vec![AuthMethod::Key(Arc::new(admin))])).await.unwrap();

    // nouvelle clé générée par le gestionnaire de clés, pas encore autorisée
    let fresh = keys::generate(KeyKind::Rsa3072, "deployee@kconnect").unwrap();
    let t_fresh = target(&s, vec![AuthMethod::Key(Arc::new(fresh.clone()))]);
    assert!(matches!(SshSession::connect(&t_fresh).await, Err(SshError::AuthFailed(_))));

    let ak = s.authorized_keys().display().to_string();
    let line = keys::public_line(&fresh).unwrap();
    assert!(sess.copy_id(&line, Some(&ak)).await.unwrap(), "ajoutée");
    assert!(!sess.copy_id(&line, Some(&ak)).await.unwrap(), "déjà présente");
    let n = std::fs::read_to_string(s.authorized_keys()).unwrap().lines().filter(|l| l.trim() == line.trim()).count();
    assert_eq!(n, 1);

    let s2 = SshSession::connect(&t_fresh).await.expect("connexion avec la clé déployée");
    let (_, out, _) = s2.exec("whoami").await.unwrap();
    assert_eq!(String::from_utf8_lossy(&out).trim(), s.user);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ppk_key_login() {
    let s = sshd_or_skip!();
    let ppk = std::fs::read_to_string(common::fixture("ppk/ed25519-v3-pass.ppk")).unwrap();
    let k = keys::import(&ppk, Some("kconnect-test")).unwrap();
    let pubf = std::fs::read_to_string(common::fixture("ppk/ed25519.pub")).unwrap();
    s.authorize(&pubf);
    let sess = SshSession::connect(&target(&s, vec![AuthMethod::Key(Arc::new(k))])).await.unwrap();
    assert_eq!(sess.exec("true").await.unwrap().0, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn port_forwardings_local_remote_dynamic() {
    let s = sshd_or_skip!();
    let k = keys::generate(KeyKind::Ed25519, "fw").unwrap();
    s.authorize(&keys::public_line(&k).unwrap());
    let sess = Arc::new(SshSession::connect(&target(&s, vec![AuthMethod::Key(Arc::new(k))])).await.unwrap());
    let echo = common::echo_server().await;

    async fn roundtrip(port: u16, msg: &[u8]) -> Vec<u8> {
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        c.write_all(msg).await.unwrap();
        let mut buf = vec![0u8; msg.len()];
        tokio::time::timeout(Duration::from_secs(10), c.read_exact(&mut buf)).await.unwrap().unwrap();
        buf
    }

    // -L
    let l = forward::start(
        sess.clone(),
        Forward { kind: ForwardKind::Local, bind_addr: String::new(), bind_port: 0, dest_host: "127.0.0.1".into(), dest_port: echo },
    )
    .await
    .unwrap();
    assert_eq!(roundtrip(l.bound_port, b"local-forward").await, b"local-forward");

    // -R : sshd écoute sur un port distant (ici la même machine) et renvoie vers l'écho
    let rport = common::free_port();
    let _r = forward::start(
        sess.clone(),
        Forward { kind: ForwardKind::Remote, bind_addr: "127.0.0.1".into(), bind_port: rport, dest_host: "127.0.0.1".into(), dest_port: echo },
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(roundtrip(rport, b"remote-forward").await, b"remote-forward");

    // -D : SOCKS5
    let d = forward::start(
        sess.clone(),
        Forward { kind: ForwardKind::Dynamic, bind_addr: String::new(), bind_port: 0, dest_host: String::new(), dest_port: 0 },
    )
    .await
    .unwrap();
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", d.bound_port)).await.unwrap();
    c.write_all(&[5, 1, 0]).await.unwrap();
    let mut rep = [0u8; 2];
    c.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep, [5, 0]);
    let mut req = vec![5, 1, 0, 3, 9];
    req.extend_from_slice(b"localhost");
    req.extend_from_slice(&echo.to_be_bytes());
    c.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    c.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0, "SOCKS CONNECT accepté");
    c.write_all(b"socks5").await.unwrap();
    let mut buf = [0u8; 6];
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"socks5");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn integrated_agent_auth_and_forwarding() {
    let s = sshd_or_skip!();
    let k = keys::generate(KeyKind::Ed25519, "agent-key").unwrap();
    let fp = keys::fingerprint(k.public_key());
    s.authorize(&keys::public_line(&k).unwrap());
    let agent = AgentHub::start();
    agent.add(k).await.unwrap();
    assert_eq!(agent.identities_via_protocol().await.unwrap(), 1);
    let mut t = target(&s, vec![AuthMethod::Agent(agent.clone())]);
    t.forward_agent = Some(agent.clone());
    let sess = SshSession::connect(&t).await.unwrap();
    // côté serveur, ssh-add voit la clé via l'agent transféré
    let (code, out, err) = sess.exec("ssh-add -l -E sha256").await.unwrap();
    let out = String::from_utf8_lossy(&out);
    assert_eq!(code, 0, "{out} {}", String::from_utf8_lossy(&err));
    assert!(out.contains(&fp), "{out}");

    // socket Unix local exposé (SSH_AUTH_SOCK)
    #[cfg(unix)]
    {
        let sock = s.dir.path().join("agent.sock");
        agent.serve_unix(&sock).unwrap();
        let mut c = kconnect_net::russh::keys::agent::client::AgentClient::connect_uds(&sock).await.unwrap();
        assert_eq!(c.request_identities().await.unwrap().len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sftp_on_same_connection() {
    let s = sshd_or_skip!();
    let k = keys::generate(KeyKind::Ed25519, "sftp").unwrap();
    s.authorize(&keys::public_line(&k).unwrap());
    let sess = SshSession::connect(&target(&s, vec![AuthMethod::Key(Arc::new(k))])).await.unwrap();
    let sftp = sess.sftp().await.unwrap();
    let p = s.dir.path().join("sftp-test.txt").display().to_string();
    sftp.write(&p, b"via sftp").await.unwrap();
    assert_eq!(std::fs::read(&p).unwrap(), b"via sftp");
    assert_eq!(sftp.read(&p).await.unwrap(), b"via sftp");
}

/// Mandataire HTTP CONNECT minimal pour le test.
async fn http_proxy() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if c.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(b[0]);
                }
                let h = String::from_utf8_lossy(&head).to_string();
                let target = h.split_whitespace().nth(1).unwrap().to_string();
                let mut up = tokio::net::TcpStream::connect(target).await.unwrap();
                c.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_through_socks5_and_http_proxies() {
    use kconnect_core::model::{Proxy, ProxyKind};
    let s = sshd_or_skip!();
    let k = keys::generate(KeyKind::Ed25519, "proxy").unwrap();
    s.authorize(&keys::public_line(&k).unwrap());
    let auth = vec![AuthMethod::Key(Arc::new(k))];
    // SOCKS5 fourni par une redirection dynamique d'une première session (rebond)
    let first = Arc::new(SshSession::connect(&target(&s, auth.clone())).await.unwrap());
    let d = forward::start(first.clone(), Forward { kind: ForwardKind::Dynamic, bind_addr: String::new(), bind_port: 0, dest_host: String::new(), dest_port: 0 })
        .await
        .unwrap();
    let mut t = target(&s, auth.clone());
    t.proxy = Some((Proxy { kind: ProxyKind::Socks5, host: "127.0.0.1".into(), port: d.bound_port, username: String::new() }, None));
    let via_socks = SshSession::connect(&t).await.expect("SSH via SOCKS5");
    assert_eq!(via_socks.exec("echo socks-ok").await.unwrap().1, b"socks-ok\n");
    // HTTP CONNECT
    let hp = http_proxy().await;
    t.proxy = Some((Proxy { kind: ProxyKind::Http, host: "127.0.0.1".into(), port: hp, username: String::new() }, None));
    let via_http = SshSession::connect(&t).await.expect("SSH via HTTP CONNECT");
    assert_eq!(via_http.exec("echo http-ok").await.unwrap().1, b"http-ok\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn telnet_client_against_test_server() {
    // serveur telnet de test : demande NAWS, attend la réponse, puis renvoie en écho
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let (mut c, _) = l.accept().await.unwrap();
        c.write_all(&[255, 253, 31]).await.unwrap(); // IAC DO NAWS
        c.write_all(b"login: ").await.unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 256];
        while !got.windows(5).any(|w| w == b"bonj\r") {
            let n = c.read(&mut buf).await.unwrap();
            if n == 0 { break; }
            got.extend_from_slice(&buf[..n]);
        }
        c.write_all(b"\r\nbienvenue\r\n").await.unwrap();
        got
    });
    let mut sh = kconnect_net::telnet::open("127.0.0.1", port, None, "xterm", 100, 30).await.unwrap();
    let mut out = Vec::new();
    while !out.ends_with(b"login: ") {
        if let Some(ShellEvent::Data(d)) = sh.output.recv().await { out.extend(d) }
    }
    sh.input.send(ShellInput::Data(b"bonj\r".to_vec())).unwrap();
    while !String::from_utf8_lossy(&out).contains("bienvenue") {
        match tokio::time::timeout(Duration::from_secs(5), sh.output.recv()).await.unwrap() {
            Some(ShellEvent::Data(d)) => out.extend(d),
            _ => break,
        }
    }
    let got = srv.await.unwrap();
    assert!(got.starts_with(&[255, 251, 31, 255, 250, 31, 0, 100, 0, 30, 255, 240]), "{got:?}");
    assert!(String::from_utf8_lossy(&out).contains("bienvenue"));
}
