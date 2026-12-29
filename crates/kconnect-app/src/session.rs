//! Préparation des connexions : résolution de l'identifiant (héritage), lecture des
//! secrets dans le coffre ou le trousseau, construction de la cible SSH ou Telnet.

use std::sync::Arc;
use std::time::Duration;

use kconnect_core::keys;
use kconnect_core::model::{Connection, Protocol, Store};
use kconnect_core::secrets::{Secrets, key_secret_id};
use kconnect_net::agent::AgentHub;
use kconnect_net::russh::keys::PrivateKey;
use kconnect_net::ssh::{AuthMethod, HostKeyPolicy, HostKeyPrompt, SshSession, SshTarget};
use tokio::sync::mpsc::UnboundedSender;
use zeroize::Zeroizing;

use kconnect_net::files::{CertPolicy, FtpSecurity, FtpTarget};

use kconnect_i18n::tf;

use crate::term_tab::Connected;

/// Ce qu'il faut demander à l'utilisateur avant de pouvoir se connecter.
#[derive(Debug, Clone, PartialEq)]
pub enum Need {
    Username,
    Password,
    KeyPassphrase(String),
}

/// Secrets saisis pendant la préparation.
#[derive(Default, Clone)]
pub struct Answers {
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub passphrase: Option<Zeroizing<String>>,
}

pub struct Prepared {
    pub target: SshTarget,
}

/// Charge la clé associée (coffre, sinon fichier externe).
pub fn load_key(store: &Store, secrets: &mut Secrets, key_id: uuid::Uuid, passphrase: Option<&str>) -> Result<PrivateKey, Need> {
    if let Ok(Some(text)) = secrets.get(&key_secret_id(key_id)) {
        return keys::import(&text, passphrase).map_err(|_| Need::KeyPassphrase(key_id.to_string()));
    }
    let entry = store.key(key_id).ok_or(Need::Password)?;
    let path = entry.external_path.clone().ok_or(Need::Password)?;
    let text = std::fs::read_to_string(&path).map_err(|_| Need::Password)?;
    keys::import(&text, passphrase).map_err(|e| match e {
        keys::KeyError::PassphraseRequired | keys::KeyError::WrongPassphrase => Need::KeyPassphrase(path),
        _ => Need::Password,
    })
}

/// Prépare la cible ; renvoie ce qui manque s'il faut interroger l'utilisateur.
pub fn prepare(
    store: &Store,
    secrets: &mut Secrets,
    conn: &Connection,
    answers: &Answers,
    agent: Option<&AgentHub>,
    known_hosts: std::path::PathBuf,
    prompts: UnboundedSender<HostKeyPrompt>,
) -> Result<Prepared, Need> {
    let eff = store.effective(conn);
    let username = answers.username.clone().or(eff.username.clone()).filter(|u| !u.is_empty());
    let Some(username) = username else { return Err(Need::Username) };
    let mut auth = vec![];
    if let Some(kid) = eff.key {
        match load_key(store, secrets, kid, answers.passphrase.as_deref().map(|s| s.as_str())) {
            Ok(k) => auth.push(AuthMethod::Key(Arc::new(k))),
            Err(Need::KeyPassphrase(p)) => return Err(Need::KeyPassphrase(p)),
            Err(_) => {}
        }
    }
    if let Some(a) = agent
        && !a.keys().is_empty() {
            auth.push(AuthMethod::Agent(a.clone()));
        }
    let password = answers.password.clone().or_else(|| {
        let cid = eff.credential?;
        let c = store.credential(cid)?;
        if !c.has_password {
            return None;
        }
        secrets.get(&c.password_secret_id()).ok().flatten().map(Zeroizing::new)
    });
    if let Some(p) = password {
        let p = Arc::new(p);
        auth.push(AuthMethod::Password(p.clone()));
        auth.push(AuthMethod::KeyboardInteractive(p));
    }
    if auth.is_empty() {
        return Err(Need::Password);
    }
    let target = SshTarget {
        host: conn.host.clone(),
        port: conn.port,
        username,
        auth,
        policy: HostKeyPolicy::Ask { known_hosts, prompts },
        keepalive: (conn.ssh.keepalive_secs > 0).then(|| Duration::from_secs(conn.ssh.keepalive_secs as u64)),
        forward_agent: if conn.ssh.agent_forwarding { agent.cloned() } else { None },
        proxy: conn.proxy.clone().map(|p| (p, None)),
    };
    Ok(Prepared { target })
}

/// Connexion SSH + shell + redirections (tâche tokio).
pub async fn connect_ssh(target: SshTarget, conn: Connection, cols: u32, rows: u32) -> Result<Connected, String> {
    let sess = Arc::new(SshSession::connect(&target).await.map_err(|e| e.to_string())?);
    let shell = sess.open_shell(&conn.ssh.term_type, cols, rows).await.map_err(|e| e.to_string())?;
    let mut forwards = vec![];
    let mut notes = vec![];
    for f in &conn.ssh.forwards {
        match kconnect_net::forward::start(sess.clone(), f.clone()).await {
            Ok(a) => {
                notes.push(tf!("[kconnect] redirection {:?} {}:{} → {}:{} active", "[kconnect] forward {:?} {}:{} → {}:{} active", f.kind, f.bind_addr, a.bound_port, f.dest_host, f.dest_port));
                forwards.push(a);
            }
            Err(e) => notes.push(tf!("[kconnect] redirection {:?} {} refusée : {e}", "[kconnect] forward {:?} {} refused: {e}", f.kind, f.bind_port)),
        }
    }
    Ok(Connected { input: shell.input, output: shell.output, session: Some(sess), forwards, notes })
}

pub async fn connect_telnet(conn: Connection, cols: u16, rows: u16) -> Result<Connected, String> {
    let sh = kconnect_net::telnet::open(&conn.host, conn.port, conn.proxy.as_ref(), &conn.ssh.term_type, cols, rows)
        .await
        .map_err(|e| format!("{}:{} : {e}", conn.host, conn.port))?;
    Ok(Connected { input: sh.input, output: sh.output, session: None, forwards: vec![], notes: vec![] })
}

pub fn is_terminal(p: Protocol) -> bool {
    matches!(p, Protocol::Ssh | Protocol::Telnet)
}

/// Cible FTP/FTPES/FTPS : utilisateur et mot de passe (identifiant hérité ou saisi).
pub fn prepare_ftp(store: &Store, secrets: &mut Secrets, conn: &Connection, answers: &Answers, known_certs: std::path::PathBuf) -> Result<FtpTarget, Need> {
    let eff = store.effective(conn);
    let username = answers.username.clone().or(eff.username.clone()).filter(|u| !u.is_empty());
    let Some(username) = username else { return Err(Need::Username) };
    let stored = eff.credential.and_then(|cid| store.credential(cid)).filter(|c| c.has_password).and_then(|c| secrets.get(&c.password_secret_id()).ok().flatten());
    let pw = match (answers.password.clone(), stored) {
        (Some(p), _) => p,
        (None, Some(p)) => Zeroizing::new(p),
        (None, None) if username == "anonymous" => Zeroizing::new("anonymous@".to_string()),
        (None, None) => return Err(Need::Password),
    };
    let security = match conn.protocol {
        Protocol::FtpsExplicit => FtpSecurity::Explicit,
        Protocol::FtpsImplicit => FtpSecurity::Implicit,
        _ => FtpSecurity::Plain,
    };
    Ok(FtpTarget {
        host: conn.host.clone(),
        port: conn.port,
        security,
        username,
        password: pw,
        cert: CertPolicy::Store(known_certs),
        passive: conn.ftp.passive,
    })
}

/// Cible RDP : utilisateur, mot de passe et domaine (identifiant hérité ou saisi).
pub fn prepare_rdp(store: &Store, secrets: &mut Secrets, conn: &Connection, answers: &Answers, known_certs: std::path::PathBuf) -> Result<kconnect_rdp::RdpConfig, Need> {
    let eff = store.effective(conn);
    let username = answers.username.clone().or(eff.username.clone()).filter(|u| !u.is_empty());
    let Some(username) = username else { return Err(Need::Username) };
    let stored = eff.credential.and_then(|cid| store.credential(cid)).filter(|c| c.has_password).and_then(|c| secrets.get(&c.password_secret_id()).ok().flatten());
    let pw = match (answers.password.clone(), stored) {
        (Some(p), _) => p,
        (None, Some(p)) => Zeroizing::new(p),
        (None, None) => return Err(Need::Password),
    };
    // « DOMAINE\utilisateur » ou « utilisateur@domaine » saisis tels quels : domaine extrait
    let (domain, username) = match username.split_once('\\') {
        Some((d, u)) if conn.rdp.domain.is_empty() => (Some(d.to_string()), u.to_string()),
        _ => ((!conn.rdp.domain.is_empty()).then(|| conn.rdp.domain.clone()), username),
    };
    // passerelle RD : identifiant propre s'il est choisi, sinon celui du serveur
    let gateway = conn.rdp.gateway.as_ref().filter(|g| !g.host.trim().is_empty()).map(|g| {
        let own = match &g.credential {
            kconnect_core::model::CredRef::Credential(cid) => store.credential(*cid).map(|c| {
                let pw = c.has_password.then(|| secrets.get(&c.password_secret_id()).ok().flatten()).flatten().map(Zeroizing::new);
                (c.username.clone(), pw)
            }),
            _ => None,
        };
        let full_user = match &domain {
            Some(d) => format!("{d}\\{username}"),
            None => username.clone(),
        };
        let (gu, gp) = match own {
            Some((u, Some(p))) => (u, p),
            Some((u, None)) => (u, pw.clone()),
            None => (full_user, pw.clone()),
        };
        kconnect_rdp::RdpGatewayConfig { host: g.host.trim().to_string(), port: if g.port == 0 { 443 } else { g.port }, username: gu, password: gp }
    });
    Ok(kconnect_rdp::RdpConfig {
        host: conn.host.clone(),
        port: conn.port,
        username,
        password: pw,
        domain,
        width: conn.rdp.width.max(200),
        height: conn.rdp.height.max(200),
        nla: conn.rdp.nla,
        clipboard: conn.rdp.clipboard,
        known_certs,
        gateway,
        gfx: conn.rdp.gfx,
        socks: None,
    })
}
