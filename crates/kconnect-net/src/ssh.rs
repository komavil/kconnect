//! Client SSH (russh) : connexion, vérification de la clé d'hôte (known_hosts du dossier
//! de données), authentification (clé, mot de passe, keyboard-interactive, agent),
//! shell avec PTY, exécution de commande, déploiement de clé (équivalent ssh-copy-id),
//! redirections de ports et transfert d'agent.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::{self, Handle, Msg};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, Disconnect};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::agent::AgentHub;

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("{p}{0}", p = kconnect_i18n::tr("connexion : ", "connection: "))]
    Connect(String),
    #[error("{}", kconnect_i18n::tr("clé d'hôte refusée", "host key rejected"))]
    HostKeyRejected,
    #[error("{}", kconnect_i18n::tf!("clé d'hôte de {} inconnue (absente de known_hosts) : connexion refusée sans confirmation ; utilisez « Tester la destination » pour l'accepter", "unknown host key for {} (not in known_hosts): connection refused without confirmation; use \"Test destination\" to accept it", .0))]
    HostKeyUnknown(String),
    #[error("{}", kconnect_i18n::tf!("ATTENTION : la clé d'hôte de {} a changé (known_hosts ligne {}) — connexion refusée", "WARNING: the host key of {} has changed (known_hosts line {}) — connection refused", .host, .line))]
    HostKeyChanged { host: String, line: usize },
    #[error("{}", kconnect_i18n::tf!("authentification refusée pour « {} »", "authentication refused for \"{}\"", .0))]
    AuthFailed(String),
    #[error("SSH : {0}")]
    Ssh(#[from] russh::Error),
    #[error("{p}{0}", p = kconnect_i18n::tr("E/S : ", "I/O: "))]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

/// Décision de l'utilisateur pour une clé d'hôte inconnue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyDecision {
    /// Accepter et enregistrer dans known_hosts.
    AcceptAndSave,
    /// Accepter pour cette fois.
    AcceptOnce,
    Reject,
}

/// Demande de confirmation d'une clé d'hôte inconnue, envoyée à l'interface.
#[derive(Debug)]
pub struct HostKeyPrompt {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint: String,
    pub reply: oneshot::Sender<HostKeyDecision>,
}

/// Politique de vérification des clés d'hôte.
#[derive(Clone)]
pub enum HostKeyPolicy {
    /// Vérifie `known_hosts` ; une clé inconnue est soumise à l'interface par ce canal.
    Ask { known_hosts: PathBuf, prompts: mpsc::UnboundedSender<HostKeyPrompt> },
    /// Vérifie `known_hosts` ; une clé inconnue est acceptée et enregistrée (TOFU, tests).
    TrustOnFirstUse { known_hosts: PathBuf },
    /// Exige une empreinte précise (tests, scripts).
    Fingerprint(String),
    /// Vérifie `known_hosts` ; une clé inconnue est refusée sans rien demander (tâches planifiées).
    KnownOnly { known_hosts: PathBuf },
}

/// Méthode d'authentification, essayées dans l'ordre.
#[derive(Clone)]
pub enum AuthMethod {
    Key(Arc<PrivateKey>),
    Password(Arc<Zeroizing<String>>),
    /// Réponses keyboard-interactive (le mot de passe est répondu à chaque invite).
    KeyboardInteractive(Arc<Zeroizing<String>>),
    /// Clés de l'agent intégré de kconnect.
    Agent(AgentHub),
}

#[derive(Clone)]
pub struct SshTarget {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: Vec<AuthMethod>,
    pub policy: HostKeyPolicy,
    pub keepalive: Option<Duration>,
    /// Agent à exposer au serveur si le transfert d'agent est demandé.
    pub forward_agent: Option<AgentHub>,
    /// Mandataire de sortie (SOCKS4/5, HTTP CONNECT) et son mot de passe éventuel.
    pub proxy: Option<(kconnect_core::model::Proxy, Option<String>)>,
}

type RemoteMap = Arc<Mutex<HashMap<(String, u32), (String, u16)>>>;

pub(crate) struct ClientHandler {
    host: String,
    port: u16,
    policy: HostKeyPolicy,
    pub(crate) remote_forwards: RemoteMap,
    agent: Option<AgentHub>,
    host_key_error: Arc<Mutex<Option<SshError>>>,
    server_key: Arc<Mutex<Option<PublicKey>>>,
}

fn known_hosts_host(host: &str) -> &str {
    host.trim_start_matches('[').trim_end_matches(']')
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let pk = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(c) => PublicKey::from(c.public_key().clone()),
        };
        *self.server_key.lock().unwrap() = Some(pk.clone());
        let fp = kconnect_core::keys::fingerprint(&pk);
        let host = known_hosts_host(&self.host).to_string();
        let (kh, prompts) = match &self.policy {
            HostKeyPolicy::Fingerprint(expected) => return Ok(*expected == fp),
            HostKeyPolicy::Ask { known_hosts, prompts } => (known_hosts.clone(), Some(prompts.clone())),
            HostKeyPolicy::TrustOnFirstUse { known_hosts } => (known_hosts.clone(), None),
            HostKeyPolicy::KnownOnly { known_hosts } => {
                return match russh::keys::check_known_hosts_path(&host, self.port, &pk, known_hosts) {
                    Ok(true) => Ok(true),
                    Err(russh::keys::Error::KeyChanged { line }) => {
                        *self.host_key_error.lock().unwrap() = Some(SshError::HostKeyChanged { host: host.clone(), line });
                        Ok(false)
                    }
                    _ => {
                        *self.host_key_error.lock().unwrap() = Some(SshError::HostKeyUnknown(format!("{host}:{}", self.port)));
                        Ok(false)
                    }
                };
            }
        };
        match russh::keys::check_known_hosts_path(&host, self.port, &pk, &kh) {
            Ok(true) => return Ok(true),
            Ok(false) => {}
            Err(russh::keys::Error::KeyChanged { line }) => {
                *self.host_key_error.lock().unwrap() = Some(SshError::HostKeyChanged { host: host.clone(), line });
                return Ok(false);
            }
            Err(e) if kh.exists() => return Err(e.into()),
            Err(_) => {}
        }
        let decision = match prompts {
            None => HostKeyDecision::AcceptAndSave,
            Some(tx) => {
                let (rtx, rrx) = oneshot::channel();
                let _ = tx.send(HostKeyPrompt {
                    host: host.clone(),
                    port: self.port,
                    algorithm: pk.algorithm().as_str().to_string(),
                    fingerprint: fp,
                    reply: rtx,
                });
                rrx.await.unwrap_or(HostKeyDecision::Reject)
            }
        };
        match decision {
            HostKeyDecision::AcceptAndSave => {
                russh::keys::known_hosts::learn_known_hosts_path(&host, self.port, &pk, &kh)?;
                Ok(true)
            }
            HostKeyDecision::AcceptOnce => Ok(true),
            HostKeyDecision::Reject => {
                *self.host_key_error.lock().unwrap() = Some(SshError::HostKeyRejected);
                Ok(false)
            }
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let dest = {
            let map = self.remote_forwards.lock().unwrap();
            map.get(&(connected_address.to_string(), connected_port))
                .or_else(|| map.iter().find(|((_, p), _)| *p == connected_port).map(|(_, v)| v))
                .cloned()
        };
        match dest {
            Some((h, p)) => {
                reply.accept().await;
                tokio::spawn(async move {
                    if let Ok(mut tcp) = tokio::net::TcpStream::connect((h.as_str(), p)).await {
                        let mut stream = channel.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut tcp, &mut stream).await;
                    }
                });
            }
            None => reply.reject(russh::ChannelOpenFailure::AdministrativelyProhibited).await,
        }
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        match &self.agent {
            Some(agent) => {
                reply.accept().await;
                agent.attach(channel.into_stream());
            }
            None => reply.reject(russh::ChannelOpenFailure::AdministrativelyProhibited).await,
        }
        Ok(())
    }
}

/// Session SSH authentifiée.
pub struct SshSession {
    pub(crate) handle: Handle<ClientHandler>,
    pub(crate) remote_forwards: RemoteMap,
    pub server_key: Option<PublicKey>,
    pub username: String,
    pub host: String,
    pub port: u16,
    forward_agent: bool,
}

impl SshSession {
    pub async fn connect(t: &SshTarget) -> Result<Self, SshError> {
        let config = Arc::new(client::Config {
            keepalive_interval: t.keepalive,
            keepalive_max: 3,
            inactivity_timeout: None,
            ..Default::default()
        });
        let remote_forwards: RemoteMap = Arc::default();
        let host_key_error = Arc::new(Mutex::new(None));
        let server_key = Arc::new(Mutex::new(None));
        let handler = ClientHandler {
            host: t.host.clone(),
            port: t.port,
            policy: t.policy.clone(),
            remote_forwards: remote_forwards.clone(),
            agent: t.forward_agent.clone(),
            host_key_error: host_key_error.clone(),
            server_key: server_key.clone(),
        };
        let tcp = crate::proxy::connect(
            known_hosts_host(&t.host),
            t.port,
            t.proxy.as_ref().map(|p| &p.0),
            t.proxy.as_ref().and_then(|p| p.1.as_deref()),
        )
        .await
        .map_err(|e| SshError::Connect(format!("{}:{} : {e}", t.host, t.port)))?;
        let mut handle = match client::connect_stream(config, tcp, handler).await {
            Ok(h) => h,
            Err(e) => {
                if let Some(err) = host_key_error.lock().unwrap().take() {
                    return Err(err);
                }
                return Err(e.into());
            }
        };
        let mut ok = false;
        for m in &t.auth {
            ok = match m {
                AuthMethod::Key(k) => {
                    let hash = handle.best_supported_rsa_hash().await?.flatten();
                    handle.authenticate_publickey(&t.username, PrivateKeyWithHashAlg::new(k.clone(), hash)).await?.success()
                }
                AuthMethod::Password(p) => handle.authenticate_password(&t.username, p.as_str()).await?.success(),
                AuthMethod::KeyboardInteractive(p) => keyboard_interactive(&mut handle, &t.username, p).await?,
                AuthMethod::Agent(agent) => {
                    let mut done = false;
                    for k in agent.keys() {
                        let hash = handle.best_supported_rsa_hash().await?.flatten();
                        if handle.authenticate_publickey(&t.username, PrivateKeyWithHashAlg::new(k, hash)).await?.success() {
                            done = true;
                            break;
                        }
                    }
                    done
                }
            };
            if ok {
                break;
            }
        }
        if !ok {
            return Err(SshError::AuthFailed(t.username.clone()));
        }
        let key = server_key.lock().unwrap().clone();
        Ok(Self {
            handle,
            remote_forwards,
            server_key: key,
            username: t.username.clone(),
            host: t.host.clone(),
            port: t.port,
            forward_agent: t.forward_agent.is_some(),
        })
    }

    /// Ouvre un shell interactif avec PTY.
    pub async fn open_shell(&self, term: &str, cols: u32, rows: u32) -> Result<Shell, SshError> {
        let ch = self.handle.channel_open_session().await?;
        if self.forward_agent {
            ch.agent_forward(false).await?;
        }
        ch.request_pty(false, term, cols, rows, 0, 0, &[]).await?;
        ch.request_shell(true).await?;
        Ok(Shell::spawn(ch))
    }

    /// Exécute une commande et renvoie (code de sortie, stdout, stderr).
    pub async fn exec(&self, command: &str) -> Result<(u32, Vec<u8>, Vec<u8>), SshError> {
        let mut ch = self.handle.channel_open_session().await?;
        if self.forward_agent {
            ch.agent_forward(false).await?;
        }
        ch.exec(true, command).await?;
        let (mut out, mut err, mut code) = (vec![], vec![], None);
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { data } => out.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, .. } => err.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        Ok((code.unwrap_or(255), out, err))
    }

    /// Déploie une clé publique dans `~/.ssh/authorized_keys` (équivalent de ssh-copy-id),
    /// ou dans `target` (équivalent de `ssh-copy-id -t`).
    /// Renvoie `true` si la clé a été ajoutée, `false` si elle était déjà présente.
    pub async fn copy_id(&self, public_line: &str, target: Option<&str>) -> Result<bool, SshError> {
        let line = public_line.trim();
        if line.contains('\n') || line.contains('\'') || line.split_whitespace().count() < 2 {
            return Err(SshError::Other(kconnect_i18n::tr("ligne de clé publique invalide", "invalid public key line").into()));
        }
        let target = target.unwrap_or("~/.ssh/authorized_keys");
        if target.is_empty() || !target.chars().all(|c| c.is_ascii_alphanumeric() || "/._~-".contains(c)) {
            return Err(SshError::Other(kconnect_i18n::tr("chemin authorized_keys invalide", "invalid authorized_keys path").into()));
        }
        let cmd = format!(
            "umask 077; F={target}; mkdir -p \"$(dirname \"$F\")\" && touch \"$F\" && \
             if grep -qxF '{line}' \"$F\"; then echo kconnect:present; \
             else printf '%s\\n' '{line}' >> \"$F\" && echo kconnect:added; fi"
        );
        let (code, out, err) = self.exec(&cmd).await?;
        let out = String::from_utf8_lossy(&out);
        if code != 0 {
            return Err(SshError::Other(kconnect_i18n::tf!("ssh-copy-id : code {code} : {}", "ssh-copy-id: exit code {code}: {}", String::from_utf8_lossy(&err))));
        }
        Ok(out.contains("kconnect:added"))
    }

    /// Ouvre la sous-couche SFTP sur la même connexion.
    pub async fn sftp(&self) -> Result<russh_sftp::client::SftpSession, SshError> {
        let ch = self.handle.channel_open_session().await?;
        ch.request_subsystem(true, "sftp").await?;
        russh_sftp::client::SftpSession::new(ch.into_stream()).await.map_err(|e| SshError::Other(format!("SFTP : {e}")))
    }

    pub async fn disconnect(&self) {
        let _ = self.handle.disconnect(Disconnect::ByApplication, "", "fr").await;
    }

    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }
}

async fn keyboard_interactive(handle: &mut Handle<ClientHandler>, user: &str, pw: &Zeroizing<String>) -> Result<bool, SshError> {
    use russh::client::KeyboardInteractiveAuthResponse as R;
    let mut r = handle.authenticate_keyboard_interactive_start(user, None).await?;
    for _ in 0..8 {
        match r {
            R::Success => return Ok(true),
            R::Failure { .. } => return Ok(false),
            R::InfoRequest { prompts, .. } => {
                let answers = prompts.iter().map(|_| pw.to_string()).collect();
                r = handle.authenticate_keyboard_interactive_respond(answers).await?;
            }
        }
    }
    Ok(false)
}

/// Entrées vers le shell distant.
#[derive(Debug)]
pub enum ShellInput {
    Data(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Close,
}

/// Événements venant du shell distant.
#[derive(Debug, Clone, PartialEq)]
pub enum ShellEvent {
    Data(Vec<u8>),
    Exit(u32),
    Closed,
}

/// Shell interactif : entrées et sorties par canaux, une tâche tokio pompe le canal SSH.
pub struct Shell {
    pub input: mpsc::UnboundedSender<ShellInput>,
    pub output: mpsc::UnboundedReceiver<ShellEvent>,
}

impl Shell {
    fn spawn(mut ch: Channel<Msg>) -> Self {
        let (in_tx, mut in_rx) = mpsc::unbounded_channel::<ShellInput>();
        let (out_tx, out_rx) = mpsc::unbounded_channel::<ShellEvent>();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    msg = ch.wait() => match msg {
                        Some(ChannelMsg::Data { data }) => { let _ = out_tx.send(ShellEvent::Data(data.to_vec())); }
                        Some(ChannelMsg::ExtendedData { data, .. }) => { let _ = out_tx.send(ShellEvent::Data(data.to_vec())); }
                        Some(ChannelMsg::ExitStatus { exit_status }) => { let _ = out_tx.send(ShellEvent::Exit(exit_status)); }
                        Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => { let _ = out_tx.send(ShellEvent::Closed); break; }
                        _ => {}
                    },
                    inp = in_rx.recv() => match inp {
                        Some(ShellInput::Data(d)) => { if ch.data(&d[..]).await.is_err() { let _ = out_tx.send(ShellEvent::Closed); break; } }
                        Some(ShellInput::Resize { cols, rows }) => { let _ = ch.window_change(cols, rows, 0, 0).await; }
                        Some(ShellInput::Close) | None => { let _ = ch.eof().await; let _ = ch.close().await; break; }
                    }
                }
            }
        });
        Self { input: in_tx, output: out_rx }
    }
}
