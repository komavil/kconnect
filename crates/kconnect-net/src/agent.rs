//! Agent SSH intégré.
//!
//! Le protocole d'agent (draft-miller-ssh-agent) est servi par `russh::keys::agent::server`.
//! Toutes les connexions (transfert d'agent depuis un serveur SSH, socket Unix exposé
//! localement) passent par un unique serveur d'agent alimenté par des paires `DuplexStream`,
//! si bien qu'elles partagent le même jeu de clés. Les clés sont chargées depuis le coffre.

use std::sync::{Arc, RwLock};

use futures::StreamExt;
use russh::keys::PrivateKey;
use russh::keys::agent::client::AgentClient;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};
use tokio::sync::mpsc;

#[derive(Clone)]
struct AllowAll;
impl russh::keys::agent::server::Agent for AllowAll {}

/// Agent SSH en mémoire, partageable (`Clone`).
#[derive(Clone)]
pub struct AgentHub {
    keys: Arc<RwLock<Vec<Arc<PrivateKey>>>>,
    conns: mpsc::UnboundedSender<DuplexStream>,
}

impl AgentHub {
    /// Démarre l'agent (à appeler dans un runtime tokio).
    pub fn start() -> Self {
        let (tx, rx) = mpsc::unbounded_channel::<DuplexStream>();
        let stream = tokio_stream_from(rx);
        tokio::spawn(async move {
            let _ = russh::keys::agent::server::serve(stream, AllowAll).await;
        });
        Self { keys: Arc::default(), conns: tx }
    }

    /// Branche un flux (canal SSH de transfert d'agent, socket local) sur l'agent.
    pub fn attach<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(&self, mut stream: S) {
        let (mut a, b) = tokio::io::duplex(64 * 1024);
        if self.conns.send(b).is_ok() {
            tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut a).await;
            });
        }
    }

    fn client(&self) -> AgentClient<DuplexStream> {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let _ = self.conns.send(b);
        AgentClient::connect(a)
    }

    /// Ajoute une clé (déchiffrée) à l'agent.
    pub async fn add(&self, key: PrivateKey) -> Result<(), russh::keys::Error> {
        let mut c = self.client();
        c.add_identity(&key, &[]).await?;
        let fp = kconnect_core::keys::fingerprint(key.public_key());
        let mut keys = self.keys.write().unwrap();
        keys.retain(|k| kconnect_core::keys::fingerprint(k.public_key()) != fp);
        keys.push(Arc::new(key));
        Ok(())
    }

    /// Retire toutes les clés.
    pub async fn clear(&self) -> Result<(), russh::keys::Error> {
        self.client().remove_all_identities().await?;
        self.keys.write().unwrap().clear();
        Ok(())
    }

    /// Clés chargées (pour l'authentification locale).
    pub fn keys(&self) -> Vec<Arc<PrivateKey>> {
        self.keys.read().unwrap().clone()
    }

    /// Nombre d'identités vues par le protocole d'agent (contrôle).
    pub async fn identities_via_protocol(&self) -> Result<usize, russh::keys::Error> {
        Ok(self.client().request_identities().await?.len())
    }

    /// Expose l'agent sur un socket Unix (Linux) : `SSH_AUTH_SOCK=<path>`.
    #[cfg(unix)]
    pub fn serve_unix(&self, path: &std::path::Path) -> std::io::Result<()> {
        let _ = std::fs::remove_file(path);
        let listener = tokio::net::UnixListener::bind(path)?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        let hub = self.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                hub.attach(s);
            }
        });
        Ok(())
    }
}

fn tokio_stream_from(
    mut rx: mpsc::UnboundedReceiver<DuplexStream>,
) -> impl futures::Stream<Item = std::io::Result<DuplexStream>> + Unpin {
    futures::stream::poll_fn(move |cx| rx.poll_recv(cx)).map(Ok)
}
