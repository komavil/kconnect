//! Redirections de ports SSH : locale (-L), distante (-R), dynamique SOCKS5 (-D).

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::ssh::{SshError, SshSession};
use kconnect_core::model::{Forward, ForwardKind};

fn bind_addr(a: &str) -> &str {
    if a.is_empty() { "127.0.0.1" } else { a }
}

/// Redirection active ; l'arrêt se fait par `stop()` (ou à la destruction de la session).
pub struct ActiveForward {
    pub spec: Forward,
    /// Port réellement écouté (utile si `bind_port` vaut 0).
    pub bound_port: u16,
    task: Option<JoinHandle<()>>,
}

impl ActiveForward {
    pub fn stop(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

impl Drop for ActiveForward {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Démarre une redirection.
pub async fn start(session: Arc<SshSession>, spec: Forward) -> Result<ActiveForward, SshError> {
    match spec.kind {
        ForwardKind::Local => {
            let l = TcpListener::bind((bind_addr(&spec.bind_addr), spec.bind_port)).await?;
            let bound_port = l.local_addr()?.port();
            let (h, p) = (spec.dest_host.clone(), spec.dest_port);
            let task = tokio::spawn(async move {
                while let Ok((mut tcp, peer)) = l.accept().await {
                    let s = session.clone();
                    let h = h.clone();
                    tokio::spawn(async move {
                        if let Ok(ch) = s.handle.channel_open_direct_tcpip(h, p as u32, peer.ip().to_string(), peer.port() as u32).await {
                            let mut st = ch.into_stream();
                            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut st).await;
                        }
                    });
                }
            });
            Ok(ActiveForward { spec, bound_port, task: Some(task) })
        }
        ForwardKind::Remote => {
            let addr = if spec.bind_addr.is_empty() { "127.0.0.1".to_string() } else { spec.bind_addr.clone() };
            let port = session.handle.tcpip_forward(addr.clone(), spec.bind_port as u32).await?;
            let bound = if spec.bind_port == 0 { port as u16 } else { spec.bind_port };
            session.remote_forwards.lock().unwrap().insert((addr, bound as u32), (spec.dest_host.clone(), spec.dest_port));
            Ok(ActiveForward { spec, bound_port: bound, task: None })
        }
        ForwardKind::Dynamic => {
            let l = TcpListener::bind((bind_addr(&spec.bind_addr), spec.bind_port)).await?;
            let bound_port = l.local_addr()?.port();
            let task = tokio::spawn(async move {
                while let Ok((tcp, _)) = l.accept().await {
                    let s = session.clone();
                    tokio::spawn(async move {
                        let _ = socks5(s, tcp).await;
                    });
                }
            });
            Ok(ActiveForward { spec, bound_port, task: Some(task) })
        }
    }
}

/// Mandataire SOCKS5 minimal (RFC 1928) : sans authentification, commande CONNECT.
async fn socks5(s: Arc<SshSession>, mut tcp: TcpStream) -> std::io::Result<()> {
    let mut hdr = [0u8; 2];
    tcp.read_exact(&mut hdr).await?;
    if hdr[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    tcp.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        tcp.write_all(&[5, 0xFF]).await?;
        return Ok(());
    }
    tcp.write_all(&[5, 0]).await?;
    let mut req = [0u8; 4];
    tcp.read_exact(&mut req).await?;
    if req[1] != 1 {
        tcp.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            tcp.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            tcp.read_exact(&mut l).await?;
            let mut d = vec![0u8; l[0] as usize];
            tcp.read_exact(&mut d).await?;
            String::from_utf8_lossy(&d).into_owned()
        }
        4 => {
            let mut a = [0u8; 16];
            tcp.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => return Ok(()),
    };
    let mut pb = [0u8; 2];
    tcp.read_exact(&mut pb).await?;
    let port = u16::from_be_bytes(pb);
    match s.handle.channel_open_direct_tcpip(host, port as u32, "127.0.0.1", 0).await {
        Ok(ch) => {
            tcp.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            let mut st = ch.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut st).await;
        }
        Err(_) => {
            tcp.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        }
    }
    Ok(())
}
