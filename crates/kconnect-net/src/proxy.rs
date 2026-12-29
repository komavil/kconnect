//! Connexion TCP directe ou via un mandataire SOCKS4, SOCKS5 ou HTTP CONNECT
//! (équivalent des réglages Proxy de PuTTY).

use std::time::Duration;

use kconnect_core::model::{Proxy, ProxyKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn err(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::other(msg.into())
}

/// Ouvre une connexion TCP vers `host:port`, éventuellement à travers `proxy`.
pub async fn connect(host: &str, port: u16, proxy: Option<&Proxy>, password: Option<&str>) -> std::io::Result<TcpStream> {
    let fut = async {
        let Some(p) = proxy else {
            return TcpStream::connect((host, port)).await;
        };
        let mut s = TcpStream::connect((p.host.as_str(), p.port)).await?;
        match p.kind {
            ProxyKind::Socks5 => socks5(&mut s, host, port, &p.username, password.unwrap_or("")).await?,
            ProxyKind::Socks4 => socks4(&mut s, host, port, &p.username).await?,
            ProxyKind::Http => http_connect(&mut s, host, port, &p.username, password).await?,
        }
        Ok(s)
    };
    let s = tokio::time::timeout(Duration::from_secs(20), fut).await.map_err(|_| err(kconnect_i18n::tf!("délai dépassé vers {host}:{port}", "timed out connecting to {host}:{port}")))??;
    let _ = s.set_nodelay(true);
    Ok(s)
}

async fn socks5(s: &mut TcpStream, host: &str, port: u16, user: &str, pass: &str) -> std::io::Result<()> {
    if user.is_empty() {
        s.write_all(&[5, 1, 0]).await?;
    } else {
        s.write_all(&[5, 2, 0, 2]).await?;
    }
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await?;
    match r[1] {
        0 => {}
        2 => {
            let mut a = vec![1, user.len() as u8];
            a.extend_from_slice(user.as_bytes());
            a.push(pass.len() as u8);
            a.extend_from_slice(pass.as_bytes());
            s.write_all(&a).await?;
            s.read_exact(&mut r).await?;
            if r[1] != 0 {
                return Err(err(kconnect_i18n::tr("SOCKS5 : authentification refusée", "SOCKS5: authentication refused")));
            }
        }
        _ => return Err(err(kconnect_i18n::tr("SOCKS5 : aucune méthode acceptée", "SOCKS5: no acceptable method"))),
    }
    if host.len() > 255 {
        return Err(err(kconnect_i18n::tr("SOCKS5 : nom d'hôte trop long", "SOCKS5: host name too long")));
    }
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await?;
    if h[1] != 0 {
        return Err(err(kconnect_i18n::tf!("SOCKS5 : connexion refusée (code {})", "SOCKS5: connection refused (code {})", h[1])));
    }
    let skip = match h[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            l[0] as usize
        }
        _ => return Err(err(kconnect_i18n::tr("SOCKS5 : réponse invalide", "SOCKS5: invalid reply"))),
    };
    let mut rest = vec![0u8; skip + 2];
    s.read_exact(&mut rest).await?;
    Ok(())
}

async fn socks4(s: &mut TcpStream, host: &str, port: u16, user: &str) -> std::io::Result<()> {
    // SOCKS4a : adresse 0.0.0.1 + nom d'hôte résolu par le mandataire
    let mut req = vec![4, 1];
    req.extend_from_slice(&port.to_be_bytes());
    req.extend_from_slice(&[0, 0, 0, 1]);
    req.extend_from_slice(user.as_bytes());
    req.push(0);
    req.extend_from_slice(host.as_bytes());
    req.push(0);
    s.write_all(&req).await?;
    let mut r = [0u8; 8];
    s.read_exact(&mut r).await?;
    if r[1] != 0x5A {
        return Err(err(kconnect_i18n::tf!("SOCKS4 : refusé (code {:#x})", "SOCKS4: refused (code {:#x})", r[1])));
    }
    Ok(())
}

async fn http_connect(s: &mut TcpStream, host: &str, port: u16, user: &str, pass: Option<&str>) -> std::io::Result<()> {
    use base64::Engine;
    let mut req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
    if !user.is_empty() {
        let tok = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{}", pass.unwrap_or("")));
        req.push_str(&format!("Proxy-Authorization: Basic {tok}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await?;
    // lecture octet par octet : rien après l'en-tête ne doit être consommé (bannière SSH)
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut byte).await? == 0 || head.len() > 16 * 1024 {
            return Err(err(kconnect_i18n::tr("HTTP CONNECT : réponse incomplète", "HTTP CONNECT: incomplete reply")));
        }
        head.push(byte[0]);
    }
    let status = String::from_utf8_lossy(&head);
    let first = status.lines().next().unwrap_or("");
    if !(first.starts_with("HTTP/1.1 200") || first.starts_with("HTTP/1.0 200")) {
        return Err(err(format!("HTTP CONNECT : {first}")));
    }
    Ok(())
}
