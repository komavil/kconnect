//! Transport du plan de contrôle : HTTPS (rustls + racines webpki) ou HTTP en clair (tests
//! locaux uniquement), requête `get-token`, puis WebSocket `/api/v1/ws`.

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type Stream = Box<dyn Io>;
pub type Ws = WebSocketStream<Stream>;

/// Point d'accès découpé : `https://hôte[:port]` ou `http://hôte[:port]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Endpoint {
    pub tls: bool,
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    pub fn parse(url: &str) -> Result<Self, String> {
        let url = url.trim().trim_end_matches('/');
        let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            (true, url)
        };
        let rest = rest.split('/').next().unwrap_or_default();
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() => (h.to_string(), p.parse().map_err(|_| kconnect_i18n::tf!("port invalide : {p}", "invalid port: {p}"))?),
            _ => (rest.to_string(), if tls { 443 } else { 80 }),
        };
        if host.is_empty() {
            return Err(kconnect_i18n::tr("adresse du serveur Pangolin vide", "empty Pangolin server address").into());
        }
        Ok(Self { tls, host, port })
    }

    fn host_header(&self) -> String {
        if (self.tls && self.port == 443) || (!self.tls && self.port == 80) { self.host.clone() } else { format!("{}:{}", self.host, self.port) }
    }

    pub async fn connect(&self) -> Result<Stream, String> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port)).await.map_err(|e| format!("{}:{} : {e}", self.host, self.port))?;
        let _ = tcp.set_nodelay(true);
        if !self.tls {
            return Ok(Box::new(tcp));
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(self.host.clone()).map_err(|e| e.to_string())?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.map_err(|e| format!("TLS {} : {e}", self.host))?;
        Ok(Box::new(tls))
    }

    /// `POST <chemin>` avec un corps JSON ; renvoie (statut, corps).
    pub async fn post_json(&self, path: &str, body: &serde_json::Value) -> Result<(u16, Vec<u8>), String> {
        let mut s = self.connect().await?;
        let body = body.to_string();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: kconnect\r\nContent-Type: application/json\r\nX-CSRF-Token: x-csrf-protection\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.host_header(),
            body.len()
        );
        s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        // un serveur TLS peut fermer sans close_notify : on garde ce qui a été lu
        let _ = tokio::time::timeout(std::time::Duration::from_secs(30), s.read_to_end(&mut raw)).await.map_err(|_| kconnect_i18n::tr("délai dépassé (get-token)", "timed out (get-token)"))?;
        parse_response(&raw)
    }

    pub async fn websocket(&self, path_and_query: &str) -> Result<Ws, String> {
        let s = self.connect().await?;
        let url = format!("{}://{}{}", if self.tls { "wss" } else { "ws" }, self.host_header(), path_and_query);
        let (ws, _) = tokio_tungstenite::client_async(url, s).await.map_err(|e| format!("WebSocket : {e}"))?;
        Ok(ws)
    }
}

pub fn parse_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or(kconnect_i18n::tr("réponse HTTP incomplète", "incomplete HTTP reply"))?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or(kconnect_i18n::tr("statut HTTP illisible", "unreadable HTTP status"))?;
    let body = &raw[split + 4..];
    let chunked = head.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    if !chunked {
        return Ok((status, body.to_vec()));
    }
    let (mut out, mut i) = (Vec::new(), 0);
    loop {
        let eol = body[i..].windows(2).position(|w| w == b"\r\n").ok_or("bloc HTTP tronqué")? + i;
        let size = usize::from_str_radix(String::from_utf8_lossy(&body[i..eol]).split(';').next().unwrap_or("").trim(), 16).map_err(|_| "taille de bloc HTTP illisible")?;
        if size == 0 {
            return Ok((status, out));
        }
        let start = eol + 2;
        out.extend_from_slice(body.get(start..start + size).ok_or("bloc HTTP tronqué")?);
        i = start + size + 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adresses() {
        assert_eq!(Endpoint::parse("https://pangolin.example.org/").unwrap(), Endpoint { tls: true, host: "pangolin.example.org".into(), port: 443 });
        assert_eq!(Endpoint::parse("http://127.0.0.1:8080").unwrap(), Endpoint { tls: false, host: "127.0.0.1".into(), port: 8080 });
        assert_eq!(Endpoint::parse("p.example.org").unwrap().port, 443);
        assert!(Endpoint::parse("https://").is_err());
    }

    #[test]
    fn reponses() {
        let r = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").unwrap();
        assert_eq!(r, (200, b"{}".to_vec()));
        let r = parse_response(b"HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap();
        assert_eq!(r, (401, b"abcde".to_vec()));
    }
}
