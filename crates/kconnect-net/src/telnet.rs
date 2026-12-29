//! Client Telnet minimal (RFC 854) avec négociation ECHO, SGA, NAWS (RFC 1073)
//! et TERMINAL-TYPE (RFC 1091). Même interface que le shell SSH.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::ssh::{Shell, ShellEvent, ShellInput};

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;
const OPT_TTYPE: u8 = 24;
const OPT_NAWS: u8 = 31;

fn naws(cols: u16, rows: u16) -> Vec<u8> {
    let mut v = vec![IAC, SB, OPT_NAWS];
    for b in cols.to_be_bytes().into_iter().chain(rows.to_be_bytes()) {
        v.push(b);
        if b == IAC {
            v.push(IAC);
        }
    }
    v.extend_from_slice(&[IAC, SE]);
    v
}

/// Analyseur d'état du flux entrant : sépare données et commandes, produit les réponses.
pub struct TelnetParser {
    state: u8,
    cmd: u8,
    sb: Vec<u8>,
    pub term: String,
    pub cols: u16,
    pub rows: u16,
    pub naws_on: bool,
}

impl TelnetParser {
    pub fn new(term: &str, cols: u16, rows: u16) -> Self {
        Self { state: 0, cmd: 0, sb: vec![], term: term.into(), cols, rows, naws_on: false }
    }

    /// Traite des octets reçus ; renvoie (données pour le terminal, réponses à envoyer).
    pub fn feed(&mut self, input: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (mut data, mut reply) = (vec![], vec![]);
        for &b in input {
            match self.state {
                0 => {
                    if b == IAC {
                        self.state = 1;
                    } else {
                        data.push(b);
                    }
                }
                1 => match b {
                    IAC => {
                        data.push(IAC);
                        self.state = 0;
                    }
                    DO | DONT | WILL | WONT => {
                        self.cmd = b;
                        self.state = 2;
                    }
                    SB => {
                        self.sb.clear();
                        self.state = 3;
                    }
                    _ => self.state = 0,
                },
                2 => {
                    self.state = 0;
                    match (self.cmd, b) {
                        (DO, OPT_NAWS) => {
                            self.naws_on = true;
                            reply.extend_from_slice(&[IAC, WILL, OPT_NAWS]);
                            reply.extend(naws(self.cols, self.rows));
                        }
                        (DO, OPT_TTYPE) => reply.extend_from_slice(&[IAC, WILL, OPT_TTYPE]),
                        (DO, OPT_SGA) => reply.extend_from_slice(&[IAC, WILL, OPT_SGA]),
                        (DO, o) => reply.extend_from_slice(&[IAC, WONT, o]),
                        (WILL, OPT_ECHO) | (WILL, OPT_SGA) => reply.extend_from_slice(&[IAC, DO, b]),
                        (WILL, o) => reply.extend_from_slice(&[IAC, DONT, o]),
                        _ => {}
                    }
                }
                3 => {
                    if b == IAC {
                        self.state = 4;
                    } else {
                        self.sb.push(b);
                    }
                }
                _ => {
                    if b == SE {
                        if self.sb.first() == Some(&OPT_TTYPE) && self.sb.get(1) == Some(&1) {
                            reply.extend_from_slice(&[IAC, SB, OPT_TTYPE, 0]);
                            reply.extend_from_slice(self.term.to_uppercase().as_bytes());
                            reply.extend_from_slice(&[IAC, SE]);
                        }
                        self.state = 0;
                    } else {
                        self.sb.push(b);
                        self.state = 3;
                    }
                }
            }
        }
        (data, reply)
    }
}

/// Échappe les IAC des données saisies.
pub fn escape(data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(data.len());
    for &b in data {
        v.push(b);
        if b == IAC {
            v.push(IAC);
        }
    }
    v
}

pub async fn open(
    host: &str,
    port: u16,
    proxy: Option<&kconnect_core::model::Proxy>,
    term: &str,
    cols: u16,
    rows: u16,
) -> std::io::Result<Shell> {
    let tcp = crate::proxy::connect(host, port, proxy, None).await?;
    let (mut rd, wr) = tcp.into_split();
    // Une seule moitié d'écriture partagée : le lecteur écrit lui-même les réponses de négociation AVANT de
    // montrer au terminal les données qui les suivent ; une saisie faite en réaction à ces données part donc
    // toujours après la réponse (ordre garanti, pas de course entre deux files).
    let wr = std::sync::Arc::new(tokio::sync::Mutex::new(wr));
    let wr_r = wr.clone();
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<ShellInput>();
    let (out_tx, out_rx) = mpsc::unbounded_channel::<ShellEvent>();
    let size = std::sync::Arc::new(std::sync::Mutex::new((cols, rows, false)));
    let size_r = size.clone();
    let term = term.to_string();
    tokio::spawn(async move {
        let mut p = TelnetParser::new(&term, cols, rows);
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = out_tx.send(ShellEvent::Closed);
                    break;
                }
                Ok(n) => {
                    {
                        let s = size_r.lock().unwrap();
                        p.cols = s.0;
                        p.rows = s.1;
                    }
                    let (d, r) = p.feed(&buf[..n]);
                    size_r.lock().unwrap().2 = p.naws_on;
                    if !r.is_empty() && wr_r.lock().await.write_all(&r).await.is_err() {
                        let _ = out_tx.send(ShellEvent::Closed);
                        break;
                    }
                    if !d.is_empty() {
                        let _ = out_tx.send(ShellEvent::Data(d));
                    }
                }
            }
        }
    });
    tokio::spawn(async move {
        while let Some(i) = in_rx.recv().await {
            match i {
                ShellInput::Data(d) => {
                    if wr.lock().await.write_all(&escape(&d)).await.is_err() {
                        break;
                    }
                }
                ShellInput::Resize { cols, rows } => {
                    let on = {
                        let mut s = size.lock().unwrap();
                        s.0 = cols as u16;
                        s.1 = rows as u16;
                        s.2
                    };
                    if on && wr.lock().await.write_all(&naws(cols as u16, rows as u16)).await.is_err() {
                        break;
                    }
                }
                ShellInput::Close => break,
            }
        }
        // fermeture demandée ou onglet disparu (file fermée)
        let _ = wr.lock().await.shutdown().await;
    });
    Ok(Shell { input: in_tx, output: out_rx })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation() {
        let mut p = TelnetParser::new("xterm", 80, 24);
        let (d, r) = p.feed(&[b'a', IAC, DO, OPT_NAWS, IAC, WILL, OPT_ECHO, IAC, DO, 99, b'b', IAC, IAC]);
        assert_eq!(d, vec![b'a', b'b', IAC]);
        assert!(r.starts_with(&[IAC, WILL, OPT_NAWS, IAC, SB, OPT_NAWS, 0, 80, 0, 24, IAC, SE]));
        assert!(r.windows(3).any(|w| w == [IAC, DO, OPT_ECHO]));
        assert!(r.windows(3).any(|w| w == [IAC, WONT, 99]));
        let (_, r) = p.feed(&[IAC, DO, OPT_TTYPE, IAC, SB, OPT_TTYPE, 1, IAC, SE]);
        assert!(r.ends_with(b"XTERM\xff\xf0"));
        assert_eq!(naws(255, 1), vec![IAC, SB, OPT_NAWS, 0, 255, 255, 0, 1, IAC, SE]);
    }
}
