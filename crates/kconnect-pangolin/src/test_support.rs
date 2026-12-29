//! Serveur Pangolin de test (fonction `test-server`, jamais dans les livrables) : API HTTP
//! `get-token` + WebSocket Olm, relais UDP qui déchiffre le hole punch, et site WireGuard
//! (boringtun + smoltcp) qui sert un écho TCP sur 198.18.0.10:7 (alias `echo.kctest`).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio_tungstenite::tungstenite::Message;

use crate::net::{Out, Peers, Stack};
use crate::proto::{self, WsMessage};

pub const OLM: &str = "olm-kctest";
pub const SECRET: &str = "secret-de-test";
pub const TOKEN: &str = "jeton-de-session";

#[derive(Default)]
pub struct Seen {
    pub punch_from: Option<SocketAddr>,
    pub client_key: Option<String>,
    pub registered_with_ping: bool,
}

async fn fake_pangolin(http: TcpListener, udp_port: u16, exit_pub: String, site_pub: String, seen: Arc<Mutex<Seen>>) {
    loop {
        let (mut s, _) = http.accept().await.unwrap();
        let mut head = [0u8; 4];
        s.peek(&mut head).await.unwrap();
        if &head == b"POST" {
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(req.starts_with("POST /api/v1/auth/olm/get-token"), "{req}");
            assert!(req.contains("X-CSRF-Token: x-csrf-protection"));
            let body: serde_json::Value = serde_json::from_str(req.split("\r\n\r\n").nth(1).unwrap()).unwrap();
            let ok = body["olmId"] == OLM && body["secret"] == SECRET;
            let resp = if ok {
                json!({"success": true, "message": "", "data": {"token": TOKEN, "serverVersion": "test", "exitNodes": [{"endpoint": "127.0.0.1", "relayPort": udp_port, "publicKey": exit_pub, "siteIds": [3]}]}})
            } else {
                json!({"success": false, "message": "identifiants invalides", "data": null})
            };
            let b = resp.to_string();
            let code = if ok { "200 OK" } else { "401 Unauthorized" };
            s.write_all(format!("HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len()).as_bytes()).await.unwrap();
            continue;
        }
        let (site_pub, seen) = (site_pub.clone(), seen.clone());
        tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_hdr_async(s, |req: &tokio_tungstenite::tungstenite::handshake::server::Request, resp| {
                let q = req.uri().query().unwrap_or_default().to_string();
                assert!(q.contains(&format!("token={TOKEN}")) && q.contains("clientType=olm"), "{q}");
                Ok(resp)
            })
            .await
            .unwrap();
            while let Some(Ok(Message::Text(t))) = ws.next().await {
                let m: WsMessage = serde_json::from_str(&t).unwrap();
                let reply = match m.kind.as_str() {
                    "olm/ping/request" => Some(WsMessage::new("olm/ping/exitNodes", json!({"chainId": m.data["chainId"], "exitNodes": [{"exitNodeId": 1, "exitNodeName": "relais", "endpoint": "127.0.0.1", "weight": 1, "wasPreviouslyConnected": false}]}))),
                    "olm/wg/register" if m.data.get("pingResults").is_some() => {
                        let mut g = seen.lock().unwrap();
                        assert_eq!(m.data["relay"], true);
                        if g.punch_from.is_none() {
                            None // comme Pangolin : pas de configuration tant que le hole punch n'est pas arrivé
                        } else {
                            assert_eq!(g.client_key.as_deref(), m.data["publicKey"].as_str(), "même clé dans le hole punch et l'enregistrement");
                            g.registered_with_ping = true;
                            Some(WsMessage::new("olm/wg/connect", json!({
                                "tunnelIP": "100.90.128.9/24", "utilitySubnet": "100.96.128.0/24",
                                "sites": [{"siteId": 3, "name": "site-test", "endpoint": format!("127.0.0.1:{udp_port}"), "relayEndpoint": format!("127.0.0.1:{udp_port}"),
                                           "publicKey": site_pub, "serverIP": "100.89.128.5", "serverPort": 51820, "allowedIps": ["198.18.0.10/32"],
                                           "aliases": [{"alias": "echo.kctest", "aliasAddress": "198.18.0.10"}]}]
                            })))
                        }
                    }
                    _ => None,
                };
                if let Some(r) = reply {
                    ws.send(Message::Text(serde_json::to_string(&r).unwrap().into())).await.unwrap();
                }
            }
        });
    }
}

/// Relais + site : déchiffre le hole punch, puis sert d'extrémité WireGuard avec un écho TCP.
async fn fake_site(udp: UdpSocket, exit_secret: boringtun::x25519::StaticSecret, site_secret: boringtun::x25519::StaticSecret, seen: Arc<Mutex<Seen>>) {
    let mut peers = Peers::default();
    let mut stack = Stack::new(Ipv4Addr::new(198, 18, 0, 10), 32);
    let mut listeners = vec![stack.listen(7)];
    let mut out: Out = Vec::new();
    let mut buf = vec![0u8; 65536];
    loop {
        if let Ok(Ok((n, from))) = tokio::time::timeout(Duration::from_millis(5), udp.recv_from(&mut buf)).await {
            let d = &buf[..n];
            if d.first() == Some(&b'{') {
                let v = proto::open_holepunch(d, &exit_secret).expect("hole punch déchiffrable");
                assert_eq!(v["olmId"], OLM);
                assert_eq!(v["token"], TOKEN);
                let key = v["publicKey"].as_str().unwrap().to_string();
                let mut g = seen.lock().unwrap();
                if g.client_key.as_deref() != Some(&key) {
                    peers.add(1, &site_secret, proto::decode_key(&key).unwrap(), from, vec![(Ipv4Addr::new(100, 90, 128, 0), 24)], None);
                }
                g.punch_from = Some(from);
                g.client_key = Some(key);
            } else if let Some(ips) = peers.decapsulate(from, d, &mut out) {
                stack.dev.rx.extend(ips);
            }
        }
        stack.poll();
        // écho sur chaque socket ; toujours au moins une socket en écoute (connexions successives)
        let mut keep = Vec::new();
        for h in listeners.drain(..) {
            let sock = stack.tcp(h);
            if sock.can_recv() && sock.can_send() {
                let room = sock.send_capacity() - sock.send_queue();
                let mut data = Vec::new();
                let _ = sock.recv(|b| {
                    let n = b.len().min(room);
                    data.extend_from_slice(&b[..n]);
                    (n, ())
                });
                let _ = sock.send_slice(&data);
            }
            match sock.state() {
                smoltcp::socket::tcp::State::CloseWait => {
                    sock.close();
                    keep.push(h);
                }
                smoltcp::socket::tcp::State::Closed | smoltcp::socket::tcp::State::TimeWait => {
                    stack.sockets.remove(h);
                }
                _ => keep.push(h),
            }
        }
        listeners = keep;
        if !listeners.iter().any(|h| stack.tcp(*h).state() == smoltcp::socket::tcp::State::Listen) {
            listeners.push(stack.listen(7));
        }
        stack.poll();
        while let Some(p) = stack.dev.tx.pop_front() {
            peers.encapsulate(&p, &mut out);
        }
        peers.timers(&mut out);
        for (a, p) in out.drain(..) {
            let _ = udp.send_to(&p, a).await;
        }
    }
}


pub struct FakePangolin {
    pub url: String,
    pub seen: Arc<Mutex<Seen>>,
}

/// Démarre le serveur de test dans la tâche tokio courante.
pub async fn start() -> FakePangolin {
    let exit_secret = proto::new_secret();
    let site_secret = proto::new_secret();
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = http.local_addr().unwrap().port();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Seen::default()));
    tokio::spawn(fake_pangolin(http, udp_port, proto::public_of(&exit_secret), proto::public_of(&site_secret), seen.clone()));
    tokio::spawn(fake_site(udp, exit_secret, site_secret, seen.clone()));
    FakePangolin { url: format!("http://127.0.0.1:{port}"), seen }
}

/// Même chose dans un fil d'exécution dédié (tests synchrones, interface).
pub fn start_thread() -> FakePangolin {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            tx.send(start().await).unwrap();
            std::future::pending::<()>().await;
        });
    });
    rx.recv().unwrap()
}
