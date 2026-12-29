//! Client Pangolin pour kconnect : rejoint une organisation Pangolin comme « client machine »
//! (protocole Olm), monte les tunnels WireGuard vers les sites (Newt) en espace utilisateur et
//! expose les ressources privées par des redirections TCP locales (`127.0.0.1:port` -> ressource).
//! Aucun droit administrateur ; le TUN système est une option (`tun`, Linux).
//!
//! Déroulé : `POST /api/v1/auth/olm/get-token` -> jeton + nœuds de sortie ; WebSocket
//! `/api/v1/ws?token=…&clientType=olm` ; hole punch UDP chiffré vers le relais de chaque nœud
//! de sortie (le serveur apprend l'adresse publique du client) ; `olm/ping/request` ->
//! `olm/ping/exitNodes` -> `olm/wg/register` (clé publique, mode relais) -> `olm/wg/connect`
//! (adresse du tunnel, sites : clé, extrémité, AllowedIPs, alias) ; puis `olm/wg/peer/*`.

pub mod http;
pub mod net;
pub mod proto;
#[cfg(target_os = "linux")]
pub mod tun;
#[cfg(windows)]
#[path = "tun_win.rs"]
pub mod tun;
#[cfg(feature = "test-server")]
pub mod test_support;

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::State;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender, error::TryRecvError};
use tokio::sync::{Notify, oneshot};
use tokio_tungstenite::tungstenite::Message;
use zeroize::Zeroizing;

use crate::net::{Out, Peers, Stack};
use crate::proto::{SiteConfig, WgData, WsMessage};

/// Identité d'un client machine Pangolin (créé dans l'interface : Clients > Machine).
#[derive(Clone)]
pub struct PangolinConfig {
    /// `https://pangolin.example.org`
    pub endpoint: String,
    pub olm_id: String,
    pub secret: Zeroizing<String>,
    /// Organisation (facultatif pour un client machine, lié à une seule organisation).
    pub org_id: String,
    /// Interface TUN système (Linux, CAP_NET_ADMIN) ; `None` = tout en espace utilisateur.
    pub tun: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SiteInfo {
    pub id: i64,
    pub name: String,
    pub allowed: Vec<String>,
    pub aliases: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PangolinEvent {
    Status(String),
    Connected { tunnel_ip: String, server_version: String },
    Sites(Vec<SiteInfo>),
    /// Première poignée de main WireGuard réussie avec un site.
    SiteUp(i64),
    Error(String),
    Closed(String),
}

type Aliases = Arc<std::sync::Mutex<HashMap<String, Ipv4Addr>>>;

enum Cmd {
    Socks { local: SocketAddr, reply: oneshot::Sender<Result<SocketAddr, String>> },
    Forward { local: SocketAddr, remote: SocketAddrV4, reply: oneshot::Sender<Result<SocketAddr, String>> },
    NewConn { remote: SocketAddrV4, to_local: mpsc::Sender<Vec<u8>>, from_local: mpsc::Receiver<Vec<u8>> },
    Resolve { name: String, reply: oneshot::Sender<Option<Ipv4Addr>> },
    Close,
}

/// Session ouverte (fil d'exécution dédié). Abandonner le handle ferme la session.
pub struct PangolinHandle {
    cmd: UnboundedSender<Cmd>,
    pub events: UnboundedReceiver<PangolinEvent>,
}

/// Commandes clonables (utilisables depuis n'importe quelle tâche).
#[derive(Clone)]
pub struct PangolinCtl {
    cmd: UnboundedSender<Cmd>,
}

impl PangolinCtl {
    pub async fn socks(&self, local: SocketAddr) -> Result<SocketAddr, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(Cmd::Socks { local, reply: tx }).map_err(|_| kconnect_i18n::tr("session Pangolin fermée", "Pangolin session closed"))?;
        rx.await.map_err(|_| kconnect_i18n::tr("session Pangolin fermée", "Pangolin session closed").to_string())?
    }

    pub async fn forward(&self, local: SocketAddr, remote: SocketAddrV4) -> Result<SocketAddr, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(Cmd::Forward { local, remote, reply: tx }).map_err(|_| kconnect_i18n::tr("session Pangolin fermée", "Pangolin session closed"))?;
        rx.await.map_err(|_| kconnect_i18n::tr("session Pangolin fermée", "Pangolin session closed").to_string())?
    }
}

impl PangolinHandle {
    pub fn ctl(&self) -> PangolinCtl {
        PangolinCtl { cmd: self.cmd.clone() }
    }

    /// Ouvre `local` (port 0 = choisi) et relaie chaque connexion vers `remote` par le tunnel.
    pub fn forward_blocking(&self, local: SocketAddr, remote: SocketAddrV4) -> Result<SocketAddr, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(Cmd::Forward { local, remote, reply: tx }).map_err(|_| kconnect_i18n::tr("session Pangolin fermée", "Pangolin session closed"))?;
        rx.blocking_recv().map_err(|_| kconnect_i18n::tr("session Pangolin fermée", "Pangolin session closed").to_string())?
    }

    pub async fn forward(&self, local: SocketAddr, remote: SocketAddrV4) -> Result<SocketAddr, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(Cmd::Forward { local, remote, reply: tx }).map_err(|_| kconnect_i18n::tr("session Pangolin fermée", "Pangolin session closed"))?;
        rx.await.map_err(|_| kconnect_i18n::tr("session Pangolin fermée", "Pangolin session closed").to_string())?
    }

    /// Mandataire SOCKS5 local (sans authentification) vers les ressources du tunnel : les
    /// connexions SSH/SFTP/Telnet de kconnect l'utilisent pour « passer par Pangolin » en gardant
    /// le vrai nom d'hôte (clés d'hôte inchangées). Noms : alias Pangolin, sinon DNS du système.
    pub fn socks_blocking(&self, local: SocketAddr) -> Result<SocketAddr, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(Cmd::Socks { local, reply: tx }).map_err(|_| kconnect_i18n::tr("session Pangolin fermée", "Pangolin session closed"))?;
        rx.blocking_recv().map_err(|_| kconnect_i18n::tr("session Pangolin fermée", "Pangolin session closed").to_string())?
    }

    pub async fn socks(&self, local: SocketAddr) -> Result<SocketAddr, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(Cmd::Socks { local, reply: tx }).map_err(|_| kconnect_i18n::tr("session Pangolin fermée", "Pangolin session closed"))?;
        rx.await.map_err(|_| kconnect_i18n::tr("session Pangolin fermée", "Pangolin session closed").to_string())?
    }

    /// Nom d'alias Pangolin (ressource privée) -> adresse dans le tunnel.
    pub async fn resolve(&self, name: &str) -> Option<Ipv4Addr> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(Cmd::Resolve { name: name.to_string(), reply: tx }).ok()?;
        rx.await.ok().flatten()
    }

    pub fn close(&self) {
        let _ = self.cmd.send(Cmd::Close);
    }
}

impl Drop for PangolinHandle {
    fn drop(&mut self) {
        self.close();
    }
}

pub fn spawn(cfg: PangolinConfig) -> PangolinHandle {
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (ev_tx, ev_rx) = mpsc::unbounded_channel();
    let cmd_loop = cmd_tx.clone();
    std::thread::Builder::new()
        .name("kconnect-pangolin".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime tokio");
            let r = rt.block_on(run(cfg, cmd_rx, cmd_loop, ev_tx.clone()));
            let _ = ev_tx.send(match r {
                Ok(m) => PangolinEvent::Closed(m),
                Err(e) => PangolinEvent::Error(e),
            });
        })
        .expect("fil Pangolin");
    PangolinHandle { cmd: cmd_tx, events: ev_rx }
}

struct Conn {
    to_local: Option<mpsc::Sender<Vec<u8>>>,
    from_local: mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
    local_eof: bool,
}

async fn resolve(host_port: &str) -> Result<SocketAddr, String> {
    let mut it = tokio::net::lookup_host(host_port).await.map_err(|e| format!("{host_port} : {e}"))?;
    let v4 = it.find(|a| a.is_ipv4());
    v4.ok_or(kconnect_i18n::tf!("{host_port} : pas d'adresse IPv4", "{host_port}: no IPv4 address"))
}

fn host_port(s: &str, default_port: u16) -> String {
    if s.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok()) { s.to_string() } else { format!("{s}:{default_port}") }
}

async fn run(cfg: PangolinConfig, mut cmd: UnboundedReceiver<Cmd>, cmd_self: UnboundedSender<Cmd>, ev: UnboundedSender<PangolinEvent>) -> Result<String, String> {
    let status = |m: &str| {
        let _ = ev.send(PangolinEvent::Status(m.to_string()));
    };
    let ep = http::Endpoint::parse(&cfg.endpoint)?;

    // 1) jeton
    status(kconnect_i18n::tr("demande du jeton", "requesting token"));
    let body = json!({ "olmId": cfg.olm_id, "secret": cfg.secret.as_str(), "userToken": "", "orgId": cfg.org_id });
    let (code, raw) = ep.post_json("/api/v1/auth/olm/get-token", &body).await?;
    let tok: proto::TokenResponse = serde_json::from_slice(&raw).map_err(|e| format!("get-token HTTP {code} : {e} ({})", String::from_utf8_lossy(&raw).chars().take(200).collect::<String>()))?;
    if code != 200 || !tok.success {
        return Err(kconnect_i18n::tf!("Pangolin refuse le client (HTTP {code}) : {}", "Pangolin rejects the client (HTTP {code}): {}", tok.message));
    }
    let tok = tok.data.ok_or(kconnect_i18n::tr("réponse get-token sans données", "get-token reply without data"))?;
    let token = Zeroizing::new(tok.token);

    // 2) clé WireGuard éphémère de la session, socket UDP unique (hole punch + WireGuard)
    let secret = proto::new_secret();
    let public = proto::public_of(&secret);
    let udp = UdpSocket::bind("0.0.0.0:0").await.map_err(|e| e.to_string())?;
    let mut relays = Vec::new();
    for n in &tok.exit_nodes {
        let host = n.endpoint.split("://").last().unwrap_or(&n.endpoint).split('/').next().unwrap_or_default();
        let host = host.rsplit_once(':').filter(|(_, p)| p.parse::<u16>().is_ok()).map(|(h, _)| h).unwrap_or(host);
        let port = if n.relay_port == 0 { 21820 } else { n.relay_port };
        match resolve(&format!("{host}:{port}")).await {
            Ok(a) => relays.push((a, n.public_key.clone())),
            Err(e) => status(&kconnect_i18n::tf!("nœud de sortie {host} : {e}", "exit node {host}: {e}")),
        }
    }
    if relays.is_empty() {
        return Err(kconnect_i18n::tr("aucun nœud de sortie joignable (relais UDP)", "no reachable exit node (UDP relay)").into());
    }
    let punch = |out: &mut Out| {
        for (a, k) in &relays {
            match proto::holepunch_packet(&cfg.olm_id, &token, &public, k) {
                Ok(p) => out.push((*a, p)),
                Err(e) => tracing::warn!("hole punch : {e}"),
            }
        }
    };

    // 3) WebSocket
    status(kconnect_i18n::tr("connexion WebSocket", "WebSocket connection"));
    let mut q = format!("/api/v1/ws?token={}&clientType=olm", url_escape(&token));
    if !cfg.org_id.is_empty() {
        q.push_str(&format!("&orgId={}", url_escape(&cfg.org_id)));
    }
    let ws = ep.websocket(&q).await?;
    let (mut ws_tx, mut ws_rx) = ws.split();
    let mut out: Out = Vec::new();
    punch(&mut out);
    flush(&udp, &mut out).await;
    tokio::time::sleep(Duration::from_millis(500)).await; // laisser le relais signaler le hole punch
    let send = |kind: &str, data: Value| Message::Text(serde_json::to_string(&WsMessage::new(kind, data)).unwrap().into());
    let ping_chain = proto::chain_id();
    let register = |ping: Option<Value>| {
        let mut d = json!({ "publicKey": public, "relay": true, "olmVersion": "kconnect-1", "olmAgent": "kconnect", "agentVersion": env!("CARGO_PKG_VERSION"), "orgId": cfg.org_id, "userToken": "", "chainId": proto::chain_id() });
        match ping {
            Some(p) => d["pingResults"] = p,
            None => d["backwardsCompatible"] = json!(true),
        }
        d
    };
    ws_tx.send(send("olm/ping/request", json!({ "chainId": ping_chain }))).await.map_err(|e| e.to_string())?;
    ws_tx.send(send("olm/wg/register", register(None))).await.map_err(|e| e.to_string())?;
    status(kconnect_i18n::tr("enregistrement", "registering"));

    let mut peers = Peers::default();
    let mut stack: Option<Stack> = None;
    let aliases: Aliases = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let mut sites: Vec<SiteConfig> = Vec::new();
    let mut up: Vec<i64> = Vec::new();
    let mut conns: HashMap<SocketHandle, Conn> = HashMap::new();
    let mut waiting: Vec<(SocketAddrV4, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>)> = Vec::new();
    let wake = Arc::new(Notify::new());
    let mut register_with: Option<Value> = None;
    let mut last_register = Instant::now();
    let mut last_punch = Instant::now();
    let mut last_ping = Instant::now();
    let mut last_timers = Instant::now();
    let mut registered = false;
    // sites sans poignée de main : (depuis, relais demandé) ; direct d'abord, relais Gerbil ensuite
    let mut pending_sites: HashMap<i64, (Instant, bool)> = HashMap::new();
    let mut udp_buf = vec![0u8; 65_536];
    #[cfg(any(target_os = "linux", windows))]
    let tun = match &cfg.tun {
        Some(n) => Some(tun::Tun::open(n)?),
        None => None,
    };
    #[cfg(not(any(target_os = "linux", windows)))]
    let tun: TunDev = match &cfg.tun {
        Some(_) => return Err(kconnect_i18n::tr("interface TUN : Linux et Windows seulement", "TUN interface: Linux and Windows only").into()),
        None => None,
    };
    let mut tun_buf = vec![0u8; 65_536];

    loop {
        let delay = stack.as_mut().and_then(|s| s.delay()).unwrap_or(Duration::from_millis(100)).min(Duration::from_millis(100));
        tokio::select! {
            r = udp.recv_from(&mut udp_buf) => {
                let (n, from) = r.map_err(|e| format!("UDP : {e}"))?;
                if let Some(ips) = peers.decapsulate(from, &udp_buf[..n], &mut out) {
                    if let Some(t) = tun_ref(&tun) {
                        for p in &ips { tun_write(t, p); }
                    } else if let Some(s) = stack.as_mut() {
                        s.dev.rx.extend(ips);
                    }
                    for p in &peers.list {
                        if !up.contains(&p.id) && p.tunn.time_since_last_handshake().is_some() {
                            up.push(p.id);
                            pending_sites.remove(&p.id);
                            let _ = ev.send(PangolinEvent::SiteUp(p.id));
                        }
                    }
                }
            }
            r = tun_read(tun_ref(&tun), &mut tun_buf) => {
                let n = r.map_err(|e| format!("TUN : {e}"))?;
                peers.encapsulate(&tun_buf[..n], &mut out);
            }
            m = ws_rx.next() => {
                let m = match m {
                    None => return Err(kconnect_i18n::tr("WebSocket fermée par le serveur", "WebSocket closed by the server").into()),
                    Some(Err(e)) => return Err(format!("WebSocket : {e}")),
                    Some(Ok(m)) => m,
                };
                let text = match m {
                    Message::Text(t) => t.to_string(),
                    Message::Binary(b) => String::from_utf8_lossy(&b).into_owned(),
                    Message::Close(c) => return Err(kconnect_i18n::tf!("WebSocket fermée : {c:?}", "WebSocket closed: {c:?}")),
                    _ => continue,
                };
                let Ok(msg) = serde_json::from_str::<WsMessage>(&text) else { continue };
                tracing::debug!("pangolin <- {} {}", msg.kind, msg.data);
                match msg.kind.as_str() {
                    "olm/ping/exitNodes" => {
                        if msg.data.get("chainId").and_then(Value::as_str).is_some_and(|c| c != ping_chain) {
                            continue;
                        }
                        let nodes = msg.data.get("exitNodes").and_then(Value::as_array).cloned().unwrap_or_default();
                        let results: Vec<Value> = nodes.iter().map(|n| json!({
                            "exitNodeId": n.get("exitNodeId").cloned().unwrap_or(json!(0)),
                            "exitNodeName": n.get("exitNodeName").cloned().unwrap_or(json!("")),
                            "endpoint": n.get("endpoint").cloned().unwrap_or(json!("")),
                            "weight": n.get("weight").cloned().unwrap_or(json!(1)),
                            "wasPreviouslyConnected": n.get("wasPreviouslyConnected").cloned().unwrap_or(json!(false)),
                            "latencyMs": 1,
                        })).collect();
                        let d = register(Some(json!(results)));
                        ws_tx.send(send("olm/wg/register", d.clone())).await.map_err(|e| e.to_string())?;
                        register_with = Some(d);
                        last_register = Instant::now();
                    }
                    "olm/wg/connect" if !registered => {
                        let d: WgData = serde_json::from_value(msg.data).map_err(|e| kconnect_i18n::tf!("olm/wg/connect illisible : {e}", "unreadable olm/wg/connect: {e}"))?;
                        let (ip, prefix) = proto::parse_cidr(&d.tunnel_ip).ok_or(kconnect_i18n::tf!("adresse de tunnel invalide : {}", "invalid tunnel address: {}", d.tunnel_ip))?;
                        stack = Some(Stack::new(ip, prefix));
                        if let Some(t) = tun_ref(&tun) {
                            tun_configure(t, &d.tunnel_ip)?;
                        }
                        registered = true;
                        register_with = None;
                        for s in d.sites {
                            add_site(&mut peers, &secret, &s, &aliases).await.unwrap_or_else(|e| status(&e));
                            if let Some(t) = tun_ref(&tun) { tun_routes(t, &s).unwrap_or_else(|e| status(&e)); }
                            pending_sites.insert(s.site_id, (Instant::now(), false));
                            sites.push(s);
                        }
                        peers.initiate(&mut out);
                        let _ = ev.send(PangolinEvent::Connected { tunnel_ip: d.tunnel_ip.clone(), server_version: tok.server_version.clone() });
                        let _ = ev.send(PangolinEvent::Sites(site_infos(&sites)));
                        for (remote, to, from) in waiting.drain(..) {
                            let _ = cmd_self.send(Cmd::NewConn { remote, to_local: to, from_local: from });
                        }
                    }
                    "olm/wg/peer/add" | "olm/wg/peer/update" => {
                        let Ok(s) = serde_json::from_value::<SiteConfig>(msg.data) else { continue };
                        let s = match sites.iter().find(|x| x.site_id == s.site_id) {
                            Some(old) if msg.kind.ends_with("update") => merge(old, s),
                            _ => s,
                        };
                        sites.retain(|x| x.site_id != s.site_id);
                        up.retain(|x| *x != s.site_id);
                        if let Err(e) = add_site(&mut peers, &secret, &s, &aliases).await { status(&e); }
                        if let Some(t) = tun_ref(&tun) { tun_routes(t, &s).unwrap_or_else(|e| status(&e)); }
                        pending_sites.insert(s.site_id, (Instant::now(), false));
                        sites.push(s);
                        peers.initiate(&mut out);
                        let _ = ev.send(PangolinEvent::Sites(site_infos(&sites)));
                    }
                    "olm/wg/peer/relay" => {
                        // {siteId, relayEndpoint, relayPort} ou {siteIds[], relayEndpoints[], relayPort}
                        let port = msg.data.get("relayPort").and_then(Value::as_u64).unwrap_or(21820) as u16;
                        let mut pairs: Vec<(i64, String)> = Vec::new();
                        if let (Some(ids), Some(eps)) = (msg.data.get("siteIds").and_then(Value::as_array), msg.data.get("relayEndpoints").and_then(Value::as_array)) {
                            pairs.extend(ids.iter().zip(eps).filter_map(|(i, e)| Some((i.as_i64()?, e.as_str()?.to_string()))));
                        } else if let (Some(i), Some(e)) = (msg.data.get("siteId").and_then(Value::as_i64), msg.data.get("relayEndpoint").and_then(Value::as_str)) {
                            pairs.push((i, e.to_string()));
                        }
                        for (id, ep) in pairs {
                            let host = ep.split("://").last().unwrap_or(&ep).to_string();
                            match resolve(&host_port(&host, port)).await {
                                Ok(a) => {
                                    status(&kconnect_i18n::tf!("site {id} : relais {a}", "site {id}: relay {a}"));
                                    peers.set_endpoint(id, a, &mut out);
                                }
                                Err(e) => status(&kconnect_i18n::tf!("relais du site {id} : {e}", "relay of site {id}: {e}")),
                            }
                        }
                    }
                    "olm/wg/peer/remove" => {
                        if let Some(id) = msg.data.get("siteId").and_then(Value::as_i64) {
                            peers.remove(id);
                            sites.retain(|x| x.site_id != id);
                            let _ = ev.send(PangolinEvent::Sites(site_infos(&sites)));
                        }
                    }
                    "olm/error" => {
                        let m = msg.data.get("message").and_then(Value::as_str).unwrap_or_default();
                        let c = msg.data.get("code").and_then(Value::as_str).unwrap_or_default();
                        status(&kconnect_i18n::tf!("erreur Pangolin {c} : {m}", "Pangolin error {c}: {m}"));
                    }
                    "olm/terminate" => return Ok(kconnect_i18n::tr("session terminée par le serveur", "session ended by the server").into()),
                    _ => {}
                }
            }
            c = cmd.recv() => match c {
                None | Some(Cmd::Close) => {
                    let _ = ws_tx.send(send("olm/disconnecting", json!({}))).await;
                    let _ = ws_tx.close().await;
                    return Ok(kconnect_i18n::tr("fermée", "closed").into());
                }
                Some(Cmd::Resolve { name, reply }) => {
                    let _ = reply.send(aliases.lock().unwrap().get(&name.to_ascii_lowercase()).copied());
                }
                Some(Cmd::Forward { local, remote, reply }) => {
                    match TcpListener::bind(local).await {
                        Err(e) => { let _ = reply.send(Err(format!("{local} : {e}"))); }
                        Ok(l) => {
                            let addr = l.local_addr().map_err(|e| e.to_string())?;
                            let _ = reply.send(Ok(addr));
                            let (tx, w) = (cmd_self.clone(), wake.clone());
                            tokio::spawn(async move {
                                while let Ok((s, _)) = l.accept().await {
                                    let _ = s.set_nodelay(true);
                                    let (to_tx, to_rx) = mpsc::channel(32);
                                    let (from_tx, from_rx) = mpsc::channel(32);
                                    pipe(s, to_rx, from_tx, w.clone());
                                    if tx.send(Cmd::NewConn { remote, to_local: to_tx, from_local: from_rx }).is_err() { break; }
                                }
                            });
                        }
                    }
                }
                Some(Cmd::Socks { local, reply }) => {
                    match TcpListener::bind(local).await {
                        Err(e) => { let _ = reply.send(Err(format!("{local} : {e}"))); }
                        Ok(l) => {
                            let addr = l.local_addr().map_err(|e| e.to_string())?;
                            let _ = reply.send(Ok(addr));
                            let (tx, w, al) = (cmd_self.clone(), wake.clone(), aliases.clone());
                            tokio::spawn(async move {
                                while let Ok((s, _)) = l.accept().await {
                                    let (tx, w, al) = (tx.clone(), w.clone(), al.clone());
                                    tokio::spawn(async move {
                                        match socks_handshake(s, &al).await {
                                            Ok((s, remote)) => {
                                                let _ = s.set_nodelay(true);
                                                let (to_tx, to_rx) = mpsc::channel(32);
                                                let (from_tx, from_rx) = mpsc::channel(32);
                                                pipe(s, to_rx, from_tx, w);
                                                let _ = tx.send(Cmd::NewConn { remote, to_local: to_tx, from_local: from_rx });
                                            }
                                            Err(e) => tracing::debug!("SOCKS : {e}"),
                                        }
                                    });
                                }
                            });
                        }
                    }
                }
                Some(Cmd::NewConn { remote, to_local, from_local }) if tun_ref(&tun).is_some() => {
                    if registered {
                        kernel_bridge(remote, to_local, from_local);
                    } else {
                        waiting.push((remote, to_local, from_local));
                    }
                }
                Some(Cmd::NewConn { remote, to_local, from_local }) => {
                    match stack.as_mut() {
                        None => waiting.push((remote, to_local, from_local)),
                        Some(s) => match s.connect(SocketAddr::V4(remote)) {
                            Ok(h) => { conns.insert(h, Conn { to_local: Some(to_local), from_local, pending: Vec::new(), local_eof: false }); }
                            Err(e) => tracing::warn!("{e}"),
                        },
                    }
                }
            },
            _ = wake.notified() => {}
            _ = tokio::time::sleep(delay) => {}
        }

        // relances périodiques
        let punch_every = if registered { Duration::from_secs(5) } else { Duration::from_secs(2) };
        if last_punch.elapsed() >= punch_every {
            punch(&mut out);
            last_punch = Instant::now();
        }
        if let Some(d) = &register_with
            && last_register.elapsed() >= Duration::from_secs(2) {
                ws_tx.send(send("olm/wg/register", d.clone())).await.map_err(|e| e.to_string())?;
                last_register = Instant::now();
            }
        for (id, (since, relayed)) in pending_sites.iter_mut() {
            if !*relayed && since.elapsed() >= Duration::from_secs(4) {
                *relayed = true;
                status(&kconnect_i18n::tf!("site {id} : pas de réponse en direct, passage par le relais", "site {id}: no direct response, switching to the relay"));
                ws_tx.send(send("olm/wg/relay", json!({ "siteId": id, "chainId": proto::chain_id() }))).await.map_err(|e| e.to_string())?;
            }
        }
        if last_ping.elapsed() >= Duration::from_secs(10) {
            let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            ws_tx.send(send("olm/ping", json!({ "timestamp": t, "userToken": "" }))).await.map_err(|e| e.to_string())?;
            last_ping = Instant::now();
        }
        if last_timers.elapsed() >= Duration::from_millis(250) {
            peers.timers(&mut out);
            last_timers = Instant::now();
        }

        // données des connexions relayées
        if let Some(s) = stack.as_mut() {
            pump(s, &mut conns, &wake);
            s.poll();
            pump(s, &mut conns, &wake);
            while let Some(p) = s.dev.tx.pop_front() {
                peers.encapsulate(&p, &mut out);
            }
        }
        flush(&udp, &mut out).await;
    }
}

#[cfg(any(target_os = "linux", windows))]
type TunDev = Option<tun::Tun>;
#[cfg(not(any(target_os = "linux", windows)))]
type TunDev = Option<std::convert::Infallible>;

#[cfg(any(target_os = "linux", windows))]
fn tun_ref(t: &TunDev) -> Option<&tun::Tun> {
    t.as_ref()
}
#[cfg(not(any(target_os = "linux", windows)))]
fn tun_ref(t: &TunDev) -> Option<&std::convert::Infallible> {
    t.as_ref()
}

#[cfg(any(target_os = "linux", windows))]
async fn tun_read(t: Option<&tun::Tun>, buf: &mut [u8]) -> std::io::Result<usize> {
    match t {
        Some(t) => t.read(buf).await,
        None => std::future::pending().await,
    }
}
#[cfg(not(any(target_os = "linux", windows)))]
async fn tun_read(_: Option<&std::convert::Infallible>, _: &mut [u8]) -> std::io::Result<usize> {
    std::future::pending().await
}

#[cfg(any(target_os = "linux", windows))]
fn tun_write(t: &tun::Tun, p: &[u8]) {
    t.write(p)
}
#[cfg(not(any(target_os = "linux", windows)))]
fn tun_write(t: &std::convert::Infallible, _: &[u8]) {
    match *t {}
}

#[cfg(any(target_os = "linux", windows))]
fn tun_configure(t: &tun::Tun, cidr: &str) -> Result<(), String> {
    t.configure(cidr, net::MTU)
}
#[cfg(not(any(target_os = "linux", windows)))]
fn tun_configure(t: &std::convert::Infallible, _: &str) -> Result<(), String> {
    match *t {}
}

/// Routes noyau vers les AllowedIPs d'un site (adresse du serveur, sous-réseaux, alias).
#[cfg(any(target_os = "linux", windows))]
fn tun_routes(t: &tun::Tun, s: &SiteConfig) -> Result<(), String> {
    let mut nets: Vec<(Ipv4Addr, u8)> = s.allowed_ips.iter().chain(&s.remote_subnets).filter_map(|c| proto::parse_cidr(c)).collect();
    if let Some((ip, _)) = proto::parse_cidr(&s.server_ip) {
        nets.push((ip, 32));
    }
    for (ip, len) in nets {
        let mask = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len)) };
        t.route(&format!("{}/{len}", Ipv4Addr::from(u32::from(ip) & mask)))?;
    }
    Ok(())
}
#[cfg(not(any(target_os = "linux", windows)))]
fn tun_routes(t: &std::convert::Infallible, _: &SiteConfig) -> Result<(), String> {
    match *t {}
}

/// Mode TUN : une connexion locale (redirection, SOCKS) est reliée par une socket du noyau, que
/// la route fait passer par l'interface TUN.
fn kernel_bridge(remote: SocketAddrV4, to_local: mpsc::Sender<Vec<u8>>, mut from_local: mpsc::Receiver<Vec<u8>>) {
    tokio::spawn(async move {
        let s = match tokio::net::TcpStream::connect(remote).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("{remote} : {e}");
                return;
            }
        };
        let _ = s.set_nodelay(true);
        let (mut r, mut w) = s.into_split();
        let up = async move {
            while let Some(b) = from_local.recv().await {
                if w.write_all(&b).await.is_err() {
                    break;
                }
            }
            let _ = w.shutdown().await;
        };
        let down = async move {
            let mut buf = vec![0u8; 32 * 1024];
            while let Ok(n) = r.read(&mut buf).await {
                if n == 0 || to_local.send(buf[..n].to_vec()).await.is_err() {
                    break;
                }
            }
        };
        tokio::join!(up, down);
    });
}

fn merge(old: &SiteConfig, new: SiteConfig) -> SiteConfig {
    let pick = |a: &String, b: String| if b.is_empty() { a.clone() } else { b };
    SiteConfig {
        site_id: old.site_id,
        name: pick(&old.name, new.name),
        endpoint: pick(&old.endpoint, new.endpoint),
        relay_endpoint: pick(&old.relay_endpoint, new.relay_endpoint),
        public_key: pick(&old.public_key, new.public_key),
        server_ip: pick(&old.server_ip, new.server_ip),
        server_port: if new.server_port == 0 { old.server_port } else { new.server_port },
        remote_subnets: if new.remote_subnets.is_empty() { old.remote_subnets.clone() } else { new.remote_subnets },
        allowed_ips: if new.allowed_ips.is_empty() { old.allowed_ips.clone() } else { new.allowed_ips },
        aliases: if new.aliases.is_empty() { old.aliases.clone() } else { new.aliases },
    }
}

fn site_infos(sites: &[SiteConfig]) -> Vec<SiteInfo> {
    sites
        .iter()
        .map(|s| SiteInfo {
            id: s.site_id,
            name: s.name.clone(),
            allowed: s.allowed_ips.iter().chain(&s.remote_subnets).cloned().collect(),
            aliases: s.aliases.iter().map(|a| (a.alias.clone(), a.alias_address.clone())).collect(),
        })
        .collect()
}

async fn add_site(peers: &mut Peers, secret: &boringtun::x25519::StaticSecret, s: &SiteConfig, aliases: &Aliases) -> Result<(), String> {
    let key = proto::decode_key(&s.public_key)?;
    let ep = if s.relay_endpoint.is_empty() { &s.endpoint } else { &s.relay_endpoint };
    let endpoint = resolve(&host_port(ep, 21820)).await?;
    let mut allowed: Vec<(Ipv4Addr, u8)> = Vec::new();
    if let Some((ip, _)) = proto::parse_cidr(&s.server_ip) {
        allowed.push((ip, 32));
    }
    allowed.extend(s.allowed_ips.iter().chain(&s.remote_subnets).filter_map(|c| proto::parse_cidr(c)));
    for a in &s.aliases {
        if let Ok(ip) = a.alias_address.split('/').next().unwrap_or_default().parse() {
            aliases.lock().unwrap().insert(a.alias.to_ascii_lowercase(), ip);
        }
    }
    peers.add(s.site_id, secret, key, endpoint, allowed, Some(5));
    Ok(())
}

/// Échanges entre les sockets smoltcp et les connexions locales.
fn pump(s: &mut Stack, conns: &mut HashMap<SocketHandle, Conn>, wake: &Arc<Notify>) {
    let mut done = Vec::new();
    for (h, c) in conns.iter_mut() {
        let sock = s.tcp(*h);
        // local -> tunnel
        while sock.can_send() {
            if c.pending.is_empty() {
                match c.from_local.try_recv() {
                    Ok(d) => c.pending = d,
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        if !c.local_eof {
                            tracing::debug!("fin de flux local ({})", sock.state());
                            c.local_eof = true;
                            sock.close();
                        }
                        break;
                    }
                }
            }
            match sock.send_slice(&c.pending) {
                Ok(n) => {
                    c.pending.drain(..n);
                    if n == 0 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        // tunnel -> local
        if let Some(tx) = &c.to_local {
            while sock.can_recv() {
                let Ok(permit) = tx.try_reserve() else { break };
                let mut data = Vec::new();
                let _ = sock.recv(|b| {
                    data.extend_from_slice(b);
                    (b.len(), ())
                });
                permit.send(data);
            }
            if !sock.may_recv() && !sock.can_recv() && matches!(sock.state(), State::CloseWait | State::Closed | State::TimeWait | State::LastAck | State::Closing) {
                tracing::debug!("fin de flux distant ({})", sock.state());
                c.to_local = None; // fin de flux vers le client local
            }
        }
        if matches!(sock.state(), State::Closed | State::TimeWait) && !sock.can_recv() {
            tracing::debug!("connexion relayée terminée ({}) ", sock.state());
            done.push(*h);
        }
    }
    for h in done {
        conns.remove(&h);
        s.sockets.remove(h);
        wake.notify_one();
    }
}

/// Connexion TCP locale <-> canaux (lecture et écriture dans deux tâches).
fn pipe(s: tokio::net::TcpStream, mut to_local: mpsc::Receiver<Vec<u8>>, from_local: mpsc::Sender<Vec<u8>>, wake: Arc<Notify>) {
    let (mut r, mut w) = s.into_split();
    let w2 = wake.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match r.read(&mut buf).await {
                Ok(0) => {
                    tracing::debug!("fin de lecture locale");
                    break;
                }
                Err(e) => {
                    tracing::debug!("lecture locale : {e}");
                    break;
                }
                Ok(n) => {
                    if from_local.send(buf[..n].to_vec()).await.is_err() {
                        tracing::debug!("canal local fermé");
                        break;
                    }
                    w2.notify_one();
                }
            }
        }
        drop(from_local);
        w2.notify_one();
    });
    tokio::spawn(async move {
        while let Some(d) = to_local.recv().await {
            if w.write_all(&d).await.is_err() {
                break;
            }
            wake.notify_one();
        }
        let _ = w.shutdown().await;
    });
}

/// Négociation SOCKS5 (RFC 1928), méthode « sans authentification », commande CONNECT, IPv4
/// ou nom (alias Pangolin, sinon DNS du système).
async fn socks_handshake(mut s: tokio::net::TcpStream, aliases: &Aliases) -> Result<(tokio::net::TcpStream, SocketAddrV4), String> {
    let e = |x: std::io::Error| x.to_string();
    let mut h = [0u8; 2];
    s.read_exact(&mut h).await.map_err(e)?;
    if h[0] != 5 {
        return Err(kconnect_i18n::tr("SOCKS : version 5 attendue", "SOCKS: version 5 expected").into());
    }
    let mut methods = vec![0u8; h[1] as usize];
    s.read_exact(&mut methods).await.map_err(e)?;
    if !methods.contains(&0) {
        s.write_all(&[5, 0xFF]).await.map_err(e)?;
        return Err(kconnect_i18n::tr("SOCKS : méthode sans authentification non proposée", "SOCKS: no-authentication method not offered").into());
    }
    s.write_all(&[5, 0]).await.map_err(e)?;
    let mut r = [0u8; 4];
    s.read_exact(&mut r).await.map_err(e)?;
    let fail = |code: u8| [5, code, 0, 1, 0, 0, 0, 0, 0, 0];
    if r[1] != 1 {
        s.write_all(&fail(7)).await.map_err(e)?;
        return Err(kconnect_i18n::tr("SOCKS : seule la commande CONNECT est prise en charge", "SOCKS: only the CONNECT command is supported").into());
    }
    let ip: Option<Ipv4Addr> = match r[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await.map_err(e)?;
            Some(Ipv4Addr::from(a))
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await.map_err(e)?;
            let mut n = vec![0u8; l[0] as usize];
            s.read_exact(&mut n).await.map_err(e)?;
            let name = String::from_utf8_lossy(&n).to_ascii_lowercase();
            let alias = aliases.lock().unwrap().get(&name).copied();
            match alias.or_else(|| name.parse().ok()) {
                Some(ip) => Some(ip),
                None => tokio::net::lookup_host((name.as_str(), 0)).await.ok().and_then(|mut it| it.find_map(|a| match a {
                    SocketAddr::V4(v) => Some(*v.ip()),
                    _ => None,
                })),
            }
        }
        _ => {
            let mut skip = vec![0u8; 16];
            let _ = s.read_exact(&mut skip).await;
            None
        }
    };
    let mut p = [0u8; 2];
    s.read_exact(&mut p).await.map_err(e)?;
    let Some(ip) = ip else {
        s.write_all(&fail(4)).await.map_err(e)?;
        return Err(kconnect_i18n::tr("SOCKS : hôte introuvable (IPv4 seulement)", "SOCKS: host not found (IPv4 only)").into());
    };
    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.map_err(e)?;
    Ok((s, SocketAddrV4::new(ip, u16::from_be_bytes(p))))
}

async fn flush(udp: &UdpSocket, out: &mut Out) {
    for (a, p) in out.drain(..) {
        if let Err(e) = udp.send_to(&p, a).await {
            tracing::debug!("UDP vers {a} : {e}");
        }
    }
}

fn url_escape(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}
