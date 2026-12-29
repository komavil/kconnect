//! Plan de données en espace utilisateur : pairs WireGuard (boringtun) multiplexés sur une seule
//! socket UDP, et pile TCP/IPv4 smoltcp alimentée par les paquets déchiffrés. Aucun TUN, aucun
//! droit administrateur. Sert aussi au relais/site de test (même code des deux côtés).

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};

pub const MTU: usize = 1280;
const BUF: usize = 65_535 + 256;

/// Un pair WireGuard (site Newt, ou client Olm côté site de test).
pub struct Peer {
    pub id: i64,
    /// index local du tunnel (les index de session WireGuard valent `index << 8 | n`)
    pub index: u32,
    pub tunn: Tunn,
    pub endpoint: SocketAddr,
    pub allowed: Vec<(Ipv4Addr, u8)>,
    pub public_key: String,
}

pub struct Peers {
    pub list: Vec<Peer>,
    next_index: u32,
}

/// Paquets à émettre sur la socket UDP.
pub type Out = Vec<(SocketAddr, Vec<u8>)>;

impl Default for Peers {
    fn default() -> Self {
        Self { list: Vec::new(), next_index: 1 }
    }
}

impl Peers {
    pub fn add(&mut self, id: i64, secret: &StaticSecret, peer_public: [u8; 32], endpoint: SocketAddr, allowed: Vec<(Ipv4Addr, u8)>, keepalive: Option<u16>) {
        self.remove(id);
        let index = self.next_index;
        self.next_index += 1;
        let tunn = Tunn::new(secret.clone(), PublicKey::from(peer_public), None, keepalive, index, None);
        self.list.push(Peer { id, index, tunn, endpoint, allowed, public_key: crate::proto::encode_key(&peer_public) });
    }

    /// Change l'extrémité d'un pair (bascule sur le relais) et relance la poignée de main.
    pub fn set_endpoint(&mut self, id: i64, endpoint: SocketAddr, out: &mut Out) {
        let mut buf = vec![0u8; 256];
        for p in self.list.iter_mut().filter(|p| p.id == id) {
            p.endpoint = endpoint;
            if let TunnResult::WriteToNetwork(b) = p.tunn.format_handshake_initiation(&mut buf, true) {
                out.push((p.endpoint, b.to_vec()));
            }
        }
    }

    pub fn remove(&mut self, id: i64) {
        self.list.retain(|p| p.id != id);
    }

    /// Lance la poignée de main de chaque pair qui n'a pas encore de session.
    pub fn initiate(&mut self, out: &mut Out) {
        let mut buf = vec![0u8; 256];
        for p in &mut self.list {
            if let TunnResult::WriteToNetwork(b) = p.tunn.format_handshake_initiation(&mut buf, false) {
                out.push((p.endpoint, b.to_vec()));
            }
        }
    }

    pub fn timers(&mut self, out: &mut Out) {
        let mut buf = vec![0u8; BUF];
        for p in &mut self.list {
            if let TunnResult::WriteToNetwork(b) = p.tunn.update_timers(&mut buf) {
                out.push((p.endpoint, b.to_vec()));
            }
        }
    }

    /// Paquet IP sortant -> pair dont les AllowedIPs couvrent la destination (préfixe le plus long).
    pub fn encapsulate(&mut self, ip_packet: &[u8], out: &mut Out) -> bool {
        let Some(dst) = ipv4_dst(ip_packet) else { return false };
        let best = self
            .list
            .iter_mut()
            .filter_map(|p| p.allowed.iter().filter(|n| crate::proto::in_cidr(dst, **n)).map(|n| n.1).max().map(|l| (l, p)))
            .max_by_key(|(l, _)| *l);
        let Some((_, p)) = best else { return false };
        let mut buf = vec![0u8; ip_packet.len() + 64];
        if let TunnResult::WriteToNetwork(b) = p.tunn.encapsulate(ip_packet, &mut buf) {
            out.push((p.endpoint, b.to_vec()));
        }
        true
    }

    /// Datagramme UDP reçu. Renvoie les paquets IP déchiffrés ; `None` si ce n'est pas du
    /// WireGuard (le relais peut envoyer autre chose).
    pub fn decapsulate(&mut self, from: SocketAddr, datagram: &[u8], out: &mut Out) -> Option<Vec<Vec<u8>>> {
        let kind = u32::from_le_bytes(datagram.get(0..4)?.try_into().ok()?);
        // index du destinataire = index local du tunnel << 8 | session
        let receiver = match kind {
            2 => datagram.get(8..12),
            3 | 4 => datagram.get(4..8),
            1 => None,
            _ => return None,
        }
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()) >> 8);
        let mut ips = Vec::new();
        let mut buf = vec![0u8; BUF];
        let candidates: Vec<usize> = match receiver {
            Some(idx) => (0..self.list.len()).filter(|&i| self.list[i].index == idx).collect(),
            None => (0..self.list.len()).collect(),
        };
        for i in candidates {
            let p = &mut self.list[i];
            let mut first = true;
            loop {
                let r = if first { p.tunn.decapsulate(Some(from.ip()), datagram, &mut buf) } else { p.tunn.decapsulate(None, &[], &mut buf) };
                first = false;
                match r {
                    TunnResult::WriteToNetwork(b) => {
                        out.push((p.endpoint, b.to_vec()));
                        continue; // vider la file des paquets en attente
                    }
                    TunnResult::WriteToTunnelV4(b, _) => ips.push(b.to_vec()),
                    TunnResult::WriteToTunnelV6(..) | TunnResult::Done => {}
                    TunnResult::Err(e) => {
                        tracing::trace!("WireGuard pair {} : {e:?}", p.id);
                        if kind == 1 {
                            break;
                        }
                    }
                }
                break;
            }
            if kind == 1 && !ips.is_empty() {
                break;
            }
        }
        Some(ips)
    }
}

pub fn ipv4_dst(p: &[u8]) -> Option<Ipv4Addr> {
    (p.len() >= 20 && p[0] >> 4 == 4).then(|| Ipv4Addr::new(p[16], p[17], p[18], p[19]))
}

// ------------------------------------------------------------------ smoltcp ---

#[derive(Default)]
pub struct Queue {
    pub rx: VecDeque<Vec<u8>>,
    pub tx: VecDeque<Vec<u8>>,
}

pub struct Rx(Vec<u8>);
pub struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0u8; len];
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}

impl Device for Queue {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: SInstant) -> Option<(Rx, Tx<'_>)> {
        let p = self.rx.pop_front()?;
        Some((Rx(p), Tx(&mut self.tx)))
    }
    fn transmit(&mut self, _: SInstant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = MTU;
        c
    }
}

/// Pile TCP/IPv4 sur l'adresse du tunnel.
pub struct Stack {
    pub iface: Interface,
    pub dev: Queue,
    pub sockets: SocketSet<'static>,
    start: std::time::Instant,
    next_port: u16,
}

impl Stack {
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Self {
        let mut dev = Queue::default();
        let start = std::time::Instant::now();
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, SInstant::from_millis(0));
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(addr), prefix));
        });
        // tout ce qui n'est pas local part par le tunnel (la passerelle n'a pas de sens en IP pur)
        let _ = iface.routes_mut().add_default_ipv4_route(addr);
        Self { iface, dev, sockets: SocketSet::new(Vec::new()), start, next_port: 40_000 }
    }

    pub fn now(&self) -> SInstant {
        SInstant::from_millis(self.start.elapsed().as_millis() as i64)
    }

    pub fn poll(&mut self) {
        let now = self.now();
        self.iface.poll(now, &mut self.dev, &mut self.sockets);
    }

    pub fn delay(&mut self) -> Option<std::time::Duration> {
        let now = self.now();
        self.iface.poll_delay(now, &self.sockets).map(|d| std::time::Duration::from_micros(d.total_micros()))
    }

    fn socket() -> tcp::Socket<'static> {
        let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 256 * 1024]), tcp::SocketBuffer::new(vec![0; 256 * 1024]));
        s.set_nagle_enabled(false);
        s
    }

    pub fn connect(&mut self, remote: SocketAddr) -> Result<SocketHandle, String> {
        let SocketAddr::V4(r) = remote else { return Err(kconnect_i18n::tr("IPv6 non pris en charge par le tunnel", "IPv6 not supported by the tunnel").into()) };
        let mut s = Self::socket();
        self.next_port = if self.next_port >= 65_000 { 40_000 } else { self.next_port + 1 };
        s.connect(self.iface.context(), (IpAddress::Ipv4(*r.ip()), r.port()), self.next_port).map_err(|e| format!("connexion {remote} : {e}"))?;
        Ok(self.sockets.add(s))
    }

    pub fn listen(&mut self, port: u16) -> SocketHandle {
        let mut s = Self::socket();
        s.listen(port).expect("écoute TCP");
        self.sockets.add(s)
    }

    pub fn tcp(&mut self, h: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(h)
    }
}
