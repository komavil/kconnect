//! Serveur RDP de test (IronRDP), pour les tests de bout en bout de kconnect uniquement
//! (fonction `test-server`, jamais dans les livrables) : écoute sur 127.0.0.1, certificat
//! auto-signé généré par openssl, image de couleur connue, enregistre clavier, souris,
//! disposition d'écran demandée et presse-papiers reçus.

pub use ironrdp_cliprdr::backend::ClipboardMessage;
pub use ironrdp_cliprdr::pdu::{ClipboardFormat, ClipboardFormatId};
pub use ironrdp_server::{ServerEvent, TlsIdentityCtx};
use std::num::{NonZeroU16, NonZeroUsize};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironrdp_cliprdr::backend::{CliprdrBackend, CliprdrBackendFactory};
use ironrdp_cliprdr::pdu::{
    ClipboardGeneralCapabilityFlags, FileContentsRequest, FileContentsResponse, FormatDataRequest,
    FormatDataResponse, LockDataId, OwnedFormatDataResponse,
};
use ironrdp_core::impl_as_any;
use ironrdp_server::{
    BitmapUpdate, CliprdrServerFactory, Credentials, DesktopSize, DisplayContext, DisplayUpdate, KeyboardEvent, MouseEvent, PixelFormat,
    RdpServer, RdpServerDisplay, RdpServerDisplayUpdates, RdpServerInputHandler, ServerEventSender, ServerResult,
};
use crate::fingerprint;
use ironrdp_server::{GfxContext, GfxServerFactory, GfxServerHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};


pub const USER: &str = "kctest";
pub const W: u16 = 800;
pub const H: u16 = 600;
pub const COLOR: [u8; 3] = [0x20, 0x80, 0xC0]; // R, G, B

// ------------------------------------------------------------ serveur ---

#[derive(Debug, PartialEq)]
pub enum Seen {
    Key(u8, bool),
    Move(u16, u16),
    Button(bool),
    Layout(u32, u32),
    ClientClipboard(String),
}

struct Input(UnboundedSender<Seen>);
impl RdpServerInputHandler for Input {
    fn keyboard(&mut self, e: KeyboardEvent) {
        if let KeyboardEvent::Pressed { code, .. } = e {
            let _ = self.0.send(Seen::Key(code, true));
        }
    }
    fn mouse(&mut self, e: MouseEvent) {
        match e {
            MouseEvent::Move { x, y } => {
                let _ = self.0.send(Seen::Move(x, y));
            }
            MouseEvent::Button { pressed, .. } => {
                let _ = self.0.send(Seen::Button(pressed));
            }
            _ => {}
        }
    }
}

/// Canal d'images vers la connexion en cours : `updates()` est rappelé après chaque
/// réactivation (redimensionnement), chaque appel ouvre un canal neuf.
pub type UpdTx = Arc<Mutex<Option<UnboundedSender<DisplayUpdate>>>>;
/// Pipeline graphique (EGFX) de la connexion en cours, et « prêt » (capacités échangées).
pub type GfxSlot = Arc<Mutex<Option<GfxServerHandle>>>;
struct Display {
    gfx: GfxSlot,
    cur: UpdTx,
    size: DesktopSize,
    seen: UnboundedSender<Seen>,
}
struct Updates(UnboundedReceiver<DisplayUpdate>);

#[async_trait::async_trait]
impl RdpServerDisplayUpdates for Updates {
    async fn next_update(&mut self) -> ServerResult<Option<DisplayUpdate>> {
        Ok(self.0.recv().await)
    }
}

pub fn push(cur: &UpdTx, u: DisplayUpdate) {
    if let Some(t) = cur.lock().unwrap().as_ref() {
        let _ = t.send(u);
    }
}

#[async_trait::async_trait]
impl RdpServerDisplay for Display {
    async fn size(&mut self) -> DesktopSize {
        self.size
    }
    async fn updates(&mut self, ctx: DisplayContext) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
        *self.gfx.lock().unwrap() = ctx.gfx_handle.clone();
        let (tx, rx) = unbounded_channel();
        *self.cur.lock().unwrap() = Some(tx);
        Ok(Box::new(Updates(rx)))
    }
    async fn offers_display_control(&mut self) -> bool {
        true
    }
    fn request_layout(&mut self, layout: ironrdp_displaycontrol::pdu::DisplayControlMonitorLayout) {
        let (w, h) = layout.monitors()[0].dimensions();
        let _ = self.seen.send(Seen::Layout(w, h));
        self.size = DesktopSize { width: w as u16, height: h as u16 };
        push(&self.cur, DisplayUpdate::Resize(DesktopSize { width: w as u16, height: h as u16 }));
    }
}

pub fn bitmap(w: u16, h: u16) -> DisplayUpdate {
    let px = [COLOR[2], COLOR[1], COLOR[0], 0xFF]; // BgrA32
    let data: Vec<u8> = px.iter().copied().cycle().take(w as usize * h as usize * 4).collect();
    DisplayUpdate::Bitmap(BitmapUpdate {
        x: 0,
        y: 0,
        width: NonZeroU16::new(w).unwrap(),
        height: NonZeroU16::new(h).unwrap(),
        format: PixelFormat::BgrA32,
        data: data.into(),
        stride: NonZeroUsize::new(w as usize * 4).unwrap(),
    })
}

pub type Sender = Arc<Mutex<Option<UnboundedSender<ServerEvent>>>>;

#[derive(Debug)]
struct SrvClip {
    ev: Arc<Mutex<Option<UnboundedSender<ServerEvent>>>>,
    seen: UnboundedSender<Seen>,
}
impl_as_any!(SrvClip);
impl SrvClip {
    fn send(&self, m: ClipboardMessage) {
        if let Some(s) = self.ev.lock().unwrap().as_ref() {
            let _ = s.send(ServerEvent::Clipboard(m));
        }
    }
}
impl CliprdrBackend for SrvClip {
    fn temporary_directory(&self) -> &str {
        ".cliprdr"
    }
    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::empty()
    }
    fn on_ready(&mut self) {}
    fn on_request_format_list(&mut self) {}
    fn on_process_negotiated_capabilities(&mut self, _: ClipboardGeneralCapabilityFlags) {}
    fn on_remote_copy(&mut self, formats: &[ClipboardFormat]) {
        if formats.iter().any(|f| f.id() == ClipboardFormatId::CF_UNICODETEXT) {
            self.send(ClipboardMessage::SendInitiatePaste(ClipboardFormatId::CF_UNICODETEXT));
        }
    }
    fn on_format_data_request(&mut self, _: FormatDataRequest) {
        self.send(ClipboardMessage::SendFormatData(OwnedFormatDataResponse::new_unicode_string("texte copié sur le serveur")));
    }
    fn on_format_data_response(&mut self, r: FormatDataResponse<'_>) {
        if let Ok(s) = r.to_unicode_string() {
            let _ = self.seen.send(Seen::ClientClipboard(s));
        }
    }
    fn on_file_contents_request(&mut self, _: FileContentsRequest) {}
    fn on_file_contents_response(&mut self, _: FileContentsResponse<'_>) {}
    fn on_lock(&mut self, _: LockDataId) {}
    fn on_unlock(&mut self, _: LockDataId) {}
}

struct ClipFactory(Sender, UnboundedSender<Seen>);
impl CliprdrBackendFactory for ClipFactory {
    fn build_cliprdr_backend(&self) -> Box<dyn CliprdrBackend> {
        Box::new(SrvClip { ev: self.0.clone(), seen: self.1.clone() })
    }
}
impl ServerEventSender for ClipFactory {
    fn set_sender(&mut self, s: UnboundedSender<ServerEvent>) {
        *self.0.lock().unwrap() = Some(s);
    }
}
impl CliprdrServerFactory for ClipFactory {}

struct GfxReady(Arc<AtomicBool>);
impl ironrdp_egfx::server::GraphicsPipelineHandler for GfxReady {
    fn capabilities_advertise(&mut self, _: &ironrdp_egfx::pdu::CapabilitiesAdvertisePdu) {}
    fn on_ready(&mut self, _: &ironrdp_egfx::pdu::CapabilitySet) {
        self.0.store(true, Ordering::SeqCst);
    }
}
struct GfxFactory(Arc<AtomicBool>);
impl ServerEventSender for GfxFactory {
    fn set_sender(&mut self, _: UnboundedSender<ServerEvent>) {}
}
impl GfxServerFactory for GfxFactory {
    fn build_gfx_handler(&self, _: GfxContext) -> Box<dyn ironrdp_egfx::server::GraphicsPipelineHandler> {
        Box::new(GfxReady(self.0.clone()))
    }
}

pub struct Srv {
    pub gfx: GfxSlot,
    pub gfx_ready: Arc<AtomicBool>,
    pub port: u16,
    pub fp: String,
    pub upd: UpdTx,
    pub seen: UnboundedReceiver<Seen>,
    pub ev: Sender,
    pub quit: UnboundedSender<ServerEvent>,
    _dir: tempfile::TempDir,
}

impl Srv {
    /// Redimensionnement par le pipeline graphique, comme Windows quand EGFX est actif
    /// ([MS-RDPEDISP] 1.3) : `RDPGFX_RESET_GRAPHICS_PDU` seul, sans Deactivate All.
    pub fn gfx_resize(&self, w: u16, h: u16) -> Result<(), String> {
        if !self.gfx_ready.load(Ordering::SeqCst) {
            return Err("EGFX pas prêt".into());
        }
        let slot = self.gfx.lock().unwrap();
        let handle = slot.as_ref().ok_or("pas de pipeline EGFX")?;
        let mut g = handle.lock().unwrap();
        let monitor = ironrdp_pdu::gcc::Monitor { left: 0, top: 0, right: i32::from(w) - 1, bottom: i32::from(h) - 1, flags: ironrdp_pdu::gcc::MonitorFlags::PRIMARY };
        g.resize_with_monitors(w, h, vec![monitor]);
        let ch = g.channel_id().ok_or("canal EGFX sans identifiant")?;
        let msgs = ironrdp_dvc::encode_dvc_messages(ch, g.drain_output(), ironrdp_svc::ChannelFlags::empty()).map_err(|e| e.to_string())?;
        self.quit.send(ServerEvent::Egfx(ironrdp_server::EgfxServerMessage::SendMessages { messages: msgs })).map_err(|e| e.to_string())
    }

    /// Peint par EGFX (comme Windows quand le pipeline graphique est actif) un rectangle RGB de
    /// `w`x`h` pixels (multiples de 16) en (`x`, `y`) : nouvelle surface AVC420 sans perte posée à
    /// cet endroit, sans toucher à la taille du bureau. `Err` si EGFX n'est pas prêt.
    pub fn gfx_rgb(&self, x: u16, y: u16, w: u16, h: u16, rgb: &[u8]) -> Result<(), String> {
        if !self.gfx_ready.load(Ordering::SeqCst) {
            return Err("EGFX pas prêt".into());
        }
        let stream = h264_rgb(w, h, rgb);
        let slot = self.gfx.lock().unwrap();
        let handle = slot.as_ref().ok_or("pas de pipeline EGFX")?;
        let mut g = handle.lock().unwrap();
        if !g.supports_avc420() {
            return Err("le client n'annonce pas l'AVC420".into());
        }
        let id = g.create_surface(w, h).ok_or("création de surface refusée")?;
        g.map_surface_to_output(id, u32::from(x), u32::from(y));
        let region = ironrdp_egfx::pdu::Avc420Region::full_frame(w, h, 0);
        g.send_avc420_frame(id, &stream, &[region], 0).ok_or("image AVC420 refusée")?;
        let ch = g.channel_id().ok_or("canal EGFX sans identifiant")?;
        let msgs = ironrdp_dvc::encode_dvc_messages(ch, g.drain_output(), ironrdp_svc::ChannelFlags::empty()).map_err(|e| e.to_string())?;
        self.quit.send(ServerEvent::Egfx(ironrdp_server::EgfxServerMessage::SendMessages { messages: msgs })).map_err(|e| e.to_string())
    }

    /// Envoie une image H.264 (flux Annex B de `w`x`h`) par EGFX/AVC420, surface placée en (0,0).
    /// `Err` si le client n'a pas ouvert le pipeline graphique ou refuse l'AVC420.
    pub fn send_h264(&self, stream: &[u8], w: u16, h: u16) -> Result<(), String> {
        if !self.gfx_ready.load(Ordering::SeqCst) {
            return Err("EGFX pas prêt".into());
        }
        let slot = self.gfx.lock().unwrap();
        let handle = slot.as_ref().ok_or("pas de pipeline EGFX")?;
        let mut g = handle.lock().unwrap();
        if !g.supports_avc420() {
            return Err("le client n'annonce pas l'AVC420".into());
        }
        g.set_output_dimensions(W, H);
        let id = g.create_surface(w, h).ok_or("création de surface refusée")?;
        g.map_surface_to_output(id, 0, 0);
        let region = ironrdp_egfx::pdu::Avc420Region::full_frame(w, h, 0);
        g.send_avc420_frame(id, stream, &[region], 0).ok_or("image AVC420 refusée")?;
        let ch = g.channel_id().ok_or("canal EGFX sans identifiant")?;
        let msgs = ironrdp_dvc::encode_dvc_messages(ch, g.drain_output(), ironrdp_svc::ChannelFlags::empty()).map_err(|e| e.to_string())?;
        self.quit.send(ServerEvent::Egfx(ironrdp_server::EgfxServerMessage::SendMessages { messages: msgs })).map_err(|e| e.to_string())
    }
}

pub fn start_server(password: &str) -> Option<Srv> {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    let ok = std::process::Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost", "-keyout"])
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!("openssl absent : test ignoré");
        return None;
    }
    let id = TlsIdentityCtx::init_from_paths(&cert, &key).unwrap();
    let fp = fingerprint(&id.certs[0]);
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let upd: UpdTx = Arc::new(Mutex::new(None));
    let (seen_tx, seen_rx) = unbounded_channel();
    let ev: Sender = Arc::new(Mutex::new(None));
    let (quit_tx, quit_rx) = std::sync::mpsc::channel();
    let (upd2, ev2, pw) = (upd.clone(), ev.clone(), password.to_string());
    let (gfx, gfx_ready): (GfxSlot, _) = (Arc::new(Mutex::new(None)), Arc::new(AtomicBool::new(false)));
    let (gfx2, ready2) = (gfx.clone(), gfx_ready.clone());
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async move {
            let mut server = RdpServer::builder()
                .with_addr(([127, 0, 0, 1], port))
                .with_tls(id.make_acceptor().unwrap())
                .with_input_handler(Input(seen_tx.clone()))
                .with_display_handler(Display { gfx: gfx2, cur: upd2, size: DesktopSize { width: W, height: H }, seen: seen_tx.clone() })
                .with_cliprdr_factory(Some(Box::new(ClipFactory(ev2, seen_tx))))
                .with_gfx_factory(Some(Box::new(GfxFactory(ready2))))
                .build();
            server.set_credentials(Some(Credentials { username: USER.into(), password: pw, domain: None }));
            quit_tx.send(server.event_sender().clone()).unwrap();
            let _ = server.run().await;
        });
    });
    let quit = quit_rx.recv().unwrap();
    // attendre l'écoute
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Some(Srv { gfx, gfx_ready, port, fp, upd, seen: seen_rx, ev, quit, _dir: dir })
}


/// Flux H.264 (Annex B, sans perte, less-avc) d'une image RGB `w`x`h` (3 octets par pixel, `w` et
/// `h` multiples de 16) ; YCbCr BT.709 pleine plage, chrominance moyennée par blocs de 2x2.
pub fn h264_rgb(w: u16, h: u16, rgb: &[u8]) -> Vec<u8> {
    use less_avc::ycbcr_image::{DataPlane, Planes, YCbCrImage};
    let (w, h) = (w as usize, h as usize);
    assert!(w % 16 == 0 && h % 16 == 0 && rgb.len() == w * h * 3, "image {w}x{h} invalide");
    let px = |x: usize, y: usize| {
        let p = &rgb[(y * w + x) * 3..][..3];
        (f32::from(p[0]), f32::from(p[1]), f32::from(p[2]))
    };
    let luma = |(r, g, b): (f32, f32, f32)| 0.2126 * r + 0.7152 * g + 0.0722 * b;
    let y_plane: Vec<u8> = (0..w * h).map(|i| luma(px(i % w, i / w)).round().clamp(0.0, 255.0) as u8).collect();
    let (mut cb, mut cr) = (Vec::with_capacity(w * h / 4), Vec::with_capacity(w * h / 4));
    for by in 0..h / 2 {
        for bx in 0..w / 2 {
            let (mut sb, mut sr) = (0.0, 0.0);
            for (dx, dy) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
                let p = px(bx * 2 + dx, by * 2 + dy);
                let l = luma(p);
                sb += (p.2 - l) / 1.8556;
                sr += (p.0 - l) / 1.5748;
            }
            cb.push((128.0 + sb / 4.0).round().clamp(0.0, 255.0) as u8);
            cr.push((128.0 + sr / 4.0).round().clamp(0.0, 255.0) as u8);
        }
    }
    let img = YCbCrImage {
        planes: Planes::YCbCr((
            DataPlane { data: &y_plane, stride: w, bit_depth: less_avc::BitDepth::Depth8 },
            DataPlane { data: &cb, stride: w / 2, bit_depth: less_avc::BitDepth::Depth8 },
            DataPlane { data: &cr, stride: w / 2, bit_depth: less_avc::BitDepth::Depth8 },
        )),
        width: w as u32,
        height: h as u32,
    };
    let mut stream = Vec::new();
    less_avc::H264Writer::new(&mut stream).unwrap().write(&img).unwrap();
    stream
}
