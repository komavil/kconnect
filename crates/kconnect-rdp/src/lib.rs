//! Client RDP de kconnect, en Rust (IronRDP) : connexion TLS ou CredSSP/NLA, image du bureau
//! en RGBA partagée avec l'interface, clavier/souris, redimensionnement dynamique (canal
//! Display Control), presse-papiers texte (CLIPRDR), passerelle RD facultative (MS-TSGU),
//! certificats épinglés au premier contact.

pub mod h264;
#[cfg(windows)]
pub mod mf;
#[cfg(all(target_os = "linux", feature = "vaapi"))]
pub mod vaapi;
#[cfg(all(target_os = "linux", feature = "v4l2"))]
pub mod v4l2;
#[cfg(feature = "test-server")]
pub mod test_server;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ironrdp_async::FramedWrite as _;
use ironrdp_cliprdr::CliprdrClient;
use ironrdp_cliprdr::backend::{CliprdrBackend, CliprdrBackendFactory};
use ironrdp_cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsRequest, FileContentsResponse, FormatDataRequest,
    FormatDataResponse, LockDataId, OwnedFormatDataResponse,
};
use ironrdp_connector::{self as connector, ConnectionResult, Credentials, DesktopSize};
use ironrdp_core::impl_as_any;
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use ironrdp_pdu::gcc::{ConnectionType, KeyboardType};
use ironrdp_pdu::rdp::capability_sets::MajorPlatformType;
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct RdpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Zeroizing<String>,
    pub domain: Option<String>,
    pub width: u16,
    pub height: u16,
    /// CredSSP (NLA). xrdp et les serveurs de test sans NLA : `false`.
    pub nla: bool,
    pub clipboard: bool,
    /// Fichier des empreintes acceptées (`hôte:port sha256:<hex>`), partagé avec FTPS.
    pub known_certs: PathBuf,
    /// Passerelle RD (MS-TSGU sur HTTPS) facultative.
    pub gateway: Option<RdpGatewayConfig>,
    /// Mandataire SOCKS5 local (client Pangolin de kconnect) pour joindre l'hôte ; sans passerelle.
    pub socks: Option<std::net::SocketAddr>,
    /// Pipeline graphique (MS-RDPEGFX) avec décodage H.264 AVC420/AVC444 en Rust (`h264.rs`).
    pub gfx: bool,
}

#[derive(Clone)]
pub struct RdpGatewayConfig {
    pub host: String,
    pub port: u16,
    /// « DOMAINE\\utilisateur » ou « utilisateur@domaine ».
    pub username: String,
    pub password: Zeroizing<String>,
}

/// Image du bureau distant (RGBA, ligne par ligne) et compteur de versions.
#[derive(Default)]
pub struct Framebuffer {
    pub width: u16,
    pub height: u16,
    pub data: Vec<u8>,
    pub version: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RdpEvent {
    Connected { width: u16, height: u16 },
    Resized { width: u16, height: u16 },
    Frame,
    /// Texte copié côté serveur.
    ClipboardText(String),
    /// Certificat inconnu ou modifié pour `host:port` (le serveur, ou la passerelle RD).
    CertUnknown { host: String, port: u16, fingerprint: String, changed: bool },
    Error(String),
    Closed(String),
}

#[derive(Debug, Clone)]
pub enum RdpInput {
    /// Code de balayage « set 1 » (0xE0xx pour les touches étendues).
    Key { scancode: u16, pressed: bool },
    Unicode { ch: char, pressed: bool },
    MouseMove { x: u16, y: u16 },
    MouseButton { button: u8, pressed: bool },
    Wheel { vertical: bool, units: i16 },
    /// Nouvelle taille souhaitée du bureau (redimensionnement dynamique).
    Resize { width: u16, height: u16 },
    /// Texte copié localement, proposé au serveur.
    Clipboard(String),
    ReleaseAll,
    Close,
}

pub struct RdpHandle {
    pub input: UnboundedSender<RdpInput>,
    pub events: UnboundedReceiver<RdpEvent>,
    pub fb: Arc<Mutex<Framebuffer>>,
}

pub fn fingerprint(der: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(der)))
}

/// Fournisseur cryptographique de rustls pour tout le processus : `ring`. Plusieurs
/// dépendances (sspi, reqwest) activent aussi `aws-lc-rs`, rustls exige alors un choix explicite.
#[allow(deprecated, reason = "ring reste le fournisseur de kconnect (SSH, FTPS) ; l'avertissement de rustls 0.23.48 vise l'absence d'échange post-quantique")]
pub fn install_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Démarre la session dans son propre fil d'exécution (runtime tokio mono-fil) : le tunnel de
/// passerelle d'IronRDP n'est pas `Send` pour toutes les durées de vie, et une session RDP
/// isolée ne gêne pas les autres onglets.
pub fn spawn(cfg: RdpConfig) -> RdpHandle {
    install_crypto();
    let (in_tx, in_rx) = unbounded_channel();
    let (ev_tx, ev_rx) = unbounded_channel();
    let fb = Arc::new(Mutex::new(Framebuffer::default()));
    let fb2 = fb.clone();
    let ev_err = ev_tx.clone();
    let started = std::thread::Builder::new().name("kconnect-rdp".into()).spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(rt) => rt,
            Err(e) => {
                let _ = ev_tx.send(RdpEvent::Error(kconnect_i18n::tf!("runtime : {e}", "runtime: {e}")));
                return;
            }
        };
        let ev = ev_tx.clone();
        match rt.block_on(run(cfg, in_rx, ev_tx, fb2)) {
            Ok(reason) => {
                let _ = ev.send(RdpEvent::Closed(reason));
            }
            Err(RunError::Cert { host, port, fingerprint, changed }) => {
                let _ = ev.send(RdpEvent::CertUnknown { host, port, fingerprint, changed });
            }
            Err(RunError::Msg(m)) => {
                let _ = ev.send(RdpEvent::Error(m));
            }
        }
    });
    if let Err(e) = started {
        let _ = ev_err.send(RdpEvent::Error(kconnect_i18n::tf!("fil RDP : {e}", "RDP thread: {e}")));
    }
    RdpHandle { input: in_tx, events: ev_rx, fb }
}

enum RunError {
    Msg(String),
    Cert { host: String, port: u16, fingerprint: String, changed: bool },
}

impl<E: std::fmt::Display> From<E> for RunError {
    fn from(e: E) -> Self {
        RunError::Msg(e.to_string())
    }
}

struct NoNetwork;

impl ironrdp_async::NetworkClient for NoNetwork {
    async fn send(&mut self, _: &connector::sspi::generator::NetworkRequest) -> connector::ConnectorResult<Vec<u8>> {
        Err(connector::general_err!("Kerberos (KDC) non pris en charge : NTLM uniquement"))
    }
}

#[expect(deprecated, reason = "un littéral `Config` doit nommer tous les champs, y compris dépréciés")]
fn connector_config(cfg: &RdpConfig) -> connector::Config {
    connector::Config {
        credentials: Credentials::UsernamePassword { username: cfg.username.clone(), password: cfg.password.to_string() },
        domain: cfg.domain.clone().filter(|d| !d.is_empty()),
        enable_tls: true,
        enable_credssp: cfg.nla,
        enable_standard_rdp_security: false,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_layout: 0,
        keyboard_functional_keys_count: 12,
        connection_type: ConnectionType::Lan,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize { width: cfg.width, height: cfg.height },
        monitor_layout: None,
        bitmap: None,
        client_build: 0,
        client_name: "kconnect".to_owned(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        #[cfg(windows)]
        platform: MajorPlatformType::WINDOWS,
        #[cfg(not(windows))]
        platform: MajorPlatformType::UNIX,
        enable_server_pointer: false,
        request_data: None,
        autologon: true,
        enable_audio_playback: false,
        enable_audio_capture: false,
        audio_playback_mode: None,
        compression_type: None,
        pointer_software_rendering: true,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: cfg.gfx,
        rdp_version: ironrdp_pdu::gcc::RdpVersion::V5_PLUS,
        performance_flags: PerformanceFlags::default(),
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        hardware_id: None,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: ironrdp_pdu::rdp::capability_sets::RailSupportLevel::empty(),
    }
}

fn known_cert(path: &std::path::Path, host: &str, port: u16) -> Option<String> {
    let key = format!("{host}:{port}");
    std::fs::read_to_string(path).ok()?.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        (it.next()? == key).then(|| it.next().map(str::to_string)).flatten()
    })
}

// ------------------------------------------------------- presse-papiers ---

#[derive(Debug)]
enum ClipEvt {
    RemoteCopy(bool),
    RemoteText(String),
    DataRequest(ClipboardFormatId),
}

#[derive(Debug)]
struct ClipBackend {
    tx: UnboundedSender<ClipEvt>,
}

impl_as_any!(ClipBackend);

impl CliprdrBackend for ClipBackend {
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
        let text = formats.iter().any(|f| f.id() == ClipboardFormatId::CF_UNICODETEXT);
        let _ = self.tx.send(ClipEvt::RemoteCopy(text));
    }
    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let _ = self.tx.send(ClipEvt::DataRequest(request.format));
    }
    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        if let Ok(s) = response.to_unicode_string() {
            let _ = self.tx.send(ClipEvt::RemoteText(s));
        }
    }
    fn on_file_contents_request(&mut self, _: FileContentsRequest) {}
    fn on_file_contents_response(&mut self, _: FileContentsResponse<'_>) {}
    fn on_lock(&mut self, _: LockDataId) {}
    fn on_unlock(&mut self, _: LockDataId) {}
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
    }
    fn elapsed_ms(&self, since: u64) -> u64 {
        self.now_ms().saturating_sub(since)
    }
}

struct ClipFactory(UnboundedSender<ClipEvt>);

impl CliprdrBackendFactory for ClipFactory {
    fn build_cliprdr_backend(&self) -> Box<dyn CliprdrBackend> {
        Box::new(ClipBackend { tx: self.0.clone() })
    }
}

// ------------------------------------------------------------- session ---

fn copy_rect(fb: &Mutex<Framebuffer>, image: &DecodedImage, full: bool) {
    let mut f = fb.lock().unwrap();
    let (w, h) = (image.width(), image.height());
    if full || f.width != w || f.height != h || f.data.len() != image.data().len() {
        f.width = w;
        f.height = h;
        f.data.clear();
        f.data.extend_from_slice(image.data());
    } else {
        f.data.copy_from_slice(image.data());
    }
    f.version += 1;
}

/// Flux de transport : TCP direct ou tunnel de passerelle RD (MS-TSGU).
trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync> Io for T {}

/// Vérification TLS : autorités du système, sinon empreinte épinglée pour `host:port`
/// (acceptée par l'utilisateur au premier contact).
struct Pin {
    host: String,
    port: u16,
    /// Empreinte présentée, renseignée seulement si le certificat a été refusé.
    seen: Arc<Mutex<Option<String>>>,
    changed: Arc<AtomicBool>,
}

impl Pin {
    fn new(store: &std::path::Path, host: &str, port: u16) -> (Self, ironrdp_tls::CertificateValidationCallback) {
        let pinned = known_cert(store, host, port);
        let pin = Pin { host: host.into(), port, seen: Arc::new(Mutex::new(None)), changed: Arc::new(AtomicBool::new(false)) };
        let (seen, changed) = (pin.seen.clone(), pin.changed.clone());
        let cb: ironrdp_tls::CertificateValidationCallback = Arc::new(move |der: &[u8], _err: &str, _endpoint: &str| {
            let fp = fingerprint(der);
            let ok = match &pinned {
                Some(p) if p.eq_ignore_ascii_case(&fp) => true,
                Some(_) => {
                    changed.store(true, Ordering::Relaxed);
                    false
                }
                None => false,
            };
            if !ok {
                *seen.lock().unwrap() = Some(fp);
            }
            ok
        });
        (pin, cb)
    }

    fn error(&self, what: &str, e: impl std::fmt::Display) -> RunError {
        match self.seen.lock().unwrap().clone() {
            Some(fp) => RunError::Cert { host: self.host.clone(), port: self.port, fingerprint: fp, changed: self.changed.load(Ordering::Relaxed) },
            None => RunError::Msg(format!("{what} : {e}")),
        }
    }
}

/// Client SOCKS5 minimal (sans authentification, CONNECT par nom).
async fn socks5(proxy: std::net::SocketAddr, host: &str, port: u16) -> std::io::Result<TcpStream> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = TcpStream::connect(proxy).await?;
    s.write_all(&[5, 1, 0]).await?;
    let mut m = [0u8; 2];
    s.read_exact(&mut m).await?;
    if m != [5, 0] {
        return Err(std::io::Error::other(kconnect_i18n::tr("mandataire SOCKS : méthode refusée", "SOCKS proxy: method refused")));
    }
    let mut req = vec![5, 1, 0, 3, host.len().min(255) as u8];
    req.extend_from_slice(&host.as_bytes()[..host.len().min(255)]);
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await?;
    if rep[1] != 0 {
        return Err(std::io::Error::other(kconnect_i18n::tf!("mandataire SOCKS : refus (code {})", "SOCKS proxy: refused (code {})", rep[1])));
    }
    Ok(s)
}

/// Décodeur H.264 qui serait employé ici (affiché dans les Paramètres).
pub fn h264_backend() -> String {
    #[allow(unused_mut)]
    let mut why: Vec<String> = Vec::new();
    #[cfg(all(target_os = "linux", feature = "vaapi"))]
    match vaapi::open() {
        Ok(_) => return kconnect_i18n::tr("matériel VA-API", "VA-API hardware").to_string(),
        Err(e) => why.push(kconnect_i18n::tf!("VA-API indisponible : {e}", "VA-API unavailable: {e}")),
    }
    #[cfg(all(target_os = "linux", feature = "v4l2"))]
    match v4l2::open() {
        Ok(d) => return kconnect_i18n::tf!("matériel V4L2 ({})", "V4L2 hardware ({})", d.device()),
        Err(e) => why.push(kconnect_i18n::tf!("V4L2 indisponible : {e}", "V4L2 unavailable: {e}")),
    }
    #[cfg(windows)]
    match mf::open() {
        Ok(d) => return format!("Media Foundation, {}", d.mode()),
        Err(e) => why.push(kconnect_i18n::tf!("Media Foundation indisponible : {e}", "Media Foundation unavailable: {e}")),
    }
    if why.is_empty() { kconnect_i18n::tr("logiciel (Rust) ; version construite sans décodeur matériel", "software (Rust); build without hardware decoder").to_string() } else { kconnect_i18n::tf!("logiciel (Rust) ; {}", "software (Rust); {}", why.join(" ; ")) }
}

/// Décodeur H.264 : matériel si construit et utilisable (VA-API ou V4L2 sous Linux, Media
/// Foundation sous Windows), sinon le décodeur logiciel Rust. V4L2 et Media Foundation passent par
/// `h264::Fallback` (repli sur le décodeur Rust à la première erreur).
pub fn h264_decoder() -> Box<dyn ironrdp_egfx::decode::H264Decoder> {
    #[cfg(all(target_os = "linux", feature = "vaapi"))]
    match vaapi::open() {
        Ok(d) => {
            tracing::info!("H.264 : décodage matériel VA-API");
            return Box::new(d);
        }
        Err(e) => tracing::info!("H.264 : VA-API indisponible ({e})"),
    }
    #[cfg(all(target_os = "linux", feature = "v4l2"))]
    match v4l2::open() {
        Ok(d) => {
            tracing::info!("H.264 : décodage matériel V4L2 ({})", d.device());
            return Box::new(h264::Fallback::new(Box::new(d)));
        }
        Err(e) => tracing::info!("H.264 : V4L2 indisponible ({e})"),
    }
    #[cfg(windows)]
    match mf::open() {
        Ok(d) => {
            tracing::info!("H.264 : Media Foundation, {}", d.mode());
            return Box::new(h264::Fallback::new(Box::new(d)));
        }
        Err(e) => tracing::info!("H.264 : Media Foundation indisponible ({e})"),
    }
    tracing::info!("H.264 : décodage logiciel (Rust)");
    Box::new(h264::RustH264::new())
}

async fn open_transport(cfg: &RdpConfig) -> Result<(Box<dyn Io>, std::net::SocketAddr), RunError> {
    let Some(gw) = &cfg.gateway else {
        let tcp = match cfg.socks {
            Some(px) => socks5(px, &cfg.host, cfg.port).await.map_err(|e| RunError::Msg(kconnect_i18n::tf!("{}:{} par Pangolin : {e}", "{}:{} through Pangolin: {e}", cfg.host, cfg.port)))?,
            None => TcpStream::connect((cfg.host.as_str(), cfg.port)).await.map_err(|e| RunError::Msg(format!("{}:{} : {e}", cfg.host, cfg.port)))?,
        };
        let addr = tcp.local_addr()?;
        return Ok((Box::new(tcp), addr));
    };
    let target = ironrdp_mstsgu::GwConnectTarget {
        gw_endpoint: format!("{}:{}", gw.host, gw.port),
        gw_user: gw.username.clone(),
        gw_pass: gw.password.to_string(),
        smart_card: None,
        server: cfg.host.clone(),
    };
    let (pin, cb) = Pin::new(&cfg.known_certs, &gw.host, gw.port);
    let what = kconnect_i18n::tf!("passerelle RD {}:{}", "RD gateway {}:{}", gw.host, gw.port);
    let fut = ironrdp_mstsgu::GwClient::connect_with_port_and_certificate_validation(&target, "kconnect", cfg.port, ironrdp_tls::CertificateValidation::Strict, Some(cb));
    match tokio::time::timeout(std::time::Duration::from_secs(30), fut).await {
        Ok(Ok((gw, addr))) => Ok((Box::new(gw), addr)),
        Ok(Err(e)) => Err(pin.error(&what, e)),
        Err(_) => Err(pin.error(&what, kconnect_i18n::tr("pas de réponse en 30 s", "no response within 30 s"))),
    }
}

async fn run(cfg: RdpConfig, mut input: UnboundedReceiver<RdpInput>, ev: UnboundedSender<RdpEvent>, fb: Arc<Mutex<Framebuffer>>) -> Result<String, RunError> {
    let (stream, client_addr) = open_transport(&cfg).await?;
    let mut framed = ironrdp_tokio::TokioFramed::new(stream);

    let (clip_tx, mut clip_rx) = unbounded_channel();
    let mut dvc = DrdynvcClient::new().with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new())));
    if cfg.gfx {
        // le compositeur d'IronRDP tient les surfaces ; ActiveStage les recopie dans l'image
        struct Gfx;
        impl ironrdp_egfx::client::GraphicsPipelineHandler for Gfx {}
        dvc = dvc.with_dynamic_channel(
            ironrdp_egfx::client::GraphicsPipelineClient::new(Box::new(Gfx), Some(h264_decoder()))
                .with_h264_decoder_factory(Box::new(|| Some(h264_decoder()))),
        );
    }
    let mut conn = connector::ClientConnector::new(connector_config(&cfg), client_addr).with_static_channel(dvc);
    if cfg.clipboard {
        conn = conn.with_static_channel(CliprdrClient::new(ClipFactory(clip_tx).build_cliprdr_backend()));
    }
    let should_upgrade = ironrdp_async::connect_begin(&mut framed, &mut conn).await?;
    let initial = framed.into_inner_no_leftover();

    let (pin, cb) = Pin::new(&cfg.known_certs, &cfg.host, cfg.port);
    let (tls, cert) = ironrdp_tls::upgrade_with_certificate_validation_callback(initial, &cfg.host, cb).await.map_err(|e| pin.error("TLS", e))?;
    let upgraded = ironrdp_async::mark_as_upgraded(should_upgrade, &mut conn);
    let server_public_key = ironrdp_tls::extract_tls_server_public_key(&cert).ok_or(kconnect_i18n::tr("clé publique du serveur absente", "server public key missing"))?.to_owned();
    let mut framed = ironrdp_tokio::TokioFramed::new(tls);
    let result: ConnectionResult = ironrdp_async::connect_finalize(upgraded, conn, &mut framed, &mut NoNetwork, cfg.host.clone().into(), server_public_key, None)
        .await
        .and_then(connector::ConnectionOutcome::into_connected)
        .map_err(|e| RunError::Msg(kconnect_i18n::tf!("connexion RDP : {e}", "RDP connection: {e}")))?;

    let (mut w, mut h) = (result.desktop_size.width, result.desktop_size.height);
    let mut image = DecodedImage::new(PixelFormat::RgbA32, w, h);
    copy_rect(&fb, &image, true);
    let _ = ev.send(RdpEvent::Connected { width: w, height: h });
    let activation_factory = result.activation_factory.clone();
    let mut stage: ActiveStage = ActiveStageBuilder {
        static_channels: result.static_channels,
        user_channel_id: result.user_channel_id,
        io_channel_id: result.io_channel_id,
        message_channel_id: result.message_channel_id,
        share_id: result.share_id,
        compression_type: result.compression_type,
        enable_server_pointer: result.enable_server_pointer,
        pointer_software_rendering: result.pointer_software_rendering,
    }
    .build();
    let mut db = Database::new();
    let mut local_clip = String::new();
    let mut pending_resize: Option<(u16, u16)> = None;

    loop {
        // demandes de redimensionnement en attente (canal pas encore prêt au début)
        if let Some((rw, rh)) = pending_resize
            && let Some(r) = stage.encode_resize(rw as u32, rh as u32, None, None) {
                let frame = r?;
                framed.write_all(&frame).await?;
                pending_resize = None;
            }
        tokio::select! {
            pdu = framed.read_pdu() => {
                let (action, payload) = match pdu {
                    Ok(x) => x,
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(kconnect_i18n::tr("connexion fermée par le serveur", "connection closed by the server").into()),
                    Err(e) => return Err(RunError::Msg(kconnect_i18n::tf!("lecture : {e}", "read: {e}"))),
                };
                let outputs = stage.process(&mut image, action, &payload, None)?;
                let mut graphics = false;
                for out in outputs {
                    match out {
                        ActiveStageOutput::ResponseFrame(f) => framed.write_all(&f).await?,
                        ActiveStageOutput::GraphicsUpdate(_) => graphics = true,
                        ActiveStageOutput::Terminate(reason) => return Ok(kconnect_i18n::tf!("session terminée : {reason}", "session ended: {reason}")),
                        ActiveStageOutput::DeactivateAll => {
                            let mut seq = activation_factory.create();
                            let mut buf = ironrdp_pdu::WriteBuf::new();
                            loop {
                                let written = ironrdp_async::single_sequence_step_read(&mut framed, &mut seq, &mut buf).await?;
                                if written.size().is_some() {
                                    framed.write_all(buf.filled()).await?;
                                }
                                if let connector::connection_activation::ConnectionActivationState::Finalized {
                                    desktop_size, share_id, enable_server_pointer, pointer_software_rendering, static_channel_chunk_size, ..
                                } = seq.connection_activation_state()
                                {
                                    stage.reactivate(seq.io_channel_id(), seq.user_channel_id(), share_id, enable_server_pointer, pointer_software_rendering, static_channel_chunk_size);
                                    if (desktop_size.width, desktop_size.height) != (w, h) {
                                        w = desktop_size.width;
                                        h = desktop_size.height;
                                        image = DecodedImage::new(PixelFormat::RgbA32, w, h);
                                        copy_rect(&fb, &image, true);
                                        let _ = ev.send(RdpEvent::Resized { width: w, height: h });
                                    }
                                    break;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                // Avec EGFX, Windows redimensionne par `ResetGraphics` seul ([MS-RDPEDISP] 1.3), sans
                // Deactivate All : ActiveStage a déjà retaillé `image`. Suivre sa taille, sinon la souris
                // est convertie et bornée sur l'ancienne taille (pointeur décalé de l'image affichée).
                if (image.width(), image.height()) != (w, h) {
                    w = image.width();
                    h = image.height();
                    copy_rect(&fb, &image, true);
                    let _ = ev.send(RdpEvent::Resized { width: w, height: h });
                } else if graphics {
                    copy_rect(&fb, &image, false);
                    let _ = ev.send(RdpEvent::Frame);
                }
            }
            Some(msg) = input.recv() => {
                let ops: Vec<Operation> = match msg {
                    RdpInput::Close => {
                        if let Ok(outs) = stage.graceful_shutdown() {
                            for o in outs {
                                if let ActiveStageOutput::ResponseFrame(f) = o {
                                    let _ = framed.write_all(&f).await;
                                }
                            }
                        }
                        return Ok(kconnect_i18n::tr("session fermée", "session closed").into());
                    }
                    RdpInput::Resize { width, height } => {
                        let width = (width.clamp(200, 8192)) & !1;
                        let height = height.clamp(200, 8192);
                        if (width, height) != (w, h) {
                            pending_resize = Some((width, height));
                        }
                        vec![]
                    }
                    RdpInput::Clipboard(text) => {
                        local_clip = text;
                        if let Some(c) = stage.get_svc_processor_mut::<CliprdrClient>() {
                            let msgs = c.initiate_copy(&[ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)])?;
                            let frame = stage.process_svc_processor_messages(msgs)?;
                            framed.write_all(&frame).await?;
                        }
                        vec![]
                    }
                    RdpInput::Key { scancode, pressed } => {
                        let s = Scancode::from_u16(scancode);
                        vec![if pressed { Operation::KeyPressed(s) } else { Operation::KeyReleased(s) }]
                    }
                    RdpInput::Unicode { ch, pressed } => vec![if pressed { Operation::UnicodeKeyPressed(ch) } else { Operation::UnicodeKeyReleased(ch) }],
                    RdpInput::MouseMove { x, y } => vec![Operation::MouseMove(MousePosition { x: x.min(w.saturating_sub(1)), y: y.min(h.saturating_sub(1)) })],
                    RdpInput::MouseButton { button, pressed } => {
                        let b = match button { 1 => MouseButton::Right, 2 => MouseButton::Middle, _ => MouseButton::Left };
                        vec![if pressed { Operation::MouseButtonPressed(b) } else { Operation::MouseButtonReleased(b) }]
                    }
                    RdpInput::Wheel { vertical, units } => vec![Operation::WheelRotations(WheelRotations { is_vertical: vertical, rotation_units: units })],
                    RdpInput::ReleaseAll => {
                        let evs = db.release_all();
                        for o in stage.process_fastpath_input(&mut image, &evs)? {
                            if let ActiveStageOutput::ResponseFrame(f) = o { framed.write_all(&f).await?; }
                        }
                        vec![]
                    }
                };
                if !ops.is_empty() {
                    let evs = db.apply(ops);
                    for o in stage.process_fastpath_input(&mut image, &evs)? {
                        if let ActiveStageOutput::ResponseFrame(f) = o {
                            framed.write_all(&f).await?;
                        }
                    }
                }
            }
            Some(c) = clip_rx.recv() => {
                let Some(cl) = stage.get_svc_processor_mut::<CliprdrClient>() else { continue };
                let msgs = match c {
                    ClipEvt::RemoteCopy(true) => Some(cl.initiate_paste(ClipboardFormatId::CF_UNICODETEXT)?),
                    ClipEvt::RemoteCopy(false) => None,
                    ClipEvt::DataRequest(fmt) => {
                        let resp = if fmt == ClipboardFormatId::CF_UNICODETEXT {
                            OwnedFormatDataResponse::new_unicode_string(&local_clip)
                        } else {
                            OwnedFormatDataResponse::new_error()
                        };
                        Some(cl.submit_format_data(resp)?)
                    }
                    ClipEvt::RemoteText(t) => {
                        let _ = ev.send(RdpEvent::ClipboardText(t));
                        None
                    }
                };
                if let Some(m) = msgs {
                    let frame = stage.process_svc_processor_messages(m)?;
                    framed.write_all(&frame).await?;
                }
            }
        }
    }
}
