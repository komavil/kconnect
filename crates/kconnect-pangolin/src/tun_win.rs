//! Interface TUN système sous Windows (option) : adaptateur **Wintun** (pilote L3 de WireGuard
//! LLC, signé), chargé à l'exécution depuis `wintun.dll` posée à côté de kconnect.exe (ou dans
//! System32). Créer l'adaptateur installe le pilote : droits administrateur requis. Adresse, MTU et
//! routes posées par l'API IP Helper (`CreateUnicastIpAddressEntry`, `SetIpInterfaceEntry`,
//! `CreateIpForwardEntry2`), comme l'exemple officiel de Wintun. Même interface que `tun.rs` (Linux).
//! Écrit le 2026-12-06.

use std::ffi::c_void;
use std::sync::Arc;

use tokio::sync::{Mutex, mpsc};
use windows::Win32::Foundation::{CloseHandle, ERROR_NO_MORE_ITEMS, ERROR_OBJECT_ALREADY_EXISTS, GetLastError, HANDLE, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows::Win32::System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects};
use windows::core::{PCSTR, PCWSTR};

type Adapter = *mut c_void;
type Session = *mut c_void;

/// Fonctions de wintun.dll (prototypes du README de Wintun 0.14).
struct Api {
    create_adapter: unsafe extern "system" fn(PCWSTR, PCWSTR, *const windows::core::GUID) -> Adapter,
    close_adapter: unsafe extern "system" fn(Adapter),
    get_luid: unsafe extern "system" fn(Adapter, *mut NET_LUID_LH),
    start_session: unsafe extern "system" fn(Adapter, u32) -> Session,
    end_session: unsafe extern "system" fn(Session),
    read_event: unsafe extern "system" fn(Session) -> HANDLE,
    receive: unsafe extern "system" fn(Session, *mut u32) -> *mut u8,
    release_receive: unsafe extern "system" fn(Session, *const u8),
    allocate_send: unsafe extern "system" fn(Session, u32) -> *mut u8,
    send: unsafe extern "system" fn(Session, *const u8),
}

/// Taille de l'anneau d'échange avec le pilote (entre WINTUN_MIN 128 Kio et WINTUN_MAX 64 Mio).
const RING: u32 = 0x40_0000;

impl Api {
    /// Chargée une fois pour tout le processus et jamais déchargée : wintun.dll garde des fils
    /// internes (installation du pilote) ; la décharger fait planter le processus (vu sous Wine).
    fn get() -> Result<&'static Api, String> {
        static API: std::sync::OnceLock<Result<Api, String>> = std::sync::OnceLock::new();
        API.get_or_init(Api::load).as_ref().map_err(Clone::clone)
    }

    fn load() -> Result<Self, String> {
        unsafe {
            let name: Vec<u16> = "wintun.dll\0".encode_utf16().collect();
            let dll = LoadLibraryExW(PCWSTR(name.as_ptr()), None, LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)
                .map_err(|e| kconnect_i18n::tf!("wintun.dll introuvable à côté de kconnect.exe ({e}) : réinstaller kconnect ou la poser depuis https://www.wintun.net/", "wintun.dll not found next to kconnect.exe ({e}): reinstall kconnect or get it from https://www.wintun.net/"))?;
            macro_rules! f {
                ($n:literal) => {
                    match GetProcAddress(dll, PCSTR(concat!($n, "\0").as_ptr())) {
                        Some(p) => std::mem::transmute(p),
                        None => return Err(format!("wintun.dll : fonction {} absente", $n)),
                    }
                };
            }
            Ok(Api {
                create_adapter: f!("WintunCreateAdapter"),
                close_adapter: f!("WintunCloseAdapter"),
                get_luid: f!("WintunGetAdapterLUID"),
                start_session: f!("WintunStartSession"),
                end_session: f!("WintunEndSession"),
                read_event: f!("WintunGetReadWaitEvent"),
                receive: f!("WintunReceivePacket"),
                release_receive: f!("WintunReleaseReceivePacket"),
                allocate_send: f!("WintunAllocateSendPacket"),
                send: f!("WintunSendPacket"),
            })
        }
    }
}

struct Inner {
    api: &'static Api,
    adapter: Adapter,
    session: Session,
    quit: HANDLE,
}
// SAFETY : les fonctions de session Wintun sont sûres entre fils (README Wintun) ; les poignées
// ne sont libérées qu'au Drop de Tun, après l'arrêt du fil de lecture.
unsafe impl Send for Inner {}
unsafe impl Sync for Inner {}

pub struct Tun {
    inner: Arc<Inner>,
    luid: NET_LUID_LH,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    reader: Option<std::thread::JoinHandle<()>>,
    pub name: String,
}

/// Dernière erreur Win32 en clair (« pilote non installé » plutôt que « Success » si le code est 0).
fn last_error() -> String {
    let e = unsafe { GetLastError() };
    if e == NO_ERROR { kconnect_i18n::tr("échec sans code d'erreur", "failure without error code").into() } else { windows::core::Error::from(e.to_hresult()).message() }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn sockaddr(ip: std::net::Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET { Ipv4: SOCKADDR_IN { sin_family: AF_INET, sin_port: 0, sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(ip.octets()) } }, sin_zero: [0; 8] } }
}

fn parse(cidr: &str) -> Result<(std::net::Ipv4Addr, u8), String> {
    crate::proto::parse_cidr(cidr).ok_or_else(|| format!("adresse invalide : {cidr}"))
}

impl Tun {
    pub fn open(name: &str) -> Result<Self, String> {
        if name.is_empty() || name.len() > 32 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(kconnect_i18n::tf!("nom d'interface TUN invalide : {name}", "invalid TUN interface name: {name}"));
        }
        let api = Api::get()?;
        unsafe {
            let adapter = (api.create_adapter)(PCWSTR(wide(name).as_ptr()), PCWSTR(wide("kconnect").as_ptr()), std::ptr::null());
            if adapter.is_null() {
                return Err(kconnect_i18n::tf!("création de l'adaptateur Wintun {name} : {} (droits administrateur requis)", "creating Wintun adapter {name}: {} (administrator rights required)", last_error()));
            }
            let mut luid = NET_LUID_LH::default();
            (api.get_luid)(adapter, &mut luid);
            let session = (api.start_session)(adapter, RING);
            if session.is_null() {
                let e = last_error();
                (api.close_adapter)(adapter);
                return Err(format!("session Wintun : {e}"));
            }
            let quit = CreateEventW(None, true, false, PCWSTR::null()).map_err(|e| format!("CreateEventW : {e}"))?;
            let inner = Arc::new(Inner { api, adapter, session, quit });
            let (tx, rx) = mpsc::channel::<Vec<u8>>(1024);
            let r = inner.clone();
            let reader = std::thread::Builder::new()
                .name("kconnect-wintun".into())
                .spawn(move || read_loop(&r, &tx))
                .map_err(|e| e.to_string())?;
            Ok(Self { inner, luid, rx: Mutex::new(rx), reader: Some(reader), name: name.to_string() })
        }
    }

    /// Adresse de l'interface (ex. 100.90.128.9/24) et MTU.
    pub fn configure(&self, cidr: &str, mtu: usize) -> Result<(), String> {
        let (ip, len) = parse(cidr)?;
        unsafe {
            let mut row = MIB_UNICASTIPADDRESS_ROW::default();
            InitializeUnicastIpAddressEntry(&mut row);
            row.InterfaceLuid = self.luid;
            row.Address = sockaddr(ip);
            row.OnLinkPrefixLength = len;
            let r = CreateUnicastIpAddressEntry(&row);
            if r != NO_ERROR && r != ERROR_OBJECT_ALREADY_EXISTS {
                return Err(format!("adresse {cidr} sur {} : {r:?}", self.name));
            }
            let mut ifr = MIB_IPINTERFACE_ROW::default();
            InitializeIpInterfaceEntry(&mut ifr);
            ifr.Family = AF_INET;
            ifr.InterfaceLuid = self.luid;
            let r = GetIpInterfaceEntry(&mut ifr);
            if r != NO_ERROR {
                return Err(format!("interface {} : {r:?}", self.name));
            }
            ifr.NlMtu = mtu as u32;
            ifr.SitePrefixLength = 0; // exigé par SetIpInterfaceEntry pour IPv4
            let r = SetIpInterfaceEntry(&mut ifr);
            if r != NO_ERROR {
                return Err(format!("MTU {mtu} sur {} : {r:?}", self.name));
            }
        }
        Ok(())
    }

    /// Route vers un sous-réseau par l'adaptateur (lien direct, passerelle 0.0.0.0).
    pub fn route(&self, cidr: &str) -> Result<(), String> {
        let (ip, len) = parse(cidr)?;
        unsafe {
            let mut row = MIB_IPFORWARD_ROW2::default();
            InitializeIpForwardEntry(&mut row);
            row.InterfaceLuid = self.luid;
            row.DestinationPrefix = IP_ADDRESS_PREFIX { Prefix: sockaddr(ip), PrefixLength: len };
            row.NextHop = sockaddr(std::net::Ipv4Addr::UNSPECIFIED);
            row.Metric = 0;
            let r = CreateIpForwardEntry2(&row);
            if r != NO_ERROR && r != ERROR_OBJECT_ALREADY_EXISTS {
                return Err(format!("route {cidr} par {} : {r:?}", self.name));
            }
        }
        Ok(())
    }

    pub async fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        let p = self.rx.lock().await.recv().await.ok_or_else(|| std::io::Error::other(kconnect_i18n::tr("adaptateur Wintun fermé", "Wintun adapter closed")))?;
        let n = p.len().min(buf.len());
        buf[..n].copy_from_slice(&p[..n]);
        Ok(n)
    }

    /// Écriture d'un paquet IP (perdu si l'anneau est plein, comme sur un lien réel).
    pub fn write(&self, p: &[u8]) {
        let i = &self.inner;
        unsafe {
            let dst = (i.api.allocate_send)(i.session, p.len() as u32);
            if !dst.is_null() {
                std::ptr::copy_nonoverlapping(p.as_ptr(), dst, p.len());
                (i.api.send)(i.session, dst);
            }
        }
    }
}

/// Fil de lecture : vide l'anneau, puis attend l'événement de lecture (ou l'arrêt).
fn read_loop(i: &Inner, tx: &mpsc::Sender<Vec<u8>>) {
    unsafe {
        let ev = (i.api.read_event)(i.session);
        loop {
            let mut n = 0u32;
            let p = (i.api.receive)(i.session, &mut n);
            if !p.is_null() {
                let v = std::slice::from_raw_parts(p, n as usize).to_vec();
                (i.api.release_receive)(i.session, p);
                if tx.blocking_send(v).is_err() {
                    return;
                }
                continue;
            }
            if GetLastError() != ERROR_NO_MORE_ITEMS {
                tracing::warn!("Wintun : lecture arrêtée ({:?})", GetLastError());
                return;
            }
            let w = WaitForMultipleObjects(&[ev, i.quit], false, INFINITE);
            if w.0 != 0 {
                return; // arrêt demandé (ou erreur d'attente)
            }
        }
    }
}

impl Drop for Tun {
    fn drop(&mut self) {
        unsafe {
            let _ = SetEvent(self.inner.quit);
        }
        if let Some(h) = self.reader.take() {
            let _ = h.join();
        }
        let i = &self.inner;
        unsafe {
            (i.api.end_session)(i.session);
            (i.api.close_adapter)(i.adapter);
            let _ = CloseHandle(i.quit);
        }
    }
}
