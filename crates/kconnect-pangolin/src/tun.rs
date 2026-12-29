//! Interface TUN système (Linux, option) : le noyau route les sous-réseaux des sites vers
//! l'interface et tous les programmes du poste y accèdent. Exige CAP_NET_ADMIN (root, ou
//! `setcap cap_net_admin+ep`, ou un espace de noms utilisateur). Adresse et routes posées par
//! `ip` (iproute2). Sans cette option, kconnect reste entièrement en espace utilisateur.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use tokio::io::unix::AsyncFd;

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;

#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: libc::c_short,
    _pad: [u8; 22],
}

pub struct Tun {
    fd: AsyncFd<OwnedFd>,
    pub name: String,
}

impl Tun {
    pub fn open(name: &str) -> Result<Self, String> {
        if name.is_empty() || name.len() > 15 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(kconnect_i18n::tf!("nom d'interface TUN invalide : {name}", "invalid TUN interface name: {name}"));
        }
        let raw = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if raw < 0 {
            return Err(format!("/dev/net/tun : {}", std::io::Error::last_os_error()));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut req = IfReq { name: [0; 16], flags: IFF_TUN | IFF_NO_PI, _pad: [0; 22] };
        req.name[..name.len()].copy_from_slice(name.as_bytes());
        if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, &mut req) } < 0 {
            let e = std::io::Error::last_os_error();
            return Err(kconnect_i18n::tf!("création de {name} : {e} (CAP_NET_ADMIN requis)", "creating {name}: {e} (CAP_NET_ADMIN required)"));
        }
        let real = String::from_utf8_lossy(&req.name).trim_end_matches('\0').to_string();
        // SAFETY : `fd` est un OwnedFd ouvert ici, possédé par l'AsyncFd jusqu'à sa fermeture.
        let fd = unsafe { AsyncFd::register(fd) }.map_err(|e| e.to_string())?;
        Ok(Self { fd, name: real })
    }

    /// `ip addr add <cidr> dev <nom>` + `ip link set <nom> mtu <mtu> up`.
    pub fn configure(&self, cidr: &str, mtu: usize) -> Result<(), String> {
        ip(&["addr", "replace", cidr, "dev", &self.name])?;
        ip(&["link", "set", &self.name, "mtu", &mtu.to_string(), "up"])
    }

    pub fn route(&self, cidr: &str) -> Result<(), String> {
        ip(&["route", "replace", cidr, "dev", &self.name])
    }

    pub async fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let mut g = self.fd.readable().await?;
            match g.try_io(|f| {
                let n = unsafe { libc::read(f.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n as usize) }
            }) {
                Ok(r) => return r,
                Err(_) => continue,
            }
        }
    }

    /// Écriture d'un paquet IP (perdu si la file du noyau est pleine, comme sur un lien réel).
    pub fn write(&self, p: &[u8]) {
        let _ = unsafe { libc::write(self.fd.get_ref().as_raw_fd(), p.as_ptr().cast(), p.len()) };
    }
}

fn ip(args: &[&str]) -> Result<(), String> {
    let o = std::process::Command::new("ip").args(args).output().map_err(|e| format!("ip {} : {e}", args.join(" ")))?;
    if o.status.success() { Ok(()) } else { Err(format!("ip {} : {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim())) } 
}
