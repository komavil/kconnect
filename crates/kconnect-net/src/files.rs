//! Systèmes de fichiers distants (SFTP, FTP, FTPS explicite/implicite) derrière un trait
//! commun, transferts avec reprise, progression et annulation.
//!
//! FTPS : certificat vérifié par les autorités publiques (webpki-roots) ; sinon, épinglage
//! de l'empreinte SHA-256 (fichier `known_certs` du dossier de données, une ligne
//! `hôte:port sha256:<hex>`), validé par l'utilisateur au premier contact comme une clé d'hôte SSH.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use sha2::{Digest, Sha256};
use suppaftp::list::File as FtpFile;
use suppaftp::tokio::{AsyncRustlsConnector, AsyncRustlsFtpStream};
use suppaftp::tokio_rustls::rustls;
use suppaftp::types::FileType;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::ssh::SshSession;

const CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub is_link: bool,
    pub size: u64,
    pub modified: Option<SystemTime>,
    pub permissions: Option<u32>,
}

#[derive(Debug, thiserror::Error)]
pub enum FsError {
    #[error("{p}{0}", p = kconnect_i18n::tr("E/S locale : ", "local I/O: "))]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Remote(String),
    #[error("{}", kconnect_i18n::tr("transfert annulé", "transfer cancelled"))]
    Cancelled,
    #[error("{}", kconnect_i18n::tf!("certificat TLS inconnu pour {}:{} ({})", "unknown TLS certificate for {}:{} ({})", .host, .port, .fingerprint))]
    CertUnknown { host: String, port: u16, fingerprint: String },
    #[error("{}", kconnect_i18n::tf!("ATTENTION : le certificat TLS de {}:{} a changé ({})", "WARNING: the TLS certificate of {}:{} has changed ({})", .host, .port, .fingerprint))]
    CertChanged { host: String, port: u16, fingerprint: String },
}

impl From<russh_sftp::client::error::Error> for FsError {
    fn from(e: russh_sftp::client::error::Error) -> Self {
        FsError::Remote(format!("SFTP : {e}"))
    }
}

impl From<suppaftp::FtpError> for FsError {
    fn from(e: suppaftp::FtpError) -> Self {
        FsError::Remote(format!("FTP : {e}"))
    }
}

/// Progression partagée avec l'interface (compteurs atomiques) et demande d'annulation.
#[derive(Debug, Default)]
pub struct Progress {
    pub done: AtomicU64,
    pub total: AtomicU64,
    pub cancel: AtomicBool,
}

impl Progress {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
    fn check(&self) -> Result<(), FsError> {
        if self.cancel.load(Ordering::Relaxed) { Err(FsError::Cancelled) } else { Ok(()) }
    }
}

/// Joint un chemin distant POSIX.
pub fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() || dir == "." {
        name.to_string()
    } else if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// Parent d'un chemin distant POSIX (« / » reste « / »).
pub fn parent(path: &str) -> String {
    let t = path.trim_end_matches('/');
    if t.is_empty() && path.starts_with('/') {
        return "/".into();
    }
    match t.rfind('/') {
        Some(0) => "/".into(),
        Some(i) => t[..i].into(),
        None => ".".into(),
    }
}

#[async_trait]
pub trait RemoteFs: Send {
    fn kind(&self) -> &'static str;
    async fn home(&mut self) -> Result<String, FsError>;
    async fn list(&mut self, path: &str) -> Result<Vec<Entry>, FsError>;
    /// Taille d'un fichier distant (`None` s'il n'existe pas).
    async fn size(&mut self, path: &str) -> Result<Option<u64>, FsError>;
    async fn mkdir(&mut self, path: &str) -> Result<(), FsError>;
    async fn remove_file(&mut self, path: &str) -> Result<(), FsError>;
    async fn remove_dir(&mut self, path: &str) -> Result<(), FsError>;
    async fn rename(&mut self, from: &str, to: &str) -> Result<(), FsError>;
    /// Télécharge `remote` vers `local` ; avec `resume`, reprend à la taille du fichier local.
    async fn download(&mut self, remote: &str, local: &Path, resume: bool, p: &Progress) -> Result<u64, FsError>;
    /// Envoie `local` vers `remote` ; avec `resume`, reprend à la taille du fichier distant.
    async fn upload(&mut self, local: &Path, remote: &str, resume: bool, p: &Progress) -> Result<u64, FsError>;
    async fn close(&mut self);
}

async fn local_len(p: &Path) -> u64 {
    tokio::fs::metadata(p).await.map(|m| m.len()).unwrap_or(0)
}

async fn pump<R, W>(r: &mut R, w: &mut W, p: &Progress) -> Result<u64, FsError>
where
    R: tokio::io::AsyncRead + Unpin + ?Sized,
    W: tokio::io::AsyncWrite + Unpin + ?Sized,
{
    let mut buf = vec![0u8; CHUNK];
    let mut n_total = 0u64;
    loop {
        p.check()?;
        let n = r.read(&mut buf).await.map_err(|e| FsError::Remote(kconnect_i18n::tf!("lecture : {e}", "read: {e}")))?;
        if n == 0 {
            break;
        }
        w.write_all(&buf[..n]).await.map_err(|e| FsError::Remote(kconnect_i18n::tf!("écriture : {e}", "write: {e}")))?;
        n_total += n as u64;
        p.done.fetch_add(n as u64, Ordering::Relaxed);
    }
    w.flush().await.map_err(|e| FsError::Remote(kconnect_i18n::tf!("écriture : {e}", "write: {e}")))?;
    Ok(n_total)
}

// ------------------------------------------------------------------ SFTP ---

pub struct SftpFs {
    sftp: SftpSession,
    _ssh: Option<Arc<SshSession>>,
}

impl SftpFs {
    /// Ouvre le sous-système SFTP sur une session SSH existante (onglet terminal compris).
    pub async fn open(ssh: Arc<SshSession>) -> Result<Self, FsError> {
        let sftp = ssh.sftp().await.map_err(|e| FsError::Remote(e.to_string()))?;
        Ok(Self { sftp, _ssh: Some(ssh) })
    }
}

#[async_trait]
impl RemoteFs for SftpFs {
    fn kind(&self) -> &'static str {
        "SFTP"
    }
    async fn home(&mut self) -> Result<String, FsError> {
        Ok(self.sftp.canonicalize(".").await?.to_string())
    }
    async fn list(&mut self, path: &str) -> Result<Vec<Entry>, FsError> {
        let mut out = vec![];
        for e in self.sftp.read_dir(path).await? {
            let name = e.file_name().to_string();
            if name == "." || name == ".." {
                continue;
            }
            let m = e.metadata();
            let is_link = m.is_symlink();
            let mut is_dir = m.is_dir();
            if is_link {
                // suit le lien pour savoir s'il mène à un dossier
                if let Ok(t) = self.sftp.metadata(join(path, &name)).await {
                    is_dir = t.is_dir();
                }
            }
            out.push(Entry {
                name,
                is_dir,
                is_link,
                size: m.size.unwrap_or(0),
                modified: m.mtime.map(|t| UNIX_EPOCH + Duration::from_secs(t as u64)),
                permissions: m.permissions,
            });
        }
        sort_entries(&mut out);
        Ok(out)
    }
    async fn size(&mut self, path: &str) -> Result<Option<u64>, FsError> {
        match self.sftp.metadata(path).await {
            Ok(m) => Ok(Some(m.size.unwrap_or(0))),
            Err(_) => Ok(None),
        }
    }
    async fn mkdir(&mut self, path: &str) -> Result<(), FsError> {
        Ok(self.sftp.create_dir(path).await?)
    }
    async fn remove_file(&mut self, path: &str) -> Result<(), FsError> {
        Ok(self.sftp.remove_file(path).await?)
    }
    async fn remove_dir(&mut self, path: &str) -> Result<(), FsError> {
        Ok(self.sftp.remove_dir(path).await?)
    }
    async fn rename(&mut self, from: &str, to: &str) -> Result<(), FsError> {
        Ok(self.sftp.rename(from, to).await?)
    }
    async fn download(&mut self, remote: &str, local: &Path, resume: bool, p: &Progress) -> Result<u64, FsError> {
        let total = self.sftp.metadata(remote).await?.size.unwrap_or(0);
        let offset = if resume { local_len(local).await.min(total) } else { 0 };
        p.total.store(total, Ordering::Relaxed);
        p.done.store(offset, Ordering::Relaxed);
        let mut rf = self.sftp.open_with_flags(remote, OpenFlags::READ).await?;
        rf.seek(std::io::SeekFrom::Start(offset)).await.map_err(|e| FsError::Remote(e.to_string()))?;
        let mut lf = if offset > 0 {
            tokio::fs::OpenOptions::new().append(true).open(local).await?
        } else {
            tokio::fs::File::create(local).await?
        };
        let n = pump(&mut rf, &mut lf, p).await?;
        let _ = rf.shutdown().await;
        Ok(offset + n)
    }
    async fn upload(&mut self, local: &Path, remote: &str, resume: bool, p: &Progress) -> Result<u64, FsError> {
        let total = local_len(local).await;
        let offset = if resume { self.size(remote).await?.unwrap_or(0).min(total) } else { 0 };
        p.total.store(total, Ordering::Relaxed);
        p.done.store(offset, Ordering::Relaxed);
        let mut lf = tokio::fs::File::open(local).await?;
        lf.seek(std::io::SeekFrom::Start(offset)).await?;
        let flags = if offset > 0 { OpenFlags::WRITE } else { OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE };
        let mut rf = self.sftp.open_with_flags(remote, flags).await?;
        rf.seek(std::io::SeekFrom::Start(offset)).await.map_err(|e| FsError::Remote(e.to_string()))?;
        let n = pump(&mut lf, &mut rf, p).await?;
        rf.shutdown().await.map_err(|e| FsError::Remote(e.to_string()))?;
        Ok(offset + n)
    }
    async fn close(&mut self) {
        let _ = self.sftp.close().await;
    }
}

fn sort_entries(v: &mut [Entry]) {
    v.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
}

// ------------------------------------------------------------------- FTP ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FtpSecurity {
    Plain,
    /// AUTH TLS sur le port 21 (FTPES).
    Explicit,
    /// TLS dès la connexion (port 990).
    Implicit,
}

#[derive(Debug, Clone)]
pub enum CertPolicy {
    /// Autorités publiques, sinon empreinte connue dans ce fichier.
    Store(PathBuf),
    /// Empreinte imposée (« sha256:<hex> »).
    Pinned(String),
}

#[derive(Clone)]
pub struct FtpTarget {
    pub host: String,
    pub port: u16,
    pub security: FtpSecurity,
    pub username: String,
    pub password: Zeroizing<String>,
    pub cert: CertPolicy,
    pub passive: bool,
}

pub fn cert_fingerprint(der: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(der)))
}

/// Cherche l'empreinte enregistrée pour hôte:port dans `known_certs`.
pub fn known_cert(path: &Path, host: &str, port: u16) -> Option<String> {
    let key = format!("{host}:{port}");
    std::fs::read_to_string(path).ok()?.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        (it.next()? == key).then(|| it.next().map(str::to_string)).flatten()
    })
}

/// Enregistre (ou remplace) l'empreinte de hôte:port.
pub fn remember_cert(path: &Path, host: &str, port: u16, fingerprint: &str) -> std::io::Result<()> {
    let key = format!("{host}:{port}");
    let mut lines: Vec<String> = std::fs::read_to_string(path).unwrap_or_default().lines().filter(|l| l.split_whitespace().next() != Some(&key)).map(str::to_string).collect();
    lines.push(format!("{key} {fingerprint}"));
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(path, lines.join("\n") + "\n")
}

#[derive(Debug)]
struct PinVerifier {
    webpki: Arc<rustls::client::WebPkiServerVerifier>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    pinned: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
    changed: Arc<AtomicBool>,
}

impl rustls::client::danger::ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let fp = cert_fingerprint(end_entity.as_ref());
        *self.seen.lock().unwrap() = Some(fp.clone());
        if let Some(p) = &self.pinned {
            if p.eq_ignore_ascii_case(&fp) {
                return Ok(rustls::client::danger::ServerCertVerified::assertion());
            }
            self.changed.store(true, Ordering::Relaxed);
            return Err(rustls::Error::General(kconnect_i18n::tr("empreinte de certificat différente", "certificate fingerprint mismatch").into()));
        }
        self.webpki.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

pub struct FtpFs {
    ftp: AsyncRustlsFtpStream,
    target: FtpTarget,
}

impl FtpFs {
    fn tls(target: &FtpTarget) -> Result<(AsyncRustlsConnector, Arc<Mutex<Option<String>>>, Arc<AtomicBool>), FsError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| FsError::Remote(format!("TLS : {e}")))?;
        let pinned = match &target.cert {
            CertPolicy::Pinned(p) => Some(p.clone()),
            CertPolicy::Store(path) => known_cert(path, &target.host, target.port),
        };
        let seen = Arc::new(Mutex::new(None));
        let changed = Arc::new(AtomicBool::new(false));
        let verifier = PinVerifier { webpki, provider: provider.clone(), pinned, seen: seen.clone(), changed: changed.clone() };
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| FsError::Remote(format!("TLS : {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        let connector = suppaftp::tokio_rustls::TlsConnector::from(Arc::new(cfg));
        Ok((AsyncRustlsConnector::from(connector), seen, changed))
    }

    pub async fn connect(target: FtpTarget) -> Result<Self, FsError> {
        let addr = format!("{}:{}", target.host, target.port);
        let tls_err = |e: suppaftp::FtpError, seen: &Arc<Mutex<Option<String>>>, changed: &AtomicBool| -> FsError {
            match (&e, seen.lock().unwrap().clone()) {
                (suppaftp::FtpError::SecureError(_), Some(fp)) => {
                    if changed.load(Ordering::Relaxed) {
                        FsError::CertChanged { host: target.host.clone(), port: target.port, fingerprint: fp }
                    } else {
                        FsError::CertUnknown { host: target.host.clone(), port: target.port, fingerprint: fp }
                    }
                }
                _ => e.into(),
            }
        };
        let mut ftp = match target.security {
            FtpSecurity::Plain => AsyncRustlsFtpStream::connect(&addr).await?,
            FtpSecurity::Explicit => {
                let (c, seen, changed) = Self::tls(&target)?;
                let s = AsyncRustlsFtpStream::connect(&addr).await?;
                s.into_secure(c, &target.host).await.map_err(|e| tls_err(e, &seen, &changed))?
            }
            FtpSecurity::Implicit => {
                let (c, seen, changed) = Self::tls(&target)?;
                AsyncRustlsFtpStream::connect_secure_implicit(&addr, c, &target.host).await.map_err(|e| tls_err(e, &seen, &changed))?
            }
        };
        ftp.login(target.username.as_str(), target.password.as_str()).await?;
        ftp.transfer_type(FileType::Binary).await?;
        if !target.passive {
            ftp = ftp.active_mode(Duration::from_secs(30));
        }
        Ok(Self { ftp, target })
    }

    /// Nouvelle connexion avec les mêmes paramètres (une par transfert, comme FileZilla).
    pub async fn reconnect(&self) -> Result<Self, FsError> {
        Self::connect(self.target.clone()).await
    }

    async fn reset(&mut self) {
        if let Ok(fresh) = Self::connect(self.target.clone()).await {
            let mut old = std::mem::replace(self, fresh);
            let _ = tokio::time::timeout(Duration::from_secs(2), old.ftp.quit()).await;
        }
    }

    pub fn welcome(&self) -> Option<&str> {
        self.ftp.get_welcome_msg()
    }
}

fn ftp_entry(f: &FtpFile) -> Entry {
    Entry {
        name: f.name().to_string(),
        is_dir: f.is_directory(),
        is_link: f.is_symlink(),
        size: f.size() as u64,
        modified: Some(f.modified()),
        permissions: None,
    }
}

#[async_trait]
impl RemoteFs for FtpFs {
    fn kind(&self) -> &'static str {
        match self.target.security {
            FtpSecurity::Plain => "FTP",
            FtpSecurity::Explicit => "FTPES",
            FtpSecurity::Implicit => "FTPS",
        }
    }
    async fn home(&mut self) -> Result<String, FsError> {
        Ok(self.ftp.pwd().await?)
    }
    async fn list(&mut self, path: &str) -> Result<Vec<Entry>, FsError> {
        let mut out: Vec<Entry> = match self.ftp.mlsd(Some(path)).await {
            Ok(lines) => lines.iter().filter_map(|l| FtpFile::from_mlsx_line(l).ok()).map(|f| ftp_entry(&f)).collect(),
            Err(_) => {
                let lines = self.ftp.list(Some(path)).await?;
                lines.iter().filter_map(|l| FtpFile::from_posix_line(l).or_else(|_| FtpFile::from_dos_line(l)).ok()).map(|f| ftp_entry(&f)).collect()
            }
        };
        out.retain(|e| e.name != "." && e.name != "..");
        sort_entries(&mut out);
        Ok(out)
    }
    async fn size(&mut self, path: &str) -> Result<Option<u64>, FsError> {
        match self.ftp.size(path).await {
            Ok(n) => Ok(Some(n as u64)),
            Err(suppaftp::FtpError::UnexpectedResponse(_)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    async fn mkdir(&mut self, path: &str) -> Result<(), FsError> {
        Ok(self.ftp.mkdir(path).await?)
    }
    async fn remove_file(&mut self, path: &str) -> Result<(), FsError> {
        Ok(self.ftp.rm(path).await?)
    }
    async fn remove_dir(&mut self, path: &str) -> Result<(), FsError> {
        Ok(self.ftp.rmdir(path).await?)
    }
    async fn rename(&mut self, from: &str, to: &str) -> Result<(), FsError> {
        Ok(self.ftp.rename(from, to).await?)
    }
    async fn download(&mut self, remote: &str, local: &Path, resume: bool, p: &Progress) -> Result<u64, FsError> {
        let total = self.size(remote).await?.ok_or_else(|| FsError::Remote(kconnect_i18n::tf!("{remote} : introuvable", "{remote}: not found")))?;
        let offset = if resume { local_len(local).await.min(total) } else { 0 };
        p.total.store(total, Ordering::Relaxed);
        p.done.store(offset, Ordering::Relaxed);
        if offset == total && total > 0 {
            return Ok(total);
        }
        let mut lf = if offset > 0 {
            self.ftp.resume_transfer(offset as usize).await?;
            tokio::fs::OpenOptions::new().append(true).open(local).await?
        } else {
            tokio::fs::File::create(local).await?
        };
        let mut s = self.ftp.retr_as_stream(remote).await?;
        let r = pump(&mut s, &mut lf, p).await;
        match r {
            Ok(n) => {
                s.finish().await?;
                Ok(offset + n)
            }
            Err(e) => {
                // Transfert interrompu : on ferme le canal de données et on rouvre une
                // connexion de contrôle propre (évite les réponses 225/226/426 désynchronisées).
                drop(s);
                self.reset().await;
                Err(e)
            }
        }
    }
    async fn upload(&mut self, local: &Path, remote: &str, resume: bool, p: &Progress) -> Result<u64, FsError> {
        let total = local_len(local).await;
        let offset = if resume { self.size(remote).await?.unwrap_or(0).min(total) } else { 0 };
        p.total.store(total, Ordering::Relaxed);
        p.done.store(offset, Ordering::Relaxed);
        if offset == total && total > 0 {
            return Ok(total);
        }
        let mut lf = tokio::fs::File::open(local).await?;
        let mut s = if offset > 0 {
            lf.seek(std::io::SeekFrom::Start(offset)).await?;
            self.ftp.append_with_stream(remote).await?
        } else {
            self.ftp.put_with_stream(remote).await?
        };
        let r = pump(&mut lf, &mut s, p).await;
        match r {
            Ok(n) => {
                s.finish().await?;
                Ok(offset + n)
            }
            Err(e) => {
                // Transfert interrompu : on ferme le canal de données et on rouvre une
                // connexion de contrôle propre (évite les réponses 225/226/426 désynchronisées).
                drop(s);
                self.reset().await;
                Err(e)
            }
        }
    }
    async fn close(&mut self) {
        let _ = self.ftp.quit().await;
    }
}

// --------------------------------------------------------- fichiers locaux ---

/// Liste un dossier local (panneau de gauche).
pub fn list_local(dir: &Path) -> std::io::Result<Vec<Entry>> {
    let mut out = vec![];
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let ft = e.file_type()?;
        let meta = std::fs::metadata(e.path()).or_else(|_| e.metadata())?;
        #[cfg(unix)]
        let perms = {
            use std::os::unix::fs::PermissionsExt;
            Some(meta.permissions().mode())
        };
        #[cfg(not(unix))]
        let perms = None;
        out.push(Entry {
            name: e.file_name().to_string_lossy().into_owned(),
            is_dir: meta.is_dir(),
            is_link: ft.is_symlink(),
            size: if meta.is_dir() { 0 } else { meta.len() },
            modified: meta.modified().ok(),
            permissions: perms,
        });
    }
    sort_entries(&mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chemins() {
        assert_eq!(join("/home/a", "b"), "/home/a/b");
        assert_eq!(join("/", "b"), "/b");
        assert_eq!(parent("/home/a/"), "/home");
        assert_eq!(parent("/home"), "/");
        assert_eq!(parent("/"), "/");
    }

    #[test]
    fn fichier_known_certs() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("known_certs");
        assert_eq!(known_cert(&p, "h", 21), None);
        remember_cert(&p, "h", 21, "sha256:aa").unwrap();
        remember_cert(&p, "g", 990, "sha256:bb").unwrap();
        remember_cert(&p, "h", 21, "sha256:cc").unwrap();
        assert_eq!(known_cert(&p, "h", 21).as_deref(), Some("sha256:cc"));
        assert_eq!(known_cert(&p, "g", 990).as_deref(), Some("sha256:bb"));
    }
}
