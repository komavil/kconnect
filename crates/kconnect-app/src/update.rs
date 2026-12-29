// SPDX-License-Identifier: AGPL-3.0-or-later
//! Mise à jour de kconnect depuis les releases GitHub (`komavil/kconnect`).
//!
//! - Recherche : `GET https://api.github.com/repos/komavil/kconnect/releases/latest` (version, notes,
//!   fichiers). Jamais sans l'accord de l'utilisateur : `Settings::update_check` vaut `None` tant qu'il n'a pas
//!   répondu (aucune requête), `Some(true)` = au démarrage puis toutes les 24 h, `Some(false)` = bouton seulement
//!   (une demande explicite). Aucune donnée de l'utilisateur n'est envoyée (en-tête `User-Agent: kconnect/<v>`).
//! - Téléchargement : le fichier qui correspond à la façon dont kconnect est installé ([`Mode`]) et `SHA256SUMS` de
//!   la même release ; l'empreinte SHA-256 du fichier est comparée avant toute installation. Adresses limitées à
//!   `github.com/komavil/kconnect/releases/download/…` (redirections vers les hôtes de fichiers de GitHub).
//! - Installation :
//!   - Windows installé : `kconnect-<v>-windows-x64-setup.exe /S`, après avoir renommé les fichiers en service
//!     (`.old`, Windows permet de renommer un exécutable lancé) ; nouvelle version lancée, ancienne fermée ;
//!     fichiers remis en place si l'installateur échoue ;
//!   - Windows portable : le `.zip` est déplié par-dessus le dossier de `kconnect.exe`, **sans jamais toucher à
//!     `kconnect-data/`** (connexions, coffre, réglages) ;
//!   - Linux : `.deb` (amd64 / arm64) ; la commande `sudo apt install …` est proposée (copie) ou lancée par
//!     `pkexec apt-get install`.
//!
//! La logique sans réseau ni interface (versions, choix du fichier, SHA256SUMS, dépliage du zip) est testée ici.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPO: &str = "komavil/kconnect";
const API_LATEST: &str = "https://api.github.com/repos/komavil/kconnect/releases/latest";
const DOWNLOAD_PREFIX: &str = "https://github.com/komavil/kconnect/releases/download/";
/// Plus gros fichier accepté (installateur Windows 0.2.5 : 36 Mo).
const MAX_SIZE: u64 = 300 * 1024 * 1024;
/// Intervalle des recherches automatiques.
pub const INTERVAL_SECS: i64 = 24 * 3600;
/// Hôtes autorisés pendant les redirections (API, page des fichiers, stockage des fichiers de GitHub).
const HOSTS: [&str; 4] = ["api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"];

/// Façon dont kconnect tourne : décide du fichier téléchargé et de l'installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Windows, installé par `setup.exe` (`%LOCALAPPDATA%\Programs\kconnect`).
    WindowsInstalled,
    /// Windows, zip portable (dossier `kconnect-data/` à côté de l'exécutable).
    WindowsPortable,
    /// Linux, paquet `.deb` (`/usr/bin/kconnect`) ; architecture Debian (`amd64`, `arm64`).
    Deb(&'static str),
    /// Autre cas (compilé depuis les sources, binaire déplacé…) : lien vers la page de la version seulement.
    Manual,
}

impl Mode {
    pub fn label(self) -> &'static str {
        use kconnect_i18n::tr;
        match self {
            Mode::WindowsInstalled => tr("Windows, installé (setup.exe)", "Windows, installed (setup.exe)"),
            Mode::WindowsPortable => tr("Windows, portable (.zip)", "Windows, portable (.zip)"),
            Mode::Deb("arm64") => tr("Linux, paquet .deb (arm64)", "Linux, .deb package (arm64)"),
            Mode::Deb(_) => tr("Linux, paquet .deb (amd64)", "Linux, .deb package (amd64)"),
            Mode::Manual => tr("autre (installation manuelle)", "other (manual install)"),
        }
    }
}

/// Architecture Debian de ce binaire.
pub fn deb_arch() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("amd64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }
}

/// Mode d'après le système, l'exécutable, le mode portable et le dossier d'installation par utilisateur.
pub fn detect_mode(os: &str, exe: &Path, portable: bool, local_app_data: Option<&Path>) -> Mode {
    match os {
        "windows" if portable => Mode::WindowsPortable,
        "windows" => {
            // chemins Windows lus comme du texte (la détection est testée aussi sous Linux)
            let e = exe.to_string_lossy();
            let parent = e.rfind(['\\', '/']).map(|i| &e[..i]);
            let installed = local_app_data.map(|d| format!("{}\\Programs\\kconnect", d.to_string_lossy().trim_end_matches(['\\', '/'])));
            match (parent, installed) {
                (Some(p), Some(i)) if same_dir(p, &i) => Mode::WindowsInstalled,
                _ => Mode::Manual,
            }
        }
        "linux" if !portable && exe == Path::new("/usr/bin/kconnect") => deb_arch().map(Mode::Deb).unwrap_or(Mode::Manual),
        _ => Mode::Manual,
    }
}

fn same_dir(a: &str, b: &str) -> bool {
    let n = |p: &str| p.replace('/', "\\").trim_end_matches('\\').to_lowercase();
    n(a) == n(b)
}

/// Mode de ce processus.
pub fn current_mode(portable: bool) -> Mode {
    let exe = std::env::current_exe().ok().map(|p| std::fs::canonicalize(&p).unwrap_or(p)).unwrap_or_default();
    let lad = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    detect_mode(std::env::consts::OS, &exe, portable, lad.as_deref())
}

/// Nom du fichier de la release pour ce mode (noms de `scripts/package.sh`).
pub fn asset_name(mode: Mode, version: &str) -> Option<String> {
    match mode {
        Mode::WindowsInstalled => Some(format!("kconnect-{version}-windows-x64-setup.exe")),
        Mode::WindowsPortable => Some(format!("kconnect-{version}-windows-x64-portable.zip")),
        Mode::Deb(arch) => Some(format!("kconnect_{version}_{arch}.deb")),
        Mode::Manual => None,
    }
}

/// Version SemVer 2.0 : trois nombres + identifiants de pré-version (métadonnées de construction `+…` ignorées).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub core: [u64; 3],
    pub pre: Vec<String>,
}

/// `v1.2.3`, `1.2.3-beta.1`, `1.2.3+build` ; `1.2` est lu 1.2.0. `None` si illisible.
pub fn parse_semver(v: &str) -> Option<SemVer> {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let v = v.split('+').next()?;
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let nums: Vec<u64> = core
        .split('.')
        .map(|x| if x.is_empty() || x.len() > 9 || !x.bytes().all(|b| b.is_ascii_digit()) { None } else { x.parse().ok() })
        .collect::<Option<_>>()?;
    if nums.is_empty() || nums.len() > 3 {
        return None;
    }
    let mut c = [0u64; 3];
    c[..nums.len()].copy_from_slice(&nums);
    let pre = match pre {
        Some(p) => {
            let ids: Vec<String> = p.split('.').map(String::from).collect();
            if ids.iter().any(|i| i.is_empty() || !i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) {
                return None;
            }
            ids
        }
        None => vec![],
    };
    Some(SemVer { core: c, pre })
}

/// Ordre SemVer 2.0 des pré-versions (§ 11) : sans pré-version > avec ; identifiants comparés un à un, les
/// numériques en nombres, numérique < alphanumérique ; à égalité, plus d'identifiants = plus récent.
fn cmp_pre(a: &[String], b: &[String]) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Equal,
        (true, false) => return Greater,
        (false, true) => return Less,
        _ => {}
    }
    for (x, y) in a.iter().zip(b) {
        let o = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(p), Ok(q)) => p.cmp(&q),
            (Ok(_), Err(_)) => Less,
            (Err(_), Ok(_)) => Greater,
            _ => x.cmp(y),
        };
        if o != Equal {
            return o;
        }
    }
    a.len().cmp(&b.len())
}

/// `a` est-elle strictement plus récente que `b` ? SemVer 2.0 complet : `1.0.0` > `1.0.0-beta.1`,
/// `1.0.0-beta.11` > `1.0.0-beta.2` (comme kom et kabel). Version illisible = jamais plus récente.
pub fn newer(a: &str, b: &str) -> bool {
    match (parse_semver(a), parse_semver(b)) {
        (Some(x), Some(y)) => x.core.cmp(&y.core).then_with(|| cmp_pre(&x.pre, &y.pre)) == std::cmp::Ordering::Greater,
        (Some(_), None) => true,
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Asset {
    pub name: String,
    pub url: String,
    pub size: u64,
}

/// Dernière version publiée (réponse de `releases/latest`, contrôlée).
#[derive(Debug, Clone, PartialEq)]
pub struct Release {
    pub version: String,
    pub notes: String,
    pub page: String,
    pub published: String,
    pub assets: Vec<Asset>,
}

impl Release {
    pub fn asset(&self, name: &str) -> Option<&Asset> {
        self.assets.iter().find(|a| a.name == name)
    }
}

fn is_safe_name(n: &str) -> bool {
    !n.is_empty() && n.len() < 200 && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) && !n.starts_with('.')
}

/// Lit la réponse JSON de l'API GitHub. Refuse un numéro de version mal formé, une page hors de github.com et
/// ignore les fichiers dont l'adresse n'est pas celle des releases de kconnect.
pub fn parse_release(json: &serde_json::Value) -> Option<Release> {
    let version = json.get("tag_name")?.as_str()?.trim_start_matches(['v', 'V']).to_string();
    let parts: Vec<&str> = version.split(['.', '-']).collect();
    let ok = parts.len() >= 3 && parts[..3].iter().all(|p| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit())) && is_safe_name(&version);
    let page = json.get("html_url")?.as_str()?.to_string();
    if !ok || !page.starts_with(&format!("https://github.com/{REPO}/releases/")) {
        return None;
    }
    let notes = json.get("body").and_then(|b| b.as_str()).unwrap_or("").chars().take(20_000).collect();
    let published = json.get("published_at").and_then(|b| b.as_str()).unwrap_or("").chars().take(10).collect();
    let assets = json
        .get("assets")
        .and_then(|a| a.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    let name = x.get("name")?.as_str()?.to_string();
                    let url = x.get("browser_download_url")?.as_str()?.to_string();
                    let size = x.get("size").and_then(|s| s.as_u64()).unwrap_or(0);
                    (is_safe_name(&name) && url == format!("{DOWNLOAD_PREFIX}v{version}/{name}")).then_some(Asset { name, url, size })
                })
                .collect()
        })
        .unwrap_or_default();
    Some(Release { version, notes, page, published, assets })
}

/// Empreinte SHA-256 (hex minuscule) de `name` dans un fichier `SHA256SUMS` (`<hex>  <nom>` ou `<hex> *<nom>`).
pub fn sum_for(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let (h, n) = l.trim().split_once(char::is_whitespace)?;
        let n = n.trim_start().trim_start_matches('*');
        (n == name && h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())).then(|| h.to_ascii_lowercase())
    })
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

// ------------------------------------------------------------------ zip portable ---

/// Fichiers d'un `.zip` (méthodes « stocké » et « deflate », CRC vérifié) : (chemin relatif sans le dossier de
/// tête, contenu). Refuse les chemins absolus, `..`, les lecteurs Windows et le zip64.
pub fn zip_entries(zip: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let u16_at = |o: usize| zip.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize).ok_or("zip tronqué");
    let u32_at = |o: usize| zip.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok_or("zip tronqué");
    let start = zip.len().saturating_sub(22 + 65_535);
    let eocd = (start..zip.len().saturating_sub(21)).rev().find(|&i| zip[i..i + 4] == [0x50, 0x4b, 0x05, 0x06]).ok_or("zip : fin de répertoire absente")?;
    let count = u16_at(eocd + 10)?;
    let mut p = u32_at(eocd + 16)? as usize;
    let mut out = Vec::with_capacity(count);
    let mut total = 0u64;
    for _ in 0..count {
        if u32_at(p)? != 0x0201_4b50 {
            return Err("zip : répertoire central illisible".into());
        }
        let method = u16_at(p + 10)?;
        let crc = u32_at(p + 16)?;
        let csize = u32_at(p + 20)?;
        let usize_ = u32_at(p + 24)?;
        let (nlen, xlen, clen) = (u16_at(p + 28)?, u16_at(p + 30)?, u16_at(p + 32)?);
        let local = u32_at(p + 42)? as usize;
        let name = String::from_utf8_lossy(zip.get(p + 46..p + 46 + nlen).ok_or("zip tronqué")?).replace('\\', "/");
        p += 46 + nlen + xlen + clen;
        if csize == u32::MAX || usize_ == u32::MAX || local == u32::MAX as usize {
            return Err("zip64 non pris en charge".into());
        }
        if name.ends_with('/') {
            continue;
        }
        let rel = safe_rel(&name).ok_or_else(|| format!("zip : chemin refusé : {name}"))?;
        total += usize_ as u64;
        if total > MAX_SIZE {
            return Err("zip : contenu trop gros".into());
        }
        if u32_at(local)? != 0x0403_4b50 {
            return Err("zip : en-tête local illisible".into());
        }
        let data_at = local + 30 + u16_at(local + 26)? + u16_at(local + 28)?;
        let raw = zip.get(data_at..data_at + csize as usize).ok_or("zip tronqué")?;
        let data = match method {
            0 => raw.to_vec(),
            8 => {
                let mut v = Vec::with_capacity(usize_ as usize);
                flate2::read::DeflateDecoder::new(raw).take(usize_ as u64 + 1).read_to_end(&mut v).map_err(|e| format!("zip : {e}"))?;
                v
            }
            m => return Err(format!("zip : méthode {m} non prise en charge")),
        };
        let mut h = flate2::Crc::new();
        h.update(&data);
        if data.len() != usize_ as usize || h.sum() != crc {
            return Err(format!("zip : {name} corrompu"));
        }
        if let Some(rel) = rel {
            out.push((rel, data));
        }
    }
    Ok(out)
}

/// Chemin relatif sûr, sans le dossier de tête du zip (`kconnect-<v>-windows-x64-portable/`).
/// `None` = chemin refusé ; `Some(None)` = le dossier de tête lui-même (ignoré).
fn safe_rel(name: &str) -> Option<Option<String>> {
    if name.starts_with('/') || name.contains(':') {
        return None;
    }
    let parts: Vec<&str> = name.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    if parts.contains(&"..") {
        return None;
    }
    match parts.as_slice() {
        [] | [_] => Some(None),
        [_, rest @ ..] => Some(Some(rest.join("/"))),
    }
}

/// Déplie le zip portable dans `dir` (dossier de `kconnect.exe`). Les fichiers sous `kconnect-data/` ne sont
/// jamais écrits (données de l'utilisateur), sauf s'ils n'existent pas encore. Un fichier remplacé est d'abord
/// renommé en `<nom>.old` (Windows autorise le renommage d'un exécutable lancé) ; en cas d'erreur tout est remis
/// en place. Renvoie les fichiers écrits.
pub fn apply_portable(dir: &Path, entries: &[(String, Vec<u8>)]) -> Result<Vec<String>, String> {
    let mut moved: Vec<PathBuf> = vec![];
    let mut written: Vec<String> = vec![];
    let res = (|| {
        for (rel, data) in entries {
            let target = dir.join(rel);
            let data_dir = rel == "kconnect-data" || rel.starts_with("kconnect-data/");
            if data_dir && target.exists() {
                continue;
            }
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p).map_err(|e| format!("{} : {e}", p.display()))?;
            }
            if target.exists() {
                let old = old_path(&target);
                let _ = std::fs::remove_file(&old);
                std::fs::rename(&target, &old).map_err(|e| format!("{} : {e}", target.display()))?;
                moved.push(target.clone());
            }
            std::fs::write(&target, data).map_err(|e| format!("{} : {e}", target.display()))?;
            written.push(rel.clone());
        }
        Ok::<(), String>(())
    })();
    if let Err(e) = res {
        for rel in &written {
            let _ = std::fs::remove_file(dir.join(rel));
        }
        for t in moved {
            let _ = std::fs::rename(old_path(&t), &t);
        }
        return Err(e);
    }
    Ok(written)
}

fn old_path(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_os_string();
    s.push(".old");
    PathBuf::from(s)
}

/// Au démarrage : supprime les `*.old` laissés par une mise à jour Windows dans le dossier de l'exécutable.
pub fn cleanup_old_files() {
    let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)) else { return };
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.ends_with(".old") && (n.starts_with("kconnect") || n.ends_with(".dll.old") || n.ends_with(".txt.old")) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

/// Commande de mise à jour à copier sous Linux.
pub fn apt_command(deb: &Path) -> String {
    format!("sudo apt install '{}'", deb.display().to_string().replace('\'', "'\\''"))
}

// ---------------------------------------------------------------------- réseau ---

fn client() -> Result<reqwest::blocking::Client, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // même fournisseur que le reste de kconnect (ring, voir kconnect-pangolin et kconnect-rdp)
    #[allow(deprecated)]
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let policy = reqwest::redirect::Policy::custom(|a| {
        let ok = a.url().scheme() == "https" && a.url().host_str().is_some_and(|h| HOSTS.contains(&h));
        if !ok || a.previous().len() > 5 { a.error("redirection refusée") } else { a.follow() }
    });
    reqwest::blocking::Client::builder()
        .use_preconfigured_tls(cfg)
        .redirect(policy)
        .user_agent(format!("kconnect/{VERSION}"))
        .connect_timeout(std::time::Duration::from_secs(15))
        .timeout(std::time::Duration::from_secs(600))
        .build()
        .map_err(|e| e.to_string())
}

fn http_err(e: reqwest::Error) -> String {
    let mut s = e.to_string();
    let mut src = std::error::Error::source(&e);
    while let Some(x) = src {
        s.push_str(" : ");
        s.push_str(&x.to_string());
        src = x.source();
    }
    s
}

fn get(c: &reqwest::blocking::Client, url: &str, progress: Option<&AtomicU64>, limit: u64) -> Result<Vec<u8>, String> {
    let mut r = c.get(url).header("Accept", if url == API_LATEST { "application/vnd.github+json" } else { "application/octet-stream" }).send().map_err(http_err)?;
    if !r.status().is_success() {
        return Err(kconnect_i18n::tf!("{url} : HTTP {}", "{url}: HTTP {}", r.status().as_u16()));
    }
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = r.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() as u64 > limit {
            return Err(kconnect_i18n::tr("fichier trop gros", "file too large").into());
        }
        if let Some(p) = progress {
            p.store(out.len() as u64, Ordering::Relaxed);
        }
    }
    Ok(out)
}

fn fetch_latest() -> Result<Release, String> {
    let c = client()?;
    let body = get(&c, API_LATEST, None, 4 * 1024 * 1024)?;
    let v: serde_json::Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    parse_release(&v).ok_or_else(|| kconnect_i18n::tr("réponse GitHub inattendue", "unexpected GitHub reply").into())
}

/// Télécharge `asset` et `SHA256SUMS`, compare l'empreinte et écrit le fichier dans `dir`.
fn download_verified(rel: &Release, asset: &Asset, dir: &Path, progress: &AtomicU64) -> Result<PathBuf, String> {
    let c = client()?;
    let sums_asset = rel.asset("SHA256SUMS").ok_or_else(|| kconnect_i18n::tr("SHA256SUMS absent de la release : installation refusée", "SHA256SUMS missing from the release: install refused").to_string())?;
    let sums = String::from_utf8_lossy(&get(&c, &sums_asset.url, None, 1024 * 1024)?).to_string();
    let want = sum_for(&sums, &asset.name).ok_or_else(|| kconnect_i18n::tf!("{} absent de SHA256SUMS : installation refusée", "{} missing from SHA256SUMS: install refused", asset.name))?;
    let data = get(&c, &asset.url, Some(progress), MAX_SIZE)?;
    let got = sha256_hex(&data);
    if got != want {
        return Err(kconnect_i18n::tf!("empreinte SHA-256 différente ({got} au lieu de {want}) : fichier supprimé", "SHA-256 mismatch ({got} instead of {want}): file discarded"));
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("{} : {e}", dir.display()))?;
    let path = dir.join(&asset.name);
    crate_atomic_write(&path, &data)?;
    Ok(path)
}

fn crate_atomic_write(path: &Path, data: &[u8]) -> Result<(), String> {
    let tmp = old_path(path).with_extension("part");
    std::fs::write(&tmp, data).map_err(|e| format!("{} : {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{} : {e}", path.display()))
}

// --------------------------------------------------------------- état partagé ---

/// Étape en cours (fil de fond -> interface).
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Step {
    #[default]
    Idle,
    Checking,
    Downloading,
    Installing,
    /// Fichier téléchargé et vérifié (Linux : commande à lancer).
    Ready(PathBuf),
    /// Installé ; relancer kconnect pour utiliser la nouvelle version.
    Installed,
}

#[derive(Default)]
pub struct Shared {
    pub step: Step,
    pub release: Option<Release>,
    pub error: Option<String>,
    /// Horodatage de la dernière recherche réussie (à reporter dans les réglages).
    pub checked_at: Option<i64>,
    /// Nouvelle version lancée : l'interface doit se fermer.
    pub quit: bool,
}

#[derive(Clone, Default)]
pub struct Updater {
    pub shared: Arc<Mutex<Shared>>,
    pub got: Arc<AtomicU64>,
    busy: Arc<AtomicBool>,
}

impl Updater {
    pub fn busy(&self) -> bool {
        self.busy.load(Ordering::Relaxed)
    }

    fn run(&self, ctx: Option<egui::Context>, f: impl FnOnce(&Updater) + Send + 'static) {
        if self.busy.swap(true, Ordering::Relaxed) {
            return;
        }
        let me = self.clone();
        let _ = std::thread::Builder::new().name("kconnect-maj".into()).spawn(move || {
            f(&me);
            me.busy.store(false, Ordering::Relaxed);
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    fn set(&self, f: impl FnOnce(&mut Shared)) {
        if let Ok(mut s) = self.shared.lock() {
            f(&mut s);
        }
    }

    /// Recherche la dernière version (demande de l'utilisateur ou recherche automatique autorisée).
    pub fn check(&self, ctx: Option<egui::Context>) {
        self.set(|s| {
            s.step = Step::Checking;
            s.error = None;
        });
        self.run(ctx, |u| {
            let r = fetch_latest();
            u.set(|s| {
                s.step = Step::Idle;
                match r {
                    Ok(rel) => {
                        s.release = Some(rel);
                        s.checked_at = Some(chrono::Utc::now().timestamp());
                    }
                    Err(e) => s.error = Some(e),
                }
            });
        });
    }

    /// Télécharge, vérifie et installe la mise à jour pour `mode`. `dir` = dossier des téléchargements.
    pub fn install(&self, ctx: Option<egui::Context>, mode: Mode, dir: PathBuf) {
        let Some(rel) = self.shared.lock().ok().and_then(|s| s.release.clone()) else { return };
        let Some(asset) = asset_name(mode, &rel.version).and_then(|n| rel.asset(&n).cloned()) else {
            self.set(|s| s.error = Some(kconnect_i18n::tr("aucun fichier de cette release ne convient à cette installation", "no file of this release fits this installation").into()));
            return;
        };
        self.got.store(0, Ordering::Relaxed);
        self.set(|s| {
            s.step = Step::Downloading;
            s.error = None;
        });
        self.run(ctx, move |u| {
            let r = download_verified(&rel, &asset, &dir, &u.got).and_then(|path| {
                u.set(|s| s.step = Step::Installing);
                install_file(mode, &path)
            });
            u.set(|s| match r {
                Ok(Done::Ready(p)) => s.step = Step::Ready(p),
                Ok(Done::Relaunched) => {
                    s.step = Step::Installed;
                    s.quit = true;
                }
                Err(e) => {
                    s.step = Step::Idle;
                    s.error = Some(e);
                }
            });
        });
    }

    /// Linux : `pkexec apt-get install -y <deb>` (fenêtre d'authentification du système).
    pub fn pkexec_install(&self, ctx: Option<egui::Context>, deb: PathBuf) {
        self.set(|s| {
            s.step = Step::Installing;
            s.error = None;
        });
        self.run(ctx, move |u| {
            let r = std::process::Command::new("pkexec").arg("apt-get").arg("install").arg("-y").arg(&deb).output();
            u.set(|s| match r {
                Ok(o) if o.status.success() => s.step = Step::Installed,
                Ok(o) => {
                    s.step = Step::Ready(deb.clone());
                    let err = String::from_utf8_lossy(&o.stderr);
                    let last = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").to_string();
                    s.error = Some(kconnect_i18n::tf!("pkexec apt-get : code {} {last}", "pkexec apt-get: code {} {last}", o.status.code().unwrap_or(-1)));
                }
                Err(e) => {
                    s.step = Step::Ready(deb.clone());
                    s.error = Some(format!("pkexec : {e}"));
                }
            });
        });
    }
}

enum Done {
    Ready(PathBuf),
    Relaunched,
}

fn install_file(mode: Mode, path: &Path) -> Result<Done, String> {
    match mode {
        Mode::Deb(_) => Ok(Done::Ready(path.to_path_buf())),
        Mode::WindowsPortable => {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let dir = exe.parent().ok_or("exe")?.to_path_buf();
            let zip = std::fs::read(path).map_err(|e| e.to_string())?;
            let entries = zip_entries(&zip)?;
            if !entries.iter().any(|(n, _)| n == "kconnect.exe") {
                return Err("zip : kconnect.exe absent".into());
            }
            apply_portable(&dir, &entries)?;
            relaunch(&dir.join("kconnect.exe"))?;
            Ok(Done::Relaunched)
        }
        Mode::WindowsInstalled => {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let dir = exe.parent().ok_or("exe")?.to_path_buf();
            // fichiers en service renommés (l'installateur réécrit kconnect.exe, kconnect-webview.exe, DLL)
            let mut names = vec!["kconnect.exe".to_string()];
            if let Ok(list) = std::fs::read_to_string(dir.join("kconnect-files.txt")) {
                names.extend(list.lines().map(str::trim).filter(|n| is_safe_name(n)).map(String::from));
            }
            let mut moved = vec![];
            for n in &names {
                let p = dir.join(n);
                if p.exists() {
                    let old = old_path(&p);
                    let _ = std::fs::remove_file(&old);
                    if std::fs::rename(&p, &old).is_ok() {
                        moved.push(p);
                    }
                }
            }
            let st = std::process::Command::new(path).arg("/S").status();
            let ok = matches!(&st, Ok(s) if s.success()) && dir.join("kconnect.exe").exists();
            if !ok {
                for p in moved {
                    let _ = std::fs::remove_file(&p);
                    let _ = std::fs::rename(old_path(&p), &p);
                }
                return Err(match st {
                    Ok(s) => kconnect_i18n::tf!("installateur : code {}", "installer: code {}", s.code().unwrap_or(-1)),
                    Err(e) => kconnect_i18n::tf!("installateur : {e}", "installer: {e}"),
                });
            }
            relaunch(&dir.join("kconnect.exe"))?;
            Ok(Done::Relaunched)
        }
        Mode::Manual => Err("mode manuel".into()),
    }
}

/// Lance `exe` (nouvelle version) ; l'interface se ferme ensuite.
pub fn relaunch(exe: &Path) -> Result<(), String> {
    std::process::Command::new(exe).spawn().map(|_| ()).map_err(|e| kconnect_i18n::tf!("relance de {} : {e}", "restarting {}: {e}", exe.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn versions() {
        assert!(newer("0.2.10", "0.2.9"));
        assert!(newer("v0.3.0", "0.2.6"));
        assert!(!newer("0.2.6", "0.2.6"));
        assert!(!newer("0.2.5", "0.2.6"));
        assert!(!newer("0.2.6-beta.1", "0.2.6"));
        assert!(newer("1.0", "0.9.9"));
    }

    /// Régression : la version finale était vue égale à sa pré-version (suffixe ignoré), donc jamais proposée
    /// à qui avait installé la pré-version.
    #[test]
    fn versions_semver_pre_versions() {
        assert!(newer("0.0.1", "0.0.1-alpha"));
        assert!(newer("0.0.2-alpha", "0.0.1-alpha"));
        assert!(newer("0.0.2-alpha", "0.0.1"));
        assert!(!newer("0.0.1-alpha", "0.0.1-alpha"));
        assert!(newer("1.0.0", "1.0.0-beta.1"), "version finale > pré-version");
        assert!(newer("v0.2.7", "0.2.7-rc.1"));
        assert!(!newer("1.0.0-beta.1", "1.0.0"));
        assert!(newer("1.0.0-beta.2", "1.0.0-beta.1"));
        assert!(newer("1.0.0-beta.11", "1.0.0-beta.2"), "identifiants numériques comparés en nombres");
        assert!(newer("1.0.0-rc.1", "1.0.0-beta.9"));
        assert!(newer("1.0.0-alpha.1", "1.0.0-alpha"), "plus d'identifiants = plus récent");
        assert!(newer("1.0.0-alpha.beta", "1.0.0-alpha.1"), "alphanumérique > numérique");
        assert!(!newer("1.0.0+build.5", "1.0.0"), "métadonnées de construction ignorées");
        assert!(!newer("latest", "0.2.6"));
        assert!(newer("0.2.7", "illisible"));
        assert_eq!(parse_semver("1.2.3-beta..1"), None);
        assert_eq!(parse_semver("1.2.3.4"), None);
        assert_eq!(parse_semver("0.2.6-beta.1").unwrap(), SemVer { core: [0, 2, 6], pre: vec!["beta".into(), "1".into()] });
    }

    #[test]
    fn choix_du_fichier() {
        assert_eq!(asset_name(Mode::WindowsInstalled, "0.2.7").unwrap(), "kconnect-0.2.7-windows-x64-setup.exe");
        assert_eq!(asset_name(Mode::WindowsPortable, "0.2.7").unwrap(), "kconnect-0.2.7-windows-x64-portable.zip");
        assert_eq!(asset_name(Mode::Deb("amd64"), "0.2.7").unwrap(), "kconnect_0.2.7_amd64.deb");
        assert_eq!(asset_name(Mode::Deb("arm64"), "0.2.7").unwrap(), "kconnect_0.2.7_arm64.deb");
        assert_eq!(asset_name(Mode::Manual, "0.2.7"), None);
    }

    #[test]
    fn detection_du_mode() {
        let lad = Path::new(r"C:\Users\u\AppData\Local");
        assert_eq!(detect_mode("windows", Path::new(r"C:\Users\u\AppData\Local\Programs\kconnect\kconnect.exe"), false, Some(lad)), Mode::WindowsInstalled);
        assert_eq!(detect_mode("windows", Path::new(r"E:\kconnect\kconnect.exe"), true, Some(lad)), Mode::WindowsPortable);
        assert_eq!(detect_mode("windows", Path::new(r"E:\outils\kconnect.exe"), false, Some(lad)), Mode::Manual);
        if let Some(a) = deb_arch() {
            assert_eq!(detect_mode("linux", Path::new("/usr/bin/kconnect"), false, None), Mode::Deb(a));
        }
        assert_eq!(detect_mode("linux", Path::new("/home/u/kconnect/target/release/kconnect"), false, None), Mode::Manual);
        assert_eq!(detect_mode("linux", Path::new("/usr/bin/kconnect"), true, None), Mode::Manual);
    }

    fn reponse() -> serde_json::Value {
        let dl = |n: &str| format!("https://github.com/komavil/kconnect/releases/download/v0.2.7/{n}");
        json!({
            "tag_name": "v0.2.7",
            "html_url": "https://github.com/komavil/kconnect/releases/tag/v0.2.7",
            "published_at": "2027-01-10T08:00:00Z",
            "body": "## Added\n- update section",
            "assets": [
                {"name": "kconnect_0.2.7_amd64.deb", "browser_download_url": dl("kconnect_0.2.7_amd64.deb"), "size": 11},
                {"name": "SHA256SUMS", "browser_download_url": dl("SHA256SUMS"), "size": 5},
                {"name": "evil.exe", "browser_download_url": "https://example.org/evil.exe", "size": 1},
                {"name": "../x", "browser_download_url": dl("../x"), "size": 1}
            ]
        })
    }

    #[test]
    fn lecture_de_la_release() {
        let r = parse_release(&reponse()).unwrap();
        assert_eq!(r.version, "0.2.7");
        assert_eq!(r.published, "2027-01-10");
        assert!(r.notes.contains("update section"));
        let noms: Vec<&str> = r.assets.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(noms, ["kconnect_0.2.7_amd64.deb", "SHA256SUMS"], "fichiers hors des releases de kconnect ignorés");
        let mut bad = reponse();
        bad["tag_name"] = json!("v0.2.7; rm -rf /");
        assert!(parse_release(&bad).is_none());
        let mut bad = reponse();
        bad["html_url"] = json!("https://example.org/");
        assert!(parse_release(&bad).is_none());
    }

    #[test]
    fn sha256sums() {
        let h = sha256_hex(b"abc");
        assert_eq!(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let sums = format!("{h}  kconnect_0.2.7_amd64.deb\n{}  *kconnect-0.2.7-windows-x64-setup.exe\n", "A".repeat(64));
        assert_eq!(sum_for(&sums, "kconnect_0.2.7_amd64.deb").unwrap(), h);
        assert_eq!(sum_for(&sums, "kconnect-0.2.7-windows-x64-setup.exe").unwrap(), "a".repeat(64));
        assert_eq!(sum_for(&sums, "kconnect_0.2.7_arm64.deb"), None);
        assert_eq!(sum_for("zz  x\n", "x"), None);
    }

    /// Zip « stocké » minimal (tests ; le zip publié est en deflate, lu par la même fonction).
    fn zip_stored(files: &[(&str, &[u8])]) -> Vec<u8> {
        let (mut out, mut cd) = (Vec::new(), Vec::new());
        for (name, data) in files {
            let mut h = flate2::Crc::new();
            h.update(data);
            let off = out.len() as u32;
            let n = name.as_bytes();
            out.extend_from_slice(&[0x50, 0x4b, 3, 4, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            for v in [h.sum(), data.len() as u32, data.len() as u32] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            out.extend_from_slice(&(n.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(n);
            out.extend_from_slice(data);
            cd.extend_from_slice(&[0x50, 0x4b, 1, 2, 20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            for v in [h.sum(), data.len() as u32, data.len() as u32] {
                cd.extend_from_slice(&v.to_le_bytes());
            }
            cd.extend_from_slice(&(n.len() as u16).to_le_bytes());
            cd.extend_from_slice(&[0; 12]);
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(n);
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&[0x50, 0x4b, 5, 6, 0, 0, 0, 0]);
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out
    }

    #[test]
    fn zip_portable_garde_les_donnees() {
        let z = zip_stored(&[
            ("kconnect-0.2.7-windows-x64-portable/kconnect.exe", b"NEW-EXE"),
            ("kconnect-0.2.7-windows-x64-portable/wintun.dll", b"NEW-DLL"),
            ("kconnect-0.2.7-windows-x64-portable/kconnect-data/README.txt", b"NEW-README"),
            ("kconnect-0.2.7-windows-x64-portable/kconnect-data/connections.json", b"{}"),
        ]);
        let entries = zip_entries(&z).unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].0, "kconnect.exe");
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("kconnect.exe"), b"OLD-EXE").unwrap();
        std::fs::create_dir_all(d.path().join("kconnect-data")).unwrap();
        std::fs::write(d.path().join("kconnect-data/connections.json"), b"MES CONNEXIONS").unwrap();
        let w = apply_portable(d.path(), &entries).unwrap();
        assert_eq!(w, ["kconnect.exe", "wintun.dll", "kconnect-data/README.txt"]);
        assert_eq!(std::fs::read(d.path().join("kconnect.exe")).unwrap(), b"NEW-EXE");
        assert_eq!(std::fs::read(d.path().join("kconnect.exe.old")).unwrap(), b"OLD-EXE");
        assert_eq!(std::fs::read(d.path().join("kconnect-data/connections.json")).unwrap(), b"MES CONNEXIONS", "données de l'utilisateur intactes");
    }

    #[test]
    fn zip_refuse_les_chemins_dangereux() {
        for bad in ["top/../../evil.exe", "/etc/passwd", "top/C:/x.exe", "top/a/../../b"] {
            let z = zip_stored(&[(bad, b"x")]);
            assert!(zip_entries(&z).is_err(), "{bad} accepté");
        }
        let mut z = zip_stored(&[("top/kconnect.exe", b"abcdef")]);
        let i = z.windows(6).position(|w| w == b"abcdef").unwrap();
        z[i] = b'X';
        assert!(zip_entries(&z).unwrap_err().contains("corrompu"));
    }

    #[test]
    fn zip_deflate_python() {
        // zip produit par `python3 -m zipfile -c` (deflate), comme le zip portable publié
        let z = include_bytes!("../tests/fixtures/portable-deflate.zip");
        let e = zip_entries(z).unwrap();
        let exe = e.iter().find(|(n, _)| n == "kconnect.exe").unwrap();
        assert_eq!(exe.1, b"kconnect test payload\n".repeat(200));
        assert!(e.iter().any(|(n, _)| n == "kconnect-data/README.txt"));
    }

    #[test]
    fn retour_arriere_si_erreur() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("kconnect.exe"), b"OLD").unwrap();
        // « bloc » est un fichier : le dossier « bloc/ » ne peut pas être créé -> tout est remis en place
        std::fs::write(d.path().join("bloc"), b"").unwrap();
        let entries = vec![("kconnect.exe".to_string(), b"NEW".to_vec()), ("bloc/wintun.dll".to_string(), b"DLL".to_vec())];
        assert!(apply_portable(d.path(), &entries).is_err());
        assert_eq!(std::fs::read(d.path().join("kconnect.exe")).unwrap(), b"OLD");
        assert!(!d.path().join("kconnect.exe.old").exists());
    }

    #[test]
    fn commande_apt() {
        assert_eq!(apt_command(Path::new("/home/u/.local/share/kconnect/updates/kconnect_0.2.7_amd64.deb")), "sudo apt install '/home/u/.local/share/kconnect/updates/kconnect_0.2.7_amd64.deb'");
        assert_eq!(apt_command(Path::new("/tmp/l'x.deb")), "sudo apt install '/tmp/l'\\''x.deb'");
    }

    /// Essai réel, lancé à la main (`cargo test -p kconnect --lib essai_reel -- --ignored`) : API GitHub, TLS,
    /// redirection vers l'hôte des fichiers, SHA256SUMS et empreinte du .deb amd64 de la dernière release.
    /// Rien n'est installé.
    #[test]
    #[ignore]
    fn essai_reel_github() {
        let rel = fetch_latest().unwrap();
        eprintln!("dernière version : {} ({}), {} fichiers", rel.version, rel.published, rel.assets.len());
        let name = asset_name(Mode::Deb("amd64"), &rel.version).unwrap();
        let asset = rel.asset(&name).cloned().unwrap();
        let d = tempfile::tempdir().unwrap();
        let got = AtomicU64::new(0);
        let p = download_verified(&rel, &asset, d.path(), &got).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().len(), asset.size);
        eprintln!("{} : {} octets, SHA-256 conforme", p.display(), asset.size);
    }
}
