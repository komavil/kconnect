//! Sauvegarde de l'application : fichier `.kbak` chiffré qui contient **tout l'état** de kconnect
//! (norme commune `docs/norme-sauvegarde-applis.md` du workspace, format binaire `.kbak` v1).
//!
//! Ce n'est pas l'export du coffre (Paramètres › Coffre › Exporter) : l'export ne contient que les secrets,
//! la sauvegarde remet le dossier de données **exactement** dans son état (connexions, dossiers, identifiants,
//! clés, coffre chiffré tel quel, réglages, known_hosts, certificats acceptés, journaux, données de l'onglet
//! Web hors caches, secrets du trousseau système en mode trousseau).
//!
//! Format (octets, dans l'ordre) :
//! 1. `KBAK1\n` ;
//! 2. en-tête JSON sur une ligne terminée par `\n` : `format`, `app`, `version`, `created`, `host`, `sha256`
//!    (archive tar.zst en clair), `kdf` (scrypt, `log_n` 15, `r` 8, `p` 1, sel de 16 octets en base64),
//!    `cipher` (AES-256-GCM, nonce de 12 octets en base64) ;
//! 3. l'archive tar + zstd chiffrée AES-256-GCM (étiquette de 16 octets en fin), clé = scrypt(phrase de passe),
//!    données associées = les octets exacts de la ligne d'en-tête sans le `\n`.
//!
//! Dans le tar : `manifest.json` en premier, puis `data/files/<chemin relatif au dossier de données>` et, en mode
//! trousseau, `data/keyring.json` (secrets du trousseau système, chiffrés avec le reste de l'archive) et
//! `data/external-keys.json` (fichiers de clés privées importées par référence, hors du dossier de données).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use kconnect_i18n::{tf, tr};

pub const MAGIC: &[u8; 6] = b"KBAK1\n";
pub const APP: &str = "kconnect";
/// Version installée (celle du workspace).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const EXTENSION: &str = "kbak";
/// Paramètres scrypt imposés par la norme (N = 2^15, r = 8, p = 1).
pub const SCRYPT_LOG_N: u8 = 15;
pub const SCRYPT_R: u32 = 8;
pub const SCRYPT_P: u32 = 1;
/// Préfixe des éléments copiés depuis le dossier de données.
pub const FILES_PREFIX: &str = "data/files/";
/// Secrets du trousseau système (mode trousseau seulement).
pub const KEYRING_ITEM: &str = "data/keyring.json";
/// Fichiers de clés privées importées « par référence » (hors du dossier de données) : chemin d'origine et contenu.
pub const EXTERNAL_KEYS_ITEM: &str = "data/external-keys.json";
/// Dossier (dans le dossier de données) des sauvegardes faites automatiquement avant une restauration.
pub const PRE_RESTORE_DIR: &str = "appbackup-pre-restore";
/// Dossier de travail (téléchargements, préparation d'une restauration) ; jamais sauvegardé.
pub const WORK_DIR: &str = ".appbackup-tmp";
/// Secret : phrase de passe des sauvegardes planifiées (coffre ou trousseau).
pub const SECRET_PASSPHRASE: &str = "backup:passphrase";
/// Secret : mot de passe de la destination SFTP.
pub const SECRET_SFTP_PASSWORD: &str = "backup:sftp-password";

/// Taille maximale d'une archive en clair (protection contre une archive piégée).
const MAX_PLAIN: u64 = 4 << 30;
const MAX_HEADER: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("{}", tr("ce fichier n'est pas une sauvegarde .kbak (signature KBAK1 absente)", "this file is not a .kbak backup (no KBAK1 signature)"))]
    Magic,
    #[error("{}", tf!("en-tête de sauvegarde invalide : {}", "invalid backup header: {}", .0))]
    Header(String),
    #[error("{}", tf!("sauvegarde d'une autre application (« {} »), pas de kconnect", "backup of another application (\"{}\"), not kconnect", .0))]
    OtherApp(String),
    #[error("{}", tf!("sauvegarde faite par kconnect {} : plus récente que la version installée ({}) ; installez au moins la {}", "backup made by kconnect {}: newer than the installed version ({}); install at least {}", .backup, .installed, .backup))]
    NewerVersion { backup: String, installed: String },
    #[error("{}", tr("phrase de passe incorrecte ou fichier altéré (déchiffrement AES-256-GCM refusé)", "wrong passphrase or tampered file (AES-256-GCM decryption refused)"))]
    Decrypt,
    #[error("{}", tf!("intégrité : {}", "integrity: {}", .0))]
    Integrity(String),
    #[error("{}", tf!("archive : {}", "archive: {}", .0))]
    Archive(String),
    #[error("{}", tf!("E/S : {}", "I/O: {}", .0))]
    Io(#[from] std::io::Error),
    #[error("{}", tr("aléa système indisponible", "system randomness unavailable"))]
    Random,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfInfo {
    pub name: String,
    pub log_n: u8,
    pub r: u32,
    pub p: u32,
    pub salt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CipherInfo {
    pub name: String,
    pub nonce: String,
}

/// Génération des numéros de version, écrite dans l'en-tête. Les numéros sont repartis de 0.0.1-alpha : un fichier sans
/// ce champ (génération 0) vient d'une version d'avant et se restaure quel que soit son numéro.
pub const GENERATION: u32 = 1;

/// En-tête lisible (ordre des champs = ordre de la norme).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub format: u32,
    /// Génération de la numérotation ([`GENERATION`]) ; absente = 0.
    #[serde(default)]
    pub generation: u32,
    pub app: String,
    pub version: String,
    pub created: String,
    pub host: String,
    pub sha256: String,
    pub kdf: KdfInfo,
    pub cipher: CipherInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFile {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub app: String,
    pub version: String,
    pub created: String,
    pub host: String,
    pub files: Vec<ManifestFile>,
}

/// Un élément de l'archive (chemin dans le tar, contenu).
#[derive(Clone, PartialEq, Eq)]
pub struct Item {
    pub path: String,
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for Item {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Item({}, {} octets)", self.path, self.bytes.len())
    }
}

/// Métadonnées d'une nouvelle sauvegarde.
#[derive(Debug, Clone)]
pub struct Meta {
    pub version: String,
    /// RFC 3339 avec le décalage local (`2026-12-26T10:00:00+01:00`).
    pub created: String,
    pub host: String,
}

impl Meta {
    /// Maintenant, sur ce poste, avec la version installée.
    pub fn now() -> Self {
        Self { version: VERSION.into(), created: chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false), host: hostname() }
    }

    /// Nom normé du fichier : `kconnect-<hôte>-<AAAAMMJJ-HHMMSS>-v<version>.kbak`.
    pub fn file_name(&self) -> String {
        let stamp = chrono::DateTime::parse_from_rfc3339(&self.created)
            .map(|d| d.format("%Y%m%d-%H%M%S").to_string())
            .unwrap_or_else(|_| chrono::Local::now().format("%Y%m%d-%H%M%S").to_string());
        format!("{APP}-{}-{stamp}-v{}.{EXTENSION}", self.host, self.version)
    }
}

/// Sauvegarde déchiffrée et vérifiée.
#[derive(Debug, Clone)]
pub struct Decoded {
    pub header: Header,
    pub manifest: Manifest,
    pub items: Vec<Item>,
}

impl Decoded {
    /// Fichiers du dossier de données (chemin relatif, taille).
    pub fn data_files(&self) -> Vec<(String, u64)> {
        self.items.iter().filter_map(|i| i.path.strip_prefix(FILES_PREFIX).map(|p| (p.to_string(), i.bytes.len() as u64))).collect()
    }

    /// Secrets du trousseau système contenus dans la sauvegarde (mode trousseau).
    pub fn keyring(&self) -> Result<Option<BTreeMap<String, String>>, BackupError> {
        match self.items.iter().find(|i| i.path == KEYRING_ITEM) {
            None => Ok(None),
            Some(i) => serde_json::from_slice(&i.bytes).map(Some).map_err(|e| BackupError::Archive(format!("{KEYRING_ITEM} : {e}"))),
        }
    }
}

/// Nom d'hôte du poste, réduit aux caractères sûrs dans un nom de fichier (minuscules, `a-z0-9.-_`).
pub fn hostname() -> String {
    let raw = host_raw();
    sanitize_host(&raw)
}

fn host_raw() -> String {
    #[cfg(windows)]
    {
        if let Ok(h) = std::env::var("COMPUTERNAME") {
            return h;
        }
    }
    #[cfg(unix)]
    {
        for p in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
            if let Ok(h) = std::fs::read_to_string(p)
                && !h.trim().is_empty()
            {
                return h.trim().to_string();
            }
        }
    }
    std::env::var("HOSTNAME").unwrap_or_default()
}

pub fn sanitize_host(raw: &str) -> String {
    let s: String = raw
        .trim()
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '-' })
        .collect();
    let s = s.trim_matches(|c| c == '-' || c == '.').to_string();
    if s.is_empty() { "poste".into() } else { s }
}

fn hex_sha256(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn random<const N: usize>() -> Result<[u8; N], BackupError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| BackupError::Random)?;
    Ok(b)
}

fn derive(passphrase: &str, salt: &[u8], log_n: u8, r: u32, p: u32) -> Result<Zeroizing<[u8; 32]>, BackupError> {
    let params = scrypt::Params::new(log_n, r, p).map_err(|e| BackupError::Header(format!("scrypt : {e}")))?;
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(passphrase.as_bytes(), salt, &params, key.as_mut()).map_err(|e| BackupError::Header(format!("scrypt : {e}")))?;
    Ok(key)
}

/// Version « a.b.c » en triplet comparable (suffixe de pré-version ignoré).
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let core = v.trim().trim_start_matches('v').split(['-', '+']).next()?;
    let mut it = core.split('.').map(|x| x.parse::<u64>().ok());
    let t = (it.next()??, it.next().unwrap_or(Some(0))?, it.next().unwrap_or(Some(0))?);
    if it.next().is_some() {
        return None;
    }
    Some(t)
}

/// Ordre SemVer 2.0 de deux versions (0.0.1-alpha < 0.0.1-beta < 0.0.1 ; métadonnées `+…` ignorées) ; `None` si illisible.
pub fn compare_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering::*;
    fn pre(v: &str) -> Option<&str> {
        v.trim().split('+').next()?.split_once('-').map(|(_, p)| p)
    }
    let core = parse_version(a)?.cmp(&parse_version(b)?);
    Some(core.then_with(|| match (pre(a), pre(b)) {
        (None, None) => Equal,
        (None, Some(_)) => Greater,
        (Some(_), None) => Less,
        (Some(x), Some(y)) => {
            let (mut x, mut y) = (x.split('.'), y.split('.'));
            loop {
                let o = match (x.next(), y.next()) {
                    (None, None) => return Equal,
                    (None, Some(_)) => Less,
                    (Some(_), None) => Greater,
                    (Some(p), Some(q)) => match (p.parse::<u64>(), q.parse::<u64>()) {
                        (Ok(p), Ok(q)) => p.cmp(&q),
                        (Ok(_), Err(_)) => Less,
                        (Err(_), Ok(_)) => Greater,
                        _ => p.cmp(q),
                    },
                };
                if o != Equal {
                    return o;
                }
            }
        }
    }))
}

// ---------------------------------------------------------------- écriture ---

/// Construit le fichier `.kbak` complet.
pub fn encode(items: &[Item], meta: &Meta, passphrase: &str) -> Result<Vec<u8>, BackupError> {
    if passphrase.is_empty() {
        return Err(BackupError::Header(tr("phrase de passe vide", "empty passphrase").into()));
    }
    let mut seen = BTreeSet::new();
    for i in items {
        check_item_path(&i.path)?;
        if !seen.insert(i.path.as_str()) {
            return Err(BackupError::Archive(tf!("élément en double : {}", "duplicate item: {}", i.path)));
        }
    }
    let manifest = Manifest {
        app: APP.into(),
        version: meta.version.clone(),
        created: meta.created.clone(),
        host: meta.host.clone(),
        files: items.iter().map(|i| ManifestFile { path: i.path.clone(), size: i.bytes.len() as u64, sha256: hex_sha256(&i.bytes) }).collect(),
    };
    let mtime = chrono::DateTime::parse_from_rfc3339(&meta.created).map(|d| d.timestamp().max(0) as u64).unwrap_or(0);
    let mut tar = tar::Builder::new(Vec::new());
    let mj = serde_json::to_vec_pretty(&manifest).map_err(|e| BackupError::Archive(e.to_string()))?;
    append(&mut tar, "manifest.json", &mj, mtime)?;
    for i in items {
        append(&mut tar, &i.path, &i.bytes, mtime)?;
    }
    let tar = Zeroizing::new(tar.into_inner()?);
    let zst = Zeroizing::new(ruzstd::encoding::compress_to_vec(&tar[..], ruzstd::encoding::CompressionLevel::Fastest));
    let salt = random::<16>()?;
    let nonce = random::<12>()?;
    let header = Header {
        format: 1,
        generation: GENERATION,
        app: APP.into(),
        version: meta.version.clone(),
        created: meta.created.clone(),
        host: meta.host.clone(),
        sha256: hex_sha256(&zst),
        kdf: KdfInfo { name: "scrypt".into(), log_n: SCRYPT_LOG_N, r: SCRYPT_R, p: SCRYPT_P, salt: B64.encode(salt) },
        cipher: CipherInfo { name: "AES-256-GCM".into(), nonce: B64.encode(nonce) },
    };
    let line = serde_json::to_string(&header).map_err(|e| BackupError::Header(e.to_string()))?;
    let key = derive(passphrase, &salt, SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| BackupError::Header("AES".into()))?;
    let ct = cipher
        .encrypt(nonce.as_slice().try_into().map_err(|_| BackupError::Header("nonce".into()))?, Payload { msg: &zst, aad: line.as_bytes() })
        .map_err(|_| BackupError::Header(tr("chiffrement", "encryption").into()))?;
    let mut out = Vec::with_capacity(MAGIC.len() + line.len() + 1 + ct.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(line.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&ct);
    Ok(out)
}

fn append(tar: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8], mtime: u64) -> Result<(), BackupError> {
    let mut h = tar::Header::new_gnu();
    h.set_size(data.len() as u64);
    h.set_mode(0o600);
    h.set_mtime(mtime);
    h.set_entry_type(tar::EntryType::Regular);
    tar.append_data(&mut h, path, data).map_err(|e| BackupError::Archive(format!("{path} : {e}")))
}

/// Chemin d'élément accepté : relatif, séparateurs `/`, sans `..`, sous `data/` (ou `manifest.json`).
fn check_item_path(p: &str) -> Result<(), BackupError> {
    let bad = || BackupError::Archive(tf!("chemin refusé : {}", "path refused: {}", p));
    if !p.starts_with("data/") || p.contains('\\') || p.contains('\0') || p.ends_with('/') {
        return Err(bad());
    }
    if p.split('/').any(|c| c.is_empty() || c == "." || c == ".." || c.contains(':')) {
        return Err(bad());
    }
    Ok(())
}

// ----------------------------------------------------------------- lecture ---

/// Lit et contrôle l'en-tête lisible, sans phrase de passe. Renvoie l'en-tête, la ligne exacte et le
/// décalage du contenu chiffré.
pub fn read_header(bytes: &[u8]) -> Result<(Header, &[u8], usize), BackupError> {
    if bytes.len() < MAGIC.len() || &bytes[..MAGIC.len()] != MAGIC {
        return Err(BackupError::Magic);
    }
    let rest = &bytes[MAGIC.len()..];
    let end = rest.iter().take(MAX_HEADER).position(|&b| b == b'\n').ok_or_else(|| BackupError::Header(tr("ligne d'en-tête absente ou trop longue", "header line missing or too long").into()))?;
    let line = &rest[..end];
    let header: Header = serde_json::from_slice(line).map_err(|e| BackupError::Header(e.to_string()))?;
    Ok((header, line, MAGIC.len() + end + 1))
}

/// Contrôles de l'en-tête : format, application, version ≤ installée, algorithmes.
pub fn check_header(h: &Header, installed: &str) -> Result<(), BackupError> {
    if h.format != 1 {
        return Err(BackupError::Header(tf!("format {} inconnu (attendu : 1)", "unknown format {} (expected: 1)", h.format)));
    }
    if h.app != APP {
        return Err(BackupError::OtherApp(h.app.clone()));
    }
    if h.generation > GENERATION {
        return Err(BackupError::Header(tf!("génération {} inconnue (attendue : {} au plus)", "unknown generation {} (expected: {} at most)", h.generation, GENERATION)));
    }
    match compare_versions(&h.version, installed) {
        Some(o) if o.is_le() || h.generation < GENERATION => {}
        Some(_) => return Err(BackupError::NewerVersion { backup: h.version.clone(), installed: installed.into() }),
        _ => return Err(BackupError::Header(tf!("version illisible : {}", "unreadable version: {}", h.version))),
    }
    if h.kdf.name != "scrypt" || !(10..=20).contains(&h.kdf.log_n) || !(1..=32).contains(&h.kdf.r) || !(1..=16).contains(&h.kdf.p) {
        return Err(BackupError::Header(tr("dérivation de clé non prise en charge", "unsupported key derivation").into()));
    }
    if h.cipher.name != "AES-256-GCM" {
        return Err(BackupError::Header(tf!("chiffrement {} non pris en charge", "unsupported cipher {}", h.cipher.name)));
    }
    if h.sha256.len() != 64 || !h.sha256.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(BackupError::Header("sha256".into()));
    }
    Ok(())
}

/// Déchiffre et vérifie entièrement une sauvegarde : signature, en-tête, version, AES-256-GCM (en-tête en
/// données associées), sha256 de l'archive, manifeste en premier, sha256 et taille de chaque élément.
pub fn decode(bytes: &[u8], passphrase: &str, installed: &str) -> Result<Decoded, BackupError> {
    let (header, line, off) = read_header(bytes)?;
    check_header(&header, installed)?;
    let salt = B64.decode(&header.kdf.salt).map_err(|e| BackupError::Header(format!("salt : {e}")))?;
    let nonce = B64.decode(&header.cipher.nonce).map_err(|e| BackupError::Header(format!("nonce : {e}")))?;
    if salt.len() != 16 || nonce.len() != 12 {
        return Err(BackupError::Header(tr("sel ou nonce de mauvaise taille", "salt or nonce of wrong size").into()));
    }
    let key = derive(passphrase, &salt, header.kdf.log_n, header.kdf.r, header.kdf.p)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| BackupError::Header("AES".into()))?;
    let zst = Zeroizing::new(
        cipher
            .decrypt(nonce.as_slice().try_into().map_err(|_| BackupError::Header("nonce".into()))?, Payload { msg: &bytes[off..], aad: line })
            .map_err(|_| BackupError::Decrypt)?,
    );
    if hex_sha256(&zst) != header.sha256.to_ascii_lowercase() {
        return Err(BackupError::Integrity(tr("sha256 de l'archive différent de l'en-tête", "archive sha256 differs from the header").into()));
    }
    let mut dec = ruzstd::decoding::StreamingDecoder::new(&zst[..]).map_err(|e| BackupError::Archive(format!("zstd : {e}")))?;
    let mut tar_bytes = Zeroizing::new(Vec::new());
    (&mut dec).take(MAX_PLAIN + 1).read_to_end(&mut tar_bytes).map_err(|e| BackupError::Archive(format!("zstd : {e}")))?;
    if tar_bytes.len() as u64 > MAX_PLAIN {
        return Err(BackupError::Archive(tr("archive trop grande", "archive too large").into()));
    }
    let mut archive = tar::Archive::new(&tar_bytes[..]);
    let mut manifest: Option<Manifest> = None;
    let mut items: Vec<Item> = vec![];
    for (n, entry) in archive.entries().map_err(|e| BackupError::Archive(e.to_string()))?.enumerate() {
        let mut e = entry.map_err(|e| BackupError::Archive(e.to_string()))?;
        if e.header().entry_type() != tar::EntryType::Regular {
            return Err(BackupError::Archive(tr("élément qui n'est pas un fichier ordinaire", "item that is not a regular file").into()));
        }
        let path = e.path().map_err(|e| BackupError::Archive(e.to_string()))?.to_string_lossy().replace('\\', "/");
        let mut data = vec![];
        e.read_to_end(&mut data).map_err(|e| BackupError::Archive(e.to_string()))?;
        if n == 0 {
            if path != "manifest.json" {
                return Err(BackupError::Archive(tr("manifest.json n'est pas le premier élément", "manifest.json is not the first item").into()));
            }
            manifest = Some(serde_json::from_slice(&data).map_err(|e| BackupError::Archive(format!("manifest.json : {e}")))?);
            continue;
        }
        check_item_path(&path)?;
        items.push(Item { path, bytes: data });
    }
    let manifest = manifest.ok_or_else(|| BackupError::Archive(tr("manifest.json absent", "manifest.json missing").into()))?;
    if manifest.app != header.app || manifest.version != header.version || manifest.created != header.created || manifest.host != header.host {
        return Err(BackupError::Integrity(tr("manifeste et en-tête ne correspondent pas", "manifest and header do not match").into()));
    }
    if manifest.files.len() != items.len() {
        return Err(BackupError::Integrity(tf!("{} élément(s) au manifeste, {} dans l'archive", "{} item(s) in the manifest, {} in the archive", manifest.files.len(), items.len())));
    }
    let by_path: BTreeMap<&str, &Item> = items.iter().map(|i| (i.path.as_str(), i)).collect();
    if by_path.len() != items.len() {
        return Err(BackupError::Integrity(tr("élément en double dans l'archive", "duplicate item in the archive").into()));
    }
    for f in &manifest.files {
        let i = by_path.get(f.path.as_str()).ok_or_else(|| BackupError::Integrity(tf!("{} absent de l'archive", "{} missing from the archive", f.path)))?;
        if i.bytes.len() as u64 != f.size || hex_sha256(&i.bytes) != f.sha256.to_ascii_lowercase() {
            return Err(BackupError::Integrity(tf!("{} : sha256 ou taille différent du manifeste", "{}: sha256 or size differs from the manifest", f.path)));
        }
    }
    Ok(Decoded { header, manifest, items })
}

// ------------------------------------------------------- dossier de données ---

/// Ce qui n'est jamais sauvegardé (et jamais effacé par une restauration), en chemin relatif `/` :
/// - `cache/` (cache de shaders Mesa, recréé) ;
/// - les caches de l'onglet Web (`webview/…` : tout dossier dont le nom contient « cache ») ;
/// - le dossier de travail et les sauvegardes faites avant restauration ;
/// - les fichiers `.kbak` / `.kbak.part` et les fichiers temporaires `.tmp` des écritures atomiques.
pub fn is_excluded(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    let first = parts.first().copied().unwrap_or("");
    if first == "cache" || first == WORK_DIR || first == PRE_RESTORE_DIR {
        return true;
    }
    if first == "webview" && parts[..parts.len().saturating_sub(1)].iter().any(|c| c.to_ascii_lowercase().contains("cache")) {
        return true;
    }
    let name = parts.last().copied().unwrap_or("");
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".kbak") || lower.ends_with(".kbak.part") || lower.ends_with(".tmp")
}

/// Résultat de la collecte : éléments et fichiers ignorés (illisibles car verrouillés, onglet Web ouvert).
#[derive(Debug, Default)]
pub struct Collected {
    pub items: Vec<Item>,
    pub skipped: Vec<String>,
}

/// Fichiers (chemin relatif `/`, chemin réel) du dossier de données pris en compte par la sauvegarde.
/// `extra_excluded` : dossiers à ignorer en plus (destination de sauvegarde placée dans le dossier de données).
pub fn list_state_files(root: &Path, extra_excluded: &[PathBuf]) -> std::io::Result<Vec<(String, PathBuf)>> {
    let mut out = vec![];
    if root.is_dir() {
        walk(root, root, extra_excluded, &mut out)?;
    }
    out.sort();
    Ok(out)
}

fn walk(root: &Path, dir: &Path, extra: &[PathBuf], out: &mut Vec<(String, PathBuf)>) -> std::io::Result<()> {
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let p = e.path();
        if extra.iter().any(|x| p.starts_with(x)) {
            continue;
        }
        let ft = e.file_type()?;
        let rel = rel_path(root, &p);
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            if is_excluded_dir(&rel) {
                continue;
            }
            walk(root, &p, extra, out)?;
        } else if ft.is_file() && !is_excluded(&rel) {
            out.push((rel, p));
        }
    }
    Ok(())
}

fn is_excluded_dir(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    let first = parts[0];
    first == "cache" || first == WORK_DIR || first == PRE_RESTORE_DIR || (first == "webview" && parts.iter().skip(1).any(|c| c.to_ascii_lowercase().contains("cache")))
}

fn rel_path(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Lit tout l'état du dossier de données. `keyring` : secrets lus dans le trousseau système (mode trousseau),
/// ajoutés en `data/keyring.json`.
pub fn collect(root: &Path, extra_excluded: &[PathBuf], keyring: Option<&BTreeMap<String, String>>) -> Result<Collected, BackupError> {
    let mut c = Collected::default();
    for (rel, p) in list_state_files(root, extra_excluded)? {
        match std::fs::read(&p) {
            Ok(b) => c.items.push(Item { path: format!("{FILES_PREFIX}{rel}"), bytes: b }),
            // fichiers verrouillés du moteur web (Windows, onglet Web ouvert) : signalés, pas bloquants
            Err(_) if rel.starts_with("webview/") => c.skipped.push(rel),
            Err(e) => return Err(BackupError::Io(std::io::Error::new(e.kind(), format!("{} : {e}", p.display())))),
        }
    }
    if let Some(k) = keyring {
        c.items.push(Item { path: KEYRING_ITEM.into(), bytes: serde_json::to_vec_pretty(k).map_err(|e| BackupError::Archive(e.to_string()))? });
    }
    Ok(c)
}

/// Bilan d'une restauration.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    pub written: usize,
    pub removed: usize,
}

/// Remet le dossier de données dans l'état de la sauvegarde : chaque fichier pris en compte (voir
/// [`is_excluded`]) existe ensuite si et seulement s'il est dans la sauvegarde, avec les mêmes octets.
/// Les fichiers sont d'abord écrits dans le dossier de travail puis renommés à leur place.
pub fn restore_files(root: &Path, d: &Decoded, extra_excluded: &[PathBuf]) -> Result<RestoreReport, BackupError> {
    let files: Vec<(&str, &Item)> = d.items.iter().filter_map(|i| i.path.strip_prefix(FILES_PREFIX).map(|p| (p, i))).collect();
    for (rel, _) in &files {
        if is_excluded(rel) {
            return Err(BackupError::Archive(tf!("chemin réservé dans la sauvegarde : {}", "reserved path in the backup: {}", rel)));
        }
    }
    std::fs::create_dir_all(root)?;
    let stage = root.join(WORK_DIR).join("restore");
    if stage.exists() {
        std::fs::remove_dir_all(&stage)?;
    }
    std::fs::create_dir_all(&stage)?;
    for (rel, item) in &files {
        let p = stage.join(native(rel));
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&p, &item.bytes)?;
        private(&p)?;
    }
    let keep: BTreeSet<&str> = files.iter().map(|(r, _)| *r).collect();
    let mut report = RestoreReport::default();
    for (rel, p) in list_state_files(root, extra_excluded)? {
        if !keep.contains(rel.as_str()) {
            std::fs::remove_file(&p)?;
            report.removed += 1;
        }
    }
    for (rel, _) in &files {
        let dst = root.join(native(rel));
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::rename(stage.join(native(rel)), &dst)?;
        report.written += 1;
    }
    let _ = std::fs::remove_dir_all(root.join(WORK_DIR).join("restore"));
    let _ = std::fs::remove_dir(root.join(WORK_DIR)); // sans effet s'il contient autre chose
    prune_empty_dirs(root, root);
    Ok(report)
}

fn native(rel: &str) -> PathBuf {
    rel.split('/').collect()
}

fn private(p: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))?;
    }
    let _ = p;
    Ok(())
}

fn prune_empty_dirs(root: &Path, dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            let p = e.path();
            let rel = rel_path(root, &p);
            if rel == "logs" || is_excluded_dir(&rel) {
                continue;
            }
            prune_empty_dirs(root, &p);
            let _ = std::fs::remove_dir(&p); // échoue sans effet si le dossier n'est pas vide
        }
    }
}

// ------------------------------------------- secrets du trousseau, clés externes ---

/// Identifiants des secrets que kconnect range dans le trousseau système (mode trousseau) : le trousseau ne
/// sait pas énumérer ses entrées, la liste est donc déduite des connexions, identifiants et clés connus.
pub fn keyring_secret_ids(store: &crate::model::Store) -> Vec<String> {
    let mut ids: Vec<String> = store.credentials.iter().filter(|c| c.has_password).map(|c| c.password_secret_id()).collect();
    ids.extend(store.keys.iter().filter(|k| k.external_path.is_none()).map(|k| crate::secrets::key_secret_id(k.id)));
    ids.extend(["pangolin:secret", SECRET_PASSPHRASE, SECRET_SFTP_PASSWORD].map(String::from));
    ids.sort();
    ids.dedup();
    ids
}

/// Fichier de clé privée importée par référence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalKey {
    pub id: uuid::Uuid,
    pub path: String,
    /// Contenu du fichier, base64.
    pub content: String,
}

/// Lit les fichiers des clés importées par référence (`external_path`) ; ceux qui manquent sont signalés.
pub fn collect_external_keys(store: &crate::model::Store) -> (Vec<ExternalKey>, Vec<String>) {
    let (mut ok, mut missing) = (vec![], vec![]);
    for k in &store.keys {
        let Some(p) = &k.external_path else { continue };
        match std::fs::read(p) {
            Ok(b) => ok.push(ExternalKey { id: k.id, path: p.clone(), content: B64.encode(b) }),
            Err(_) => missing.push(p.clone()),
        }
    }
    (ok, missing)
}

/// Remet les fichiers de clés externes : recréés s'ils manquent ; un fichier présent et différent n'est jamais
/// écrasé (renvoyé dans la liste des conflits).
pub fn restore_external_keys(keys: &[ExternalKey]) -> Result<(usize, Vec<String>), BackupError> {
    let (mut written, mut conflicts) = (0, vec![]);
    for k in keys {
        let bytes = B64.decode(&k.content).map_err(|e| BackupError::Archive(format!("{EXTERNAL_KEYS_ITEM} : {e}")))?;
        let p = Path::new(&k.path);
        match std::fs::read(p) {
            Ok(cur) if cur == bytes => {}
            Ok(_) => conflicts.push(k.path.clone()),
            Err(_) => {
                if let Some(parent) = p.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(p, &bytes)?;
                private(p)?;
                written += 1;
            }
        }
    }
    Ok((written, conflicts))
}

impl Decoded {
    pub fn external_keys(&self) -> Result<Vec<ExternalKey>, BackupError> {
        match self.items.iter().find(|i| i.path == EXTERNAL_KEYS_ITEM) {
            None => Ok(vec![]),
            Some(i) => serde_json::from_slice(&i.bytes).map_err(|e| BackupError::Archive(format!("{EXTERNAL_KEYS_ITEM} : {e}"))),
        }
    }

    /// Aperçu affiché avant une restauration.
    pub fn summary(&self) -> Summary {
        let files = self.data_files();
        let store: Option<crate::model::Store> =
            self.items.iter().find(|i| i.path == format!("{FILES_PREFIX}connections.json")).and_then(|i| serde_json::from_slice(&i.bytes).ok());
        Summary {
            app: self.header.app.clone(),
            version: self.header.version.clone(),
            created: self.header.created.clone(),
            host: self.header.host.clone(),
            files: files.len(),
            bytes: files.iter().map(|f| f.1).sum(),
            connections: store.as_ref().map_or(0, |s| s.connections.len()),
            folders: store.as_ref().map_or(0, |s| s.folders.len()),
            credentials: store.as_ref().map_or(0, |s| s.credentials.len()),
            keys: store.as_ref().map_or(0, |s| s.keys.len()),
            vault: files.iter().any(|f| f.0 == "vault.kcv"),
            keyring_secrets: self.keyring().ok().flatten().map_or(0, |k| k.len()),
            external_keys: self.external_keys().map_or(0, |k| k.len()),
        }
    }
}

/// Contenu d'une sauvegarde, pour l'aperçu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub app: String,
    pub version: String,
    pub created: String,
    pub host: String,
    pub files: usize,
    pub bytes: u64,
    pub connections: usize,
    pub folders: usize,
    pub credentials: usize,
    pub keys: usize,
    pub vault: bool,
    pub keyring_secrets: usize,
    pub external_keys: usize,
}

/// Fabrique une sauvegarde complète du dossier de données (plus les secrets du trousseau et les clés externes
/// fournis). Renvoie (nom normé, octets du `.kbak`, fichiers ignorés).
pub fn create(
    root: &Path,
    extra_excluded: &[PathBuf],
    keyring: Option<&BTreeMap<String, String>>,
    external_keys: &[ExternalKey],
    passphrase: &str,
) -> Result<(String, Vec<u8>, Vec<String>), BackupError> {
    let mut c = collect(root, extra_excluded, keyring)?;
    if !external_keys.is_empty() {
        c.items.push(Item { path: EXTERNAL_KEYS_ITEM.into(), bytes: serde_json::to_vec_pretty(external_keys).map_err(|e| BackupError::Archive(e.to_string()))? });
    }
    let meta = Meta::now();
    let bytes = encode(&c.items, &meta, passphrase)?;
    Ok((meta.file_name(), bytes, c.skipped))
}

// --------------------------------------------------------------- rétention ---

/// Horodatage `AAAAMMJJ-HHMMSS` d'un nom de sauvegarde de cet hôte, sinon `None`.
pub fn stamp_of(name: &str, host: &str) -> Option<String> {
    let rest = name.strip_prefix(&format!("{APP}-{host}-"))?;
    let stamp = rest.get(..15)?;
    let ok = stamp.len() == 15 && stamp.as_bytes()[8] == b'-' && stamp.bytes().enumerate().all(|(i, c)| i == 8 || c.is_ascii_digit());
    let tail = &rest[15..];
    (ok && tail.starts_with("-v") && tail.ends_with(&format!(".{EXTENSION}"))).then(|| stamp.to_string())
}

/// Sauvegardes de cet hôte à supprimer pour n'en garder que `keep` (les plus récentes). Les fichiers des
/// autres postes et les autres fichiers du dossier ne sont jamais touchés.
pub fn retention(names: &[String], host: &str, keep: usize) -> Vec<String> {
    let keep = keep.max(1);
    let mut mine: Vec<(String, &String)> = names.iter().filter_map(|n| stamp_of(n, host).map(|s| (s, n))).collect();
    mine.sort_by(|a, b| b.cmp(a));
    mine.into_iter().skip(keep).map(|(_, n)| n.clone()).collect()
}

// ------------------------------------------------------------------ réglages ---

/// Type de destination des sauvegardes planifiées.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DestKind {
    /// Dossier : local, partage SMB monté ou chemin UNC (Windows), NFS monté.
    #[default]
    Folder,
    Sftp,
}

/// Réglages et dernier état de la sauvegarde de l'application (`settings.json`, clé `backup`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupSettings {
    /// Sauvegarde à chaque démarrage (après déverrouillage du coffre).
    pub on_start: bool,
    /// Sauvegarde quotidienne tant que l'application tourne.
    pub daily: bool,
    /// Heure de la sauvegarde quotidienne, `HH:MM` (heure locale).
    pub daily_time: String,
    pub dest: DestKind,
    pub folder: String,
    pub sftp_host: String,
    pub sftp_port: u16,
    pub sftp_user: String,
    /// Dossier distant (relatif au dossier personnel ou absolu).
    pub sftp_dir: String,
    /// Clé SSH du gestionnaire de clés pour la destination SFTP (facultatif).
    pub sftp_key: Option<uuid::Uuid>,
    /// Un mot de passe de destination SFTP est enregistré ([`SECRET_SFTP_PASSWORD`]).
    pub sftp_has_password: bool,
    /// La phrase de passe des sauvegardes planifiées est enregistrée ([`SECRET_PASSPHRASE`]).
    pub has_passphrase: bool,
    /// Nombre de sauvegardes de ce poste gardées dans la destination.
    pub retention: u32,
    /// Début de la dernière sauvegarde planifiée tentée (RFC 3339).
    pub last_run: Option<String>,
    pub last_success: Option<String>,
    pub last_success_file: Option<String>,
    pub last_error: Option<String>,
    pub last_error_at: Option<String>,
}

impl Default for BackupSettings {
    fn default() -> Self {
        Self {
            on_start: false,
            daily: false,
            daily_time: "02:00".into(),
            dest: DestKind::Folder,
            folder: String::new(),
            sftp_host: String::new(),
            sftp_port: 22,
            sftp_user: String::new(),
            sftp_dir: String::new(),
            sftp_key: None,
            sftp_has_password: false,
            has_passphrase: false,
            retention: 14,
            last_run: None,
            last_success: None,
            last_success_file: None,
            last_error: None,
            last_error_at: None,
        }
    }
}

/// Heure `HH:MM` valide.
pub fn parse_hhmm(s: &str) -> Option<(u32, u32)> {
    let (h, m) = s.trim().split_once(':')?;
    let (h, m) = (h.parse::<u32>().ok()?, m.parse::<u32>().ok()?);
    (h < 24 && m < 60).then_some((h, m))
}

/// La sauvegarde quotidienne est-elle due ? Oui si l'heure du jour est passée et qu'aucune sauvegarde planifiée
/// n'a été tentée depuis (une sauvegarde au démarrage faite après l'heure compte pour la journée).
pub fn daily_due(now: chrono::DateTime<chrono::Local>, daily_time: &str, last_run: Option<&str>) -> bool {
    use chrono::TimeZone;
    let Some((h, m)) = parse_hhmm(daily_time) else { return false };
    let Some(today) = now.date_naive().and_hms_opt(h, m, 0) else { return false };
    let Some(at) = chrono::Local.from_local_datetime(&today).earliest() else { return false };
    if now < at {
        return false;
    }
    match last_run.and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok()) {
        Some(last) => last < at,
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> Meta {
        Meta { version: "0.2.3".into(), created: "2026-12-26T10:00:00+01:00".into(), host: "poste01".into() }
    }

    fn items() -> Vec<Item> {
        vec![
            Item { path: "data/files/connections.json".into(), bytes: b"{\"connections\":[]}".to_vec() },
            Item { path: "data/files/logs/a.log".into(), bytes: (0..50_000u32).map(|i| (i % 251) as u8).collect() },
        ]
    }

    #[test]
    fn format_octets_en_tete() {
        let b = encode(&items(), &meta(), "phrase").unwrap();
        assert_eq!(&b[..6], b"KBAK1\n");
        let (h, line, off) = read_header(&b).unwrap();
        let s = std::str::from_utf8(line).unwrap();
        assert!(s.starts_with("{\"format\":1,\"generation\":1,\"app\":\"kconnect\",\"version\":\"0.2.3\",\"created\":\"2026-12-26T10:00:00+01:00\",\"host\":\"poste01\",\"sha256\":\""), "{s}");
        assert!(s.contains("\"kdf\":{\"name\":\"scrypt\",\"log_n\":15,\"r\":8,\"p\":1,\"salt\":\""));
        assert!(s.contains("\"cipher\":{\"name\":\"AES-256-GCM\",\"nonce\":\""));
        assert_eq!(b[off - 1], b'\n');
        assert_eq!(B64.decode(&h.kdf.salt).unwrap().len(), 16);
        assert_eq!(B64.decode(&h.cipher.nonce).unwrap().len(), 12);
        assert_eq!(meta().file_name(), "kconnect-poste01-20261226-100000-v0.2.3.kbak");
    }

    #[test]
    fn aller_retour_et_manifeste() {
        let b = encode(&items(), &meta(), "phrase").unwrap();
        let d = decode(&b, "phrase", "0.2.3").unwrap();
        assert_eq!(d.items, items());
        assert_eq!(d.manifest.files.len(), 2);
        assert_eq!(d.manifest.files[0].path, "data/files/connections.json");
        assert_eq!(d.manifest.files[0].sha256, hex_sha256(b"{\"connections\":[]}"));
        // une version installée plus récente lit la sauvegarde
        assert!(decode(&b, "phrase", "0.3.0").is_ok());
    }

    #[test]
    fn mauvaise_phrase_refusee() {
        let b = encode(&items(), &meta(), "phrase").unwrap();
        assert!(matches!(decode(&b, "autre", "0.2.3"), Err(BackupError::Decrypt)));
    }

    #[test]
    fn fichier_altere_refuse() {
        let mut b = encode(&items(), &meta(), "phrase").unwrap();
        let n = b.len();
        b[n - 40] ^= 0x01;
        assert!(matches!(decode(&b, "phrase", "0.2.3"), Err(BackupError::Decrypt)));
        let mut c = encode(&items(), &meta(), "phrase").unwrap();
        c.truncate(c.len() - 1);
        assert!(matches!(decode(&c, "phrase", "0.2.3"), Err(BackupError::Decrypt)));
    }

    #[test]
    fn en_tete_falsifie_refuse() {
        let b = encode(&items(), &meta(), "phrase").unwrap();
        let s = String::from_utf8_lossy(&b[..200]).to_string();
        // hôte changé (même longueur) : l'en-tête est la donnée associée de GCM
        let forged = replace_once(&b, b"\"host\":\"poste01\"", b"\"host\":\"poste02\"");
        assert!(matches!(decode(&forged, "phrase", "0.2.3"), Err(BackupError::Decrypt)), "{s}");
        // version abaissée pour passer le contrôle de version : refusée aussi
        let forged = replace_once(&b, b"\"version\":\"0.2.3\"", b"\"version\":\"0.2.1\"");
        assert!(matches!(decode(&forged, "phrase", "0.2.3"), Err(BackupError::Decrypt)));
        // application différente
        let forged = replace_once(&b, b"\"app\":\"kconnect\"", b"\"app\":\"kconnecx\"");
        assert!(matches!(decode(&forged, "phrase", "0.2.3"), Err(BackupError::OtherApp(_))));
        // signature
        let mut m = b.clone();
        m[0] = b'X';
        assert!(matches!(decode(&m, "phrase", "0.2.3"), Err(BackupError::Magic)));
    }

    #[test]
    fn version_plus_recente_refusee() {
        let b = encode(&items(), &Meta { version: "0.9.0".into(), ..meta() }, "phrase").unwrap();
        assert!(matches!(decode(&b, "phrase", "0.2.3"), Err(BackupError::NewerVersion { .. })));
    }

    fn replace_once(b: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        let i = b.windows(from.len()).position(|w| w == from).expect("motif présent");
        let mut v = b[..i].to_vec();
        v.extend_from_slice(to);
        v.extend_from_slice(&b[i + from.len()..]);
        v
    }

    #[test]
    fn chemins_refuses() {
        for p in ["../x", "data/../x", "/etc/passwd", "data/files/a\\b", "manifest.json", "data//a"] {
            assert!(encode(&[Item { path: p.into(), bytes: vec![] }], &meta(), "p").is_err(), "{p}");
        }
    }

    #[test]
    fn retention_par_hote() {
        let mut names: Vec<String> = (1..=20).map(|d| format!("kconnect-poste01-202612{d:02}-020000-v0.2.3.kbak")).collect();
        names.push("kconnect-poste01-a-20261201-020000-v0.2.3.kbak".into()); // autre hôte « poste01-a »
        names.push("kconnect-autre-20261201-020000-v0.2.3.kbak".into());
        names.push("notes.txt".into());
        let del = retention(&names, "poste01", 14);
        assert_eq!(del.len(), 6);
        assert!(del.iter().all(|n| n.starts_with("kconnect-poste01-2026120")), "{del:?}");
        assert!(del.contains(&"kconnect-poste01-20261201-020000-v0.2.3.kbak".to_string()));
        assert!(!del.contains(&"kconnect-poste01-20261207-020000-v0.2.3.kbak".to_string()));
        assert!(retention(&names, "poste01", 0).len() == 19);
    }

    #[test]
    fn exclusions() {
        assert!(is_excluded("cache/mesa/x"));
        assert!(is_excluded("webview/WebKitCache/x"));
        assert!(is_excluded("webview/EBWebView/Default/Code Cache/js/x"));
        assert!(!is_excluded("webview/EBWebView/Default/Cookies"));
        assert!(is_excluded("x.kbak"));
        assert!(is_excluded("connections.tmp"));
        assert!(is_excluded(".appbackup-tmp/restore/x"));
        assert!(is_excluded("appbackup-pre-restore/kconnect-a.kbak"));
        assert!(!is_excluded("vault.kcv"));
        assert!(!is_excluded("logs/kconnect.log"));
        assert!(!is_excluded("known_hosts"));
    }

    #[test]
    fn echeance_quotidienne() {
        use chrono::TimeZone;
        let now = chrono::Local.with_ymd_and_hms(2026, 12, 26, 9, 0, 0).unwrap();
        assert!(daily_due(now, "02:00", None));
        assert!(daily_due(now, "02:00", Some("2026-12-25T02:00:05+01:00")));
        let today_run = chrono::Local.with_ymd_and_hms(2026, 12, 26, 2, 0, 3).unwrap().to_rfc3339();
        assert!(!daily_due(now, "02:00", Some(&today_run)));
        assert!(!daily_due(now, "10:00", None));
        assert!(!daily_due(now, "25:00", None));
        assert_eq!(parse_hhmm("7:05"), Some((7, 5)));
    }

    #[test]
    fn dossier_de_donnees_aller_retour() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("data");
        let w = |rel: &str, b: &[u8]| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b).unwrap();
        };
        w("connections.json", br#"{"connections":[],"folders":[],"credentials":[],"keys":[]}"#);
        w("settings.json", b"{}");
        w("vault.kcv", &(0..4096u32).map(|i| (i * 7) as u8).collect::<Vec<_>>());
        w("known_hosts", b"[127.0.0.1]:2222 ssh-ed25519 AAAA\n");
        w("logs/kconnect.log", b"journal");
        w("webview/EBWebView/Default/Cookies", b"c");
        w("webview/EBWebView/Default/Cache/data_0", b"cache");
        w("cache/mesa/x", b"cache");
        let ext = d.path().join("ext/id_ed25519");
        std::fs::create_dir_all(ext.parent().unwrap()).unwrap();
        std::fs::write(&ext, b"PRIVATE").unwrap();
        let keyring: BTreeMap<String, String> = [("pangolin:secret".to_string(), "s3cret".to_string())].into();
        let ek = vec![ExternalKey { id: uuid::Uuid::new_v4(), path: ext.display().to_string(), content: B64.encode(b"PRIVATE") }];
        let before = list_state_files(&root, &[]).unwrap().into_iter().map(|(r, p)| (r, std::fs::read(p).unwrap())).collect::<Vec<_>>();
        assert_eq!(before.len(), 6, "{:?}", before.iter().map(|b| &b.0).collect::<Vec<_>>());
        let (name, bytes, skipped) = create(&root, &[], Some(&keyring), &ek, "phrase de passe").unwrap();
        assert!(name.starts_with("kconnect-") && name.ends_with(".kbak"));
        assert!(skipped.is_empty());
        // état modifié : fichier changé, ajouté, supprimé ; clé externe supprimée
        w("connections.json", b"{}");
        w("nouveau.json", b"x");
        std::fs::remove_file(root.join("known_hosts")).unwrap();
        std::fs::remove_file(&ext).unwrap();
        let dec = decode(&bytes, "phrase de passe", VERSION).unwrap();
        let sum = dec.summary();
        assert_eq!((sum.files, sum.vault, sum.keyring_secrets, sum.external_keys), (6, true, 1, 1));
        let rep = restore_files(&root, &dec, &[]).unwrap();
        assert_eq!(rep, RestoreReport { written: 6, removed: 1 });
        let after = list_state_files(&root, &[]).unwrap().into_iter().map(|(r, p)| (r, std::fs::read(p).unwrap())).collect::<Vec<_>>();
        assert_eq!(before, after, "dossier de données identique octet pour octet");
        assert!(root.join("cache/mesa/x").exists() && root.join("webview/EBWebView/Default/Cache/data_0").exists(), "caches non touchés");
        assert_eq!(dec.keyring().unwrap().unwrap(), keyring);
        assert_eq!(restore_external_keys(&dec.external_keys().unwrap()).unwrap(), (1, vec![]));
        assert_eq!(std::fs::read(&ext).unwrap(), b"PRIVATE");
        // fichier externe présent et différent : jamais écrasé
        std::fs::write(&ext, b"AUTRE").unwrap();
        assert_eq!(restore_external_keys(&dec.external_keys().unwrap()).unwrap().1.len(), 1);
        assert_eq!(std::fs::read(&ext).unwrap(), b"AUTRE");
    }

    #[test]
    fn sha256_manifeste_controle() {
        // archive dont un élément ne correspond pas au manifeste : refusée même avec la bonne phrase
        let its = items();
        let meta = meta();
        let manifest = Manifest {
            app: APP.into(),
            version: meta.version.clone(),
            created: meta.created.clone(),
            host: meta.host.clone(),
            files: its.iter().map(|i| ManifestFile { path: i.path.clone(), size: i.bytes.len() as u64, sha256: hex_sha256(b"autre chose") }).collect(),
        };
        let mut tar = tar::Builder::new(Vec::new());
        append(&mut tar, "manifest.json", &serde_json::to_vec(&manifest).unwrap(), 0).unwrap();
        for i in &its {
            append(&mut tar, &i.path, &i.bytes, 0).unwrap();
        }
        let zst = ruzstd::encoding::compress_to_vec(&tar.into_inner().unwrap()[..], ruzstd::encoding::CompressionLevel::Fastest);
        let (salt, nonce) = ([1u8; 16], [2u8; 12]);
        let header = Header {
            format: 1,
            generation: GENERATION,
            app: APP.into(),
            version: meta.version.clone(),
            created: meta.created.clone(),
            host: meta.host.clone(),
            sha256: hex_sha256(&zst),
            kdf: KdfInfo { name: "scrypt".into(), log_n: 15, r: 8, p: 1, salt: B64.encode(salt) },
            cipher: CipherInfo { name: "AES-256-GCM".into(), nonce: B64.encode(nonce) },
        };
        let line = serde_json::to_string(&header).unwrap();
        let key = derive("p", &salt, 15, 8, 1).unwrap();
        let ct = Aes256Gcm::new_from_slice(key.as_ref()).unwrap().encrypt((&nonce).into(), Payload { msg: &zst, aad: line.as_bytes() }).unwrap();
        let mut b = MAGIC.to_vec();
        b.extend_from_slice(line.as_bytes());
        b.push(b'\n');
        b.extend_from_slice(&ct);
        match decode(&b, "p", "0.2.3") {
            Err(BackupError::Integrity(m)) => assert!(m.contains("data/files/connections.json"), "{m}"),
            other => panic!("attendu : intégrité refusée, obtenu {other:?}"),
        }
    }

    #[test]
    fn versions() {
        assert!(parse_version("0.2.3") < parse_version("0.10.0"));
        assert_eq!(parse_version("v1.2.3-rc1"), Some((1, 2, 3)));
        assert_eq!(parse_version("x"), None);
        assert_eq!(sanitize_host(" PC Poste/01 "), "pc-poste-01");
    }
}
