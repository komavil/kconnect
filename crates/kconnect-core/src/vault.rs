//! Coffre chiffré de kconnect.
//!
//! Format du fichier (`vault.kcv`, JSON) :
//! ```json
//! { "format": "kconnect-vault", "version": 1,
//!   "kdf": { "alg": "argon2id", "m_kib": 65536, "t": 3, "p": 1, "salt": "<b64>" },
//!   "aead": "xchacha20poly1305", "nonce": "<b64 24 octets>", "data": "<b64>" }
//! ```
//! La clé de 32 octets est dérivée du mot de passe maître par Argon2id (RFC 9106),
//! le contenu (JSON [`VaultContents`]) est chiffré par XChaCha20-Poly1305 avec l'en-tête
//! (hors nonce/data) en données associées : toute altération des paramètres KDF fait
//! échouer le déchiffrement. Un nonce neuf est tiré à chaque sauvegarde.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("{}", kconnect_i18n::tr("mot de passe maître incorrect ou coffre altéré", "wrong master password or tampered vault"))]
    WrongPassword,
    #[error("{}", kconnect_i18n::tr("coffre verrouillé", "vault locked"))]
    Locked,
    #[error("{p}{0}", p = kconnect_i18n::tr("format de coffre invalide : ", "invalid vault format: "))]
    Format(String),
    #[error("{p}{0}", p = kconnect_i18n::tr("E/S coffre : ", "vault I/O: "))]
    Io(#[from] std::io::Error),
    #[error("{}", kconnect_i18n::tr("aléa système indisponible", "system randomness unavailable"))]
    Random,
}

/// Paramètres Argon2id. Défaut : 64 Mio, 3 passes, 1 voie (profil « RFC 9106 second choix »).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self { m_kib: 64 * 1024, t: 3, p: 1 }
    }
}

impl KdfParams {
    /// Paramètres réduits, réservés aux tests unitaires.
    pub fn insecure_for_tests() -> Self {
        Self { m_kib: 1024, t: 1, p: 1 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KdfHeader {
    alg: String,
    m_kib: u32,
    t: u32,
    p: u32,
    salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultFile {
    format: String,
    version: u32,
    kdf: KdfHeader,
    aead: String,
    nonce: String,
    data: String,
}

impl VaultFile {
    fn aad(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            self.format, self.version, self.kdf.alg, self.kdf.m_kib, self.kdf.t, self.kdf.p, self.kdf.salt, self.aead
        )
        .into_bytes()
    }
}

/// Contenu clair du coffre : secrets indexés par identifiant opaque.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct VaultContents {
    /// Secrets texte indexés par identifiant : mots de passe (`cred:<uuid>:password`),
    /// clés privées SSH au format OpenSSH (`key:<uuid>`), jetons.
    pub secrets: BTreeMap<String, String>,
}

impl Drop for VaultContents {
    fn drop(&mut self) {
        for v in self.secrets.values_mut() {
            v.zeroize();
        }
    }
}

fn random<const N: usize>() -> Result<[u8; N], VaultError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| VaultError::Random)?;
    Ok(b)
}

fn derive(password: &str, salt: &[u8], p: KdfParams) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let params = Params::new(p.m_kib, p.t, p.p, Some(32)).map_err(|e| VaultError::Format(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|e| VaultError::Format(e.to_string()))?;
    Ok(key)
}

/// Chiffre un contenu en fichier de coffre (sérialisé JSON).
pub fn seal(contents: &VaultContents, password: &str, params: KdfParams) -> Result<Vec<u8>, VaultError> {
    let salt = random::<16>()?;
    let key = derive(password, &salt, params)?;
    seal_with_key(contents, &key, &salt, params)
}

fn seal_with_key(contents: &VaultContents, key: &[u8; 32], salt: &[u8], params: KdfParams) -> Result<Vec<u8>, VaultError> {
    let nonce = random::<24>()?;
    let mut file = VaultFile {
        format: "kconnect-vault".into(),
        version: 1,
        kdf: KdfHeader { alg: "argon2id".into(), m_kib: params.m_kib, t: params.t, p: params.p, salt: B64.encode(salt) },
        aead: "xchacha20poly1305".into(),
        nonce: B64.encode(nonce),
        data: String::new(),
    };
    let plain = Zeroizing::new(serde_json::to_vec(contents).map_err(|e| VaultError::Format(e.to_string()))?);
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| VaultError::Format(kconnect_i18n::tr("clé", "key").into()))?;
    let aad = file.aad();
    let ct = cipher
        .encrypt(nonce.as_slice().try_into().map_err(|_| VaultError::Format("nonce".into()))?, Payload { msg: &plain, aad: &aad })
        .map_err(|_| VaultError::Format("chiffrement".into()))?;
    file.data = B64.encode(ct);
    serde_json::to_vec_pretty(&file).map_err(|e| VaultError::Format(e.to_string()))
}

struct Opened {
    contents: VaultContents,
    key: Zeroizing<[u8; 32]>,
    salt: Vec<u8>,
    params: KdfParams,
}

fn open_bytes(bytes: &[u8], password: &str) -> Result<Opened, VaultError> {
    let file: VaultFile = serde_json::from_slice(bytes).map_err(|e| VaultError::Format(e.to_string()))?;
    if file.format != "kconnect-vault" || file.version != 1 || file.kdf.alg != "argon2id" || file.aead != "xchacha20poly1305" {
        return Err(VaultError::Format(kconnect_i18n::tr("en-tête inconnu", "unknown header").into()));
    }
    let salt = B64.decode(&file.kdf.salt).map_err(|e| VaultError::Format(e.to_string()))?;
    let nonce = B64.decode(&file.nonce).map_err(|e| VaultError::Format(e.to_string()))?;
    let ct = B64.decode(&file.data).map_err(|e| VaultError::Format(e.to_string()))?;
    if nonce.len() != 24 {
        return Err(VaultError::Format("nonce".into()));
    }
    let params = KdfParams { m_kib: file.kdf.m_kib, t: file.kdf.t, p: file.kdf.p };
    let key = derive(password, &salt, params)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| VaultError::Format(kconnect_i18n::tr("clé", "key").into()))?;
    let aad = file.aad();
    let plain = Zeroizing::new(
        cipher
            .decrypt(nonce.as_slice().try_into().map_err(|_| VaultError::Format("nonce".into()))?, Payload { msg: &ct, aad: &aad })
            .map_err(|_| VaultError::WrongPassword)?,
    );
    let contents = serde_json::from_slice(&plain).map_err(|e| VaultError::Format(e.to_string()))?;
    Ok(Opened { contents, key, salt, params })
}

/// Déchiffre un fichier de coffre.
pub fn open(bytes: &[u8], password: &str) -> Result<VaultContents, VaultError> {
    Ok(open_bytes(bytes, password)?.contents.clone())
}

/// Coffre adossé à un fichier, avec verrouillage automatique après inactivité.
pub struct Vault {
    path: PathBuf,
    state: Option<Opened>,
    last_activity: Instant,
    pub auto_lock: Duration,
    params: KdfParams,
}

impl Vault {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            state: None,
            last_activity: Instant::now(),
            auto_lock: Duration::from_secs(15 * 60),
            params: KdfParams::default(),
        }
    }

    pub fn with_params(mut self, params: KdfParams) -> Self {
        self.params = params;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn is_unlocked(&self) -> bool {
        self.state.is_some()
    }

    /// Crée un coffre vide protégé par `password` (échoue si le fichier existe).
    pub fn create(&mut self, password: &str) -> Result<(), VaultError> {
        if self.path.exists() {
            return Err(VaultError::Format(kconnect_i18n::tr("le coffre existe déjà", "the vault already exists").into()));
        }
        let salt = random::<16>()?.to_vec();
        let key = derive(password, &salt, self.params)?;
        self.state = Some(Opened { contents: VaultContents::default(), key, salt, params: self.params });
        self.touch();
        self.save()
    }

    pub fn unlock(&mut self, password: &str) -> Result<(), VaultError> {
        let bytes = std::fs::read(&self.path)?;
        self.state = Some(open_bytes(&bytes, password)?);
        self.touch();
        Ok(())
    }

    pub fn lock(&mut self) {
        self.state = None;
    }

    pub fn touch(&mut self) {
        self.last_activity = Instant::now();
    }

    /// À appeler périodiquement : verrouille si l'inactivité dépasse `auto_lock`.
    /// Renvoie `true` si le coffre vient d'être verrouillé.
    pub fn tick(&mut self, now: Instant) -> bool {
        if self.state.is_some() && now.duration_since(self.last_activity) >= self.auto_lock {
            self.lock();
            return true;
        }
        false
    }

    pub fn contents(&mut self) -> Result<&VaultContents, VaultError> {
        self.touch();
        self.state.as_ref().map(|s| &s.contents).ok_or(VaultError::Locked)
    }

    /// Modifie le contenu puis sauvegarde (écriture atomique).
    pub fn update<R>(&mut self, f: impl FnOnce(&mut VaultContents) -> R) -> Result<R, VaultError> {
        self.touch();
        let st = self.state.as_mut().ok_or(VaultError::Locked)?;
        let r = f(&mut st.contents);
        self.save()?;
        Ok(r)
    }

    pub fn get_secret(&mut self, id: &str) -> Result<Option<String>, VaultError> {
        Ok(self.contents()?.secrets.get(id).cloned())
    }

    pub fn set_secret(&mut self, id: &str, value: &str) -> Result<(), VaultError> {
        let (id, value) = (id.to_string(), value.to_string());
        self.update(|c| {
            c.secrets.insert(id, value);
        })
    }

    pub fn delete_secret(&mut self, id: &str) -> Result<(), VaultError> {
        let id = id.to_string();
        self.update(|c| {
            c.secrets.remove(&id);
        })
    }

    /// Change le mot de passe maître (nouveau sel, nouvelle clé).
    pub fn change_password(&mut self, new_password: &str) -> Result<(), VaultError> {
        let st = self.state.as_mut().ok_or(VaultError::Locked)?;
        let salt = random::<16>()?.to_vec();
        st.key = derive(new_password, &salt, self.params)?;
        st.salt = salt;
        st.params = self.params;
        self.save()
    }

    fn save(&self) -> Result<(), VaultError> {
        let st = self.state.as_ref().ok_or(VaultError::Locked)?;
        let bytes = seal_with_key(&st.contents, &st.key, &st.salt, st.params)?;
        atomic_write(&self.path, &bytes)
    }

    /// Exporte le coffre chiffré par un mot de passe d'export (peut différer du maître).
    pub fn export_to(&mut self, dest: &Path, export_password: &str) -> Result<(), VaultError> {
        let c = self.contents()?.clone();
        let bytes = seal(&c, export_password, self.params)?;
        atomic_write(dest, &bytes)
    }

    /// Importe un coffre exporté : fusionne ses entrées (les entrées importées l'emportent).
    pub fn import_from(&mut self, src: &Path, export_password: &str) -> Result<usize, VaultError> {
        let bytes = std::fs::read(src)?;
        let other = open(&bytes, export_password)?;
        self.update(|c| {
            for (k, v) in &other.secrets {
                c.secrets.insert(k.clone(), v.clone());
            }
            other.secrets.len()
        })
    }
}

/// Écriture atomique : fichier temporaire dans le même dossier puis renommage.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p() -> KdfParams {
        KdfParams::insecure_for_tests()
    }

    #[test]
    fn roundtrip_and_wrong_password() {
        let mut c = VaultContents::default();
        c.secrets.insert("a".into(), "s3cret".into());
        let bytes = seal(&c, "maître", p()).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("s3cret"));
        assert_eq!(open(&bytes, "maître").unwrap(), c);
        assert!(matches!(open(&bytes, "mauvais"), Err(VaultError::WrongPassword)));
    }

    #[test]
    fn tampered_header_is_rejected() {
        let c = VaultContents::default();
        let bytes = seal(&c, "pw", p()).unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        v["kdf"]["t"] = serde_json::json!(2);
        let bytes = serde_json::to_vec(&v).unwrap();
        assert!(matches!(open(&bytes, "pw"), Err(VaultError::WrongPassword)));
    }

    #[test]
    fn file_vault_lifecycle_autolock_export_import() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kcv");
        let mut v = Vault::new(&path).with_params(p());
        v.create("m1").unwrap();
        v.set_secret("pw:srv", "hunter2").unwrap();
        v.lock();
        assert!(matches!(v.get_secret("pw:srv"), Err(VaultError::Locked)));
        assert!(matches!(v.unlock("bad"), Err(VaultError::WrongPassword)));
        v.unlock("m1").unwrap();
        assert_eq!(v.get_secret("pw:srv").unwrap().as_deref(), Some("hunter2"));
        // verrouillage automatique
        v.auto_lock = Duration::from_millis(10);
        assert!(!v.tick(Instant::now()));
        assert!(v.tick(Instant::now() + Duration::from_millis(20)));
        assert!(!v.is_unlocked());
        // changement de mot de passe
        v.unlock("m1").unwrap();
        v.change_password("m2").unwrap();
        v.lock();
        assert!(v.unlock("m1").is_err());
        v.unlock("m2").unwrap();
        // export / import
        let exp = dir.path().join("export.kcv");
        v.export_to(&exp, "export-pw").unwrap();
        let mut w = Vault::new(dir.path().join("other.kcv")).with_params(p());
        w.create("x").unwrap();
        assert!(w.import_from(&exp, "faux").is_err());
        assert_eq!(w.import_from(&exp, "export-pw").unwrap(), 1);
        assert_eq!(w.get_secret("pw:srv").unwrap().as_deref(), Some("hunter2"));
    }

    #[test]
    fn default_params_are_strong() {
        let d = KdfParams::default();
        assert!(d.m_kib >= 64 * 1024 && d.t >= 3);
    }
}
