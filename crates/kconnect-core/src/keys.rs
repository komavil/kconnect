//! Gestion des clés SSH : génération, import/export OpenSSH, PPK v2/v3, PEM,
//! changement de phrase de passe, empreinte, clé publique.
//!
//! La lecture PPK s'appuie sur `ssh-key` (feature `ppk`) ; l'écriture PPK (v2 et v3)
//! est implémentée ici d'après l'annexe C de la documentation PuTTY.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, KeyInit, Mac};
use russh::keys::ssh_key::{
    self, Algorithm, EcdsaCurve, HashAlg, LineEnding, Mpint, PrivateKey, PublicKey,
    private::{EcdsaKeypair, KeypairData, RsaKeypair},
};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("{}", kconnect_i18n::tr("format de clé non reconnu", "unrecognized key format"))]
    UnknownFormat,
    #[error("{}", kconnect_i18n::tr("phrase de passe requise", "passphrase required"))]
    PassphraseRequired,
    #[error("{}", kconnect_i18n::tr("phrase de passe incorrecte", "wrong passphrase"))]
    WrongPassphrase,
    #[error("{p}{0}", p = kconnect_i18n::tr("type de clé non pris en charge : ", "unsupported key type: "))]
    Unsupported(String),
    #[error("{p}{0}", p = kconnect_i18n::tr("clé : ", "key: "))]
    Ssh(#[from] ssh_key::Error),
    #[error("{0}")]
    Other(String),
}

/// Types de clés que kconnect sait générer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyKind {
    Ed25519,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
    Rsa3072,
    Rsa4096,
}

impl KeyKind {
    pub const ALL: [KeyKind; 6] =
        [KeyKind::Ed25519, KeyKind::EcdsaP256, KeyKind::EcdsaP384, KeyKind::EcdsaP521, KeyKind::Rsa3072, KeyKind::Rsa4096];

    pub fn label(self) -> &'static str {
        match self {
            KeyKind::Ed25519 => "Ed25519",
            KeyKind::EcdsaP256 => "ECDSA P-256",
            KeyKind::EcdsaP384 => "ECDSA P-384",
            KeyKind::EcdsaP521 => "ECDSA P-521",
            KeyKind::Rsa3072 => "RSA 3072",
            KeyKind::Rsa4096 => "RSA 4096",
        }
    }
}

/// Format d'export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExportFormat {
    OpenSsh,
    PpkV3,
    PpkV2,
    /// PKCS#8 PEM (`BEGIN PRIVATE KEY` / `BEGIN ENCRYPTED PRIVATE KEY`).
    Pem,
}

pub fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

/// Génère une clé.
pub fn generate(kind: KeyKind, comment: &str) -> Result<PrivateKey, KeyError> {
    let mut r = rng();
    let mut key = match kind {
        KeyKind::Ed25519 => PrivateKey::random(&mut r, Algorithm::Ed25519)?,
        KeyKind::EcdsaP256 => PrivateKey::random(&mut r, Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 })?,
        KeyKind::EcdsaP384 => PrivateKey::random(&mut r, Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 })?,
        KeyKind::EcdsaP521 => PrivateKey::random(&mut r, Algorithm::Ecdsa { curve: EcdsaCurve::NistP521 })?,
        KeyKind::Rsa3072 | KeyKind::Rsa4096 => {
            let bits = if kind == KeyKind::Rsa3072 { 3072 } else { 4096 };
            let kp = RsaKeypair::random(&mut r, bits)?;
            PrivateKey::new(KeypairData::Rsa(kp), comment)?
        }
    };
    key.set_comment(comment);
    Ok(key)
}

/// Importe une clé privée depuis un texte (OpenSSH, PPK v2/v3, PEM PKCS#1/PKCS#8/SEC1).
/// La clé renvoyée est déchiffrée.
pub fn import(text: &str, passphrase: Option<&str>) -> Result<PrivateKey, KeyError> {
    let t = text.trim_start_matches('\u{feff}').trim();
    if t.starts_with("PuTTY-User-Key-File-") {
        let encrypted = t.lines().any(|l| l.trim() == "Encryption: aes256-cbc");
        if encrypted && passphrase.is_none() {
            return Err(KeyError::PassphraseRequired);
        }
        return PrivateKey::from_ppk(t, passphrase.map(str::to_string)).map_err(|e| match e {
            ssh_key::Error::Crypto | ssh_key::Error::Decrypted => KeyError::WrongPassphrase,
            other => {
                if encrypted { KeyError::WrongPassphrase } else { KeyError::Ssh(other) }
            }
        });
    }
    let label = pem_label(t);
    if label == Some("OPENSSH PRIVATE KEY") {
        let k = PrivateKey::from_openssh(t)?;
        if k.is_encrypted() {
            let pp = passphrase.ok_or(KeyError::PassphraseRequired)?;
            return k.decrypt(pp).map_err(|_| KeyError::WrongPassphrase);
        }
        return Ok(k);
    }
    if label.is_some() {
        return import_pem(t, passphrase);
    }
    Err(KeyError::UnknownFormat)
}

/// Étiquette d'un document PEM (texte entre `-----BEGIN ` et `-----`).
pub fn pem_label(t: &str) -> Option<&str> {
    let start = t.find("-----BEGIN ")? + 11;
    let end = t[start..].find("-----")? + start;
    Some(&t[start..end])
}

fn import_pem(t: &str, passphrase: Option<&str>) -> Result<PrivateKey, KeyError> {
    use pkcs8::DecodePrivateKey;
    let der_doc;
    let doc: &str = if pem_label(t) == Some("ENCRYPTED PRIVATE KEY") {
        let pp = passphrase.ok_or(KeyError::PassphraseRequired)?;
        let (_, enc) = pkcs8::SecretDocument::from_pem(t).map_err(|e| KeyError::Other(e.to_string()))?;
        let info = pkcs8::EncryptedPrivateKeyInfoRef::try_from(enc.as_bytes()).map_err(|e| KeyError::Other(e.to_string()))?;
        let dec = info.decrypt(pp).map_err(|_| KeyError::WrongPassphrase)?;
        der_doc = dec.to_pem("PRIVATE KEY", pkcs8::LineEnding::LF).map_err(|e| KeyError::Other(e.to_string()))?;
        &der_doc
    } else {
        t
    };
    let label = pem_label(doc);
    if label == Some("RSA PRIVATE KEY") {
        use pkcs1::DecodeRsaPrivateKey;
        let k = rsa::RsaPrivateKey::from_pkcs1_pem(doc).map_err(|e| KeyError::Other(e.to_string()))?;
        return Ok(PrivateKey::new(KeypairData::Rsa(RsaKeypair::try_from(&k)?), "")?);
    }
    if label == Some("EC PRIVATE KEY") {
        return Err(KeyError::Unsupported(kconnect_i18n::tr("SEC1 « EC PRIVATE KEY » : convertir en PKCS#8", "SEC1 \"EC PRIVATE KEY\": convert to PKCS#8").into()));
    }
    if let Ok(k) = ed25519_dalek::SigningKey::from_pkcs8_pem(doc) {
        return Ok(PrivateKey::new(KeypairData::Ed25519((&k).into()), "")?);
    }
    if let Ok(k) = rsa::RsaPrivateKey::from_pkcs8_pem(doc) {
        return Ok(PrivateKey::new(KeypairData::Rsa(RsaKeypair::try_from(&k)?), "")?);
    }
    if let Ok(k) = p256::SecretKey::from_pkcs8_pem(doc) {
        return Ok(PrivateKey::new(KeypairData::Ecdsa(EcdsaKeypair::NistP256 { public: k.public_key().into(), private: k.into() }), "")?);
    }
    if let Ok(k) = p384::SecretKey::from_pkcs8_pem(doc) {
        return Ok(PrivateKey::new(KeypairData::Ecdsa(EcdsaKeypair::NistP384 { public: k.public_key().into(), private: k.into() }), "")?);
    }
    if let Ok(k) = p521::SecretKey::from_pkcs8_pem(doc) {
        return Ok(PrivateKey::new(KeypairData::Ecdsa(EcdsaKeypair::NistP521 { public: k.public_key().into(), private: k.into() }), "")?);
    }
    Err(KeyError::UnknownFormat)
}

/// Exporte une clé (déchiffrée) dans le format voulu, chiffrée si `passphrase` est fourni.
pub fn export(key: &PrivateKey, format: ExportFormat, passphrase: Option<&str>) -> Result<Zeroizing<String>, KeyError> {
    let pp = passphrase.filter(|p| !p.is_empty());
    match format {
        ExportFormat::OpenSsh => {
            let k = match pp {
                Some(p) => key.encrypt(&mut rng(), p)?,
                None => key.clone(),
            };
            Ok(k.to_openssh(LineEnding::LF)?)
        }
        ExportFormat::PpkV3 => ppk_encode(key, 3, pp),
        ExportFormat::PpkV2 => ppk_encode(key, 2, pp),
        ExportFormat::Pem => export_pem(key, pp),
    }
}

fn export_pem(key: &PrivateKey, pp: Option<&str>) -> Result<Zeroizing<String>, KeyError> {
    use pkcs8::EncodePrivateKey;
    let doc = match key.key_data() {
        KeypairData::Ed25519(kp) => ed25519_dalek::SigningKey::try_from(kp)?.to_pkcs8_der(),
        KeypairData::Rsa(kp) => rsa::RsaPrivateKey::try_from(kp)?.to_pkcs8_der(),
        KeypairData::Ecdsa(EcdsaKeypair::NistP256 { private, .. }) => {
            p256::SecretKey::from_slice(private.as_slice()).map_err(|e| KeyError::Other(e.to_string()))?.to_pkcs8_der()
        }
        KeypairData::Ecdsa(EcdsaKeypair::NistP384 { private, .. }) => {
            p384::SecretKey::from_slice(private.as_slice()).map_err(|e| KeyError::Other(e.to_string()))?.to_pkcs8_der()
        }
        KeypairData::Ecdsa(EcdsaKeypair::NistP521 { private, .. }) => {
            p521::SecretKey::from_slice(private.as_slice()).map_err(|e| KeyError::Other(e.to_string()))?.to_pkcs8_der()
        }
        other => return Err(KeyError::Unsupported(format!("{:?}", other.algorithm()))),
    }
    .map_err(|e| KeyError::Other(e.to_string()))?;
    match pp {
        None => Ok(doc.to_pem("PRIVATE KEY", pkcs8::LineEnding::LF).map_err(|e| KeyError::Other(e.to_string()))?),
        Some(p) => {
            let info = pkcs8::PrivateKeyInfoRef::try_from(doc.as_bytes()).map_err(|e| KeyError::Other(e.to_string()))?;
            let enc = info.encrypt_with_rng(&mut rng(), p).map_err(|e| KeyError::Other(e.to_string()))?;
            Ok(enc.to_pem("ENCRYPTED PRIVATE KEY", pkcs8::LineEnding::LF).map_err(|e| KeyError::Other(e.to_string()))?)
        }
    }
}

/// Empreinte SHA-256 au format OpenSSH (`SHA256:...`).
pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

/// Ligne de clé publique OpenSSH (`ssh-ed25519 AAAA... commentaire`).
pub fn public_line(key: &PrivateKey) -> Result<String, KeyError> {
    Ok(key.public_key().to_openssh()?)
}

/// Change la phrase de passe d'un fichier de clé, en conservant son format.
pub fn change_passphrase(text: &str, old: Option<&str>, new: Option<&str>) -> Result<Zeroizing<String>, KeyError> {
    let key = import(text, old)?;
    let t = text.trim_start_matches('\u{feff}').trim_start();
    let fmt = if t.starts_with("PuTTY-User-Key-File-2") {
        ExportFormat::PpkV2
    } else if t.starts_with("PuTTY-User-Key-File-") {
        ExportFormat::PpkV3
    } else if pem_label(t) == Some("OPENSSH PRIVATE KEY") {
        ExportFormat::OpenSsh
    } else {
        ExportFormat::Pem
    };
    export(&key, fmt, new)
}

// ---------------------------------------------------------------- PPK --------

fn put_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn put_mpint(out: &mut Vec<u8>, m: &Mpint) {
    put_mpint_positive(out, m.as_bytes());
}

/// mpint SSH d'un entier positif big-endian (zéros de tête retirés, 0x00 si bit de poids fort).
fn put_mpint_positive(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut b = bytes;
    while b.first() == Some(&0) {
        b = &b[1..];
    }
    if b.first().is_some_and(|x| x & 0x80 != 0) {
        let mut v = Vec::with_capacity(b.len() + 1);
        v.push(0);
        v.extend_from_slice(b);
        put_string(out, &v);
    } else {
        put_string(out, b);
    }
}

fn ppk_private_blob(key: &PrivateKey) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let mut out = Zeroizing::new(Vec::new());
    match key.key_data() {
        KeypairData::Ed25519(kp) => put_string(&mut out, &kp.private.to_bytes()),
        KeypairData::Rsa(kp) => {
            let p = kp.private();
            put_mpint(&mut out, p.d());
            put_mpint(&mut out, p.p());
            put_mpint(&mut out, p.q());
            put_mpint(&mut out, p.iqmp());
        }
        KeypairData::Ecdsa(kp) => {
            put_mpint_positive(&mut out, kp.private_key_bytes());
        }
        other => return Err(KeyError::Unsupported(format!("{:?}", other.algorithm()))),
    }
    Ok(out)
}

fn wrap64(s: &str) -> Vec<String> {
    s.as_bytes().chunks(64).map(|c| String::from_utf8_lossy(c).into_owned()).collect()
}

/// Paramètres Argon2 écrits dans les PPK v3 chiffrés (mêmes valeurs par défaut que PuTTY
/// pour la mémoire et le parallélisme ; passes fixées à 13 au lieu d'une calibration).
const PPK_ARGON_MEM_KIB: u32 = 8192;
const PPK_ARGON_PASSES: u32 = 13;

fn ppk_encode(key: &PrivateKey, version: u8, pp: Option<&str>) -> Result<Zeroizing<String>, KeyError> {
    use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::NoPadding};
    let alg = key.algorithm().as_str().to_string();
    let comment = key.comment().to_string();
    let public = key.public_key().key_data().encode_vec()?;
    let mut private = ppk_private_blob(key)?;
    let encryption = if pp.is_some() { "aes256-cbc" } else { "none" };
    if pp.is_some() {
        // Bourrage à un multiple de 16 avec les premiers octets de SHA-1(blob).
        let h = Sha1::digest(&private[..]);
        let pad = (16 - private.len() % 16) % 16;
        private.extend_from_slice(&h[..pad]);
    }
    let mut mac_input = Vec::new();
    put_string(&mut mac_input, alg.as_bytes());
    put_string(&mut mac_input, encryption.as_bytes());
    put_string(&mut mac_input, comment.as_bytes());
    put_string(&mut mac_input, &public);
    put_string(&mut mac_input, &private);

    let mut header_extra = String::new();
    let (aes_key, iv, mac_hex): (Zeroizing<Vec<u8>>, [u8; 16], String);
    if version == 3 {
        let (k, i, mac_key) = match pp {
            Some(p) => {
                let mut salt = [0u8; 16];
                getrandom::fill(&mut salt).map_err(|e| KeyError::Other(e.to_string()))?;
                header_extra = format!(
                    "Key-Derivation: Argon2id\nArgon2-Memory: {PPK_ARGON_MEM_KIB}\nArgon2-Passes: {PPK_ARGON_PASSES}\nArgon2-Parallelism: 1\nArgon2-Salt: {}\n",
                    hex::encode(salt)
                );
                let params = argon2::Params::new(PPK_ARGON_MEM_KIB, PPK_ARGON_PASSES, 1, Some(80)).map_err(|e| KeyError::Other(e.to_string()))?;
                let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
                let mut out = Zeroizing::new([0u8; 80]);
                a.hash_password_into(p.as_bytes(), &salt, out.as_mut()).map_err(|e| KeyError::Other(e.to_string()))?;
                let mut iv = [0u8; 16];
                iv.copy_from_slice(&out[32..48]);
                (Zeroizing::new(out[..32].to_vec()), iv, Zeroizing::new(out[48..80].to_vec()))
            }
            None => (Zeroizing::new(vec![]), [0u8; 16], Zeroizing::new(vec![])),
        };
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&mac_key).map_err(|e| KeyError::Other(e.to_string()))?;
        mac.update(&mac_input);
        mac_hex = hex::encode(mac.finalize().into_bytes());
        aes_key = k;
        iv = i;
    } else {
        let p = pp.unwrap_or("");
        let mut k = Zeroizing::new(Vec::with_capacity(40));
        for seq in [0u32, 1u32] {
            let mut h = Sha1::new();
            h.update(seq.to_be_bytes());
            h.update(p.as_bytes());
            k.extend_from_slice(&h.finalize());
        }
        k.truncate(32);
        let mut mk = Sha1::new();
        mk.update(b"putty-private-key-file-mac-key");
        if pp.is_some() {
            mk.update(p.as_bytes());
        }
        let mac_key = mk.finalize();
        let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(&mac_key).map_err(|e| KeyError::Other(e.to_string()))?;
        mac.update(&mac_input);
        mac_hex = hex::encode(mac.finalize().into_bytes());
        aes_key = if pp.is_some() { k } else { Zeroizing::new(vec![]) };
        iv = [0u8; 16];
    }
    if pp.is_some() {
        let enc = cbc::Encryptor::<aes::Aes256>::new_from_slices(&aes_key, &iv).map_err(|e| KeyError::Other(e.to_string()))?;
        let n = private.len();
        enc.encrypt_padded::<NoPadding>(&mut private, n).map_err(|e| KeyError::Other(e.to_string()))?;
    }
    let pub_lines = wrap64(&B64.encode(&public));
    let priv_lines = wrap64(&B64.encode(&private[..]));
    let mut s = Zeroizing::new(String::new());
    s.push_str(&format!("PuTTY-User-Key-File-{version}: {alg}\nEncryption: {encryption}\nComment: {comment}\n"));
    s.push_str(&format!("Public-Lines: {}\n{}\n", pub_lines.len(), pub_lines.join("\n")));
    s.push_str(&header_extra);
    s.push_str(&format!("Private-Lines: {}\n{}\n", priv_lines.len(), priv_lines.join("\n")));
    s.push_str(&format!("Private-MAC: {mac_hex}\n"));
    Ok(s)
}

trait EncodeVec {
    fn encode_vec(&self) -> Result<Vec<u8>, ssh_key::Error>;
}
impl EncodeVec for ssh_key::public::KeyData {
    fn encode_vec(&self) -> Result<Vec<u8>, ssh_key::Error> {
        use ssh_key::encoding::Encode;
        let mut v = Vec::new();
        self.encode(&mut v)?;
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fx(name: &str) -> String {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ppk").join(name);
        std::fs::read_to_string(p).unwrap()
    }

    fn expected_fp(base: &str) -> String {
        let s = fx(&format!("{base}.fingerprint-sha256.txt"));
        s.split_whitespace().find(|w| w.starts_with("SHA256:")).unwrap().to_string()
    }

    #[test]
    fn import_real_putty_fixtures() {
        for base in ["ed25519", "ecdsa-nistp256", "rsa3072"] {
            let fp = expected_fp(base);
            let k = import(&fx(&format!("{base}-v3-nopass.ppk")), None).unwrap();
            assert_eq!(fingerprint(k.public_key()), fp, "{base} v3 nopass");
            let k = import(&fx(&format!("{base}-v3-pass.ppk")), Some("kconnect-test")).unwrap();
            assert_eq!(fingerprint(k.public_key()), fp, "{base} v3 pass");
            let k = import(&fx(&format!("{base}-v2-pass.ppk")), Some("kconnect-test")).unwrap();
            assert_eq!(fingerprint(k.public_key()), fp, "{base} v2 pass");
            assert!(matches!(import(&fx(&format!("{base}-v3-pass.ppk")), None), Err(KeyError::PassphraseRequired)));
            assert!(import(&fx(&format!("{base}-v3-pass.ppk")), Some("faux")).is_err());
            // la clé publique OpenSSH correspond au .pub produit par puttygen
            let pubf = fx(&format!("{base}.pub"));
            let line = public_line(&k).unwrap();
            assert_eq!(line.split_whitespace().nth(1), pubf.split_whitespace().nth(1));
        }
    }

    #[test]
    fn nopass_v3_is_byte_identical_to_puttygen() {
        // Sans chiffrement, l'encodage est déterministe : il doit égaler le fichier de puttygen.
        for base in ["ed25519", "ecdsa-nistp256", "rsa3072"] {
            let orig = fx(&format!("{base}-v3-nopass.ppk"));
            let k = import(&orig, None).unwrap();
            let out = export(&k, ExportFormat::PpkV3, None).unwrap();
            assert_eq!(out.replace("\r\n", "\n").trim(), orig.replace("\r\n", "\n").trim(), "{base}");
        }
    }

    #[test]
    fn generate_all_kinds_and_roundtrip_formats() {
        for kind in [KeyKind::Ed25519, KeyKind::EcdsaP256, KeyKind::EcdsaP384, KeyKind::EcdsaP521, KeyKind::Rsa3072] {
            let k = generate(kind, "test@kconnect").unwrap();
            let fp = fingerprint(k.public_key());
            for fmt in [ExportFormat::OpenSsh, ExportFormat::PpkV3, ExportFormat::PpkV2, ExportFormat::Pem] {
                for pp in [None, Some("phrase secrète")] {
                    let text = export(&k, fmt, pp).unwrap();
                    let back = import(&text, pp).unwrap_or_else(|e| panic!("{kind:?} {fmt:?} {pp:?}: {e}"));
                    assert_eq!(fingerprint(back.public_key()), fp, "{kind:?} {fmt:?} {pp:?}");
                    if pp.is_some() {
                        assert!(import(&text, Some("mauvaise")).is_err(), "{kind:?} {fmt:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn rsa4096_generation() {
        let k = generate(KeyKind::Rsa4096, "big").unwrap();
        assert!(public_line(&k).unwrap().starts_with("ssh-rsa "));
    }

    #[test]
    fn change_passphrase_keeps_format() {
        let src = fx("ed25519-v3-pass.ppk");
        let out = change_passphrase(&src, Some("kconnect-test"), Some("nouvelle")).unwrap();
        assert!(out.starts_with("PuTTY-User-Key-File-3"));
        assert!(import(&out, Some("kconnect-test")).is_err());
        let k = import(&out, Some("nouvelle")).unwrap();
        assert_eq!(fingerprint(k.public_key()), expected_fp("ed25519"));
        let none = change_passphrase(&out, Some("nouvelle"), None).unwrap();
        assert!(none.contains("Encryption: none"));
    }
}
