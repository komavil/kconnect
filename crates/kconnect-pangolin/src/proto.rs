//! Messages du plan de contrôle Pangolin « Olm » (JSON sur WebSocket) et paquet de « hole punch »
//! chiffré envoyé en UDP au relais Gerbil. Écrit d'après l'observation du protocole (dépôts
//! publics fosrl/olm, fosrl/newt, fosrl/pangolin, relevé du 2026-12-06) : aucun code repris.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use boringtun::x25519::{PublicKey, StaticSecret};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Enveloppe de tous les messages WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsMessage {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub data: Value,
    #[serde(rename = "configVersion", default, skip_serializing_if = "Option::is_none")]
    pub config_version: Option<i64>,
}

impl WsMessage {
    pub fn new(kind: &str, data: Value) -> Self {
        Self { kind: kind.into(), data, config_version: None }
    }
}

/// Réponse de `POST /api/v1/auth/olm/get-token`.
#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    #[serde(default)]
    pub success: bool,
    #[serde(default)]
    pub message: String,
    pub data: Option<TokenData>,
}

#[derive(Debug, Deserialize)]
pub struct TokenData {
    pub token: String,
    #[serde(rename = "exitNodes", default)]
    pub exit_nodes: Vec<ExitNode>,
    #[serde(rename = "serverVersion", default)]
    pub server_version: String,
}

/// Nœud de sortie (Gerbil) : `endpoint` = hôte, `relayPort` = port UDP du relais.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ExitNode {
    pub endpoint: String,
    #[serde(rename = "relayPort", default)]
    pub relay_port: u16,
    #[serde(rename = "publicKey")]
    pub public_key: String,
}

/// Un site (connecteur Newt) tel que décrit par `olm/wg/connect` et `olm/wg/peer/*`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
pub struct SiteConfig {
    #[serde(rename = "siteId")]
    pub site_id: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(rename = "relayEndpoint", default)]
    pub relay_endpoint: String,
    #[serde(rename = "publicKey", default)]
    pub public_key: String,
    #[serde(rename = "serverIP", default)]
    pub server_ip: String,
    #[serde(rename = "serverPort", default)]
    pub server_port: u16,
    #[serde(rename = "remoteSubnets", default)]
    pub remote_subnets: Vec<String>,
    #[serde(rename = "allowedIps", default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub aliases: Vec<Alias>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
pub struct Alias {
    pub alias: String,
    #[serde(rename = "aliasAddress")]
    pub alias_address: String,
}

/// Contenu de `olm/wg/connect`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct WgData {
    #[serde(default)]
    pub sites: Vec<SiteConfig>,
    #[serde(rename = "tunnelIP", default)]
    pub tunnel_ip: String,
    #[serde(rename = "utilitySubnet", default)]
    pub utility_subnet: String,
}

pub fn decode_key(b64: &str) -> Result<[u8; 32], String> {
    let v = B64.decode(b64.trim()).map_err(|e| format!("clé WireGuard illisible : {e}"))?;
    v.try_into().map_err(|_| "clé WireGuard : 32 octets attendus".to_string())
}

pub fn encode_key(k: &[u8; 32]) -> String {
    B64.encode(k)
}

pub fn new_secret() -> StaticSecret {
    StaticSecret::random_from_rng(OsRng)
}

pub fn public_of(s: &StaticSecret) -> String {
    encode_key(PublicKey::from(s).as_bytes())
}

pub fn chain_id() -> String {
    let mut b = [0u8; 8];
    OsRng.fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Paquet de hole punch : `{"olmId","token","publicKey"}` chiffré pour la clé publique du
/// nœud de sortie (X25519 éphémère, la sortie brute de l'échange sert de clé ChaCha20-Poly1305,
/// nonce aléatoire de 12 octets), sérialisé en `{"ephemeralPublicKey","nonce","ciphertext"}`.
pub fn holepunch_packet(olm_id: &str, token: &str, our_public: &str, server_public: &str) -> Result<Vec<u8>, String> {
    let payload = serde_json::json!({ "olmId": olm_id, "token": token, "publicKey": our_public });
    let server = PublicKey::from(decode_key(server_public)?);
    let eph = new_secret();
    let shared = eph.diffie_hellman(&server);
    let aead = ChaCha20Poly1305::new_from_slice(shared.as_bytes()).map_err(|e| e.to_string())?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ct = aead.encrypt(Nonce::from_slice(&nonce), payload.to_string().as_bytes()).map_err(|e| e.to_string())?;
    let msg = serde_json::json!({
        "ephemeralPublicKey": public_of(&eph),
        "nonce": B64.encode(nonce),
        "ciphertext": B64.encode(ct),
    });
    Ok(msg.to_string().into_bytes())
}

/// Inverse de [`holepunch_packet`] (côté relais) : sert aux tests et au relais de test.
pub fn open_holepunch(packet: &[u8], server_secret: &StaticSecret) -> Result<Value, String> {
    let v: Value = serde_json::from_slice(packet).map_err(|e| e.to_string())?;
    let field = |k: &str| v.get(k).and_then(Value::as_str).ok_or(format!("champ {k} absent"));
    let eph = PublicKey::from(decode_key(field("ephemeralPublicKey")?)?);
    let nonce = B64.decode(field("nonce")?).map_err(|e| e.to_string())?;
    let ct = B64.decode(field("ciphertext")?).map_err(|e| e.to_string())?;
    if nonce.len() != 12 {
        return Err("nonce de 12 octets attendu".into());
    }
    let shared = server_secret.diffie_hellman(&eph);
    let aead = ChaCha20Poly1305::new_from_slice(shared.as_bytes()).map_err(|e| e.to_string())?;
    let pt = aead.decrypt(Nonce::from_slice(&nonce), ct.as_ref()).map_err(|_| "déchiffrement impossible".to_string())?;
    serde_json::from_slice(&pt).map_err(|e| e.to_string())
}

/// `a.b.c.d/n` ou `a.b.c.d` (n = 32) ; IPv4 seulement.
pub fn parse_cidr(s: &str) -> Option<(std::net::Ipv4Addr, u8)> {
    let s = s.trim();
    let (ip, len) = match s.split_once('/') {
        Some((ip, l)) => (ip, l.parse().ok()?),
        None => (s, 32),
    };
    let ip: std::net::Ipv4Addr = ip.parse().ok()?;
    (len <= 32).then_some((ip, len))
}

pub fn in_cidr(ip: std::net::Ipv4Addr, net: (std::net::Ipv4Addr, u8)) -> bool {
    if net.1 == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - u32::from(net.1));
    (u32::from(ip) & mask) == (u32::from(net.0) & mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holepunch_aller_retour() {
        let server = new_secret();
        let me = new_secret();
        let p = holepunch_packet("olm1", "jeton", &public_of(&me), &public_of(&server)).unwrap();
        let v = open_holepunch(&p, &server).unwrap();
        assert_eq!(v["olmId"], "olm1");
        assert_eq!(v["token"], "jeton");
        assert_eq!(v["publicKey"], public_of(&me));
        // mauvaise clé : refusé
        assert!(open_holepunch(&p, &new_secret()).is_err());
    }

    #[test]
    fn cidr() {
        let n = parse_cidr("100.90.128.0/24").unwrap();
        assert!(in_cidr("100.90.128.7".parse().unwrap(), n));
        assert!(!in_cidr("100.90.129.7".parse().unwrap(), n));
        assert_eq!(parse_cidr("192.0.2.1"), Some(("192.0.2.1".parse().unwrap(), 32)));
        assert!(parse_cidr("192.0.2.1/33").is_none());
    }

    #[test]
    fn message_connect() {
        let m: WsMessage = serde_json::from_str(r#"{"type":"olm/wg/connect","data":{"sites":[{"siteId":3,"name":"s","endpoint":"e:51820","relayEndpoint":"e:21820","publicKey":"k","serverIP":"100.89.128.5","serverPort":51820,"allowedIps":["192.0.2.2/32"],"aliases":[{"alias":"a.lan","aliasAddress":"100.96.0.3"}]}],"tunnelIP":"100.90.128.9/24","utilitySubnet":"100.96.0.0/24"}}"#).unwrap();
        let d: WgData = serde_json::from_value(m.data).unwrap();
        assert_eq!(d.sites[0].relay_endpoint, "e:21820");
        assert_eq!(d.sites[0].aliases[0].alias_address, "100.96.0.3");
        assert_eq!(d.tunnel_ip, "100.90.128.9/24");
    }
}
