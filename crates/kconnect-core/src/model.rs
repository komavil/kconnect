//! Modèle de données : arbre de dossiers, connexions, identifiants réutilisables,
//! clés SSH, marque-pages. Sérialisé en JSON (`connections.json`), format identique
//! sous Linux et Windows (chemins relatifs au dossier de données quand c'est possible).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Hash)]
pub enum Protocol {
    Ssh,
    Telnet,
    Sftp,
    Ftp,
    FtpsExplicit,
    FtpsImplicit,
    Rdp,
    Web,
}

impl Protocol {
    pub const ALL: [Protocol; 8] =
        [Protocol::Ssh, Protocol::Telnet, Protocol::Sftp, Protocol::Ftp, Protocol::FtpsExplicit, Protocol::FtpsImplicit, Protocol::Rdp, Protocol::Web];

    pub fn default_port(self) -> u16 {
        match self {
            Protocol::Ssh | Protocol::Sftp => 22,
            Protocol::Telnet => 23,
            Protocol::Ftp | Protocol::FtpsExplicit => 21,
            Protocol::FtpsImplicit => 990,
            Protocol::Rdp => 3389,
            Protocol::Web => 443,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Protocol::Ssh => "SSH",
            Protocol::Telnet => "Telnet",
            Protocol::Sftp => "SFTP",
            Protocol::Ftp => "FTP",
            Protocol::FtpsExplicit => kconnect_i18n::tr("FTPS explicite", "Explicit FTPS"),
            Protocol::FtpsImplicit => kconnect_i18n::tr("FTPS implicite", "Implicit FTPS"),
            Protocol::Rdp => "RDP",
            Protocol::Web => "Web",
        }
    }

    pub fn is_file_transfer(self) -> bool {
        matches!(self, Protocol::Sftp | Protocol::Ftp | Protocol::FtpsExplicit | Protocol::FtpsImplicit)
    }
}

/// Référence d'identifiant d'une connexion ou d'un dossier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CredRef {
    /// Hérite du dossier parent (défaut).
    #[default]
    Inherit,
    /// Aucun identifiant : demander à la connexion.
    Ask,
    /// Identifiant partagé du gestionnaire d'identifiants.
    Credential(Uuid),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyKind {
    Socks4,
    Socks5,
    Http,
}

/// Mandataire de sortie pour la connexion TCP (équivalent ProxyMethod de PuTTY).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proxy {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForwardKind {
    Local,
    Remote,
    Dynamic,
}

/// Redirection de port SSH (équivalent `-L`, `-R`, `-D`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forward {
    pub kind: ForwardKind,
    pub bind_addr: String,
    pub bind_port: u16,
    /// Vide pour une redirection dynamique (SOCKS5).
    pub dest_host: String,
    pub dest_port: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SshOptions {
    pub forwards: Vec<Forward>,
    pub agent_forwarding: bool,
    pub term_type: String,
    pub keepalive_secs: u32,
    pub compression: bool,
}

impl Default for SshOptions {
    fn default() -> Self {
        Self { forwards: vec![], agent_forwarding: false, term_type: "xterm-256color".into(), keepalive_secs: 30, compression: false }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FtpOptions {
    pub passive: bool,
    pub remote_dir: String,
    pub local_dir: String,
}

impl Default for FtpOptions {
    fn default() -> Self {
        Self { passive: true, remote_dir: String::new(), local_dir: String::new() }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RdpGateway {
    pub host: String,
    pub port: u16,
    pub credential: CredRef,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RdpOptions {
    pub domain: String,
    pub width: u16,
    pub height: u16,
    pub fullscreen: bool,
    pub dynamic_resize: bool,
    pub clipboard: bool,
    pub nla: bool,
    pub gateway: Option<RdpGateway>,
    /// Pipeline graphique EGFX + H.264 (décodeur Rust). Absent des anciens fichiers : activé.
    #[serde(default = "oui")]
    pub gfx: bool,
}

fn oui() -> bool {
    true
}

impl Default for RdpOptions {
    fn default() -> Self {
        Self { domain: String::new(), width: 1280, height: 800, fullscreen: false, dynamic_resize: true, clipboard: true, nla: true, gateway: None, gfx: true }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Folder {
    pub id: Uuid,
    pub name: String,
    pub parent: Option<Uuid>,
    /// Identifiant hérité par les connexions et sous-dossiers.
    #[serde(default)]
    pub credential: CredRef,
    /// Clé SSH héritée.
    #[serde(default)]
    pub key: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Connection {
    pub id: Uuid,
    pub name: String,
    pub folder: Option<Uuid>,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub credential: CredRef,
    /// Utilisateur propre à la connexion (prioritaire sur l'identifiant).
    #[serde(default)]
    pub username: Option<String>,
    /// Clé propre à la connexion (prioritaire sur l'identifiant et le dossier).
    #[serde(default)]
    pub key: Option<Uuid>,
    #[serde(default)]
    pub ssh: SshOptions,
    #[serde(default)]
    pub ftp: FtpOptions,
    #[serde(default)]
    pub rdp: RdpOptions,
    #[serde(default)]
    pub proxy: Option<Proxy>,
    #[serde(default)]
    pub notes: String,
    /// Origine de l'import (« putty », « filezilla »), pour information.
    #[serde(default)]
    pub imported_from: Option<String>,
    /// Passer par le client Pangolin (mandataire SOCKS5 local vers les ressources privées).
    #[serde(default)]
    pub via_pangolin: bool,
}

impl Connection {
    pub fn new(name: &str, protocol: Protocol, host: &str) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            folder: None,
            protocol,
            host: host.into(),
            port: protocol.default_port(),
            credential: CredRef::Inherit,
            username: None,
            key: None,
            ssh: SshOptions::default(),
            ftp: FtpOptions::default(),
            rdp: RdpOptions::default(),
            proxy: None,
            notes: String::new(),
            imported_from: None,
            via_pangolin: false,
        }
    }
}

/// Identifiant réutilisable : utilisateur + mot de passe et/ou clé.
/// Les secrets sont stockés dans le coffre ou le trousseau, référencés par identifiant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Credential {
    pub id: Uuid,
    pub name: String,
    pub username: String,
    /// Le mot de passe est enregistré (clé de secret = [`Credential::password_secret_id`]).
    pub has_password: bool,
    pub key: Option<Uuid>,
}

impl Credential {
    pub fn new(name: &str, username: &str) -> Self {
        Self { id: Uuid::new_v4(), name: name.into(), username: username.into(), has_password: false, key: None }
    }
    pub fn password_secret_id(&self) -> String {
        format!("cred:{}:password", self.id)
    }
}

/// Entrée du gestionnaire de clés. La clé privée est dans le coffre
/// (`private_keys[id]`, format OpenSSH non chiffré, le coffre étant chiffré)
/// ou dans un fichier externe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyEntry {
    pub id: Uuid,
    pub name: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub public_line: String,
    pub comment: String,
    #[serde(default)]
    pub external_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bookmark {
    pub id: Uuid,
    pub name: String,
    pub url: String,
    pub folder: Option<Uuid>,
    #[serde(default)]
    pub credential: CredRef,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Store {
    #[serde(default)]
    pub format_version: u32,
    #[serde(default)]
    pub folders: Vec<Folder>,
    #[serde(default)]
    pub connections: Vec<Connection>,
    #[serde(default)]
    pub credentials: Vec<Credential>,
    #[serde(default)]
    pub keys: Vec<KeyEntry>,
    #[serde(default)]
    pub bookmarks: Vec<Bookmark>,
}

/// Identifiant effectif d'une connexion après héritage.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Effective {
    pub username: Option<String>,
    pub credential: Option<Uuid>,
    pub key: Option<Uuid>,
    /// Dossier ou connexion qui a fourni l'identifiant (pour l'affichage).
    pub credential_source: Option<String>,
}

impl Store {
    pub const FORMAT_VERSION: u32 = 1;

    pub fn folder(&self, id: Uuid) -> Option<&Folder> {
        self.folders.iter().find(|f| f.id == id)
    }
    pub fn connection(&self, id: Uuid) -> Option<&Connection> {
        self.connections.iter().find(|c| c.id == id)
    }
    pub fn connection_mut(&mut self, id: Uuid) -> Option<&mut Connection> {
        self.connections.iter_mut().find(|c| c.id == id)
    }
    pub fn credential(&self, id: Uuid) -> Option<&Credential> {
        self.credentials.iter().find(|c| c.id == id)
    }
    pub fn key(&self, id: Uuid) -> Option<&KeyEntry> {
        self.keys.iter().find(|k| k.id == id)
    }

    /// Crée (ou retrouve) un chemin de dossiers « A/B/C » et renvoie l'identifiant du dernier.
    pub fn ensure_folder_path(&mut self, parent: Option<Uuid>, path: &[String]) -> Option<Uuid> {
        let mut cur = parent;
        for name in path.iter().filter(|n| !n.is_empty()) {
            let found = self.folders.iter().find(|f| f.parent == cur && &f.name == name).map(|f| f.id);
            cur = Some(match found {
                Some(id) => id,
                None => {
                    let id = Uuid::new_v4();
                    self.folders.push(Folder { id, name: name.clone(), parent: cur, credential: CredRef::Inherit, key: None });
                    id
                }
            });
        }
        cur
    }

    /// Chemin lisible d'un dossier (« Racine/Sous-dossier »).
    pub fn folder_path(&self, id: Option<Uuid>) -> String {
        let mut parts = vec![];
        let mut cur = id;
        let mut guard = 0;
        while let Some(fid) = cur {
            let Some(f) = self.folder(fid) else { break };
            parts.push(f.name.clone());
            cur = f.parent;
            guard += 1;
            if guard > 256 {
                break;
            }
        }
        parts.reverse();
        parts.join("/")
    }

    /// Résout utilisateur, identifiant et clé d'une connexion :
    /// connexion > identifiant de la connexion > dossiers ancêtres (du plus proche au plus lointain).
    pub fn effective(&self, conn: &Connection) -> Effective {
        let mut eff = Effective { username: conn.username.clone().filter(|u| !u.is_empty()), key: conn.key, ..Default::default() };
        let mut cred_ref = conn.credential.clone();
        let mut source = Some(conn.name.clone());
        let mut folder = conn.folder;
        let mut guard = 0;
        // Remonte les dossiers tant que l'identifiant est hérité ou que la clé manque.
        while (cred_ref == CredRef::Inherit || eff.key.is_none()) && guard < 256 {
            guard += 1;
            let Some(fid) = folder else { break };
            let Some(f) = self.folder(fid) else { break };
            if cred_ref == CredRef::Inherit && f.credential != CredRef::Inherit {
                cred_ref = f.credential.clone();
                source = Some(f.name.clone());
            }
            if eff.key.is_none() {
                eff.key = f.key;
            }
            folder = f.parent;
        }
        if let CredRef::Credential(cid) = cred_ref
            && let Some(c) = self.credential(cid) {
                eff.credential = Some(cid);
                eff.credential_source = source;
                if eff.username.is_none() && !c.username.is_empty() {
                    eff.username = Some(c.username.clone());
                }
                if eff.key.is_none() {
                    eff.key = c.key;
                }
            }
        eff
    }

    /// Supprime un dossier : ses connexions et sous-dossiers remontent au parent.
    pub fn remove_folder(&mut self, id: Uuid) {
        let parent = self.folder(id).and_then(|f| f.parent);
        for c in self.connections.iter_mut().filter(|c| c.folder == Some(id)) {
            c.folder = parent;
        }
        for f in self.folders.iter_mut().filter(|f| f.parent == Some(id)) {
            f.parent = parent;
        }
        self.folders.retain(|f| f.id != id);
    }

    /// Empêche les cycles lors d'un déplacement de dossier.
    pub fn can_move_folder(&self, id: Uuid, new_parent: Option<Uuid>) -> bool {
        let mut cur = new_parent;
        let mut guard = 0;
        while let Some(p) = cur {
            if p == id || guard > 256 {
                return false;
            }
            guard += 1;
            cur = self.folder(p).and_then(|f| f.parent);
        }
        true
    }

    pub fn load(path: &std::path::Path) -> std::io::Result<Self> {
        match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self { format_version: Self::FORMAT_VERSION, ..Default::default() }),
            Err(e) => Err(e),
        }
    }

    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        let mut s = self.clone();
        s.format_version = Self::FORMAT_VERSION;
        let bytes = serde_json::to_vec_pretty(&s).map_err(std::io::Error::other)?;
        crate::vault::atomic_write(path, &bytes).map_err(std::io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_and_key_inheritance() {
        let mut s = Store::default();
        let cred = Credential { key: Some(Uuid::new_v4()), ..Credential::new("admins", "root") };
        let folder_key = Uuid::new_v4();
        s.credentials.push(cred.clone());
        let root = s.ensure_folder_path(None, &["prod".into()]).unwrap();
        let sub = s.ensure_folder_path(None, &["prod".into(), "linux".into()]).unwrap();
        assert_eq!(s.ensure_folder_path(None, &["prod".into()]), Some(root));
        s.folders.iter_mut().find(|f| f.id == root).unwrap().credential = CredRef::Credential(cred.id);
        s.folders.iter_mut().find(|f| f.id == sub).unwrap().key = Some(folder_key);
        let mut c = Connection::new("web01", Protocol::Ssh, "192.0.2.10");
        c.folder = Some(sub);
        s.connections.push(c.clone());
        let e = s.effective(&c);
        assert_eq!(e.username.as_deref(), Some("root"));
        assert_eq!(e.credential, Some(cred.id));
        assert_eq!(e.key, Some(folder_key), "la clé du dossier le plus proche prime sur celle de l'identifiant");
        assert_eq!(e.credential_source.as_deref(), Some("prod"));
        assert_eq!(s.folder_path(Some(sub)), "prod/linux");
        // surcharge locale
        c.username = Some("alice".into());
        c.credential = CredRef::Ask;
        let e = s.effective(&c);
        assert_eq!(e.username.as_deref(), Some("alice"));
        assert_eq!(e.credential, None);
    }

    #[test]
    fn folder_moves_and_removal() {
        let mut s = Store::default();
        let a = s.ensure_folder_path(None, &["a".into()]).unwrap();
        let b = s.ensure_folder_path(Some(a), &["b".into()]).unwrap();
        assert!(!s.can_move_folder(a, Some(b)));
        assert!(s.can_move_folder(b, None));
        let mut c = Connection::new("x", Protocol::Rdp, "h");
        c.folder = Some(b);
        s.connections.push(c);
        s.remove_folder(b);
        assert_eq!(s.connections[0].folder, Some(a));
    }

    /// `connections.json` de kconnect 0.2.5 : relu sans perte par l'arbre façon inventaire (0.2.6 ne change pas
    /// le format : l'état déplié des dossiers vit à part, dans `ui-state.json`), puis réécrit à l'identique.
    #[test]
    fn connexions_0_2_5_relues() {
        let ancien = r#"{
          "format_version": 1,
          "folders": [
            {"id":"6f1c1e2a-0000-4000-8000-000000000001","name":"prod","parent":null,"credential":"Inherit","key":null},
            {"id":"6f1c1e2a-0000-4000-8000-000000000002","name":"linux","parent":"6f1c1e2a-0000-4000-8000-000000000001"}
          ],
          "connections": [
            {"id":"6f1c1e2a-0000-4000-8000-0000000000a1","name":"web01","folder":"6f1c1e2a-0000-4000-8000-000000000002",
             "protocol":"Ssh","host":"192.0.2.10","port":22,"credential":"Inherit","username":"root","key":null,
             "ssh":{"forwards":[],"agent_forwarding":false,"term_type":"xterm-256color","keepalive_secs":30,"compression":false},
             "ftp":{"passive":true,"remote_dir":"","local_dir":""},
             "rdp":{"domain":"","width":1280,"height":800,"fullscreen":false,"dynamic_resize":true,"clipboard":true,"nla":true,"gateway":null,"gfx":true},
             "proxy":null,"notes":"","imported_from":null,"via_pangolin":false},
            {"id":"6f1c1e2a-0000-4000-8000-0000000000a2","name":"dc01","folder":null,"protocol":"Rdp","host":"192.0.2.20","port":3389,
             "rdp":{"domain":"EX","width":1280,"height":800,"fullscreen":false,"dynamic_resize":true,"clipboard":true,"nla":true,"gateway":null}}
          ],
          "credentials": [], "keys": [], "bookmarks": []
        }"#;
        let s: Store = serde_json::from_str(ancien).unwrap();
        assert_eq!(s.folders.len(), 2);
        assert_eq!(s.folder_path(s.connections[0].folder), "prod/linux");
        assert_eq!(s.connections[1].protocol, Protocol::Rdp);
        assert!(s.connections[1].rdp.gfx, "gfx absent = activé");
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("connections.json");
        s.save(&p).unwrap();
        assert_eq!(Store::load(&p).unwrap(), s);
    }

    #[test]
    fn save_load_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("connections.json");
        let mut s = Store::default();
        s.connections.push(Connection::new("x", Protocol::FtpsImplicit, "h"));
        s.save(&p).unwrap();
        let l = Store::load(&p).unwrap();
        assert_eq!(l.connections, s.connections);
        assert_eq!(l.format_version, Store::FORMAT_VERSION);
        assert_eq!(Store::load(&d.path().join("absent.json")).unwrap().connections.len(), 0);
    }
}
