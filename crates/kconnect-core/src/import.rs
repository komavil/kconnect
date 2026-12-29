//! Import des sessions PuTTY (export `.reg` du registre Windows, ou dossier
//! `~/.putty/sessions` sous Linux) et des sites FileZilla (`sitemanager.xml`).
//!
//! Les formats sont décrits dans docs/analyse-rea.md. Les sessions non SSH de PuTTY
//! (telnet, rlogin, raw, serial) sont ignorées et signalées.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

use crate::model::{Connection, CredRef, Credential, Forward, ForwardKind, KeyEntry, Protocol, Store};

/// Élément importé, avant insertion dans le magasin.
#[derive(Debug, Clone, PartialEq)]
pub struct Imported {
    pub connection: Connection,
    /// Chemin de dossier (« A/B ») où ranger la connexion.
    pub folder_path: Vec<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub key_file: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct ImportReport {
    pub items: Vec<Imported>,
    /// Entrées ignorées, avec la raison.
    pub skipped: Vec<(String, String)>,
}

#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error("{p}{0}", p = kconnect_i18n::tr("E/S : ", "I/O: "))]
    Io(#[from] std::io::Error),
    #[error("XML : {0}")]
    Xml(String),
    #[error("{p}{0}", p = kconnect_i18n::tr("format non reconnu : ", "unrecognized format: "))]
    Format(String),
}

// ------------------------------------------------------------------ PuTTY ----

/// Décode un nom de session PuTTY (%XX).
pub fn putty_unescape(name: &str) -> String {
    let b = name.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 3 <= b.len() && name.is_char_boundary(i + 3)
            && let Ok(v) = u8::from_str_radix(&name[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Décode un fichier texte en UTF-16 LE/BE (avec BOM) ou UTF-8.
pub fn decode_text(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let u: Vec<u16> = bytes[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&u);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let u: Vec<u16> = bytes[2..].as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&u);
    }
    let b = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(b).into_owned()
}

#[derive(Debug, Clone)]
enum RegValue {
    Str(String),
    Dword(u32),
}

impl RegValue {
    fn as_str(&self) -> String {
        match self {
            RegValue::Str(s) => s.clone(),
            RegValue::Dword(d) => d.to_string(),
        }
    }
    fn as_u32(&self) -> Option<u32> {
        match self {
            RegValue::Dword(d) => Some(*d),
            RegValue::Str(s) => s.trim().parse().ok(),
        }
    }
}

type Session = (String, Vec<(String, RegValue)>);

fn unescape_reg_string(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            if let Some(n) = it.next() {
                out.push(n);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Analyse un export `.reg` et renvoie les sessions PuTTY qu'il contient.
fn parse_reg(text: &str) -> Vec<Session> {
    const PREFIX: &str = "\\Software\\SimonTatham\\PuTTY\\Sessions\\";
    let mut sessions: Vec<Session> = vec![];
    let mut current: Option<usize> = None;
    // jointure des lignes continuées (« \ » final, valeurs hex longues)
    let mut logical: Vec<String> = vec![];
    let mut acc = String::new();
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        if let Some(stripped) = line.strip_suffix('\\') {
            acc.push_str(stripped.trim_start());
            continue;
        }
        acc.push_str(if acc.is_empty() { line } else { line.trim_start() });
        logical.push(std::mem::take(&mut acc));
    }
    for line in logical {
        let l = line.trim();
        if l.starts_with('[') && l.ends_with(']') {
            let key = &l[1..l.len() - 1];
            current = None;
            if key.starts_with('-') {
                continue;
            }
            if let Some(pos) = key.find(PREFIX) {
                let name = &key[pos + PREFIX.len()..];
                if !name.is_empty() && !name.contains('\\') {
                    sessions.push((putty_unescape(name), vec![]));
                    current = Some(sessions.len() - 1);
                }
            }
            continue;
        }
        let Some(idx) = current else { continue };
        let Some(rest) = l.strip_prefix('"') else { continue };
        let Some(endq) = find_closing_quote(rest) else { continue };
        let name = unescape_reg_string(&rest[..endq]);
        let after = rest[endq + 1..].trim_start();
        let Some(val) = after.strip_prefix('=') else { continue };
        let val = val.trim();
        let v = if let Some(s) = val.strip_prefix('"') {
            RegValue::Str(unescape_reg_string(s.strip_suffix('"').unwrap_or(s)))
        } else if let Some(d) = val.strip_prefix("dword:") {
            RegValue::Dword(u32::from_str_radix(d.trim(), 16).unwrap_or(0))
        } else {
            continue;
        };
        sessions[idx].1.push((name, v));
    }
    sessions
}

fn find_closing_quote(s: &str) -> Option<usize> {
    let mut esc = false;
    for (i, c) in s.char_indices() {
        if esc {
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == '"' {
            return Some(i);
        }
    }
    None
}

/// Découpe une liste PuTTY `a,b,c` où `\\,`, `\\=` et `\\\\` sont échappés.
fn split_escaped(s: &str, sep: char) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            if let Some(n) = it.next() {
                if n == sep || n == '\\' || n == '=' || n == ',' {
                    cur.push('\\');
                }
                cur.push(n);
            }
        } else if c == sep {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

fn unescape_putty(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            if let Some(n) = it.next() {
                out.push(n);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Analyse la valeur `PortForwardings` de PuTTY : entrées `clé=valeur` séparées par `,`
/// (`,`, `=` et `\\` échappés par `\\`). Clé : `[4|6]{L|R|D}[adresse:]port` ;
/// valeur : `hôte:port` (vide pour `D`).
pub fn parse_port_forwardings(s: &str) -> Vec<Forward> {
    let mut out = vec![];
    for entry in split_escaped(s, ',').iter().map(|e| e.trim()).filter(|e| !e.is_empty()) {
        let parts = split_escaped(entry, '=');
        let src = unescape_putty(&parts[0]);
        let dst = parts.get(1).map(|d| unescape_putty(d)).unwrap_or_default();
        let e = src.trim_start_matches(['4', '6']);
        let mut chars = e.chars();
        let kind = match chars.next() {
            Some('L') => ForwardKind::Local,
            Some('R') => ForwardKind::Remote,
            Some('D') => ForwardKind::Dynamic,
            _ => continue,
        };
        let rest = chars.as_str();
        let (bind_addr, bind_port) = match rest.rsplit_once(':') {
            Some((a, p)) => (a.to_string(), p.parse().unwrap_or(0)),
            None => (String::new(), rest.parse().unwrap_or(0)),
        };
        if bind_port == 0 {
            continue;
        }
        let (dest_host, dest_port) = if kind == ForwardKind::Dynamic {
            (String::new(), 0)
        } else {
            match dst.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().unwrap_or(0)),
                None => continue,
            }
        };
        out.push(Forward { kind, bind_addr, bind_port, dest_host, dest_port });
    }
    out
}

fn session_to_item(name: &str, values: &[(String, RegValue)], report: &mut ImportReport) {
    let get = |k: &str| values.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v);
    if name == "Default Settings" {
        return;
    }
    let proto = get("Protocol").map(|v| v.as_str()).unwrap_or_else(|| "ssh".into());
    let protocol = match proto.as_str() {
        "ssh" => Protocol::Ssh,
        "telnet" => Protocol::Telnet,
        _ => {
            report.skipped.push((name.to_string(), kconnect_i18n::tf!("protocole PuTTY « {proto} » non repris", "PuTTY protocol \"{proto}\" not imported")));
            return;
        }
    };
    let mut host = get("HostName").map(|v| v.as_str()).unwrap_or_default();
    if host.trim().is_empty() {
        report.skipped.push((name.to_string(), kconnect_i18n::tr("pas d'hôte", "no host").into()));
        return;
    }
    let mut username = get("UserName").map(|v| v.as_str()).filter(|s| !s.is_empty());
    if let Some((u, h)) = host.clone().rsplit_once('@') {
        if username.is_none() && !u.is_empty() {
            username = Some(u.to_string());
        }
        host = h.to_string();
    }
    let mut c = Connection::new(name, protocol, host.trim());
    if let Some(p) = get("PortNumber").and_then(|v| v.as_u32()).filter(|p| *p > 0 && *p < 65536) {
        c.port = p as u16;
    }
    c.username = username.clone();
    if let Some(fw) = get("PortForwardings") {
        c.ssh.forwards = parse_port_forwardings(&fw.as_str());
    }
    if let Some(t) = get("TerminalType").map(|v| v.as_str()).filter(|s| !s.is_empty()) {
        c.ssh.term_type = t;
    }
    if let Some(a) = get("AgentFwd").and_then(|v| v.as_u32()) {
        c.ssh.agent_forwarding = a != 0;
    }
    if let Some(z) = get("Compression").and_then(|v| v.as_u32()) {
        c.ssh.compression = z != 0;
    }
    if let Some(k) = get("PingIntervalSecs").and_then(|v| v.as_u32()).filter(|k| *k > 0) {
        c.ssh.keepalive_secs = k;
    }
    let proxy_kind = match get("ProxyMethod").and_then(|v| v.as_u32()) {
        Some(1) => Some(crate::model::ProxyKind::Socks4),
        Some(2) => Some(crate::model::ProxyKind::Socks5),
        Some(3) => Some(crate::model::ProxyKind::Http),
        _ => None,
    };
    if let Some(kind) = proxy_kind {
        let host = get("ProxyHost").map(|v| v.as_str()).unwrap_or_default();
        let port = get("ProxyPort").and_then(|v| v.as_u32()).unwrap_or(0) as u16;
        if !host.is_empty() && port > 0 {
            let username = get("ProxyUsername").map(|v| v.as_str()).unwrap_or_default();
            c.proxy = Some(crate::model::Proxy { kind, host, port, username });
        }
    }
    c.imported_from = Some("putty".into());
    let key_file = get("PublicKeyFile").map(|v| v.as_str()).filter(|s| !s.is_empty());
    report.items.push(Imported { connection: c, folder_path: vec!["PuTTY".into()], username, password: None, key_file });
}

/// Importe un export `.reg` (UTF-16 ou UTF-8) des sessions PuTTY.
pub fn import_putty_reg(bytes: &[u8]) -> Result<ImportReport, ImportError> {
    let text = decode_text(bytes);
    if !text.contains("SimonTatham\\PuTTY\\Sessions") {
        return Err(ImportError::Format(kconnect_i18n::tr("aucune session PuTTY dans ce fichier .reg", "no PuTTY session in this .reg file").into()));
    }
    let mut report = ImportReport::default();
    for (name, values) in parse_reg(&text) {
        session_to_item(&name, &values, &mut report);
    }
    Ok(report)
}

/// Importe le dossier `~/.putty/sessions` (PuTTY Unix : un fichier par session, `Clé=Valeur`).
pub fn import_putty_dir(dir: &Path) -> Result<ImportReport, ImportError> {
    let mut report = ImportReport::default();
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        if !e.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let name = putty_unescape(&e.file_name().to_string_lossy());
        let text = decode_text(&std::fs::read(e.path())?);
        let values: Vec<(String, RegValue)> = text
            .lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.trim().to_string(), RegValue::Str(v.trim_end_matches('\r').to_string())))
            .collect();
        session_to_item(&name, &values, &mut report);
    }
    Ok(report)
}

// --------------------------------------------------------------- FileZilla ---

/// Correspondance des codes `<Protocol>` de FileZilla.
pub fn filezilla_protocol(code: u32) -> Option<Protocol> {
    match code {
        // 0 = FTP « TLS explicite si disponible » : kconnect exige le TLS explicite (pas de repli en clair).
        0 => Some(Protocol::FtpsExplicit),
        1 => Some(Protocol::Sftp),
        3 => Some(Protocol::FtpsImplicit),
        4 => Some(Protocol::FtpsExplicit),
        6 => Some(Protocol::Ftp),
        _ => None,
    }
}

fn child_text<'a>(n: roxmltree::Node<'a, 'a>, tag: &str) -> Option<&'a str> {
    n.children().find(|c| c.has_tag_name(tag)).and_then(|c| c.text())
}

fn walk_fz(node: roxmltree::Node, path: &mut Vec<String>, report: &mut ImportReport) {
    for child in node.children().filter(|c| c.is_element()) {
        if child.has_tag_name("Folder") {
            // Le nom du dossier est le premier nœud texte direct.
            let name = child
                .children()
                .filter(|c| c.is_text())
                .filter_map(|c| c.text())
                .map(str::trim)
                .find(|t| !t.is_empty())
                .unwrap_or("Dossier")
                .to_string();
            path.push(name);
            walk_fz(child, path, report);
            path.pop();
        } else if child.has_tag_name("Server") {
            let name = child_text(child, "Name").map(str::trim).filter(|s| !s.is_empty()).unwrap_or("Site").to_string();
            let code: u32 = child_text(child, "Protocol").and_then(|s| s.trim().parse().ok()).unwrap_or(0);
            let Some(proto) = filezilla_protocol(code) else {
                report.skipped.push((name, kconnect_i18n::tf!("protocole FileZilla {code} non pris en charge", "FileZilla protocol {code} not supported")));
                continue;
            };
            let host = child_text(child, "Host").unwrap_or("").trim().to_string();
            if host.is_empty() {
                report.skipped.push((name, kconnect_i18n::tr("pas d'hôte", "no host").into()));
                continue;
            }
            let mut c = Connection::new(&name, proto, &host);
            if let Some(p) = child_text(child, "Port").and_then(|s| s.trim().parse::<u16>().ok()).filter(|p| *p > 0) {
                c.port = p;
            }
            let logon: u32 = child_text(child, "Logontype").and_then(|s| s.trim().parse().ok()).unwrap_or(1);
            let user = child_text(child, "User").map(str::to_string).filter(|s| !s.is_empty());
            let user = if logon == 0 { Some("anonymous".to_string()) } else { user };
            let password = child.children().find(|c| c.has_tag_name("Pass")).and_then(|p| {
                let t = p.text().unwrap_or("");
                if t.is_empty() {
                    return None;
                }
                match p.attribute("encoding") {
                    Some("base64") => B64.decode(t.trim()).ok().map(|b| String::from_utf8_lossy(&b).into_owned()),
                    Some("crypt") => None, // chiffré par le mot de passe maître de FileZilla : non importable
                    _ => Some(t.to_string()),
                }
            });
            let password = if matches!(logon, 1 | 4) { password } else { None };
            if logon == 2 || logon == 3 {
                c.credential = CredRef::Ask;
            }
            c.username = user.clone();
            c.ftp.remote_dir = child_text(child, "RemoteDir").map(fz_remote_dir).unwrap_or_default();
            c.ftp.local_dir = child_text(child, "LocalDir").unwrap_or("").to_string();
            if let Some(pasv) = child_text(child, "PasvMode") {
                c.ftp.passive = pasv.trim() != "MODE_ACTIVE";
            }
            c.notes = child_text(child, "Comments").unwrap_or("").to_string();
            c.imported_from = Some("filezilla".into());
            let key_file = if logon == 5 { child_text(child, "Keyfile").map(str::to_string) } else { None };
            let mut folder_path = vec!["FileZilla".to_string()];
            folder_path.extend(path.iter().cloned());
            report.items.push(Imported { connection: c, folder_path, username: user, password, key_file });
        }
    }
}

/// `RemoteDir` FileZilla : « 1 0 4 home 4 user » = type, préfixe, puis (longueur, segment)*.
pub fn fz_remote_dir(s: &str) -> String {
    let parts: Vec<&str> = s.split(' ').collect();
    if parts.len() < 2 {
        return s.to_string();
    }
    let mut out = String::new();
    let rest = parts[2..].join(" ");
    let mut cursor = rest.as_str();
    while !cursor.is_empty() {
        let Some((len, tail)) = cursor.split_once(' ') else { break };
        let Ok(n) = len.parse::<usize>() else { break };
        if tail.len() < n {
            break;
        }
        out.push('/');
        out.push_str(&tail[..n]);
        cursor = tail[n..].trim_start_matches(' ');
    }
    if out.is_empty() { "/".into() } else { out }
}

/// Importe un `sitemanager.xml` de FileZilla.
pub fn import_filezilla(bytes: &[u8]) -> Result<ImportReport, ImportError> {
    let text = decode_text(bytes);
    let doc = roxmltree::Document::parse(&text).map_err(|e| ImportError::Xml(e.to_string()))?;
    let root = doc.root_element();
    if !root.has_tag_name("FileZilla3") {
        return Err(ImportError::Format(kconnect_i18n::tr("racine <FileZilla3> absente", "missing <FileZilla3> root").into()));
    }
    let servers = root.children().find(|c| c.has_tag_name("Servers")).ok_or_else(|| ImportError::Format("<Servers> absent".into()))?;
    let mut report = ImportReport::default();
    walk_fz(servers, &mut vec![], &mut report);
    Ok(report)
}

// ------------------------------------------------------------ insertion ------

/// Résultat de l'insertion dans le magasin : secrets à enregistrer (id, valeur).
#[derive(Debug, Default)]
pub struct Applied {
    pub connections: usize,
    pub credentials: usize,
    pub keys: usize,
    pub secrets: Vec<(String, String)>,
}

/// Insère un rapport d'import dans le magasin. Les mots de passe deviennent des
/// identifiants (un par site) dont le secret est renvoyé à l'appelant, qui le range
/// dans le coffre ou le trousseau. Les fichiers de clé sont référencés (chemin externe).
pub fn apply(store: &mut Store, report: &ImportReport) -> Applied {
    let mut a = Applied::default();
    for it in &report.items {
        let mut c = it.connection.clone();
        c.folder = store.ensure_folder_path(None, &it.folder_path);
        if let Some(kf) = &it.key_file {
            let existing = store.keys.iter().find(|k| k.external_path.as_deref() == Some(kf.as_str())).map(|k| k.id);
            let kid = existing.unwrap_or_else(|| {
                let id = uuid::Uuid::new_v4();
                let name = kf.rsplit(['/', '\\']).next().unwrap_or(kf).to_string();
                store.keys.push(KeyEntry {
                    id,
                    name,
                    algorithm: String::new(),
                    fingerprint: String::new(),
                    public_line: String::new(),
                    comment: kconnect_i18n::tf!("importée de {}", "imported from {}", it.connection.imported_from.clone().unwrap_or_default()),
                    external_path: Some(kf.clone()),
                });
                a.keys += 1;
                id
            });
            c.key = Some(kid);
        }
        if let Some(pw) = &it.password {
            let mut cred = Credential::new(&c.name, it.username.as_deref().unwrap_or(""));
            cred.has_password = true;
            a.secrets.push((cred.password_secret_id(), pw.clone()));
            c.credential = CredRef::Credential(cred.id);
            store.credentials.push(cred);
            a.credentials += 1;
        }
        store.connections.push(c);
        a.connections += 1;
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unescape_names() {
        assert_eq!(putty_unescape("My%20Server%2Fprod"), "My Server/prod");
        assert_eq!(putty_unescape("plain"), "plain");
        assert_eq!(putty_unescape("bad%2"), "bad%2");
    }

    #[test]
    fn forwardings() {
        let f = parse_port_forwardings("L8080=localhost:80,R127.0.0.1:9000=192.0.2.7:22,D1080=,4L3389=192.0.2.5:3389");
        assert_eq!(f.len(), 4);
        assert_eq!(f[0], Forward { kind: ForwardKind::Local, bind_addr: "".into(), bind_port: 8080, dest_host: "localhost".into(), dest_port: 80 });
        assert_eq!(f[1].bind_addr, "127.0.0.1");
        assert_eq!(f[1].kind, ForwardKind::Remote);
        assert_eq!(f[2].kind, ForwardKind::Dynamic);
        assert_eq!(f[3].dest_port, 3389);
    }

    #[test]
    fn reg_inline() {
        let reg = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\web%20prod]\r\n\"HostName\"=\"admin@192.0.2.10\"\r\n\"PortNumber\"=dword:00000016\r\n\"Protocol\"=\"ssh\"\r\n\"PublicKeyFile\"=\"C:\\\\keys\\\\a.ppk\"\r\n\r\n[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\sw]\r\n\"HostName\"=\"192.0.2.1\"\r\n\"Protocol\"=\"telnet\"\r\n";
        let utf16: Vec<u8> = [0xFFu8, 0xFE].into_iter().chain(reg.encode_utf16().flat_map(|u| u.to_le_bytes())).collect();
        let r = import_putty_reg(&utf16).unwrap();
        assert_eq!(r.items.len(), 2);
        assert_eq!(r.items[1].connection.protocol, Protocol::Telnet);
        let it = &r.items[0];
        assert_eq!(it.connection.name, "web prod");
        assert_eq!(it.connection.host, "192.0.2.10");
        assert_eq!(it.connection.port, 22);
        assert_eq!(it.username.as_deref(), Some("admin"));
        assert_eq!(it.key_file.as_deref(), Some("C:\\keys\\a.ppk"));
    }

    #[test]
    fn filezilla_inline() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.69.5" platform="windows"><Servers>
<Server><Host>192.0.2.20</Host><Port>22</Port><Protocol>1</Protocol><Type>0</Type><User>u</User><Pass encoding="base64">dGVzdA==</Pass><Logontype>1</Logontype><Name>sftp</Name><RemoteDir>1 0 4 home 1 u</RemoteDir></Server>
<Folder expanded="1">Clients<Folder>Sous dossier<Server><Host>ftp.exemple.test</Host><Port>990</Port><Protocol>3</Protocol><Type>0</Type><User>x</User><Logontype>2</Logontype><Name>impl</Name></Server></Folder></Folder>
</Servers></FileZilla3>"#;
        let r = import_filezilla(xml.as_bytes()).unwrap();
        assert_eq!(r.items.len(), 2);
        assert_eq!(r.items[0].password.as_deref(), Some("test"));
        assert_eq!(r.items[0].connection.ftp.remote_dir, "/home/u");
        assert_eq!(r.items[1].folder_path, vec!["FileZilla", "Clients", "Sous dossier"]);
        assert_eq!(r.items[1].connection.protocol, Protocol::FtpsImplicit);
        assert_eq!(r.items[1].connection.credential, CredRef::Ask);
        let mut s = Store::default();
        let a = apply(&mut s, &r);
        assert_eq!((a.connections, a.credentials, a.secrets.len()), (2, 1, 1));
        assert_eq!(s.folder_path(s.connections[1].folder), "FileZilla/Clients/Sous dossier");
        let e = s.effective(&s.connections[0]);
        assert_eq!(e.username.as_deref(), Some("u"));
    }
}
