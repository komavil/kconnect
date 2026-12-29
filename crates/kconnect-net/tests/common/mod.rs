//! Serveurs de test lancés sans droits root sur la machine de test :
//! - sshd (OpenSSH du système) avec configuration, clé d'hôte et authorized_keys temporaires.
//!
//! Aucun serveur de production n'est contacté : tout écoute sur 127.0.0.1.
#![allow(dead_code)]

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use kconnect_core::keys::{self, ExportFormat, KeyKind};

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

pub struct Sshd {
    pub dir: tempfile::TempDir,
    pub port: u16,
    pub user: String,
    pub host_fingerprint: String,
    child: Child,
}

impl Sshd {
    pub fn authorized_keys(&self) -> PathBuf {
        self.dir.path().join("authorized_keys")
    }

    pub fn authorize(&self, public_line: &str) {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).create(true).open(self.authorized_keys()).unwrap();
        writeln!(f, "{}", public_line.trim()).unwrap();
    }

    pub fn known_hosts(&self) -> PathBuf {
        self.dir.path().join("client_known_hosts")
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn sshd_binary() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("KCONNECT_SSHD") {
        return Some(PathBuf::from(p));
    }
    ["/usr/sbin/sshd", "/usr/bin/sshd"].iter().map(PathBuf::from).find(|p| p.exists())
}

/// Lance sshd en utilisateur courant ; `None` si sshd est absent (test ignoré).
pub fn start_sshd() -> Option<Sshd> {
    let bin = sshd_binary()?;
    let dir = tempfile::tempdir().unwrap();
    let hk = keys::generate(KeyKind::Ed25519, "kconnect-test-host").unwrap();
    let host_fingerprint = keys::fingerprint(hk.public_key());
    let hk_path = dir.path().join("host_ed25519");
    std::fs::write(&hk_path, keys::export(&hk, ExportFormat::OpenSsh, None).unwrap().as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hk_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::write(dir.path().join("authorized_keys"), "").unwrap();
    let port = free_port();
    let d = dir.path().display();
    let cfg = format!(
        "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host_ed25519\nPidFile {d}/sshd.pid\n\
         AuthorizedKeysFile {d}/authorized_keys\nUsePAM no\nStrictModes no\nPasswordAuthentication no\n\
         KbdInteractiveAuthentication no\nAllowTcpForwarding yes\nAllowAgentForwarding yes\nGatewayPorts no\n\
         Subsystem sftp internal-sftp\nLogLevel VERBOSE\n"
    );
    let cfg_path = dir.path().join("sshd_config");
    std::fs::write(&cfg_path, cfg).unwrap();
    let mut child = Command::new(bin).args(["-D", "-e", "-f"]).arg(&cfg_path).stderr(Stdio::piped()).spawn().ok()?;
    // attend « Server listening »
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if line.contains("Server listening") {
                let _ = tx.send(());
            }
            if std::env::var_os("KCONNECT_TEST_VERBOSE").is_some() {
                eprintln!("[sshd] {line}");
            }
        }
    });
    rx.recv_timeout(Duration::from_secs(10)).expect("sshd n'a pas démarré");
    let user = std::env::var("USER").unwrap_or_else(|_| whoami());
    Some(Sshd { dir, port, user, host_fingerprint, child })
}

fn whoami() -> String {
    String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout).unwrap().trim().to_string()
}

/// Serveur TCP d'écho pour tester les redirections.
pub async fn echo_server() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

pub fn wait_until(deadline: Duration, mut f: impl FnMut() -> bool) -> bool {
    let t = Instant::now();
    while t.elapsed() < deadline {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

pub fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../kconnect-core/tests/fixtures").join(rel)
}

/// Données pseudo-aléatoires reproductibles (xorshift) pour comparer octet à octet.
pub fn data(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}


// ----------------------------------------------------- serveur FTP de test ---

pub struct Ftpd {
    child: Child,
    pub port: u16,
    pub root: tempfile::TempDir,
    pub cert_fp: Option<String>,
    pub _dir: tempfile::TempDir,
}

impl Ftpd {
    pub fn password(&self) -> String {
        std::fs::read_to_string(self._dir.path().join("pw")).unwrap()
    }
}

impl Drop for Ftpd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn python() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("KCONNECT_FTPD_PYTHON") {
        return Some(PathBuf::from(p));
    }
    let ok = Command::new("python3").args(["-c", "import pyftpdlib, OpenSSL"]).status().map(|s| s.success()).unwrap_or(false);
    ok.then(|| PathBuf::from("python3"))
}

pub const FTP_USER: &str = "kctest";

pub fn start_ftpd(tls: &str) -> Option<Ftpd> {
    let py = python()?;
    let dir = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    // secret éphémère généré pour ce test uniquement
    let pw: String = data(12, std::process::id() as u64).iter().map(|b| (b'a' + b % 26) as char).collect();
    std::fs::write(dir.path().join("pw"), &pw).unwrap();
    let mut cert_fp = None;
    let mut args = vec![];
    if tls != "none" {
        let pem = dir.path().join("cert.pem");
        let st = Command::new("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout"])
            .arg(&pem)
            .arg("-out")
            .arg(dir.path().join("crt.pem"))
            .stderr(Stdio::null())
            .status()
            .ok()?;
        assert!(st.success());
        let crt = std::fs::read_to_string(dir.path().join("crt.pem")).unwrap();
        let key = std::fs::read_to_string(&pem).unwrap();
        std::fs::write(&pem, format!("{crt}{key}")).unwrap();
        let der = Command::new("openssl").args(["x509", "-outform", "DER", "-in"]).arg(dir.path().join("crt.pem")).output().unwrap().stdout;
        cert_fp = Some(kconnect_net::files::cert_fingerprint(&der));
        args.extend(["--cert".to_string(), pem.display().to_string()]);
    }
    let port = free_port();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../kconnect-net/tests/servers/ftpd.py");
    let mut child = Command::new(py)
        .arg(script)
        .args(["--port", &port.to_string(), "--root"])
        .arg(root.path())
        .args(["--user", FTP_USER, "--password-file"])
        .arg(dir.path().join("pw"))
        .args(["--tls", tls])
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    use std::io::BufRead;
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "READY");
    Some(Ftpd { child, port, root, cert_fp, _dir: dir })
}

