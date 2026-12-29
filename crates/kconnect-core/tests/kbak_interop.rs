//! Interopérabilité du format `.kbak` v1 avec l'implémentation Python de référence de la norme commune
//! (`ksocle/ksocle/appbackup.py`) : un fichier écrit par kconnect est ouvert et vérifié par la référence, un fichier
//! écrit par la référence est ouvert et vérifié par kconnect, contenu identique dans les deux sens.
//!
//! Référence : variable `KBAK_REF` (chemin d'`appbackup.py`), sinon `../ksocle/ksocle/appbackup.py`, sinon
//! `../kbmc/kbmc/appbackup.py` (qui ne fait que réexporter `ksocle.appbackup`) à côté du dépôt. Il faut `python3`
//! avec le module `cryptography` et la commande `zstd` (ou le module `zstandard`). Si la référence, `ksocle` ou ces
//! outils manquent, le test le dit sur la sortie d'erreur (« test non exécuté » + raison) et ne vérifie rien.

use kconnect_core::appbackup::{self, Item, Meta};
use std::path::{Path, PathBuf};
use std::process::Command;

const PHRASE: &str = "phrase de passe d'essai interop";

fn reference() -> Option<(PathBuf, PathBuf)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let helper = root.join("tools/kbak_interop.py");
    let r = std::env::var_os("KBAK_REF").map(PathBuf::from).unwrap_or_else(|| {
        let ksocle = root.join("../ksocle/ksocle/appbackup.py");
        if ksocle.is_file() { ksocle } else { root.join("../kbmc/kbmc/appbackup.py") }
    });
    if !r.is_file() {
        eprintln!("kbak_interop : référence absente ({}), test non exécuté (KBAK_REF=…)", r.display());
        return None;
    }
    let ok = Command::new("python3").args(["-c", "import cryptography"]).status().map(|s| s.success()).unwrap_or(false);
    if !ok {
        eprintln!("kbak_interop : python3 + cryptography absents, test non exécuté");
        return None;
    }
    // la référence importe ksocle : son absence est un manque de la machine de test, pas un défaut de l'appli
    let sonde = Command::new("python3").arg("-I").arg(&helper).args(["probe", r.to_str()?]).output().ok()?;
    if !sonde.status.success() {
        eprintln!("kbak_interop : référence {} non importable ({}), test non exécuté (KBAK_REF=…)", r.display(), String::from_utf8_lossy(&sonde.stderr).trim());
        return None;
    }
    Some((helper, r))
}

fn run(helper: &Path, args: &[&str]) -> serde_json::Value {
    let out = Command::new("python3").arg("-I").arg(helper).args(args).env("KBAK_PASSPHRASE", PHRASE).output().expect("python3");
    assert!(out.status.success(), "référence en échec : {}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).expect("JSON de la référence")
}

#[test]
fn ecrit_par_kconnect_lu_par_la_reference() {
    let Some((helper, r)) = reference() else { return };
    let t = tempfile::tempdir().unwrap();
    let items = vec![
        Item { path: "data/files/connections.json".into(), bytes: br#"{"connections":[{"name":"essai"}]}"#.to_vec() },
        Item { path: "data/files/ssh/known_hosts".into(), bytes: b"example.org ssh-ed25519 AAAA\n".to_vec() },
        Item { path: "data/files/vault.kcv".into(), bytes: (0..70_000u32).map(|i| (i * 7 % 251) as u8).collect() },
        Item { path: "data/keyring.json".into(), bytes: br#"{"cred:1:password":"s"}"#.to_vec() },
    ];
    let meta = Meta { version: appbackup::VERSION.into(), created: "2026-12-26T10:00:00+01:00".into(), host: "poste01".into() };
    let bytes = appbackup::encode(&items, &meta, PHRASE).unwrap();
    let f = t.path().join(meta.file_name());
    std::fs::write(&f, &bytes).unwrap();
    let out = t.path().join("extrait");
    let v = run(&helper, &["read", r.to_str().unwrap(), f.to_str().unwrap(), "-", out.to_str().unwrap()]);
    let h = &v["header"];
    assert_eq!(h["app"], "kconnect");
    assert_eq!(h["version"], appbackup::VERSION);
    assert_eq!(h["host"], "poste01");
    assert_eq!(h["created"], "2026-12-26T10:00:00+01:00");
    assert_eq!(v["files"].as_array().unwrap().len(), items.len());
    for i in &items {
        let p = out.join(i.path.strip_prefix("data/").unwrap());
        assert_eq!(std::fs::read(&p).unwrap(), i.bytes, "{}", i.path);
    }
    // phrase fausse : la référence refuse
    let st = Command::new("python3").arg("-I").arg(&helper)
        .args(["read", r.to_str().unwrap(), f.to_str().unwrap(), "-", t.path().join("x").to_str().unwrap()])
        .env("KBAK_PASSPHRASE", "une autre phrase de passe").output().unwrap();
    assert!(!st.status.success());
}

#[test]
fn ecrit_par_la_reference_lu_par_kconnect() {
    let Some((helper, r)) = reference() else { return };
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    std::fs::create_dir_all(src.join("files/ssh")).unwrap();
    std::fs::write(src.join("files/connections.json"), br#"{"connections":[]}"#).unwrap();
    std::fs::write(src.join("files/ssh/known_hosts"), b"h ssh-ed25519 AAAA\n").unwrap();
    // nom non ASCII : la référence écrit un en-tête PAX pour ce fichier
    std::fs::write(src.join("files/réglages é.json"), "{\"thème\":\"sombre\"}".as_bytes()).unwrap();
    let gros: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
    std::fs::write(src.join("files/vault.kcv"), &gros).unwrap();
    let f = t.path().join("ref.kbak");
    let h = run(&helper, &["write", r.to_str().unwrap(), f.to_str().unwrap(), "kconnect", appbackup::VERSION, "poste02", "-", src.to_str().unwrap()]);
    assert_eq!(h["app"], "kconnect");
    let bytes = std::fs::read(&f).unwrap();
    let d = appbackup::decode(&bytes, PHRASE, appbackup::VERSION).unwrap();
    assert_eq!(d.header.host, "poste02");
    assert_eq!(d.header.created, h["created"].as_str().unwrap());
    let get = |p: &str| d.items.iter().find(|i| i.path == p).map(|i| i.bytes.clone());
    assert_eq!(get("data/files/connections.json").unwrap(), br#"{"connections":[]}"#);
    assert_eq!(get("data/files/ssh/known_hosts").unwrap(), b"h ssh-ed25519 AAAA\n");
    assert_eq!(get("data/files/réglages é.json").unwrap(), "{\"thème\":\"sombre\"}".as_bytes());
    assert_eq!(get("data/files/vault.kcv").unwrap(), gros);
    assert_eq!(d.items.len(), 4);
    assert!(appbackup::decode(&bytes, "une autre phrase de passe", appbackup::VERSION).is_err());
}
