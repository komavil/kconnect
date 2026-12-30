// SPDX-License-Identifier: AGPL-3.0-or-later
//! Génération des numéros de version dans les sauvegardes : `kconnect-0.2.5.kbak` a été écrit par kconnect 0.2.5 ; les
//! numéros sont repartis de 0.0.1-alpha, il doit rester lisible.

use kconnect_core::appbackup::{BackupError, Item, Meta, VERSION, compare_versions, decode, encode};
use std::cmp::Ordering::*;

fn falsify(f: &[u8], a: &str, b: &str) -> Vec<u8> {
    let i = f.windows(a.len()).position(|w| w == a.as_bytes()).unwrap();
    [&f[..i], b.as_bytes(), &f[i + a.len()..]].concat()
}

#[test]
fn sauvegarde_de_l_ancienne_numerotation() {
    let old = include_bytes!("fixtures/kbak/kconnect-0.2.5.kbak");
    let d = decode(old, "phrase d'essai", VERSION).unwrap();
    assert_eq!((d.header.generation, d.header.version.as_str()), (0, "0.2.5"));
    assert!(matches!(decode(old, "autre", VERSION), Err(BackupError::Decrypt)));
    let m = Meta { version: "0.0.9".into(), created: "2026-12-29T10:00:00+01:00".into(), host: "poste01".into() };
    let new = encode(&[Item { path: "data/files/a.json".into(), bytes: b"{}".to_vec() }], &m, "p").unwrap();
    assert!(matches!(decode(&new, "p", "0.0.2-alpha"), Err(BackupError::NewerVersion { .. })));
    // en-tête authentifié : retirer le champ ne contourne pas le contrôle
    assert!(matches!(decode(&falsify(&new, "\"generation\":1,", ""), "p", "0.0.2-alpha"), Err(BackupError::Decrypt)));
    for g in ["2", "-1", "true", "1.5"] {
        assert!(matches!(decode(&falsify(&new, "\"generation\":1", &format!("\"generation\":{g}")), "p", "0.0.9"), Err(BackupError::Header(_))), "{g}");
    }
}

#[test]
fn ordre_des_versions() {
    let v = ["0.0.1-alpha", "0.0.1-alpha.1", "0.0.1-beta", "0.0.1-rc.2", "0.0.1-rc.10", "0.0.1", "0.0.2-alpha", "0.0.2", "0.10.0"];
    for (i, a) in v.iter().enumerate() {
        for (j, b) in v.iter().enumerate() {
            assert_eq!(compare_versions(a, b), Some(i.cmp(&j)), "{a} / {b}");
        }
    }
    assert_eq!(compare_versions("v0.0.1+x-y", "0.0.1"), Some(Equal));
    assert_eq!(compare_versions("x", "0.0.1"), None);
}
