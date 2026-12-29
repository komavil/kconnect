//! Dates du panneau de fichiers (SFTP/FTP/local) : heure locale du poste, pas l'UTC.
//! Un seul test dans ce binaire : il fixe le fuseau du processus (`TZ`), global.

use std::time::{Duration, UNIX_EPOCH};

use kconnect_ui::files_tab::fmt_time;

#[test]
fn dates_du_panneau_en_heure_locale() {
    // SAFETY : seul test de ce binaire, aucun autre fil ne lit l'environnement à ce moment.
    unsafe { std::env::set_var("TZ", "Europe/Paris") };
    // 2025-12-06 05:46 UTC = 06:46 à Paris (heure d'hiver, UTC+1)
    assert_eq!(fmt_time(UNIX_EPOCH + Duration::from_secs(1_765_000_000)), "2025-12-06 06:46");
    // 2025-07-14 10:00 UTC = 12:00 à Paris (heure d'été, UTC+2)
    assert_eq!(fmt_time(UNIX_EPOCH + Duration::from_secs(1_752_487_200)), "2025-07-14 12:00");
    // changement de jour : 2025-12-31 23:30 UTC = 2026-01-01 00:30 à Paris
    assert_eq!(fmt_time(UNIX_EPOCH + Duration::from_secs(1_767_223_800)), "2026-01-01 00:30");

    // (un seul fuseau par test : chrono garde le fuseau lu pendant une seconde)
    // le format AAAA-MM-JJ HH:MM garde l'ordre chronologique des dates quand on les compare comme texte
    let t: Vec<String> = [1_752_487_200u64, 1_765_000_000, 1_767_223_800].iter().map(|s| fmt_time(UNIX_EPOCH + Duration::from_secs(*s))).collect();
    let mut tri = t.clone();
    tri.sort();
    assert_eq!(t, tri);
}
