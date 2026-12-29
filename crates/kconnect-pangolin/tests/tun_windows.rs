//! Windows : ouverture de l'adaptateur Wintun. Sans wintun.dll -> erreur explicite ; avec la DLL,
//! création de l'adaptateur (droits administrateur) ou erreur propre, jamais de plantage.
//! Lancé sous Wine depuis Linux (scripts/wine-local.sh), et sur un vrai Windows en administrateur.
#![cfg(windows)]

#[test]
fn wintun_ouverture_ou_erreur_propre() {
    let dll = std::env::current_exe().unwrap().with_file_name("wintun.dll");
    match kconnect_pangolin::tun::Tun::open("kctest") {
        Ok(t) => {
            eprintln!("adaptateur Wintun {} créé", t.name);
            t.configure("100.90.128.9/24", 1280).expect("adresse");
            t.route("198.18.0.0/24").expect("route");
            eprintln!("adresse et route posées");
        }
        Err(e) => {
            eprintln!("Tun::open : {e}");
            if dll.exists() {
                assert!(!e.contains("introuvable"), "la DLL est là : {e}");
            } else {
                assert!(e.contains("wintun.dll introuvable"), "{e}");
            }
        }
    }
    assert!(kconnect_pangolin::tun::Tun::open("nom invalide!").is_err());
}
