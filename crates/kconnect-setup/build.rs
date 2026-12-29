//! Embarque l'exécutable à installer : chemin donné par `KCONNECT_PAYLOAD` (kconnect.exe).
//! Sans cette variable, la charge est vide et l'installateur refuse de s'exécuter.
include!("../../packaging/windows_resource.rs");

fn main() {
    windows_resource("Installation de kconnect", "kconnect-setup.exe");
    println!("cargo:rerun-if-env-changed=KCONNECT_PAYLOAD");
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("payload.bin");
    match std::env::var("KCONNECT_PAYLOAD") {
        Ok(p) if !p.is_empty() => {
            println!("cargo:rerun-if-changed={p}");
            std::fs::copy(&p, &out).expect("KCONNECT_PAYLOAD illisible");
        }
        _ => std::fs::write(&out, b"").unwrap(),
    }
    // Fichiers posés à côté de kconnect.exe : tout le dossier `KCONNECT_EXTRA` (wintun.dll et sa
    // licence pour le mode TUN, runtime Visual C++ pour le build MSVC…), préparé par
    // scripts/package.sh. Format : pour chaque fichier, nom (u16 LE + octets UTF-8), taille
    // (u64 LE), contenu.
    println!("cargo:rerun-if-env-changed=KCONNECT_EXTRA");
    let mut pack = Vec::new();
    if let Ok(d) = std::env::var("KCONNECT_EXTRA")
        && !d.is_empty() {
            println!("cargo:rerun-if-changed={d}");
            let mut files: Vec<_> = std::fs::read_dir(&d).expect("KCONNECT_EXTRA illisible").map(|e| e.unwrap().path()).filter(|p| p.is_file()).collect();
            files.sort();
            for p in files {
                let name = p.file_name().unwrap().to_str().unwrap().to_string();
                let data = std::fs::read(&p).unwrap();
                pack.extend_from_slice(&(name.len() as u16).to_le_bytes());
                pack.extend_from_slice(name.as_bytes());
                pack.extend_from_slice(&(data.len() as u64).to_le_bytes());
                pack.extend_from_slice(&data);
            }
        }
    std::fs::write(std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("extra.bin"), pack).unwrap();
}
