include!("../../packaging/windows_resource.rs");

fn main() {
    windows_resource("kconnect — SSH, SFTP/FTP/FTPS, RDP", "kconnect.exe");
    // Fonction `vaapi` : libva/libgbm du système sont liées dynamiquement. Le binaire vise glibc 2.36
    // (zig, portabilité) alors que la libva de Debian 13 référence des symboles glibc 2.38 : on
    // laisse ces symboles des bibliothèques partagées se résoudre au chargement, sur le système cible.
    if std::env::var_os("CARGO_FEATURE_VAAPI").is_some() && std::env::var("TARGET").unwrap_or_default().contains("linux") {
        println!("cargo:rustc-link-arg=-Wl,--allow-shlib-undefined");
    }
}
