// Ressources Windows (icône + VERSIONINFO) des exécutables kconnect, incluse par les build.rs
// (`include!`). Compilée par `zig rc` (compilation croisée, scripts/zig-win) en .res, que l'éditeur
// de liens de zig sait lier. Avec la chaîne MSVC (VM de build Windows), `rc.exe` du SDK.
// Écrit le 2026-12-06.
#[allow(dead_code)]
fn windows_resource(description: &str, original_name: &str) {
    let target = std::env::var("TARGET").unwrap_or_default();
    if !target.contains("windows") {
        return;
    }
    let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico = manifest.join("../../packaging/kconnect.ico").canonicalize().expect("packaging/kconnect.ico (scripts/make-ico.py)");
    println!("cargo:rerun-if-changed={}", ico.display());
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let v = std::env::var("CARGO_PKG_VERSION").unwrap();
    let mut n: Vec<u16> = v.split(|c: char| !c.is_ascii_digit()).filter_map(|x| x.parse().ok()).collect();
    n.resize(4, 0);
    let ver = format!("{},{},{},{}", n[0], n[1], n[2], n[3]);
    let ico_path = ico.display().to_string().replace('\\', "\\\\");
    let rc = format!(
        r#"#pragma code_page(65001)
1 ICON "{ico_path}"
1 VERSIONINFO
FILEVERSION {ver}
PRODUCTVERSION {ver}
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040c04b0"
    BEGIN
      VALUE "CompanyName", "kconnect"
      VALUE "FileDescription", "{description}"
      VALUE "FileVersion", "{v}"
      VALUE "InternalName", "{original_name}"
      VALUE "LegalCopyright", "Gregory Roche et Claude Code, AGPL-3.0-or-later"
      VALUE "OriginalFilename", "{original_name}"
      VALUE "ProductName", "kconnect"
      VALUE "ProductVersion", "{v}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x040c, 1200
  END
END
"#
    );
    let rc_path = out.join("kconnect.rc");
    std::fs::write(&rc_path, rc).unwrap();
    let res = out.join("kconnect.res");
    let (cmd, args): (String, Vec<String>) = if target.contains("msvc") {
        ("rc.exe".into(), vec!["/nologo".into(), format!("/fo{}", res.display()), rc_path.display().to_string()])
    } else {
        (std::env::var("ZIG").unwrap_or_else(|_| "zig".into()), vec!["rc".into(), "/fo".into(), res.display().to_string(), "--".into(), rc_path.display().to_string()])
    };
    match std::process::Command::new(&cmd).args(&args).status() {
        Ok(s) if s.success() => println!("cargo:rustc-link-arg-bins={}", res.display()),
        r => println!("cargo:warning=ressources Windows non compilées ({cmd} : {r:?}) : exécutable sans icône ni version"),
    }
}
