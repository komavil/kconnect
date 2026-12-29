# Dépendances non Rust de kconnect

Relevé du 2026-12-06 (`cargo tree -p kconnect -e normal --target <cible>`), principe « tout en Rust » ;
mis à jour le 2026-12-06 pour l'onglet Web, qui passe par le moteur web du système (seule exception
voulue). Tout le reste de l'arbre est du Rust.

## Compilé dans l'exécutable (code C ou assembleur)

| Bibliothèque | Arrive par | Rôle | Pourquoi elle reste |
|---|---|---|---|
| `ring` 0.17 (C + assembleur, BoringSSL) | russh, rustls, suppaftp | AES-GCM, ChaCha20-Poly1305, ECDH, signatures | Primitives constantes en temps, auditées ; aucune alternative Rust pur aussi éprouvée pour rustls. |
| `aws-lc-sys` 0.47 (C, AWS-LC) | sspi → reqwest (fonctionnalités par défaut d'`ironrdp-connector`) | inutilisé à l'exécution : kconnect fixe `ring` comme fournisseur rustls | Activé par les fonctionnalités par défaut de sspi ; à retirer quand IronRDP permettra de les couper sans casser `ironrdp-tokio`. |
| `libz-sys` 1.1 (zlib C) | arboard → image → png → flate2 | Images du presse-papiers (egui) | Choisi par la chaîne image/png ; candidat au remplacement par `miniz_oxide` (Rust) en coupant la fonctionnalité zlib-ng/zlib de flate2. |

## Chargé à l'exécution (bibliothèques du système, jamais livrées)

| Système | Bibliothèques | Par |
|---|---|---|
| Linux | libGL/libEGL (Mesa ou pilote), libX11/libxcb/libxkbcommon-x11 **ou** libwayland-client | glutin, winit (x11-dl, wayland-sys) via `dlopen` |
| Linux | Secret Service (gnome-keyring, KeePassXC…) par D-Bus | keyring (zbus, Rust) — sinon coffre kconnect |
| Linux | `libpkcs11` d'une carte à puce, seulement si l'on s'en sert | cryptoki-sys (sspi) via `dlopen` |
| Windows | opengl32.dll, user32, gdi32, advapi32 (Credential Manager), ws2_32 | windows-sys (liaisons Rust vers l'API Win32) |
| Linux (onglet Web) | WebKitGTK 4.1, GTK 3, libsoup 3, GStreamer (vidéo, VA-API / v4l2codecs) — paquet `libwebkit2gtk-4.1-0` recommandé, pas exigé | aide `kconnect-webview` seule (wry, liaisons gtk-rs) ; `kconnect` n'en dépend pas et démarre sans |
| Windows (onglet Web) | runtime WebView2 Evergreen (Edge, présent sur Windows 10/11 et Server 2025) ; `WebView2Loader.dll` (chargeur du SDK Microsoft, livré à côté de l'aide) | aide `kconnect-webview.exe` seule (wry, webview2-com) |

## Outils de construction (pas dans le livrable)

- Compilateur C pour ring, aws-lc-sys, libz-sys : zig 0.17 (`cc`) sur la VM de build ; `scripts/zig-win/`
  pour la cible Windows.

## Écarté pour rester en Rust

- Tauri, xterm.js, FreeRDP 3 (C), MsRdpClient (ActiveX), OpenSSL.
- Servo (2026-12-06, retiré le même jour) : moteur Rust mais avec SpiderMonkey (C++) et ANGLE
  (Windows), environ 110 Mo de plus par exécutable, une heure de compilation. Remplacé par le moteur
  web du système (choix du 2026-12-06, à la place de Servo) : WebView2 / WebKitGTK par
  wry, dans l'aide séparée `kconnect-webview`.
