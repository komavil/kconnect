# Recherche des briques (relevé du 2026-12-05)

Sources : crates.io, docs.rs, dépôts GitHub officiels, doc PuTTY (annexe C), RFC 9106, OWASP.

| Brique | Version | Licence | Notes retenues |
|---|---|---|---|
| russh | 0.66.1 (relevé) → **0.64.1 retenu** (2026-12-06, versions `rsa`/`pkcs1` communes avec IronRDP) | Apache-2.0 | Backend `ring` ou `aws-lc-rs` obligatoire (compile_error sinon) ; `ring` ne sert qu'à AES-GCM/ChaCha20-Poly1305, le reste est RustCrypto. Agent client+serveur (`russh::keys::agent`), `channel_open_direct_tcpip`, `tcpip_forward`, `check_server_key`, `russh::keys::known_hosts`. Épingle `ssh-key =0.7.0-rc.13` : utiliser la ré-exportation `russh::keys::ssh_key`. |
| russh-sftp | 4.0.0 | Apache-2.0 | Client SFTP sur canal russh. |
| ssh-key (via russh) | 0.7.0-rc.13 | Apache-2.0/MIT | Génération ed25519/ECDSA/RSA, chiffrement OpenSSH (bcrypt-pbkdf), feature `ppk` = **lecture** PPK v2/v3 seulement ; écriture PPK à coder. |
| suppaftp | 13.1.0 | MIT/Apache-2.0 | `tokio-rustls-ring` ; FTPS explicite `into_secure()`, implicite `connect_secure_implicit()` (feature `deprecated`), `resume_transfer` (REST), parseurs LIST/MLSD. |
| IronRDP | ironrdp 0.17.0, connector 0.12, session 0.13, cliprdr 0.9, displaycontrol 0.10, egfx 0.5, mstsgu 0.1 | MIT/Apache-2.0 | Utilisé par Devolutions Gateway, Teleport, Cloudflare. Bitmap/RLE/RemoteFX ; EGFX H.264 via trait `H264Decoder` à fournir ; NLA CredSSP (sspi) ; **RD Gateway MS-TSGU : oui (MVP, WebSocket/HTTPS)** ; TLS : `ironrdp-tls/rustls-ring`. xrdp : NLA désactivée (`enable_credssp=false`). |
| keyring | 4.2.0 | MIT/Apache-2.0 | Défaut : zbus Secret Service (Rust pur, crypto-rust) + Windows Credential Manager. Exige un démon Secret Service sous Linux → repli coffre. |
| argon2 / chacha20poly1305 / zeroize | 0.6.0 / 0.11.0 / 1.9.2 | MIT/Apache-2.0 | RustCrypto pur. RFC 9106 2e choix : m=64 Mio, t=3. |
| egui | 0.38.0 | MIT/Apache-2.0 | Interface native retenue (voir architecture). |
| alacritty_terminal | 0.26.0 | Apache-2.0 | Moteur VT du terminal. |

## PPK (annexe C PuTTY + sshpubk.c 0.83)
- En-têtes : `PuTTY-User-Key-File-3: <alg>`, `Encryption: aes256-cbc|none`, `Comment:`, `Public-Lines: n` + base64 (64 car./ligne) ;
  si chiffré : `Key-Derivation: Argon2id`, `Argon2-Memory` (Kio), `Argon2-Passes`, `Argon2-Parallelism`, `Argon2-Salt` (hex) ;
  puis `Private-Lines: n`, `Private-MAC:`.
- v3 : Argon2 (secret/AD vides) → 80 octets = clé AES-256 (32) ‖ IV (16) ‖ clé HMAC-SHA-256 (32). Sans chiffrement : MAC avec clé vide.
- MAC v3 = HMAC-SHA-256 sur 5 chaînes SSH : alg, encryption, comment, blob public, blob privé clair **avec padding**.
- Padding chiffré : jusqu'à multiple de 16 avec les premiers octets de SHA-1(blob privé non paddé).
- Blobs privés : RSA = mpint d, p, q, iqmp ; Ed25519 = string(privé 32 o) ; ECDSA = mpint scalaire.
- v2 : clé AES = SHA1(u32 0‖pp) ‖ SHA1(u32 1‖pp)[0..12], IV nul, clé MAC = SHA1("putty-private-key-file-mac-key"‖pp), HMAC-SHA-1 (40 hex).

## Serveurs de test
- Docker (CI) : `linuxserver/openssh-server` (port 2222, USER_NAME, PUBLIC_KEY, PASSWORD_ACCESS, USER_PASSWORD),
  `delfer/alpine-ftp-server` (vsftpd ; USERS, ADDRESS, MIN/MAX_PORT, TLS_CERT/TLS_KEY ; implicite via CONF_implicit_ssl),
  `scottyhardy/docker-remote-desktop` (xrdp, 3389, ubuntu/ubuntu).
- Sans root : sshd OpenSSH en utilisateur ; pyftpdlib 2.2.0 (FTPS explicite) ; ironrdp-server 0.13.

## Tauri (écarté le 2026-12-05 par décision « tout en Rust »)
Tauri 2.13 dépend de WebKitGTK (C++) et WebView2 : écarté au profit d'une interface native Rust.

## Recherche du 2026-12-06 (interface, Servo, APE, H.264, Pangolin, IronRDP/xrdp)

- **Interface** : egui/eframe 0.38.0 (2026-12-01, MIT/Apache, AccessKit, tests `egui_kittest`, `EmbeddedView`
  pour intégrer une vue native ; servoshell est lui-même bâti sur egui). iced 0.14 (2025-12, pas d'AccessKit
  officiel). Slint 1.19.1 (GPLv3 / royalty-free avec mention obligatoire / commercial). **Choix : egui.**
- **Servo** : crate `servo` 0.8.0 (2026-11-07), API `ServoBuilder`/`WebViewBuilder`, `SoftwareRenderingContext`.
  Dépend de SpiderMonkey (mozjs-sys, C++ ; archives précompilées `libmozjs-<cible>.tar.gz`). Pas de
  compilation croisée Windows depuis Linux (MSVC natif requis). Build : >= 8 vCPU / 16 Go RAM / 80-100 Go
  disque (estimation ; la VM a 2 vCPU / 3 Go) -> non constructible ici.
- **Cosmopolitan APE** : pas de cible Rust officielle (PR rust-lang/rust#142609 fermée 2025-06), GUI/GL hors de
  portée -> non retenu ; deux exécutables natifs.
- **H.264 Rust pur** : `rust_h264` 0.6.1 (Baseline/Main/High, CABAC, ~2x plus lent que FFmpeg),
  `rusty_h264-decoder` 0.17.4 (BSD-2, bit-exact openh264 sur 35 flux). Trait IronRDP `ironrdp-egfx` 0.5
  `H264Decoder::decode(&mut self, &[u8]) -> DecoderResult<DecodedFrame>`. xrdp encode en x264 Baseline par défaut.
  VA-API : `cros-codecs`/`cros-libva` (libva.so système). Media Foundation : `ironrdp-egfx-native`.
- **Pangolin/Olm** : `POST /api/v1/auth/olm/get-token` {olmId, secret, userToken, orgId} -> token + exitNodes ;
  WebSocket `/api/v1/ws?token=..&clientType=olm` ; hole punch UDP (X25519 + ChaCha20-Poly1305) vers
  `exitNode:relayPort` (21820) ; `olm/wg/register` -> `olm/wg/connect` (sites, tunnelIP, DNS) ; messages
  `olm/wg/peer/*`. Crates : boringtun 0.7.1 (BSD-3), smoltcp 0.14, modèle onetun.
- **IronRDP vs xrdp** : compatible en TLS sans NLA (autologon) ; bogue ouvert #1693 (RLE 16 bpp) -> 32 bpp ou EGFX.
