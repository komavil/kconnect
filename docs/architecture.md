# kconnect — architecture

Mis à jour le 2026-12-25. Recherche détaillée des briques : [recherche-briques.md](recherche-briques.md).
Analyse fonctionnelle de PuTTY et FileZilla : [analyse-rea.md](analyse-rea.md). Ports et flux réseau : [ports.md](ports.md).

## Principe

Un seul programme Rust, une seule base de code pour Linux et Windows, sans runtime externe (seul
l'onglet Web emploie le moteur web du système, dans l'aide séparée `kconnect-webview`) : interface native egui, SSH/SFTP/FTP/RDP en Rust, secrets dans le trousseau du système ou
dans un coffre chiffré. Clone **fonctionnel** de PuTTY + FileZilla + client RDP : aucun code, nom,
logo ni icône repris (PuTTY MIT, FileZilla GPL ; voir analyse-rea.md).

## Découpage (espace de travail Cargo `crates/`)

| Crate | Rôle |
|---|---|
| `kconnect-core` | Modèle (dossiers, connexions, identifiants, clés), héritage par dossier, dossier de données (installé / portable), coffre Argon2id + XChaCha20-Poly1305, trousseau (`keyring`), clés SSH (génération, OpenSSH/PPK v2-v3/PEM), import PuTTY (.reg, ~/.putty/sessions) et FileZilla (sitemanager.xml), générateur de mots de passe. |
| `kconnect-net` | SSH (russh) : authentifications, known_hosts, agent intégré et transfert d'agent, redirections L/R/D, ssh-copy-id, mandataires SOCKS4/5 et HTTP CONNECT ; Telnet ; `files` (trait `RemoteFs` : SFTP, FTP, FTPES, FTPS implicite, reprise, annulation, épinglage des certificats) ; `queue` (file de transferts parallèles). |
| `kconnect-term` | Émulateur de terminal (moteur VT `alacritty_terminal`) et encodage clavier/collage. |
| `kconnect-rdp` | Client RDP IronRDP : TLS ou NLA, image, entrées, redimensionnement dynamique, presse-papiers, passerelle RD. Fonction `test-server` (serveur IronRDP de test) réservée aux tests. |
| `kconnect-pangolin` | Client Pangolin (Olm) : plan de contrôle HTTPS/WebSocket, hole punch, WireGuard (boringtun) multiplexé sur une socket UDP, pile TCP smoltcp sur l'adresse du tunnel, redirections et SOCKS5 locaux ; fonction `test-server` (faux Pangolin + site) réservée aux tests. |
| `kconnect-web` | Onglet Web, côté kconnect : lancement de l'aide, protocole JSON, diagnostic « moteur absent » ; sans dépendance au moteur. Fonction `web` (par défaut). |
| `kconnect-webview` | Aide de l'onglet Web (exécutable séparé) : wry, WebView2 / WebKitGTK 4.1, vue enfant de la fenêtre de kconnect. |
| `kconnect-i18n` | Langue de l'interface (français / anglais) : une langue pour tout le processus (`set`, `is_en`), `tr(fr, en)` pour un texte fixe, `tf!(fr, en, …)` pour un texte formaté, `system()` (locale `LC_ALL`/`LC_MESSAGES`/`LANG`, sinon langue de l'utilisateur annoncée par le système via `sys-locale` ; `fr*` = français, tout le reste = anglais). Employée par toutes les crates pour les messages montrés à l'utilisateur ; l'aide `kconnect-webview` reçoit la langue par `KCONNECT_LANG`. |
| `kconnect-app` | Binaire `kconnect` (eframe/egui) : écran du coffre, arbre de connexions, onglets terminal / fichiers / RDP, gestionnaires de clés et d'identifiants, import, paramètres. |

## Choix et justification

| Besoin | Choix | Pourquoi (sources dans recherche-briques.md) |
|---|---|---|
| Interface | **egui/eframe 0.38** (rendu OpenGL glow, AccessKit) | Rust pur, multiplateforme, tests headless `egui_kittest`. Tauri 2 (proposé au départ) écarté le 2026-12-05 : il embarque WebKitGTK / WebView2 (C++), contraire à « tout en Rust ». iced sans AccessKit officiel ; Slint sous GPLv3 ou mention obligatoire. |
| Terminal | `alacritty_terminal` 0.26 | Moteur VT éprouvé (Alacritty), Apache-2.0, rendu fait par kconnect au painter egui. xterm.js (proposé) supposait un moteur web. |
| SSH / SFTP | **russh 0.64.1** (épinglé) + russh-sftp 4.0 | Rust, agent client+serveur, redirections. Épinglé à 0.64.1 : c'est la dernière version qui partage avec IronRDP/picky les versions exactes `rsa =0.10.0-rc.18` et `pkcs1 =0.8.0-rc.4` (russh 0.66 exige d'autres pré-versions : conflit insoluble dans un même binaire). À relever quand picky publiera une version compatible. |
| FTP / FTPS | suppaftp 13.1 (`tokio-rustls-ring`) | FTPS explicite et implicite, REST (reprise), LIST/MLSD. Vérificateur rustls maison : autorités webpki, sinon empreinte SHA-256 épinglée après accord de l'utilisateur (comme FileZilla). |
| RDP | **IronRDP** (Devolutions), git rev `7145c8b`, sous Linux **et** Windows | Seul client RDP complet en Rust (Devolutions Gateway, Teleport, Cloudflare l'emploient) : TLS, CredSSP/NLA (sspi), bitmap/RLE/RemoteFX, EGFX, Display Control, CLIPRDR, passerelle MS-TSGU. Pris sur git à révision figée : les versions publiées sur crates.io épinglent des pré-versions de `picky` incompatibles entre elles (connector 0.12 → rc.26, sspi 0.23.1 → rc.27). |
| RDP sous Windows | IronRDP (ni MsRdpClient/mstscax, ni FreeRDP 3) | Le contrôle natif (ActiveX MsRdpClient) et FreeRDP 3 ont été écartés au profit d'IronRDP, en Rust, sur les deux systèmes. Raisons : même code et mêmes tests sur les deux cibles ; l'ActiveX exige un hôte COM/Win32 hors d'egui et ne se teste pas depuis Linux ; FreeRDP 3 est une bibliothèque C (FFI, DLL à livrer). Ce qu'on perd face à mstsc : authentification Kerberos/carte à puce intégrée à la session Windows (IronRDP : NTLM ici, Kerberos possible plus tard via sspi), redirections de périphériques avancées. |
| Vidéo RDP (H.264) | `ironrdp-egfx` (pipeline graphique MS-RDPEGFX) + **`rust_h264` 0.6.1** (MIT/Apache-2.0, Rust pur) branché sur le trait `H264Decoder` (`kconnect-rdp/src/h264.rs`) | Décodeur logiciel Rust : Baseline à High, CAVLC/CABAC ; il rend les plans YUV 4:2:0, IronRDP fait la conversion BT.709 et l'AVC444. `rusty_h264-decoder` 0.17.4, essayé d'abord (2026-12-06), décodait faux les macroblocs I_PCM (test `h264_sans_perte_yuv_et_rgba`). openh264 (C++, Cisco) écarté (« tout en Rust »). Accélération matérielle VA-API (Linux, fonction `vaapi`, `kconnect-rdp/src/vaapi.rs`) : décodeur « sans état » H.264 de **cros-codecs 0.0.6** (ChromeOS, BSD-3 ; analyse, DPB et références en Rust) sur **cros-libva** (liaisons FFI minces vers libva), images NV12 en tampons GBM relues puis passées en YUV 4:2:0 ; décodeur dans un fil dédié (cros-codecs n'est pas `Send`) ; SPS réécrits avec `max_num_reorder_frames = 0` pour sortir une image par unité d'accès (cros-codecs retarde sinon la sortie de la taille du DPB quand l'encodeur n'a pas de VUI) ; repli automatique sur le décodeur Rust si aucun nœud `/dev/dri/renderD*` n'est utilisable ; `KCONNECT_VAAPI=0` le coupe, `KCONNECT_VAAPI_DEVICE` impose le nœud ; Paramètres > Vidéo RDP affiche le décodeur retenu. Media Foundation (Windows) : non fait. Option « Pipeline graphique H.264 (EGFX) » par connexion, activée par défaut. Accélération Windows (`kconnect-rdp/src/mf.rs`, 2026-12-06) : décodeur H.264 de Windows (`CLSID_MSH264DecoderMFT`, `IMFTransform`) par le crate **`windows` 0.62** (liaisons officielles Microsoft, MIT/Apache-2.0), périphérique D3D11 vidéo confié par `MFT_MESSAGE_SET_D3D_MANAGER` (DXVA), `MF_LOW_LATENCY`, sortie NV12 relue (`IMF2DBuffer::Lock2D`) puis passée en YUV 4:2:0 ; fil dédié (COM MTA) ; pas de D3D11 vidéo ou d'erreur d'initialisation = décodeur Rust, et enveloppe `h264::Fallback` qui bascule sur le décodeur Rust à la première erreur de décodage. FFmpeg/DXVA direct écartés (C, licence LGPL, distribution). Raspberry Pi 4 (`kconnect-rdp/src/v4l2.rs`, fonction `v4l2`, 2026-12-06) : décodeur V4L2 mémoire à mémoire avec état du Pi (`bcm2835-codec`, `/dev/video10`) par **v4l2r 0.0.8** (ChromeOS, MIT/BSD-3, Rust, liaisons bindgen sur `videodev2.h`), seule crate V4L2 maintenue qui gère le décodeur avec état (file OUTPUT H.264 Annex B, file CAPTURE en YU12, événements de changement de résolution) (la crate `v4l` ne propose que des flux de capture et de sortie, sans le protocole du décodeur avec état) ; un AUD termine chaque unité, l'image CAPTURE est recopiée en plans I420 depuis son pas réel ; nœud absent ou refus = décodeur Rust, et `h264::Fallback` à la première erreur ; `KCONNECT_V4L2=0` / `KCONNECT_V4L2_DEVICE`. Le Pi 4 n'a pas de VA-API ; le Pi 5 n'a plus de décodeur H.264 matériel. Chaîne Windows réglée sur un vrai Windows (Server 2025, 2026-12-06) : DXVA → décodeur de Windows en logiciel (si DXVA refusé, ex. `E_NOINTERFACE` en VM) → décodeur Rust ; un AUD (NAL 9) est ajouté à chaque unité, sinon le décodeur de Windows attend l'unité suivante avant de rendre l'image (vidange `DRAIN` en dernier recours). |
| Client Pangolin | **boringtun 0.7** (Cloudflare, BSD-3, WireGuard en Rust) + **smoltcp 0.14** (0BSD, pile TCP/IP sans OS) + tokio-tungstenite + rustls | Ce qu'utilise le client officiel Olm (Go) est wireguard-go + netstack gVisor ; l'équivalent Rust pur est boringtun + smoltcp. Mode par défaut sans TUN ni droits : les connexions de kconnect passent par un SOCKS5 local qui ouvre des sockets smoltcp dans le tunnel. Relais Gerbil demandé si la poignée de main directe ne répond pas en 4 s (même logique qu'Olm). TUN système : option Linux (CAP_NET_ADMIN). TUN Windows : **Wintun 0.14.1** (WireGuard LLC, DLL signée chargée à l'exécution, API C de wintun.h appelée directement, adresse et routes par IP Helper via le crate `windows`) ; le crate `wintun` (Rust) écarté : enveloppe fine de la même DLL, une dépendance de plus pour dix fonctions. |
| Passerelle RD | `ironrdp-mstsgu` (HTTPS) | Même pile ; certificat de la passerelle épinglé séparément ; délai de 30 s. |
| Secrets | `keyring` 4.2 (Secret Service / Credential Manager) ou coffre kconnect | Jamais en clair. Le coffre (Argon2id m=64 Mio t=3, XChaCha20-Poly1305, verrouillage automatique) est obligatoire en mode portable et sert de repli si aucun Secret Service n'est disponible. |
| TLS | rustls + **ring** | `install_crypto()` fixe ring comme fournisseur du processus (sspi/reqwest activent aussi aws-lc-rs). |
| Navigateur (onglet Web) | **moteur web du système par wry 0.58.2** (MIT/Apache-2.0, projet Tauri) : WebView2 sous Windows, WebKitGTK 4.1 sous Linux (amd64 et Pi 4) ; aide séparée `kconnect-webview` pilotée par `kconnect-web` | Choix du 2026-12-06 : le moteur du système remplace Servo 0.8 (environ 110 Mo de plus par exécutable, SpiderMonkey C++, ANGLE et runtime VC++ livrés sous Windows, une heure de compilation). JavaScript moderne, vidéo matérielle (WebView2 = DXVA ; WebKitGTK = GStreamer VA-API, v4l2codecs sur le Pi), mots de passe et certificats du moteur. **Processus d'aide** plutôt que chargement dans kconnect : wry/webkit2gtk-rs lient WebKitGTK au chargement (pas de `dlopen`) et WebView2 passe par `WebView2Loader.dll` ; séparé, `kconnect` démarre sans moteur web et l'onglet affiche la commande d'installation (`sudo apt install libwebkit2gtk-4.1-0`, ou le lien du runtime WebView2 Evergreen) ; un plantage du moteur ne ferme pas les sessions SSH/RDP. Une aide par onglet ; protocole en lignes JSON (stdin : `load`, `back`, `forward`, `reload`, `bounds`, `visible`, `focus`, `close` ; stdout : `ready`, `title`, `url`, `loading`, `error`). La vue est une **fenêtre enfant** de la fenêtre de kconnect (X11 : `build_as_child` sur la fenêtre Xlib, GDK forcé en X11 ; Windows : HWND), posée au rectangle de l'onglet en pixels physiques, masquée quand l'onglet n'est pas affiché ou qu'une fenêtre modale est ouverte. Wayland natif (pas d'identifiant de fenêtre X11) : l'aide ouvre sa propre fenêtre. Cookies et cache dans `<dossier de données>/webview` (mode portable compris). Limite : la vue native passe au-dessus des menus egui qui la chevauchent. |
| Exécutable unique Linux+Windows | Cosmopolitan APE — **non retenu** | Pas de cible Rust officielle, pas d'OpenGL/fenêtrage : un exécutable natif par OS, dossier de données commun (`kconnect-data/`). |

## Fils d'exécution

- Fil de l'interface (eframe) ; runtime tokio multi-fil (2 travailleurs) pour SSH, SFTP, FTP, files de transferts.
- Chaque session RDP a **son propre fil** avec un runtime tokio mono-fil : le tunnel de passerelle
  d'IronRDP n'est pas `Send` pour toutes les durées de vie, et une session RDP lourde ne ralentit pas les autres.
- Échanges interface ↔ sessions par canaux `tokio::sync::mpsc` ; image RDP partagée par `Arc<Mutex<Framebuffer>>`
  (RGBA), recopiée en texture egui quand sa version change.

## Données

- Installé : dossiers du système (`directories`) ; portable : `kconnect-data/` à côté de l'exécutable
  (détecté au lancement), rien d'autre n'est écrit (cache Mesa redirigé, persistance egui désactivée).
- `connections.json` : arbre, connexions, identifiants **sans** mots de passe ; `known_hosts` (SSH, format
  OpenSSH) ; `known_certs` (FTPS et RDP : `hôte:port sha256:<hex>`) ; coffre `vault.kcv`.

## Sécurité

- Clés d'hôte SSH et certificats TLS/RDP : jamais acceptés en silence. Inconnu → invite avec empreinte ;
  modifié → alerte « possible interception ».
- Mots de passe en `Zeroizing<String>` ; secrets hors du fichier de connexions (vérifié par test).

## Compilation

- Linux : `cargo build --release -p kconnect`.
- Windows x86_64 depuis Linux : cible `x86_64-pc-windows-gnu`, zig comme compilateur C et éditeur de liens
  (`scripts/zig-win/`, `.cargo/config.toml`) ; pas de mingw ni de MSVC requis.
- Paquets : voir `scripts/package.sh` ; intégration continue publique : `.github/workflows/ci.yml`.

## Tests

Unitaires par crate ; bout en bout contre de vrais serveurs **locaux** (127.0.0.1, sans droits root) :
sshd OpenSSH, pyftpdlib (FTP/FTPES/FTPS), ironrdp-server ; tests d'interface headless egui_kittest qui
cliquent et tapent comme un utilisateur ; test portable sous Xvfb (clé USB simulée). En CI : conteneurs
openssh-server, vsftpd, xrdp. Jamais de machine de production.
