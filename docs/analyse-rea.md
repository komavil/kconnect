# Analyse REA de PuTTY et FileZilla (relevé du 2026-12-05)

Objectif : inventaire fonctionnel fidèle des produits d'origine pour que kconnect
(code original, Rust, egui) couvre les mêmes fonctions et importe leurs données
(sessions PuTTY, sites FileZilla, clés PPK). Aucun code, nom, logo ni icône d'origine
n'est repris ; aucun binaire d'origine n'est versionné dans le dépôt.

Légende des niveaux de preuve :

- **Observé** : lu directement dans le binaire par REA (chaîne définie, octets,
  pseudo-code Ghidra) ; l'identifiant `ev_…` est l'Evidence REA (bundle exporté).
- **Observé (extraction locale)** : chaîne lue à un offset fichier par un script
  d'extraction de chaînes local (ASCII / UTF-16 / UTF-32), hors REA ; reproductible
  sur le même fichier (sha256 donné plus bas).
- **Déduit** : conclusion tirée d'observations (ordre, structure) sans preuve directe.
- **Inconnu** : non établi.

Les adresses `0x14…` (putty.exe, puttygen.exe) sont des adresses virtuelles Ghidra
(base 0x140000000) ; les adresses `0x1…`/`0x2…` des `.so` Debian sont des adresses
Ghidra (base 0x100000) ; les « offsets » des extractions locales sont des offsets fichier.

---

## 1. Méthode

1. Téléchargement dans des dossiers neufs du scratchpad (`/tmp/…/scratchpad/rea/`,
   volatil, rien de durable) :
   - Debian 13 : `apt-get download putty putty-tools filezilla filezilla-common
     libfilezilla46 libfilezilla-common` (paquets authentifiés par la chaîne de
     signature APT), extraction `dpkg-deb -x`.
   - Windows : `putty.exe` et `puttygen.exe` 64 bits depuis
     `https://the.earth.li/~sgtatham/putty/latest/w64/` (redirigé vers `…/0.85/`),
     contrôlés contre `…/latest/sha512sums`.
   - FileZilla Windows : `https://filezilla-project.org/download.php?show_all=1` et
     la page d'accueil répondent **HTTP 403 Forbidden** à un client automatisé.
     Non contourné : aucun binaire FileZilla Windows analysé.
2. Analyse REA (serveur `rea-agents` 6.10.1, moteur Ghidra 12.2), une cible ouverte
   à la fois puis `close_binary` : `inspect_pe_resources`, `inspect_elf_dependencies`,
   `open_binary` + `search_strings` / `xrefs` / `read_bytes` /
   `procedure_pseudo_code` / `procedure_assembly` sur des binaires de taille modeste
   (putty.exe 1,7 Mo, puttygen.exe 1,0 Mo, putty ELF 1,4 Mo,
   libfzclient-private 1,4 Mo, libfzclient-commonui-private 0,6 Mo).
   Le binaire principal `filezilla` (5,2 Mo, C++/wxWidgets) n'a **pas** été ouvert
   dans Ghidra (consigne : éviter Ghidra sur les gros binaires) : seules ses
   dépendances (REA) et ses chaînes (extraction locale) ont été lues.
3. Export du bundle d'Evidence : `docs/rea-evidence/evidence-bundle.json`
   (64 enregistrements, 833 462 octets). Il contient des chaînes et du pseudo-code
   décompilé des binaires d'origine **à titre de preuve uniquement** : rien ne doit
   en être recopié dans le code de kconnect.

## 2. Cibles

| Cible | Version | Origine | sha256 | Contrôle |
|---|---|---|---|---|
| putty_0.83-3_amd64.deb | 0.83-3 | Debian trixie | eb780a496e891d4b7a4e178e31bca7c29888e4fd3e89950260ae54af472d9575 | signature APT |
| putty-tools_0.83-3_amd64.deb | 0.83-3 | Debian trixie | 23f5c5898ab9dbb5e5b908174ddfcedcd8f25efa525a796a74fbb45fd8c73212 | signature APT |
| filezilla_3.68.1-1_amd64.deb | 3.68.1-1 | Debian trixie | 38e3c2ee3cad97c7051e763d97daf92f318a1ab583a73a79636da591842457b2 | signature APT |
| filezilla-common_3.68.1-1_all.deb | 3.68.1-1 | Debian trixie | 1d188af56a6adc64919f7ccddd7331bbd7a759fd5f7067818f0b10cd58209060 | signature APT |
| libfilezilla46_0.49.0-2_amd64.deb | 0.49.0-2 | Debian trixie | f434ee974bd7ca3a248199f423fd325da2b0aa4fe6e984af9cc8ea9787a7877a | signature APT |
| libfilezilla-common_0.49.0-2_all.deb | 0.49.0-2 | Debian trixie | fd94e2d20deaf9d891e161e4a4817cdcdc2a3af69dd34a0fabb193580192a189 | signature APT |
| putty.exe (w64) | 0.85 (« Release 0.85 » dans le binaire) | the.earth.li | d01fdb5aae8f112526040a39b0bfb9e27d813003178645e65f8d1cfdb2a26c87 | sha512 fbd6a40d…7e70 = ligne `w64/putty.exe` de sha512sums |
| puttygen.exe (w64) | 0.85 | the.earth.li | caa8870591712c44dcc76a639ae6723c62167eab6c4f1cb436b3a05d61741302 | sha512 96b3012c…0d41 = ligne `w64/puttygen.exe` de sha512sums |
| usr/bin/putty (ELF) | 0.83 | .deb ci-dessus | 169b70aa79e4e3b5a6dd2827573525d352c9e18fbcf4dbd8d0f0483fc7bfade1 | - |
| usr/bin/puttygen (ELF) | 0.83 | .deb | 29be1d825a0217f63c0059c481263d2d3d53ae10c57b8eb43e2bdedc2e1ad067 | - |
| usr/bin/filezilla (ELF) | 3.68.1 | .deb | 7c90376579ad03ec1ecf4c139c2aeef0643493244a969c2669267409bdc2913d | - |
| usr/bin/fzsftp (ELF) | 3.68.1 | .deb | 79f4b103ed5ef3fdf12e27f6578b9f1942cc22b8e7b33eab1fdc7746b6cb12d9 | - |
| libfzclient-private-3.68.1.so | 3.68.1 | .deb | f26a762ee19a4b406d7e88a89a5b1530ccf633be2310aaaa6f8c94f5d2d0ccdc | - |
| libfzclient-commonui-private-3.68.1.so | 3.68.1 | .deb | 965d265546febbfb7c7fb4d50ec771f94e81eb57a2d8f3fb55c376de366e85a2 | - |
| libfilezilla.so.46.0.0 | 0.49.0 | .deb | c1a2bafc258caf6ced77bd623afd21519949af055aee78b65361795bddbf1a08 | - |
| FileZilla Windows | - | filezilla-project.org | - | **non obtenu : HTTP 403** |

Limite : le fichier `sha512sums` (sha256 ec5b2b92…4b65) n'a pas été vérifié contre
sa signature GPG ; la concordance prouve l'intégrité vis-à-vis de ce fichier, pas
l'authenticité de l'auteur.

---

## 3. PuTTY

### 3.1 Fonctions et composants

| Fonction | Niveau | Preuve |
|---|---|---|
| Protocoles de session SSH, Telnet, Rlogin, Raw, SUPDUP, Serial, « Bare ssh-connection » | Observé | panneaux `Connection/Telnet`, `Connection/Rlogin`, `Connection/SUPDUP`, `Connection/Serial`, `Connection/SSH` (ev_1cf620e25717…) ; chaînes `rlogin`, `supdup` (ev_fedb490dcf14…) ; « bare ssh-connection » (extraction locale putty.exe off 0x10f312) |
| Redirections de ports L / R / D, accepter connexions d'autres hôtes | Observé | `PortForwardings`, `LocalPortAcceptAll`, `RemotePortAcceptAll` (ev_106a324b2d3a…), panneau `Connection/SSH/Tunnels` |
| Transfert X11, agent forwarding | Observé | `X11Forward`, `AgentFwd` (ev_106a324b2d3a…), panneau `Connection/SSH/X11` |
| Proxy : aucun, SOCKS 4, SOCKS 5, HTTP CONNECT, Telnet, commande locale, SSH (tunnel / exec / sous-système) | Observé | fonction 0x140049a80 (ev_afb9a1f463d1…), §3.4 |
| Authentification : clé (PPK), certificat détaché, agent, keyboard-interactive, TIS, GSSAPI | Observé | `PublicKeyFile`, `DetachedCertificate`, `TryAgent`, `AuthKI`, `AuthTIS`, `AuthGSSAPI`, `GSSLibs`, `GSSCustom` (ev_106a324b2d3a…, ev_afb34049db85…, ev_d905e28d60c3… ; AuthKI/AuthTIS/AuthGSSAPI par extraction locale) ; panneaux `Connection/SSH/Auth`, `…/Auth/Credentials`, `…/Auth/GSSAPI` |
| Clés d'hôte connues (registre `SshHostKeys`), autorités de certificats d'hôte (`SshHostCAs`), clés d'hôte manuelles | Observé | ev_106a324b2d3a… ; fonction d'écriture CA 0x140039bc0 (ev_8f263c3482d1…) : valeurs `PublicKey`, `Validity`, `PermitRSASHA1/256/512` ; `SSHManualHostKeys` (ev_afb34049db85…) |
| Partage de connexion | Observé | `ConnectionSharing` (ev_106a324b2d3a…) |
| Journalisation (fichier) | Observé | `LogFileName`, `LogType` ; panneau `Session/Logging` |
| Terminal : type, vitesse, modes, taille, défilement, cloche, clavier, fonctions | Observé | `TerminalType`, `TerminalSpeed`, `TerminalModes`, `TermWidth`, `TermHeight`, `ScrollbackLines`, panneaux `Terminal/Keyboard`, `Terminal/Bell`, `Terminal/Features` |
| Fenêtre : apparence, comportement, traduction (code page), sélection, copie, couleurs | Observé | panneaux `Window/Appearance`, `Window/Behaviour`, `Window/Translation`, `Window/Selection`, `Window/Selection/Copy`, `Window/Colours` ; `LineCodePage`, `UTF8linedraw` |
| Menu système : Nouvelle session, Dupliquer, Sessions enregistrées, Modifier les paramètres, Copier tout, Effacer le défilement, Réinitialiser le terminal, Plein écran, Journal des événements, Commande spéciale, Redémarrer la session | Observé / extraction locale | `&Duplicate Session`, `&Restart Session`, `C&opy All to Clipboard`, `C&lear Scrollback`, `Rese&t Terminal`, `&Event Log`, `Sa&ved Sessions` (ev_1cf620e25717…) ; `Ne&w Session...` 0x11be67, `Chan&ge Settings...` 0x11be34, `&Full Screen` 0x110060, `S&pecial Command` 0x113aaa (extraction locale, offsets fichier) |
| Liste de sauts Windows (sessions récentes) | Observé | `Software\SimonTatham\PuTTY\Jumplist` (ev_106a324b2d3a…), « Recent Sessions » (UTF-16, extraction locale 0x11f8fe) |
| Aide CHM embarquée | Observé | ressource PE type 2000, 365 163 octets (ev_37e5fdde8578…) ; `Software\SimonTatham\PuTTY\CHMPath` (ev_106a324b2d3a…) |
| Outils annexes : puttygen, pageant, plink, pscp, psftp, psusan | Observé (inventaire de paquet) | fichiers de `usr/bin` des .deb putty / putty-tools |
| Dialogues : 7 ressources DIALOG (ids 102, 110, 111, 113, 114, 116, 117), 2 groupes d'icônes, manifeste | Observé | ev_37e5fdde8578… (contenu des dialogues non décodé : **inconnu** au-delà des identifiants) |

### 3.2 Raccourcis (libellés d'options observés, extraction locale putty.exe)

| Raccourci | Libellé d'origine | Offset |
|---|---|---|
| Alt+Entrée = plein écran (option) | « Full screen on Alt-Enter » | 0x10ea08 |
| Alt+Espace = menu système (option) | « System menu appears on ALT-Space » | 0x11353a |
| Alt+F4 ferme la fenêtre (option) | « Window closes on ALT-F4 » | 0x1199d7 |
| Ctrl/Maj + Inser = copier/coller (option) | « {Ctrl,Shift} + Ins: » ; valeur `CtrlShiftIns` | 0x118b84 / 0x10ce6c |
| Ctrl+Maj+C / Ctrl+Maj+V (option) | « Ctrl + Shift + {C,V}: » ; valeur `CtrlShiftCV` | 0x11884f / 0x115696 |
| Alt+glisser = autre mode de sélection (rectangulaire) | « Default selection mode (Alt+drag does the other one): » | 0x1191d9 |
| Maj outrepasse la souris de l'application | « Shift overrides application's use of mouse » | 0x112171 |
| Maj/Ctrl/Alt + flèches | « Shift/Ctrl/Alt with the arrow keys » ; `ShiftedArrowKeys` | 0x10c317 / 0x10c43c |

Inconnu : Maj+PgPréc/PgSuiv pour le défilement et Ctrl+clic droit pour le menu
contextuel ne sont pas des chaînes ; non établis par cette analyse.

### 3.3 Algorithmes SSH (chaînes définies dans putty.exe 0.85)

Échange de clés (ev_3859be2ee118…, ev_afb34049db85…, ev_d905e28d60c3…) :
`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`,
`sntrup761x25519-sha512` (+ `@openssh.com`), `curve25519-sha256`
(+ `@libssh.org`), `curve448-sha512`, `ecdh-sha2-nistp256/384/521`,
`diffie-hellman-group-exchange-sha256`, `diffie-hellman-group-exchange-sha1`,
`diffie-hellman-group14-sha256`, `diffie-hellman-group15/16/17/18-sha512`,
`diffie-hellman-group14-sha1`, `diffie-hellman-group1-sha1`, `rsa2048-sha256`,
`rsa1024-sha1`, GSSAPI `gss-*-toWM5Slw5Ew8Mqkay+al2g==` (group1/14/15/16/17/18,
gex, nistp256/384/521, curve25519), `gssapi-keyex` ; extension
`kex-strict-c/s-v00@openssh.com` (protection Terrapin).

Clés d'hôte / signatures : `ssh-ed448`, `rsa-sha2-256`, `rsa-sha2-512`,
certificats `ssh-ed25519-cert-v01`, `ecdsa-sha2-nistp256/384/521-cert-v01`,
`ssh-rsa-cert-v01`, `rsa-sha2-256/512-cert-v01`, `ssh-dss-cert-v01` (@openssh.com).
`ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa`, `ssh-dss` n'apparaissent pas comme
chaînes autonomes : **déduit** qu'elles sont fusionnées en suffixe des noms
`…-cert-v01@openssh.com` par le compilateur (même phénomène observé pour
`telnet`/`raw`/`ssh`, §3.4).

Chiffrements : `aes128/192/256-ctr`, `aes128/192/256-cbc`,
`aes128-gcm@openssh.com`, `aes256-gcm@openssh.com`,
`chacha20-poly1305@openssh.com`, `rijndael-cbc@lysator.liu.se`, `3des-ctr`,
`blowfish-ctr`, `blowfish-cbc`, `arcfour128`, `arcfour256`, `des-cbc`,
`des-cbc@ssh.com`.

MAC : `hmac-sha2-256`, `hmac-sha2-512`, `hmac-sha1`, `hmac-sha1-96`, `hmac-md5`,
et leurs variantes `-etm@openssh.com`.

Compression : `zlib@openssh.com` (observé) ; `zlib` (déduit, suffixe).

Jetons de préférence stockés dans la session (valeurs des listes `Cipher`, `KEX`,
`HostKey`) : observés `blowfish`, `chacha20`, `dh-group14-sha1`,
`dh-group15..18-sha512`, `ntru-curve25519`, `mlkem-curve25519`, `mlkem-nist`
(ev_d905e28d60c3…, ev_afb34049db85…) ; les autres jetons (`aes`, `aesgcm`, `3des`,
`des`, `arcfour`, `WARN`, `ecdh`, `dh-gex-sha1`, `rsa`, `ed25519`, `ed448`, `ecdsa`,
`dsa`) ne sont pas des chaînes autonomes : **inconnu** dans ce relevé. Pour
l'import kconnect, ces listes ne sont pas reprises (kconnect applique sa propre
politique d'algorithmes).

### 3.4 Format des sessions — Windows (registre)

Clé : `HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\<nom encodé>`
(chaîne observée ev_106a324b2d3a… @0x14010e5e4 ; session par défaut
`Default Settings` @0x14010e881).

**Encodage du nom** (observé, fonction 0x140079930, ev_3d184fcc2974…) : chaque
octet est copié tel quel sauf s'il est échappé en `%` + 2 chiffres hexadécimaux
**majuscules** (table « 0123456789ABCDEF ») :

| Octet échappé | Condition |
|---|---|
| espace (0x20), `%` (0x25), `*` (0x2A), `?` (0x3F), `\` (0x5C) | toujours (masque 0x1000000080000421 sur `c-0x20`) |
| < 0x20 ou > 0x7E | toujours (comparaison `c-0x20 > 0x5E`) |
| `.` (0x2E) | seulement en première position |

Exemple : `web prod*01 (test)` -> `web%20prod%2A01%20(test)`. Décodage à
l'import : remplacer chaque `%XX`. Déduit : les octets > 0x7E sont ceux de la page
de code ANSI de l'utilisateur Windows (pas de l'UTF-8) ; l'importeur doit tenter
UTF-8 puis Windows-1252.

**Valeurs utiles à l'import** (noms observés ev_106a324b2d3a…, ev_afb34049db85… ;
types déduits : les fonctions d'écriture du magasin distinguent chaîne et entier,
cf. 0x1400438c0 / 0x140043770 dans ev_8f263c3482d1…) :

| Valeur | Type registre | Sens |
|---|---|---|
| HostName | REG_SZ | hôte (peut contenir `user@host`, déduit) |
| PortNumber | REG_DWORD | port |
| Protocol | REG_SZ | `ssh`, `telnet`, `rlogin`, `raw`, `supdup`, `serial`, `ssh-connection` (voir ci-dessous) |
| UserName | REG_SZ | utilisateur (nom présent en suffixe de `LocalUserName`, extraction locale 0x1127ec ; **déduit** fusion de chaînes) |
| UserNameFromEnvironment | REG_DWORD | 1 = utilisateur Windows courant |
| PublicKeyFile | REG_SZ | chemin du fichier .ppk |
| DetachedCertificate | REG_SZ | certificat OpenSSH détaché |
| PortForwardings | REG_SZ | redirections (§3.5) |
| LocalPortAcceptAll / RemotePortAcceptAll | REG_DWORD | écoute sur toutes les interfaces |
| ProxyMethod | REG_DWORD | §3.4 table proxy |
| ProxyHost / ProxyPort | REG_SZ / REG_DWORD | proxy |
| ProxyUsername / ProxyPassword | REG_SZ | identifiants proxy (mot de passe en clair, à mettre au coffre) |
| ProxyTelnetCommand | REG_SZ | commande telnet/locale du proxy |
| ProxyDNS / ProxyLocalhost / ProxyExcludeList | REG_DWORD / REG_DWORD / REG_SZ | résolution DNS par le proxy, proxy pour localhost, exclusions |
| ProxyType | REG_DWORD | ancien format (avant ProxyMethod) ; présent @0x140113cac |
| TerminalType / TerminalSpeed | REG_SZ | ex. `xterm`, `38400,38400` |
| Compression, AgentFwd, X11Forward, TryAgent, AuthKI, AuthTIS, AuthGSSAPI | REG_DWORD | booléens |
| RemoteCommand, SshNoShell | REG_SZ / REG_DWORD | commande distante / pas de shell |
| PingIntervalSecs, TCPKeepalives | REG_DWORD | keepalives |
| LineCodePage | REG_SZ | jeu de caractères (`UTF-8`, …) |
| AddressFamily | REG_DWORD | 0 auto, 1 IPv4, 2 IPv6 (codes **déduits**) |
| SerialLine, SerialSpeed, SerialDataBits, SerialStopHalfbits, SerialParity, SerialFlowControl | REG_SZ / REG_DWORD… | liaison série |
| LogFileName, LogType, WinTitle, ScrollbackLines, TermWidth, TermHeight | divers | présentation |

**Valeurs de Protocol** : observées comme chaînes autonomes `rlogin`, `supdup`
(ev_fedb490dcf14…) ; `ssh`, `telnet`, `raw`, `serial` n'existent qu'en suffixe
d'autres chaînes (`config-logssh`, `config-ptelnet`, `UTF8linedraw`,
`cert_serial`, extraction locale) -> **déduit** (fusion de chaînes par l'éditeur de
liens). Dans le binaire Linux 0.83, `telnet`, `rlogin`, `supdup` sont autonomes
(extraction locale 0xdd5a7, 0xdd22c, 0xdd324). « bare ssh-connection » est le
libellé ; la valeur stockée `ssh-connection` est **déduite**.

**ProxyMethod** (observé : fonction de liste déroulante 0x140049a80, clé de conf
0xe, ev_afb9a1f463d1… ; libellés lus par read_bytes ev_5cf5e53f870a…,
ev_78886fee4c2c…, ev_a0bf133ddf18…, ev_23eccb0e8151…) :

| Code | Libellé d'origine |
|---|---|
| 0 | None |
| 1 | SOCKS 4 |
| 2 | SOCKS 5 |
| 3 | HTTP CONNECT |
| 4 | 'Telnet' |
| 5 | Local (commande locale ; n'apparaît que si la plateforme le permet) |
| 6 | SSH to proxy and use port forwarding |
| 7 | SSH to proxy and execute a command |
| 8 | SSH to proxy and invoke a subsystem |

Déduit : `ProxyMethod` est stocké en REG_DWORD (aucune chaîne de nom de méthode
n'existe dans le binaire pour une écriture en texte).

**Clés d'hôte** : `HKCU\Software\SimonTatham\PuTTY\SshHostKeys`, nom de valeur
`<type>@<port>:<hôte>` (format `%s@%d:` + hôte, extraction locale putty.exe
0x1190ee ; ligne Linux `%s@%d:%s %s`, putty ELF 0xdde29). Contenu de la valeur
(encodage de la clé publique) : **inconnu** dans ce relevé.

### 3.5 Syntaxe de PortForwardings (observé)

Fonction d'écriture 0x140037690 (appelée depuis 0x14003760a avec la clé
`PortForwardings` et l'identifiant de conf 0xb8 ; ev_92618be20a9b…,
ev_42e6ece452ff…, pseudo-code ev_5928ac80663f…) :

- entrées séparées par `,` (0x2C) ;
- chaque entrée = `<clé>=<valeur>` ;
- dans la clé et dans la valeur, les caractères `,` `=` `\` sont précédés de `\`
  (masque 0x1000000020001 sur `c-0x2C`) ;
- clé = lettre de type + port d'écoute, avec adresse d'écoute optionnelle :
  `L8080`, `L127.0.0.1:5432`, `R2222` ; préfixe de famille `4`/`6` possible
  (ex. `4L8080`, **déduit**, non vu dans ce binaire) ;
- valeur = `hôte:port` de destination ;
- redirection dynamique : en mémoire la valeur est `D` (chaîne @0x1401198b5,
  ev_f2e25c8f9d2a…) ; à l'écriture, la lettre `L` de la clé est remplacée par `D`
  et la valeur devient vide (chaîne vide @0x1401207cc, ev_8b975136e155…) ->
  `D1080=`.

Exemple : `L8080=intranet.exemple.test:80,L127.0.0.1:5432=192.0.2.20:5432,R2222=localhost:22,D1080=`

Inconnu : tolérance de la lecture aux anciennes formes (`D1080` sans `=`) ; à
accepter par prudence dans l'importeur.

### 3.6 Format des sessions — Linux / Unix (observé sur putty 0.83 Debian, ev_197e8a49668b…)

- Répertoire : `%s/.putty` (sous `$HOME`) ou répertoire désigné par `PUTTYDIR` ;
  `XDG_CONFIG_HOME` est consulté (ordre exact de priorité **déduit** :
  `$PUTTYDIR`, sinon `$XDG_CONFIG_HOME/putty` s'il existe, sinon `~/.putty`).
- Sous-éléments : `%s/sessions` (un fichier par session), `%s/sshhostkeys`,
  `%s/sshhostcas`, `%s/randomseed`.
- Fichier de session : une ligne par valeur, `%s=%s\n` (chaînes) et `%s=%d\n`
  (entiers en décimal). Mêmes noms de valeurs que le registre.
- Nom de fichier : nom de session encodé en `%XX` (**déduit** : même schéma qu'en
  Windows ; la fonction Unix n'a pas été décompilée).

### 3.7 Format PPK (observé)

puttygen.exe 0.85 (ev_b693134bb317…) et putty.exe (ev_035ad74b9e5c…) :

- en-tête `PuTTY-User-Key-File-%u: %s\n` ; versions acceptées : messages
  « PPK format version %u is higher than 3, the latest version supported » et
  « … lower than 2, the earliest version supported » -> **v2 et v3** ;
- lignes `Encryption: %s` (`none` ou `aes256-cbc`), `Comment: %s`,
  `Public-Lines: %d`, `Key-Derivation: %s` (`Argon2id`, `Argon2i`, `Argon2d`),
  `Argon2-Memory: %u`, `Argon2-Passes: %u`, `Argon2-Parallelism: %u`,
  `Argon2-Salt: `, `Private-Lines: %d`, `Private-MAC: ` ;
- constante de MAC v2 `putty-private-key-file-mac-key` (dans putty.exe) ;
- formats d'export de puttygen : OpenSSH nouveau format, OpenSSH ancien PEM,
  ssh.com (« OpenSSH SSH-2 private key (new format) », « … (old PEM format) »,
  « ssh.com SSH-2 private key », extraits de putty.exe) ;
- options de ligne de commande `-ppk-param`, `-ppk-params`, réglage
  `puttygen-save-ppk-version`.

Les fixtures `crates/kconnect-core/tests/fixtures/ppk/` (générées par puttygen 0.83)
couvrent v2 et v3, avec et sans phrase de passe.

---

## 4. FileZilla (3.68.1, Debian)

### 4.1 Fonctions et écrans

| Élément | Niveau | Preuve |
|---|---|---|
| Menus Fichier / Édition (Settings) / Affichage / Transfert / Serveur / Favoris / Aide | Observé (extraction locale `filezilla`, bloc `menu_bar.cpp` 0x41909d–0x41937c) | `&File`, `&Site Manager...`, `New &tab`, `&Export...`, `&Import...`, `E&xit`, `&Clear private data...`, `&Settings...` ; `&View` : `Directory listing &filters...`, `&Directory comparison`, `S&ynchronized browsing`, `Filelist status &bars`, `T&oolbar`, `&Quickconnect bar`, `&Message log`, `&Local directory tree`, `R&emote directory tree` ; `&Transfer` : `Process &Queue`, `Transfer &type` (`&Auto`, `A&SCII`, `&Binary`), `&Speed limits`, `&Configure...`, `&Manual transfer...` ; `&Server` : `C&ancel current operation`, `&Reconnect`, `&Disconnect`, `&Search remote files...`, `Enter &custom command...`, `Force showing &hidden files` ; `&Bookmarks` : `&Add bookmark...`, `&Manage bookmarks...` ; `&Help` : `Show &welcome dialog...`, `&Getting help...`, `&Report a bug...`, `&About...` |
| Gestionnaire de sites (arborescence dossiers/sites, favoris par site, export, « copier la connexion courante ») | Observé | chaînes « Site Manager » multiples (extraction locale 0x40a750–0x41ca7a) ; lecture/écriture site_manager::Load / Save (ev_e339e63428d6…, ev_ebe604aded21…) |
| Connexion rapide (Quickconnect) + historique | Observé (extraction locale) | `&Quickconnect bar`, `&Quickconnect history` 0x416fe8 |
| Onglets de connexion multiples | Observé (extraction locale) | `New &tab`, `&Create new tab` 0x41713b |
| Double panneau local / distant, arbres de répertoires, listes | Observé (extraction locale) | `&Local directory tree`, `R&emote directory tree` ; classes `CFileListCtrl<CLocalFileData>`, `CFileListCtrl<CGenericFileData>` 0x424c00 / 0x426460 |
| File d'attente : fichiers en attente, échecs, réussis ; priorités ; action en fin de file | Observé (extraction locale) | `Queued files` 0x41a4f2, `Set &Priority` (`&Highest`…`&Low`), `&Close FileZilla once`, `&Run command...`, `&Play sound` |
| Action si le fichier existe (écraser, reprendre, ignorer, renommer…) | Observé (extraction locale) | `&Overwrite`, `&Resume`, `&Skip`, `&Rename...`, `&Always use this action`, `&Default file exists action...` |
| Comparaison de répertoires, navigation synchronisée | Observé | menus ci-dessus ; éléments XML `SyncBrowsing`, `DirectoryComparison` (ev_ebe604aded21…) |
| Recherche distante, filtres de listes | Observé (extraction locale) | `&Search remote files...`, `Edit filters`, `&Edit filter rules...` |
| Édition de fichiers distants (ouvrir/éditer/réenvoyer) | Observé (extraction locale) | `&Watch locally edited files and prompt to upload modifications` 0x412b68, `&Finish editing`, `&Reopen local file` |
| Mot de passe maître (chiffrement des mots de passe enregistrés) | Observé | `Master password encryptor` (extraction locale commonui 0x8074d) ; `Pass encoding="crypt"` + attribut `pubkey` (ev_ece43df42cb4…) |
| Assistant de configuration réseau (actif/passif, plage de ports) | Observé (extraction locale) | `&Network configuration wizard...`, `Passive (recommended)`, `Use the following port range:` |
| Limites de vitesse, connexions simultanées | Observé | `&Speed limits` ; `MaximumMultipleConnections` (ev_ece43df42cb4…) |
| Commandes après connexion (FTP) | Observé | élément `PostLoginCommands/Command` (ev_ece43df42cb4…) |
| Moteur SFTP séparé `fzsftp` (dérivé de PuTTY), conversion de clés `fzputtygen` | Observé (inventaire de paquet + extraction locale) | `usr/bin/fzsftp`, `usr/bin/fzputtygen` ; chaînes « PuTTY-Us… » dans fzsftp |
| Dépendances : wxWidgets 3.2 GTK, libfilezilla 0.49, pugixml, sqlite3, nettle, dbus | Observé | dépendances ELF de `filezilla` (16 DT_NEEDED, ev_63b1c428da97… / parent ev_df85cdd5c59e…) ; champ Depends du .deb |

### 4.2 Raccourcis

Table d'accélérateurs (UTF-32, extraction locale `filezilla`, offsets 0x421b70–0x421d10,
plus 0x41f720) : `CTRL+S`, `CTRL+T`, `CTRL+W`, `CTRL+E`, `CTRL+Q`, `F5`, `Ctrl+I`,
`CTRL+O`, `CTRL+Y`, `CTRL+P`, `CTRL+U`, `CTRL+M`, `CTRL+.`, `CTRL+R`, `CTRL+D`, `F3`,
`CTRL+B`, `CTRL+SHIFT+B`.

Association **déduite** de l'ordre des menus (non prouvée dans le code) :

| Raccourci | Action |
|---|---|
| Ctrl+S | Gestionnaire de sites |
| Ctrl+T | Nouvel onglet |
| Ctrl+W | Fermer l'onglet |
| Ctrl+E | Exporter |
| Ctrl+Q | Quitter |
| F5 | Actualiser |
| Ctrl+I | Filtres de listes |
| Ctrl+O | Comparaison de répertoires |
| Ctrl+Y | Navigation synchronisée |
| Ctrl+P | Traiter la file d'attente |
| Ctrl+U | inconnu (probablement activer les limites de vitesse) |
| Ctrl+M | Transfert manuel |
| Ctrl+. | Annuler l'opération en cours |
| Ctrl+R | Reconnecter |
| Ctrl+D | Déconnecter |
| F3 | Recherche de fichiers distants |
| Ctrl+B | Ajouter un favori |
| Ctrl+Maj+B | Gérer les favoris |

### 4.3 Protocoles (observé, table construite par `_INIT_5` de libfzclient-private, ev_649720296086…)

Code = valeur de l'élément `<Protocol>` ; préfixe = schéma d'URL (chaînes UTF-32
@0x222904…, ev_cac3ebeff18b…) ; port par défaut = mot fort de la constante de la
table.

| Code | Libellé d'origine | Préfixe | Port |
|---|---|---|---|
| 0 | FTP - File Transfer Protocol with optional encryption | ftp | 21 |
| 1 | SFTP - SSH File Transfer Protocol | sftp | 22 |
| 2 | HTTP - Hypertext Transfer Protocol | http | 80 |
| 3 | FTPS - FTP over implicit TLS | ftps | 990 |
| 4 | FTPES - FTP over explicit TLS | ftpes | 21 |
| 5 | HTTPS - HTTP over TLS | https | 443 |
| 6 | FTP - Insecure File Transfer Protocol | ftp | 21 |
| 7 | S3 - Amazon Simple Storage Service | s3 | 443 |
| 8 | Storj (using legacy API key) | storj | 7777 |
| 9 | WebDAV using HTTPS | webdav | 443 |
| 10 | Microsoft Azure File Storage Service | azfile | 443 |
| 11 | Microsoft Azure Blob Storage Service | azblob | 443 |
| 12 | OpenStack Swift | swift | 443 |
| 13 | Google Cloud Storage | google | 443 |
| 14 | Google Drive | gdrive | 443 |
| 15 | Dropbox | dropbox | 443 |
| 16 | Microsoft OneDrive | onedrive | 443 |
| 17 | Backblaze B2 | b2 | 443 |
| 18 | Box (libellé @0x21a2be) | box | 443 |
| 19 | WebDAV using HTTP (insecure) | webdav | 80 |
| 20 | Rackspace Cloud Storage | rackspace | 443 |
| 21 | Storj - Decentralized Cloud Storage | storj | 7777 |
| 22 | S3 via IAM Identity Center (formerly SSO) | s3sso | 443 |
| 23 | Google Cloud Storage with Service Account | googleacc | 443 |
| 24 | Cloudflare R2 | r2 | 443 |
| -1 | (inconnu : libellé et préfixe vides) | - | 21 |

Préfixes des codes 8, 9, 11, 12, 17–19, 21, 22, 24 et libellé du code 18 : lus
par extraction locale UTF-32 aux mêmes adresses moins 0x100000 (offset fichier),
les autres par REA. Les protocoles 7 à 24 sont des
fonctions de FileZilla Pro ; kconnect n'importe que 0, 1, 3, 4, 6.

### 4.4 Types d'authentification `Logontype` (observé)

`GetNameFromLogonType` 0x1ac550 de libfzclient-private (ev_426ffda28e3b…,
assembleur ev_2225839190a4…, table de saut 0x2251d0 ev_4cf1871161a3…, libellé du
cas 7 ev_3a7e08715791…) ; assertion `type != LogonType::count` avec count = 8.

| Code | Libellé d'origine | Import kconnect |
|---|---|---|
| 0 | Anonymous | utilisateur `anonymous`, sans mot de passe |
| 1 | Normal | utilisateur + mot de passe (coffre) |
| 2 | Ask for password | utilisateur, mot de passe demandé à la connexion |
| 3 | Interactive | keyboard-interactive |
| 4 | Account | utilisateur + mot de passe + compte FTP (`Account`) |
| 5 | Key file | utilisateur + clé (`Keyfile`) |
| 6 | Profile | non importé (Pro) |
| 7 | Application Default Credentials | non importé (Pro / cloud) |

### 4.5 Format sitemanager.xml (observé)

Écriture : `SetServer` 0x17e510 (ev_ece43df42cb4…) et `site_manager::Save` 0x16caf0
(ev_ebe604aded21…) ; lecture de l'arborescence : `site_manager::Load` 0x16fd80
(ev_e339e63428d6…) ; noms d'éléments ev_cfbd1d2feaa5….

Arborescence : `FileZilla3` / `Servers` / (`Folder`)* / `Server`. Racine inconnue ->
message « Unknown root element, the file does not appear to be generated by
FileZilla. » (ev_cfbd1d2feaa5…).

`Folder` : nom = texte direct de l'élément, espaces retirés
(`GetTextElement_Trimmed`), tronqué à 255 caractères ; attribut `expanded`
(`"0"` = replié, toute autre valeur = déplié) ; dossiers imbriqués récursifs.

`Server` — éléments dans l'ordre d'écriture :

| Élément | Contenu | Condition d'écriture |
|---|---|---|
| Host | hôte | toujours |
| Port | entier | toujours |
| Protocol | code entier (§4.3) | toujours |
| Type | type de serveur (entier) | si le protocole a la fonction « type de serveur » |
| User | utilisateur | si Logontype ≠ 0 |
| Pass | mot de passe : UTF-8 puis base64, attribut `encoding="base64"` ; ou chiffré, `encoding="crypt"` + attribut `pubkey` (clé publique du mot de passe maître, base64) | Logontype 1 ou 4 |
| Keyfile | chemin de la clé | autres types, si une clé est définie |
| Account | compte FTP | Logontype 4 |
| Logontype | code entier (§4.4) | toujours |
| TimezoneOffset | minutes | si ≠ 0 |
| PasvMode | `MODE_ACTIVE` (1), `MODE_PASSIVE` (2), sinon `MODE_DEFAULT` | protocoles FTP |
| MaximumMultipleConnections | entier | si ≠ 0 |
| EncodingType | `Auto` (0), `UTF-8` (1), `Custom` (2) | protocoles à encodage |
| CustomEncoding | nom du jeu de caractères | si `Custom` |
| PostLoginCommands / Command | commandes FTP | si le protocole le permet et liste non vide |
| BypassProxy | `0` / `1` | toujours |
| Name | nom du site | si non vide |
| Parameter (attribut `name`) | paramètres supplémentaires | par paramètre |
| Comments | texte | si non vide (Save) |
| Colour | entier | si ≠ 0 (Save) |
| LocalDir | chemin local | si non vide (Save) |
| RemoteDir | chemin distant au format `CServerPath::GetSafePath` | si non vide (Save) |
| SyncBrowsing | `0` / `1` | toujours (Save) |
| DirectoryComparison | `0` / `1` | toujours (Save) |
| Bookmark (Name, LocalDir, RemoteDir, SyncBrowsing, DirectoryComparison) | favoris du site | par favori (Save) |

Format `RemoteDir` (**déduit**, `GetSafePath` non décompilé) :
`<type serveur> <longueur préfixe> [<préfixe>] <longueur> <segment> …`, ex.
`1 0 3 var 3 www` = `/var/www` sur serveur Unix. Valeurs de `Type`
(0 = défaut, 1 = Unix, …) : **déduites**.

Codes `Colour` : entier observé, signification des valeurs (palette) **inconnue**.

### 4.6 Emplacements des fichiers

| Plateforme | Emplacement | Niveau |
|---|---|---|
| Linux | `$XDG_CONFIG_HOME/filezilla/` sinon `~/.config/filezilla/` ; ancien `~/.filezilla/` | Observé : UTF-32 `filezilla/`, `.config/filezilla/`, `.filezilla/` (commonui ev_cfbd1d2feaa5…) ; ordre de priorité déduit |
| Linux | défauts système `/etc/filezilla/fzdefaults.xml`, `share/filezilla` | Observé (ev_cfbd1d2feaa5…) |
| Tous | `sitemanager.xml`, `recentservers.xml`, `filezilla.xml`, `bookmarks.xml`, `filters.xml`, `layout.xml`, `trustedcerts.xml`, `queue.sqlite3` | Observé (extraction locale UTF-32 dans `filezilla` : `sitemanager` 0x41ddc8, `recentservers` 0x41fb40, `bookmarks` 0x41db08, `filters` 0x41e3e8, `layout.xml` 0x421498, `trustedcerts` 0x420e58, `queue.sqlite3` 0x41fa28 ; `filezilla.xml` dans commonui) ; assemblage nom + `.xml` déduit |
| Windows | `%APPDATA%\FileZilla\` | **Inconnu** dans ce relevé (binaire Windows non obtenu, HTTP 403) |

`recentservers.xml` : même élément `Server` que le gestionnaire de sites
(déduit : même fonction `SetServer`) ; à importer comme historique, pas comme sites.

---

## 5. Observé / déduit / inconnu — synthèse pour les importeurs

Observé (prouvé dans le binaire) :
- encodage `%XX` des noms de sessions PuTTY et la liste exacte des caractères échappés ;
- syntaxe complète de `PortForwardings` (séparateur `,`, `clé=valeur`, échappement `\`,
  `D<port>=` pour le dynamique) ;
- codes `ProxyMethod` 0–8 ;
- noms des valeurs de session PuTTY et chemins de registre / fichiers Linux ;
- PPK v2 et v3, Argon2id/i/d, aes256-cbc ;
- codes `Protocol` FileZilla 0–24 et ports par défaut ; codes `Logontype` 0–7 ;
- structure et éléments de `sitemanager.xml`, `encoding="base64"` / `"crypt"`.

Déduit :
- valeurs texte `ssh`, `telnet`, `raw`, `serial`, `ssh-connection` de `Protocol`
  PuTTY (fusion de chaînes) ;
- types REG_SZ / REG_DWORD de chaque valeur ; `ProxyMethod` en DWORD ;
- format `RemoteDir` (GetSafePath) et codes `Type` ;
- association raccourcis FileZilla <-> actions ;
- ordre de priorité des répertoires de configuration (PUTTYDIR / XDG).

Inconnu :
- tout ce qui ne vient que de FileZilla Windows (non téléchargeable : HTTP 403) ;
- contenu des valeurs `SshHostKeys` ;
- signification des valeurs `Colour` ;
- contenu des ressources DIALOG de putty.exe ;
- raccourcis PuTTY non exprimés en chaînes (Maj+PgPréc, Ctrl+clic droit).

---

## 6. Fonction d'origine -> équivalent kconnect

Étapes : 1 = terminal SSH + coffre + clés ; 2 = SFTP/FTP/FTPS ; 3 = RDP ;
« plus tard » = hors des trois premières étapes.

| Fonction d'origine | Équivalent kconnect | Étape |
|---|---|---|
| Session SSH (terminal) | onglet terminal SSH | 1 |
| Sessions enregistrées PuTTY (registre / ~/.putty) | import vers la liste de connexions kconnect (nom décodé, hôte, port, utilisateur, clé, proxy, redirections) | 1 |
| Default Settings | profil par défaut kconnect (non importé comme session) | 1 |
| Clé privée PPK v2/v3, OpenSSH | lecture/génération de clés kconnect, stockage au coffre | 1 |
| puttygen (générer, convertir, changer la phrase) | gestionnaire de clés kconnect (ed25519, ecdsa, rsa ; export OpenSSH/PPK) | 1 |
| Pageant (agent) | agent de clés intégré au coffre kconnect | 1 |
| Clés d'hôte connues (SshHostKeys) | magasin known_hosts kconnect + vérification d'empreinte SHA-256 | 1 |
| Autorités de certificats d'hôte (SshHostCAs) | confiance CA d'hôte | plus tard |
| Redirections L / R / D | tunnels kconnect (local, distant, SOCKS dynamique) | 1 |
| Agent forwarding | option par connexion | 1 |
| X11 forwarding | - | plus tard |
| Proxy None/SOCKS4/SOCKS5/HTTP | proxy par connexion | 1 |
| Proxy Telnet / commande locale | - | plus tard |
| Proxy SSH (jump host, 6/7/8) | rebond SSH (ProxyJump) | 1 |
| Keyboard-interactive / mot de passe | authentification interactive + mots de passe au coffre | 1 |
| GSSAPI / Kerberos | - | plus tard |
| Algorithmes (KEX post-quantique mlkem768x25519, curve25519, AES-GCM, ChaCha20-Poly1305, ETM) | politique d'algorithmes de la bibliothèque SSH Rust retenue | 1 |
| Journal des événements, journalisation de session | journal de connexion + capture de session | 1 |
| Copier/coller (Ctrl+Maj+C/V, Maj+Inser), sélection, défilement | équivalents dans le terminal egui | 1 |
| Partage de connexion | multiplexage de canaux SSH | plus tard |
| Telnet, Rlogin, Raw, SUPDUP | Telnet importé ; autres non | plus tard |
| Serial | non importé | plus tard |
| psftp / pscp / sous-système SFTP | panneau SFTP | 2 |
| FileZilla : Gestionnaire de sites (dossiers, sites) | import `sitemanager.xml` vers l'arborescence kconnect (dossiers conservés) | 2 (l'import des sites SFTP peut servir dès l'étape 1) |
| FileZilla : mots de passe base64 | déchiffrés à l'import et rangés au coffre | 2 |
| FileZilla : mots de passe `crypt` (mot de passe maître) | non déchiffrés : site importé sans mot de passe + avertissement | 2 |
| SFTP (1) | client SFTP | 2 |
| FTP (0), FTP non sécurisé (6), FTPS implicite (3), FTPES explicite (4) | client FTP / FTPS | 2 |
| Double panneau local/distant, arbres | double panneau kconnect | 2 |
| File d'attente, priorités, reprise, action si existe | file de transferts kconnect | 2 |
| Comparaison de répertoires, navigation synchronisée | idem | 2 |
| Favoris (Bookmark) | favoris par connexion | 2 |
| Connexion rapide + historique (recentservers.xml) | barre de connexion rapide + historique | 2 |
| Édition de fichier distant avec réenvoi | ouvrir/éditer/réenvoyer | 2 |
| Mode passif/actif, plage de ports | options FTP par connexion | 2 |
| Limites de vitesse | limites de bande passante | 2 |
| Recherche distante, filtres | idem | plus tard |
| Commandes après connexion FTP | idem | plus tard |
| Protocoles cloud (7–24 : S3, WebDAV, Azure, Drive…) | - | plus tard |
| Client RDP | client RDP (IronRDP) | 3 |
