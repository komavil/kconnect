<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kconnect-logo-sombre.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/logo/kconnect-logo-clair.svg">
    <img alt="kconnect" src="docs/logo/kconnect-logo-clair.svg" height="64">
  </picture>
</h1>

**One client for infrastructure work.** kconnect brings together an **SSH/Telnet** terminal in tabs (in the
spirit of PuTTY), a **SFTP / FTP / FTPES / FTPS** dual-pane file manager with a transfer queue and resume (in the
spirit of FileZilla), **RDP** remote desktop, a **Web** tab, a built-in **Pangolin client** for private
resources, a connection tree, an SSH key manager, shared credentials and an encrypted vault. It runs on
Linux amd64, Linux arm64 (Raspberry Pi 4) and Windows x64, in French or English, with a light and a dark theme.

**Current version: 0.0.1-alpha**, the first public alpha: expect rough edges and keep a backup of your data.

Written in Rust. The Web tab uses the operating system's web engine (WebView2 on Windows, WebKitGTK 4.1 on
Linux); everything else is Rust ([docs/dependances-non-rust.md](docs/dependances-non-rust.md)). kconnect is a
**functional** clone: no code, name, logo or icon is taken from PuTTY, FileZilla or mstsc
([docs/analyse-rea.md](docs/analyse-rea.md)).

## Screenshots

Demo data only (fictitious hosts, RFC 5737 documentation addresses).

| | |
|---|---|
| ![SSH terminal, dark theme](docs/screenshots/ssh-terminal-dark.png) | ![SSH terminal, light theme](docs/screenshots/ssh-terminal-light.png) |
| SSH terminal in tabs next to the connection tree (dark theme) | The same session in the light theme |
| ![SFTP dual pane with transfer queue](docs/screenshots/sftp-transfers-dark.png) | ![Unknown host key prompt](docs/screenshots/host-key-check-dark.png) |
| SFTP dual pane: local / remote, transfer queue with progress and resume | Host key check on first contact (algorithm and SHA-256 fingerprint) |
| ![SSH key manager](docs/screenshots/ssh-keys-dark.png) | ![Shared credentials](docs/screenshots/credentials-light.png) |
| SSH key manager: generate, import, export, deploy (ssh-copy-id) | Shared credentials inherited by folders, password generator |
| ![Settings: language and theme](docs/screenshots/settings-dark.png) | ![Interface in French](docs/screenshots/sessions-fr-light.png) |
| Settings: language (Auto, Français, English), theme, Pangolin client | The same interface in French (light theme) |
| ![Ports page](docs/screenshots/ports-en-dark.png) | ![About page](docs/screenshots/about-en-dark.png) |
| Ports and network flows page | About: version, authors, AGPL-3.0-or-later license |

Regenerating the screenshots: [tools/screenshots/README.md](tools/screenshots/README.md).

## Download and install

Every release on <https://github.com/komavil/kconnect/releases> ships these files, with `SHA256SUMS`:

| System | File | Install |
|---|---|---|
| Debian 12+/Ubuntu 24.04+ (amd64) | `kconnect_<v>_amd64.deb` | `sudo apt install ./kconnect_<v>_amd64.deb` |
| Raspberry Pi 4 (Debian 13 / Raspberry Pi OS 64-bit) | `kconnect_<v>_arm64.deb` | `sudo apt install ./kconnect_<v>_arm64.deb` |
| Windows 10/11, Windows Server (x64; tested on Windows Server 2025) | `kconnect-<v>-windows-x64-setup.exe` | double-click; installs for the current user (no administrator rights) in `%LOCALAPPDATA%\Programs\kconnect`, Start menu shortcut, uninstall from *Apps*. Silent: `/S`, uninstall: `/uninstall /S` |
| Windows x64, portable | `kconnect-<v>-windows-x64-portable.zip` | unzip anywhere (USB drive) |

Check the downloads: `sha256sum -c SHA256SUMS --ignore-missing` (Linux) or
`Get-FileHash -Algorithm SHA256 <file>` (Windows). The Windows binaries are not code-signed: SmartScreen may
show *More info › Run anyway* on first launch.

Web tab on Linux: `sudo apt install libwebkit2gtk-4.1-0` (recommended by the `.deb`). Without it kconnect still
starts and the Web tab shows the install command. On Windows the Web tab needs the WebView2 runtime, preinstalled on
Windows 11 and Windows Server 2025; elsewhere install the Evergreen runtime from Microsoft.

**Updating**: the **Updates** page (see [Updates](#updates)) downloads, checks and installs the new version in
one click. By hand: install the new `.deb` or `setup.exe` over the old one, or unzip the new portable zip over the
old folder. Connections, vault and settings are kept. kconnect sends no telemetry.

### Portable mode

If a `kconnect-data/` folder (or a `kconnect.portable` file) sits next to the executable,
everything is stored there: connections, encrypted vault, known_hosts, accepted certificates, logs, caches.
Nothing is written elsewhere (checked by `scripts/test-portable.sh`). The same `kconnect-data/` folder works for
the Linux and Windows executables placed side by side. In portable mode secrets always go to the vault (master
password, automatic lock). The portable zip already contains the folder.

Without portable mode, data lives in `~/.local/share/kconnect` (Linux) or `%APPDATA%\kconnect\data` (Windows);
`KCONNECT_DATA_DIR` chooses another folder.

## Using kconnect

- **First launch**: create the vault (master password, 8 characters minimum) if the vault is the chosen storage;
  otherwise secrets go to the system keyring (Secret Service on Linux, Credential Manager on Windows). Choice in
  **Settings**. The master password is stored nowhere: if it is lost, the vault cannot be recovered.
- **Language**: French or English, the whole interface. **Settings › Language**: *Auto (system language)*
  (default: French when the system locale is French, English otherwise), *Français*, *English*. The FR / EN
  buttons on the Ports and About pages switch the whole interface too.
- **Theme**: light or dark, terminal included. **Settings › Theme**: *Auto (system)* (default),
  *Light*, *Dark*. In Auto, kconnect follows the system theme from the first frame and switches live when it
  changes (theme reported by Windows / Wayland; on X11 desktop settings are read every 2 s: `gsettings`
  `color-scheme` / `gtk-theme`, Xfce `xfconf-query /Net/ThemeName`). No information = dark.
- **Inventory** (connection tree on the left): expandable folders with the
  number of connections they hold, an icon per type (SSH, Telnet, SFTP / FTPS, plain FTP, RDP, Web; plain-text
  protocols in amber), a connection state dot (green connected, amber connecting, red error), a search field
  (name, host or protocol; the path to each match opens), a right-click menu (open, edit, duplicate, **Move to**,
  delete after a confirmation that names the object) and drag and drop between folders (a collapsed folder opens
  when an item hovers over it). Double-click opens. A folder can carry a credential and a key inherited by its
  content. The expanded folders are remembered in `ui-state.json`; `connections.json` keeps the same format.
- **Keyboard in the tree**: Up / Down, Home / End, Page Up / Page Down move; Right expands then enters a folder,
  Left collapses or goes up to the parent; Enter opens the connection (or toggles the folder), Space toggles,
  F2 edits, Delete deletes (with confirmation, *Cancel* focused), Menu or Shift+F10 opens the item menu; Down in
  the search field jumps into the tree, Escape clears the search.
- **SSH**: tabs; OpenSSH or PPK keys, built-in agent (and agent forwarding), forwards
  `L[address:]port=host:port`, `R port=host:port`, `D port` (SOCKS), SOCKS4/5 or HTTP proxy, host key checks
  (known_hosts, prompt on first contact, refusal when the key changes). **Files (SFTP)** button on an SSH tab:
  dual pane on the same session.
- **Files** (SFTP, FTP, FTPES, implicit FTPS): local on the left, remote on the right; drag between panes or from
  the system file manager; transfer queue (2 in parallel) with progress, cancel and **resume**; self-signed FTPS
  certificates: prompt with fingerprint, then pinned.
- **RDP**: tab or full screen (button or **Ctrl+Alt+Enter**), *Fit to window* (dynamic resize), text clipboard
  both ways, Ctrl+Alt+Del button, NLA (CredSSP) or TLS only (xrdp), optional **RD Gateway** (HTTPS), **H.264**
  graphics pipeline (EGFX; hardware when available: VA-API on Linux, Media Foundation/DXVA on Windows, V4L2 on
  the Raspberry Pi 4, otherwise a Rust decoder, with automatic fallback on the first hardware error;
  **Settings › RDP video** shows which one is used; `KCONNECT_VAAPI=0`, `KCONNECT_MF=0`, `KCONNECT_V4L2=0`
  force software). Self-signed RDP certificate: prompt with fingerprint.
- **Web**: a *Web* connection opens a page in a tab, rendered by the system web engine; host = full URL
  (`http://…`, `https://…`) or a name (https on 443, http for 80/8080); address bar, back / forward / reload.
  Under native Wayland the page opens in a separate window.
- **SSH keys**: generate (ed25519, ECDSA, RSA), import (OpenSSH, PPK v2/v3, PEM), export, passphrase,
  fingerprint, copy the public key, load into the agent, deploy (`ssh-copy-id`), assign to connections or folders.
- **Credentials**: reusable user + password pairs, password generator.
- **Shortcuts**: Ctrl+Shift+N new connection, Ctrl+Shift+W close tab, Ctrl+PgDown next tab; terminal:
  Ctrl+Shift+C / Ctrl+Shift+V, Shift+Insert, Shift+PgUp/PgDown.

## Updates

The **Updates** page shows the installed version, the latest release published on
<https://github.com/komavil/kconnect/releases>, its release notes, and a **Download and install** button:

- **Consent first**: on first launch a bar asks whether kconnect may check GitHub at
  startup and every 24 hours. Until you answer, nothing is sent. *No thanks* = kconnect only contacts GitHub when
  you click **Check now**. The choice can be changed on the page (**Check automatically…**). Only
  `api.github.com` is queried (header `User-Agent: kconnect/<version>`); downloads come from `github.com` and
  GitHub's file host (`release-assets.githubusercontent.com`), port 443.
- **Integrity**: the file is checked against the SHA-256 published in the release `SHA256SUMS` before anything is
  installed; a mismatch discards it. This guards against a corrupted or truncated download; it relies on the
  GitHub release itself (the binaries are not code-signed).
- **Windows, installed**: the installer runs silently (`/S`); kconnect closes and the new version starts. Files in
  use are renamed to `*.old` first (put back if the installer fails, deleted at the next start).
- **Windows, portable**: the portable zip is unpacked over the `kconnect.exe` folder; **`kconnect-data/` is never
  overwritten** (connections, vault, settings). kconnect restarts.
- **Linux (.deb)**: the package is downloaded to `<data folder>/updates/` and checked; kconnect then shows the
  command (`sudo apt install '…/kconnect_<v>_<arch>.deb'`, **Copy** button) or runs it through
  `pkexec apt-get install` (system authentication window), then offers to restart kconnect.
- Any other copy (built from source, moved binary): the page links to the release.

When a newer version is known, the status bar shows *Update <v> available* (click = Updates page).

## Importing PuTTY sessions and FileZilla sites

**Import** page:

1. **PuTTY on Windows**: export the sessions from the registry,
   `reg export "HKCU\Software\SimonTatham\PuTTY\Sessions" putty-sessions.reg`, then choose the `.reg` file.
2. **PuTTY on Linux**: choose the `~/.putty/sessions` folder.
3. **FileZilla**: choose `sitemanager.xml` (`%APPDATA%\FileZilla\` on Windows, `~/.config/filezilla/` on Linux).

**Analyze** shows what will be created (host, port, protocol, user, folder, forwards, proxy, key), then
**Import**. Passwords found in `sitemanager.xml` go to the vault / keyring, never to `connections.json`.

## Private resources through Pangolin

kconnect embeds a client for [Pangolin](https://github.com/fosrl/pangolin) (the equivalent of its Olm client)
that runs **without administrator rights**:

1. In Pangolin: *Clients › Machine › Add*; note the identifier and the secret; create the private resources
   (host or network) attached to the site.
2. In kconnect: **Settings › Pangolin client**: server (`https://pangolin.example.org`), identifier,
   organization (optional), **Save secret** (vault / keyring), **Connect**. The status shows the tunnel
   address, the connected sites and the local SOCKS5 proxy.
3. On each connection to reach through the tunnel: tick **Connect through the Pangolin client** (SSH, SFTP, Telnet, RDP; not
   FTP, which opens extra data connections). The host name stays the real one: host keys and certificates are
   unchanged. Pangolin aliases are resolved.

The local SOCKS5 proxy (`127.0.0.1:<port>`, shown in the status) also serves other tools while kconnect runs.

Optional **TUN interface** (for example `kconnect0`): a real network interface with the sites' routes, so the
whole workstation reaches the resources. Linux needs CAP_NET_ADMIN
(`sudo setcap cap_net_admin+ep /usr/bin/kconnect`, to redo after each package update). Windows uses the
**Wintun** adapter (signed driver by WireGuard LLC; `wintun.dll` 0.14.1 ships next to `kconnect.exe` in the
installer and the portable zip); creating the adapter installs the driver, so run kconnect **as administrator**
for this mode. Without TUN, no rights are needed.

## Application backup

**Settings › Application backup** writes a `.kbak` file that holds **the whole kconnect state**: connections and
folders, credentials, SSH keys, the encrypted vault as is, settings, `known_hosts`, accepted certificates, logs,
Web tab data (caches excluded), system keyring secrets (keyring mode) and the key files imported by reference.
It is **not the vault export** (Settings › Vault › Export: secrets only, to move them elsewhere): restoring a
backup puts kconnect back exactly in the saved state.

- **Format**: `kconnect-<host>-<YYYYMMDD-HHMMSS>-v<version>.kbak`; readable header (application, version, date,
  host, SHA-256), then a tar + zstd archive encrypted with AES-256-GCM (scrypt key N=2^15, r=8, p=1 derived from
  your passphrase; the header is authenticated), `manifest.json` with the SHA-256 of every item.
- **Destination**: a folder (local, mounted SMB share or UNC path `\\nas\share\kconnect` on Windows, mounted
  NFS folder) or an **SFTP** server (SSH key from the key manager and/or password, stored encrypted and never
  shown again; remote folder created if missing). **Test destination** writes, reads back and deletes a small
  file; for SFTP it is also where the server host key is accepted. Files are written as `.part` then renamed.
- **Schedule**: at startup (after unlocking) and/or every day at `HH:MM` while kconnect runs (caught up at the
  next launch if the time has passed). The passphrase for scheduled backups is saved in the vault or the system
  keyring, never shown again. **Retention**: the last N backups of this computer (default 14); files of other
  computers are never touched. The last success and the last failure are shown in the card and in the status
  bar. A scheduled SFTP backup refuses an unknown or changed host key.
- **Restore**: from a file or from the destination list, with the backup passphrase: checks (application,
  version not newer than the installed one, decryption, SHA-256 of the archive and of every item), preview
  (date, host, connections, keys, vault…), then **Restore**: the tabs are closed, the current state is first
  saved in `appbackup-pre-restore/` (same passphrase), the data folder is replaced, the vault reopens with the
  backup's master password. On a new computer, the **New encrypted vault** screen offers *Restore an application
  backup* instead of creating an empty vault.
- Keep the passphrase elsewhere: without it a backup cannot be decrypted.
- **Interoperability**: the `.kbak` v1 format is shared with the other applications of the same author; the test
  `crates/kconnect-core/tests/kbak_interop.rs` checks it both ways against the Python reference implementation
  (`KBAK_REF=/path/to/appbackup.py cargo test -p kconnect-core --test kbak_interop`; `tools/kbak_interop.py` opens
  or writes a file with that reference).

## Network ports

kconnect is a **client**: every flow goes from the workstation to the servers, except active FTP; nothing listens on
the network apart from the forwards you create (`-L`, `-D`, Pangolin client, on `127.0.0.1` by default). No
telemetry; at startup, only the update check, and only if you allowed it (HTTPS 443 to GitHub). Deployment diagrams (topology) and the full table:
[docs/ports.en.md](docs/ports.en.md) · [docs/ports.md](docs/ports.md) (French) · [docs/ports.html](docs/ports.html)
(standalone page, light/dark, FR/EN) · in the app: **Ports** page (3-column table, **Copy** button, link to these
diagrams). *Required* = needed by the connection type you open; *optional* = only with a setting that is off by
default.

| Source → Destination | Port | Protocol |
|---|---|---|
| Workstation → SSH / SFTP server | 22 | TCP |
| Workstation → Telnet device | 23 | TCP |
| Workstation → FTP server (FTP, FTPES control) | 21 | TCP |
| Workstation → FTP server (implicit FTPS) | 990 | TCP |
| Workstation → FTP server (passive data, default) | ≥1024 (server passive range) | TCP |
| FTP server (port 20) → workstation (active data) _(optional)_ | ≥1024 | TCP |
| Workstation → RDP server (no UDP) | 3389 | TCP |
| Workstation → RD Gateway (MS-TSGU) _(optional)_ | 443 | TCP |
| Workstation → Web site (Web tab) | 443 (80) | TCP |
| Workstation → SOCKS4/5 or HTTP proxy _(optional)_ | 1080 | TCP |
| Workstation apps → kconnect `127.0.0.1` (`-L`, `-D`) _(optional)_ | chosen | TCP |
| Workstation → Pangolin server (token, WebSocket) _(optional)_ | 443 | TCP |
| Workstation → Pangolin exit node (WireGuard) _(optional)_ | 21820 | UDP |
| Workstation → NAS / file server (application backup, SMB, opened by the system) _(optional)_ | 445 | TCP |
| Workstation → NAS (application backup, NFS, mounted by the system) _(optional)_ | 2049 | TCP |
| Workstation → backup SFTP server (application backup) _(optional)_ | 22 | TCP |
| Workstation → system DNS server | 53 | TCP+UDP |

## Building

```sh
cargo build --release -p kconnect -p kconnect-webview         # Linux (libwebkit2gtk-4.1-dev, libgtk-3-dev)
rustup target add x86_64-pc-windows-gnu                       # Windows, cross-compiled with zig
cargo build --release --target x86_64-pc-windows-gnu -p kconnect
scripts/package.sh all                                        # dist/: .deb, setup.exe, portable zip, SHA256SUMS
```

`scripts/package.sh` builds the release files with build paths neutralised (`--remap-path-prefix`). The Web tab
helper `kconnect-webview` (wry) is built with `kconnect` and shipped next to it. A machine without development
packages can use a Debian root extracted without root rights (`scripts/arm64/sysroot.sh` with `ARCH=amd64`, then
`. scripts/sysroot-env.sh`).

Raspberry Pi 4 (aarch64), cross-compiled on x86-64 (zig + Debian 13 arm64 root):

```sh
rustup target add aarch64-unknown-linux-gnu
scripts/arm64/sysroot.sh
. scripts/arm64/env.sh
KCONNECT_TARGET=aarch64-unknown-linux-gnu KCONNECT_FEATURES=v4l2 scripts/package.sh linux
```

Feature `v4l2`: Raspberry Pi 4 hardware H.264 decoding (bcm2835-codec, stateful V4L2 M2M, `v4l2r` crate), with
automatic fallback to the Rust decoder. Feature `vaapi` (amd64): VA-API decoding.

**Tests**: `cargo test --workspace`. End-to-end tests start local servers without root: OpenSSH `sshd`,
`pyftpdlib` (`python3 -m pip install pyftpdlib pyopenssl`; `KCONNECT_FTPD_PYTHON` = the Python to use) and an
IronRDP server. Interface tests run headless (egui_kittest), in French (`tests/gui.rs`) and English
(`tests/gui_en.rs`). Web tab test: `KCONNECT_WEBVIEW=<target>/kconnect-webview cargo test -p kconnect --test gui web_`
with WebKitGTK 4.1 installed. Continuous integration: [.github/workflows/ci.yml](.github/workflows/ci.yml).
Architecture and choices: [docs/architecture.md](docs/architecture.md).

## Known limits

- VA-API (Linux), DXVA (Windows) and V4L2 (Raspberry Pi 4) hardware decoding have not been validated on real
  GPUs / a real Pi yet; the software decoder is used whenever the hardware path fails.
- The RDP H.264 pipeline (EGFX), NLA and RD Gateway are tested against local IronRDP servers, not yet against a
  real Windows Server.
- Wintun (Windows TUN mode) has not been exercised on a real Windows machine with administrator rights.
- The native web view is drawn above egui menus that overlap it.
- Windows binaries are not code-signed.
- In-app update: download and SHA-256 check are tested against the real GitHub release; the installation steps
  (silent installer, portable unpacking, `pkexec apt-get`) are covered by unit tests and still have to be run end
  to end on Windows and Debian with a newer release.

## Authors and license

- Authors: **Gregory Roche and Claude Code**.
- License: **AGPL-3.0-or-later** — [LICENSE](LICENSE), <https://www.gnu.org/licenses/agpl-3.0.html>.
- Source code: <https://github.com/komavil/kconnect>.
- Packages: `/usr/share/doc/kconnect/copyright` (Debian format) and `LICENSE` in the `.deb`,
  `LICENSE.txt` next to `kconnect.exe` (installer and portable zip).
- Changes: [CHANGELOG.md](CHANGELOG.md).

> **Artificial intelligence is amazing — don't trust it.**
> kconnect was written with the help of an AI: for all its talents, it sometimes gets things wrong, exactly like
> humans do. Check your backups 😊
