# Changelog

All notable changes to kconnect. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versions: [SemVer](https://semver.org/).

## [0.0.2-alpha] — 2026-12-29

### Fixed
- **Application backup**: `.kbak` files made by earlier versions of kconnect, whose version numbers were higher, were refused
  as "newer than the installed version". They can be restored again. Backups now carry a `generation` field, so that
  version numbers are only compared within the same numbering.

## [0.0.1-alpha] — 2026-12-29

First public alpha version (Linux amd64 and arm64, Windows x64). Expect rough edges, and keep a backup of your data.

- **Terminal**: SSH and Telnet in tabs, port forwarding, agent, jump host and proxies, session logging.
- **File transfers**: SFTP, FTP, FTPES and FTPS in two panes, transfer queue with resume.
- **Remote desktop** (RDP) with network level authentication, RD Gateway and optional hardware video decoding.
- **Web tab** through the web engine of the system, and built-in **Pangolin client** without administrator rights.
- **Connections** in a tree with folders, search and drag and drop; SSH key manager; shared credentials; encrypted
  vault or system keyring; import of PuTTY sessions and FileZilla sites.
- **Application backup**: encrypted `.kbak` file, manual or scheduled, to a folder, a share or an SFTP server.
- **Updates** on consent only, checked against `SHA256SUMS`: Windows installer, portable zip and `.deb`.
- Portable mode, English and French, light and dark themes. No telemetry.

Known limits: Windows binaries are not code-signed (SmartScreen may warn); hardware video decoding and the Windows TUN
mode have not been validated on real hardware; see *Known limits* in the README.
