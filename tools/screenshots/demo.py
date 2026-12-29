#!/usr/bin/env python3
"""Prépare un environnement de démo pour les captures du README (docs/screenshots/).

Tout est fictif : compte « demo », hôte srv-01, adresses de documentation RFC 5737 (192.0.2.x,
198.51.100.x, 203.0.113.x). Seules srv-01 et nas-01 se connectent vraiment, au serveur SSH jetable
lancé dans tools/screenshots/ns.sh sur 127.0.0.1:19522 (sshd sans root, clé générée ici).

Usage : python3 tools/screenshots/demo.py <dossier> [light|dark] [en|fr]
"""
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

D = Path(sys.argv[1]).resolve()
THEME = sys.argv[2] if len(sys.argv) > 2 else "dark"
LANG = sys.argv[3] if len(sys.argv) > 3 else "en"
PORT = 19522
home = D / "home/demo"
for p in ("etc", "srv/data", "home/demo/.ssh", "home/demo/Downloads", "opt/kconnect"):
    (D / p).mkdir(parents=True, exist_ok=True)

# comptes : l'uid courant s'affiche « demo »
uid, gid = os.getuid(), os.getgid()
passwd = [l for l in open("/etc/passwd") if not l.split(":")[2] == str(uid)]
(D / "etc/passwd").write_text("".join(passwd) + f"demo:x:{uid}:{gid}:Demo:/home/demo:/bin/bash\n")
# sans groupe tty : sshd sans root garde le groupe de l'utilisateur pour le pty (gid 5 non mappé dans l'espace de noms)
group = [l for l in open("/etc/group") if l.split(":")[2] != str(gid) and not l.startswith("tty:")]
(D / "etc/group").write_text("".join(group) + f"demo:x:{gid}:\n")

# shell de démo
(home / ".bashrc").write_text("PS1='\\[\\e[1;32m\\]demo@srv-01\\[\\e[0m\\]:\\[\\e[1;34m\\]\\w\\[\\e[0m\\]\\$ '\n"
                              "alias ls='ls --color=auto'\nexport TERM=xterm-256color\n")
(home / ".profile").write_text(". ~/.bashrc\n")

# fichiers d'exemple (creux : aucune place réelle)
def fichier(p: Path, taille: int, texte: str | None = None):
    p.parent.mkdir(parents=True, exist_ok=True)
    if texte is not None:
        p.write_text(texte)
    else:
        with open(p, "wb") as f:
            f.truncate(taille)

for n, t in (("debian-13.2.0-amd64-netinst.iso", 754974720), ("backup-2026-12-20.tar.zst", 182452224),
             ("firmware-sw-core-01.bin", 41943040), ("notes.txt", 0)):
    fichier(home / "Downloads" / n, t, "Maintenance window: Saturday 22:00\n" if n == "notes.txt" else None)
for n, t in (("backups/srv-01-2026-12-24.tar.zst", 214958080), ("backups/srv-02-2026-12-24.tar.zst", 98566144),
             ("backups/db-01-2026-12-24.sql.zst", 512753664), ("iso/windows-server-2025.iso", 5905580032),
             ("iso/debian-13.2.0-amd64-netinst.iso", 754974720), ("configs/sw-core-01.cfg", 0),
             ("configs/fw-01.xml", 0), ("www/index.html", 0), ("README.txt", 0)):
    fichier(D / "srv/data" / n, t, "# example\n" if t == 0 else None)
for n in ("scripts/rotate-logs.sh", "scripts/backup.sh", "docker-compose.yml"):
    fichier(home / n, 0, "#!/bin/sh\necho example\n")

# clé SSH de démo + sshd jetable
k = home / ".ssh/id_ed25519"
if not k.exists():
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "demo@example.com", "-f", str(k)], check=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(D / "etc/ssh_host_ed25519_key")], check=True)
pub = (k.with_suffix(".pub")).read_text().strip()
(home / ".ssh/authorized_keys").write_text(pub + "\n")
os.chmod(home / ".ssh/authorized_keys", 0o600)
fp = subprocess.run(["ssh-keygen", "-l", "-f", str(k)], capture_output=True, text=True).stdout.split()[1]
(D / "etc/sshd_config").write_text(f"""Port {PORT}
ListenAddress 127.0.0.1
HostKey /mnt/etc/ssh_host_ed25519_key
PidFile /mnt/sshd.pid
UsePAM no
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile /home/demo/.ssh/authorized_keys
PrintMotd no
PrintLastLog no
Subsystem sftp internal-sftp
""")

# connexions
def u():
    return str(uuid.uuid4())

fold = {n: u() for n in ("Datacenter", "Linux", "Windows", "Network", "Storage")}
folders = [{"id": fold["Datacenter"], "name": "Datacenter", "parent": None, "credential": "Inherit", "key": None}]
for n in ("Linux", "Windows", "Network", "Storage"):
    folders.append({"id": fold[n], "name": n, "parent": fold["Datacenter"], "credential": "Inherit", "key": None})
key_id, cred_admin, cred_demo = u(), u(), u()
keys = [{"id": key_id, "name": "demo-ed25519", "algorithm": "ssh-ed25519", "fingerprint": fp, "public_line": pub,
         "comment": "demo@example.com", "external_path": "/home/demo/.ssh/id_ed25519"}]
creds = [{"id": cred_demo, "name": "demo (key)", "username": "demo", "has_password": False, "key": key_id},
         {"id": cred_admin, "name": "admin (shared)", "username": "admin", "has_password": False, "key": None}]
folders[1]["credential"] = {"Credential": cred_demo}
folders[1]["key"] = key_id
folders[3]["credential"] = {"Credential": cred_admin}


def conn(name, proto, host, port, folder, **kw):
    c = {"id": u(), "name": name, "folder": fold[folder], "protocol": proto, "host": host, "port": port,
         "credential": "Inherit", "username": None, "key": None,
         "ssh": {"forwards": [], "agent_forwarding": False, "term_type": "xterm-256color", "keepalive_secs": 30, "compression": False},
         "ftp": {"passive": True, "remote_dir": "", "local_dir": ""},
         "rdp": {"domain": "", "width": 1280, "height": 800, "fullscreen": False, "dynamic_resize": True, "clipboard": True,
                 "nla": True, "gateway": None, "gfx": True},
         "proxy": None, "notes": "", "imported_from": None, "via_pangolin": False}
    for k2, v in kw.items():
        if isinstance(v, dict) and isinstance(c.get(k2), dict):
            c[k2].update(v)
        else:
            c[k2] = v
    return c


conns = [
    conn("srv-01", "Ssh", "127.0.0.1", PORT, "Linux", notes="Application server"),
    conn("srv-02", "Ssh", "192.0.2.12", 22, "Linux"),
    conn("web-01", "Ssh", "192.0.2.21", 22, "Linux",
         ssh={"forwards": [{"kind": "Local", "bind_addr": "127.0.0.1", "bind_port": 8080, "dest_host": "127.0.0.1", "dest_port": 80}]}),
    conn("db-01", "Ssh", "192.0.2.31", 22, "Linux"),
    conn("win-01", "Rdp", "203.0.113.20", 3389, "Windows", credential={"Credential": cred_admin}, rdp={"domain": "EXAMPLE"}),
    conn("rds-01", "Rdp", "203.0.113.21", 3389, "Windows", credential={"Credential": cred_admin},
         rdp={"domain": "EXAMPLE", "gateway": {"host": "203.0.113.1", "port": 443, "credential": "Inherit"}}),
    conn("sw-core-01", "Telnet", "192.0.2.2", 23, "Network"),
    conn("fw-01", "Ssh", "192.0.2.1", 22, "Network"),
    conn("nas-01", "Sftp", "127.0.0.1", PORT, "Storage", credential={"Credential": cred_demo},
         ftp={"remote_dir": "/srv/data", "local_dir": "/home/demo/Downloads"}),
    conn("ftp-01", "FtpsExplicit", "198.51.100.50", 21, "Storage", credential={"Credential": cred_admin}),
]
store = {"format_version": 1, "folders": folders, "connections": conns, "credentials": creds, "keys": keys, "bookmarks": []}
dd = D / "opt/kconnect/kconnect-data"  # mode portable : /opt/kconnect/kconnect-data dans ns.sh
dd.mkdir(parents=True, exist_ok=True)
(dd / "connections.json").write_text(json.dumps(store, indent=2))
# export FileZilla d'exemple (fixture des tests, hôtes fictifs) pour l'écran Importer
src = Path(__file__).resolve().parents[2] / "crates/kconnect-core/tests/fixtures/import/sitemanager.xml"
(home / "Downloads/sitemanager.xml").write_text(src.read_text())
(dd / "settings.json").write_text(json.dumps({"secret_backend": "Vault", "auto_lock_minutes": 15, "terminal_font_size": 14.0,
                                              "scrollback_lines": 10000, "confirm_on_close": False, "theme": THEME,
                                              "language": LANG, "pangolin_url": "https://pangolin.example.org",
                                              "pangolin_olm_id": "kconnect-demo", "pangolin_org": "example"}, indent=2))
print(D)
