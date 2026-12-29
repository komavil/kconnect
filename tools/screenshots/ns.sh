#!/bin/bash
# Lance une commande dans un espace de noms utilisateur « de démo » pour les captures du README :
# nom d'hôte srv-01, compte affiché « demo » (uid courant), /home, /srv et /opt remplacés par ceux de $DEMO
# (kconnect en mode portable dans /opt/kconnect).
# Aucun droit root : unshare -rmu puis remappage de l'uid courant (util-linux unshare).
# Usage : DEMO=<dossier préparé par demo.py> tools/screenshots/ns.sh <commande> [args...]
set -euo pipefail
DEMO=${DEMO:?dossier de démo (tools/screenshots/demo.py)}
exec unshare -rmu --propagation private bash -c '
  set -e
  hostname srv-01
  mount --bind "$0" /mnt
  mount --bind /mnt/etc/passwd /etc/passwd
  mount --bind /mnt/etc/group /etc/group
  mount --bind /mnt/home /home
  mount --bind /mnt/srv /srv
  mount --bind /mnt/opt /opt
  cd /home/demo
  exec unshare -U --map-user=1000 --map-group=1000 env -i PATH=/usr/bin:/bin:/usr/sbin:/opt/kconnect HOME=/home/demo USER=demo LOGNAME=demo \
    LANG="${KC_LANG:-fr_FR.UTF-8}" DISPLAY="${DISPLAY:-}" LD_LIBRARY_PATH="${KC_LD:-}" "$@"' "$DEMO" "$@"
