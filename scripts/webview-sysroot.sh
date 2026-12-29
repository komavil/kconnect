#!/bin/bash
# Aide de l'onglet Web (kconnect-webview) lancée avec WebKitGTK 4.1 de la racine Debian ($KC_SYSROOT,
# défaut ~/build/sysroot) montée en superposition sur /usr/lib et /usr/share dans un espace de noms
# utilisateur (unshare -rm, sans root) : pour les tests sur une machine où WebKitGTK n'est pas installé
# (VM de l'agent). Même montage que scripts/test-web.sh.
# Usage : KCONNECT_WEBVIEW=$PWD/scripts/webview-sysroot.sh cargo test -p kconnect --test gui web_
#         (aide réelle : KCONNECT_WEBVIEW_BIN, défaut target/debug/kconnect-webview)
# Le bac à sable bubblewrap de WebKit est coupé (bwrap absent de la VM de test) : jamais en usage réel.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=$(realpath "${KCONNECT_WEBVIEW_BIN:-$HERE/../target/debug/kconnect-webview}")
SR=${KC_SYSROOT:-$HOME/build/sysroot}
[ -f "$SR/usr/lib/x86_64-linux-gnu/libwebkit2gtk-4.1.so.0" ] || { echo "WebKitGTK 4.1 absent de $SR" >&2; exit 127; }
export WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1
W=$(mktemp -d); mkdir -p "$W/l" "$W/s" "$W/wl" "$W/ws"
# exec : kconnect pilote directement le processus de l'aide (stdin/stdout, arrêt) ; le dossier de travail
# des montages est retiré à la sortie de l'aide (fin de stdin = fin de l'aide)
exec unshare -rm bash -c '
  mount -t overlay o -o lowerdir=/usr/lib:'"$SR"'/usr/lib,upperdir='"$W"'/l,workdir='"$W"'/wl /usr/lib
  mount -t overlay o -o lowerdir=/usr/share:'"$SR"'/usr/share,upperdir='"$W"'/s,workdir='"$W"'/ws /usr/share
  "$@"; rc=$?; rm -rf '"$W"'; exit $rc' _ "$BIN" "$@"
