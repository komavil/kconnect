#!/bin/bash
# Test de l'onglet Web (aide kconnect-webview, WebKitGTK 4.1) sous Xvfb, sans root : WebKitGTK et
# GStreamer de la racine Debian (scripts/arm64/sysroot.sh) sont montés en superposition sur /usr
# dans un espace de noms utilisateur (unshare -rm) ; un binaire arm64 passe par l'émulation
# qemu-aarch64 (binfmt), sous-processus WebKit compris.
# Usage : scripts/test-web.sh <kconnect-webview> <url> [capture.png] [secondes]
#   ARCH=arm64 pour un binaire aarch64.   — 2026-12-06
# Le bac à sable bubblewrap de WebKit est coupé ici (bwrap absent de la VM de test) ; jamais en usage.
set -euo pipefail
BIN=$(realpath "$1"); URL=$2; SHOT=${3:-}; SECS=${4:-25}
HERE=$(cd "$(dirname "$0")" && pwd)
ARCH=${ARCH:-amd64}
export WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1
DISP=:$((70 + RANDOM % 9))
FB=$(mktemp -d)   # -fbdir : l'écran de Xvfb est lisible comme image XWD (capture sans xwd)
Xvfb $DISP -screen 0 1280x800x24 -nolisten tcp -fbdir "$FB" >/dev/null 2>&1 & XV=$!
trap 'kill $XV 2>/dev/null || true; rm -rf "$FB"' EXIT
sleep 1
export DISPLAY=$DISP
# fenêtre racine de l'écran = fenêtre parente (comme la fenêtre de kconnect)
ROOT_XID=$(python3 -I -c "import ctypes;x=ctypes.CDLL('libX11.so.6');x.XOpenDisplay.restype=ctypes.c_void_p;x.XDefaultRootWindow.argtypes=[ctypes.c_void_p];x.XDefaultRootWindow.restype=ctypes.c_ulong;print(x.XDefaultRootWindow(x.XOpenDisplay(None)))")
run() {
  # racine montée en superposition : /usr/lib et /usr/share de la racine Debian sous ceux de la VM
  # (amd64 : WebKitGTK absent de la VM ; arm64 : /usr/lib/aarch64-linux-gnu et l'interpréteur
  # ld-linux-aarch64 apparaissent, les sous-processus WebKit arm64 passent par binfmt/qemu-aarch64)
  local SR W
  if [ "$ARCH" = arm64 ]; then SR=${KC_SYSROOT_ARM64:-$HOME/build/sysroot-arm64}; else SR=${KC_SYSROOT:-$HOME/build/sysroot}; fi
  W=$(mktemp -d); mkdir -p "$W/l" "$W/s" "$W/wl" "$W/ws"
  unshare -rm bash -c '
    mount -t overlay o -o lowerdir=/usr/lib:'"$SR"'/usr/lib,upperdir='"$W"'/l,workdir='"$W"'/wl /usr/lib
    mount -t overlay o -o lowerdir=/usr/share:'"$SR"'/usr/share,upperdir='"$W"'/s,workdir='"$W"'/ws /usr/share
    exec "$@"' _ "$@"
}
( sleep $((SECS - 3)); if [ -n "$SHOT" ]; then python3 "$HERE/xwd2png.py" "$FB/Xvfb_screen0" "$SHOT"; fi ) & SH=$!
run "$BIN" --url "$URL" --bounds 0,0,1280,800 --x11-parent "$ROOT_XID" --probe "$SECS" </dev/null 2>&1 | grep -v "^libEGL warning\|^$"
wait $SH
