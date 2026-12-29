#!/usr/bin/env bash
# Test « clé USB simulée » : lance le binaire kconnect depuis un dossier contenant
# kconnect-data/, avec un HOME factice, sous Xvfb ; vérifie qu'aucun fichier n'est
# écrit hors du dossier de la clé. Optionnel : capture d'écran (xwd) si disponible.
# Usage : scripts/test-portable.sh <binaire kconnect> <dossier de travail> [capture.png]
# Binaire d'une autre architecture : KCONNECT_RUNNER="qemu-aarch64 -L <racine arm64>" et
# KCONNECT_WAIT=<secondes> (émulation plus lente ; défaut 6).
set -euo pipefail
BIN=$1; W=$2; SHOT=${3:-}
rm -rf "$W"; mkdir -p "$W/usb/kconnect-data" "$W/home"
cp "$BIN" "$W/usb/kconnect"
touch "$W/marker"; sleep 1
export HOME=$W/home XDG_CONFIG_HOME=$W/home/.config XDG_DATA_HOME=$W/home/.local/share XDG_CACHE_HOME=$W/home/.cache XDG_STATE_HOME=$W/home/.local/state
DISP=:$((90 + RANDOM % 9))
Xvfb $DISP -screen 0 1280x800x24 -nolisten tcp >/dev/null 2>&1 & XV=$!
sleep 1
WAIT=${KCONNECT_WAIT:-6}
DISPLAY=$DISP ${KCONNECT_RUNNER:-} "$W/usb/kconnect" >"$W/run.log" 2>&1 & APP=$!
sleep "$WAIT"
if [ -n "$SHOT" ] && command -v xwd >/dev/null; then
  DISPLAY=$DISP xwd -root -silent >"$W/shot.xwd" && python3 "$(dirname "$0")/xwd2png.py" "$W/shot.xwd" "$SHOT"
fi
ALIVE=0; kill -0 $APP 2>/dev/null && ALIVE=1
kill $APP 2>/dev/null || true; wait $APP 2>/dev/null || true
kill $XV 2>/dev/null || true
echo "application vivante après $WAIT s : $ALIVE"
echo "écrit hors de la clé (HOME factice) :"; find "$W/home" -mindepth 1 -newer "$W/marker" -print | head -20
echo "écrit sur la clé :"; find "$W/usb" -maxdepth 3 -newer "$W/marker" -print
OUT=$(find "$W/home" -newer "$W/marker" -mindepth 1 | wc -l)
[ "$ALIVE" = 1 ] && [ "$OUT" = 0 ] && echo "PORTABLE OK" || { echo "PORTABLE ÉCHEC"; cat "$W/run.log"; exit 1; }
