#!/bin/bash
# Racine arm64 (Debian 13) sans root, pour la compilation croisée aarch64 (en-têtes, .pc, bibliothèques)
# et pour l'émulation qemu-aarch64 (-L). Les paquets arm64 sont pris sur le miroir Debian, aux mêmes
# versions que les paquets amd64 connus d'apt (fermeture des dépendances calculée côté amd64).
# Usage : scripts/arm64/sysroot.sh [dossier]   (défaut ~/build/sysroot-arm64)   — 2026-12-06
# ARCH=amd64 : même chose en amd64 (racine ~/build/sysroot : en-têtes et .pc de WebKitGTK pour l'aide
# kconnect-webview, et bibliothèques montées en superposition pour les tests sans root).
# WebKitGTK 4.1 + GTK 3 (onglet Web, aide kconnect-webview) ajoutés le 2026-12-06.
set -euo pipefail
ARCH=${ARCH:-arm64}
case "$ARCH" in arm64) TRIP=aarch64-linux-gnu; DEF=$HOME/build/sysroot-arm64 ;; amd64) TRIP=x86_64-linux-gnu; DEF=$HOME/build/sysroot ;; *) echo "ARCH=$ARCH ?" >&2; exit 2 ;; esac
R=${1:-$DEF}
MIRROR=${MIRROR:-http://deb.debian.org/debian}
mkdir -p "$R/debs"
roots="libc6 libc6-dev libstdc++6 libgcc-s1 zlib1g-dev libfontconfig-dev libfreetype-dev libexpat1-dev libpng-dev
  libbrotli-dev libbz2-dev libegl1 libegl-mesa0 libgl1 libgles2 libgbm1 libxkbcommon-x11-0 libxkbcommon0 libxcursor1 libxi6
  libxrandr2 libx11-6 libx11-xcb1 libwayland-client0 libwayland-egl1 libwayland-cursor0 libdbus-1-3 fontconfig-config fonts-dejavu-core
  libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev libjavascriptcoregtk-4.1-dev gstreamer1.0-plugins-base gstreamer1.0-plugins-good
  shared-mime-info gsettings-desktop-schemas"
pk=$(apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts --no-breaks --no-replaces --no-enhances $roots \
     | grep '^\w' | grep -v ':i386' | sort -u)
cd "$R/debs"
n=0
for p in $pk; do
  f=$(apt-cache show "$p" 2>/dev/null | awk '/^Filename:/{print $2; exit}') || true
  [ -n "$f" ] || continue
  case "$f" in *_all.deb) a=$f ;; *) a=${f%_*.deb}_$ARCH.deb ;; esac
  b=$(basename "$a")
  case "$a" in pool/updates/*) m=${SECURITY:-http://security.debian.org/debian-security} ;; *) m=$MIRROR ;; esac
  [ -f "$b" ] || curl -fsSL -o "$b" "$m/$a" || { echo "absent : $a" >&2; rm -f "$b"; continue; }
  n=$((n+1))
done
for d in *.deb; do dpkg-deb -x "$d" "$R"; done
# liens absolus des .so de développement -> relatifs à la racine
find "$R/usr/lib/$TRIP" -maxdepth 1 -type l | while read -r l; do
  t=$(readlink "$l"); case "$t" in /*) ln -sfn "$R$t" "$l" ;; esac
done
# usr fusionné (base-files non extrait) : /lib -> usr/lib, pour l'interpréteur de qemu-aarch64 -L
for d in lib bin sbin; do [ -e "$R/$d" ] || ln -s "usr/$d" "$R/$d"; done
echo "$n paquets $ARCH extraits dans $R"
