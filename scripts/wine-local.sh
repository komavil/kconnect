#!/bin/bash
# Wine 64 bits sans droits root (VM de build sans sudo) : paquets Debian extraits dans $1,
# corrections de chemins, puis exécution : scripts/wine-local.sh <dossier> <programme.exe> [args]
# Testé le 2026-12-06 (Debian 13, wine 10.0) : kconnect.exe --version, interface, installateur.
set -euo pipefail
D=$(realpath -m "$1"); shift
R=$D/root
if [ ! -x "$R/usr/lib/wine/wine64" ]; then
    mkdir -p "$D/debs" && cd "$D/debs"
    pk=$(apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts --no-breaks --no-replaces --no-enhances wine wine64 libwine | grep '^\w' | grep -v ':i386' | sort -u)
    need=(); for p in $pk; do dpkg -s "$p" >/dev/null 2>&1 || need+=("$p"); done
    apt-get download "${need[@]}" >/dev/null
    for f in *.deb; do dpkg-deb -x "$f" "$R"; done
    ln -sf wineserver64 "$R/usr/lib/wine/wineserver"            # le script Debian cherche /usr/lib/wine
    ln -sfn "$R/usr/share/wine/nls" "$R/usr/lib/wine/nls"
    mkdir -p "$R/usr/lib/share/wine" && ln -sfn "$R/usr/share/wine/nls" "$R/usr/lib/share/wine/nls"
fi
export LD_LIBRARY_PATH=$R/usr/lib/x86_64-linux-gnu WINEPREFIX=$D/prefix WINEDEBUG=${WINEDEBUG:--all}
export WINELOADER=$R/usr/lib/wine/wine64 WINEDATADIR=$R/usr/share/wine WINEDLLDIR0=$R/usr/lib/x86_64-linux-gnu/wine WINEDLLOVERRIDES="mscoree,mshtml="
if [ ! -f "$D/prefix/drive_c/windows/system32/zlib1.dll" ]; then
    "$R/usr/lib/wine/wine64" wineboot -i >/dev/null 2>&1 || true
    cp "$R/usr/x86_64-w64-mingw32/lib/zlib1.dll" "$D/prefix/drive_c/windows/system32/"   # requis par user32 Debian
fi
exec "$R/usr/lib/wine/wine64" "$@"
