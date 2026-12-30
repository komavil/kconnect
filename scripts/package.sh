#!/bin/bash
# Construit les livrables de kconnect dans dist/ :
#   Linux amd64 (ou arm64 : KCONNECT_TARGET) : paquet .deb (kconnect + kconnect-webview)
#   Windows x64   : portable (.zip : kconnect.exe + dossier kconnect-data/), installateur (setup.exe)
#   SHA256SUMS    : sommes de tous les fichiers ci-dessus
# Usage : scripts/package.sh [linux|windows|all]   (défaut : all)
# Prérequis : cargo, cible x86_64-pc-windows-gnu, zig (cc Linux et Windows), dpkg-deb, python3, curl.
set -euo pipefail
umask 022   # paquets lisibles par tous (dpkg-deb exige DEBIAN/ en 0755)
cd "$(dirname "$0")/.."
ROOT=$PWD
WHAT=${1:-all}
V=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
DIST=$ROOT/dist
TOOLS=$ROOT/target/tools
# version Debian : « ~ » trie la pré-version avant la version finale (0.0.1~alpha < 0.0.1) ; les noms de fichiers
# gardent la forme SemVer (GitHub remplace « ~ » dans les noms des fichiers joints)
DEBV=${V/-/\~}
mkdir -p "$DIST" "$TOOLS"
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-$(nproc)}
# Chemins de compilation neutralisés dans les livrables (messages de panique, __FILE__ du code C) : ni le dossier
# personnel ni l'arborescence de la machine de build n'apparaissent dans les binaires publiés.
REMAP="--remap-path-prefix=$ROOT=/build/kconnect --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup --remap-path-prefix=$HOME=/build"
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$REMAP"
FMAP="-ffile-prefix-map=$ROOT=/build/kconnect -ffile-prefix-map=${CARGO_HOME:-$HOME/.cargo}=/cargo -ffile-prefix-map=$HOME=/build"
export CFLAGS="${CFLAGS:+$CFLAGS }$FMAP" CXXFLAGS="${CXXFLAGS:+$CXXFLAGS }$FMAP"
for t in x86_64_pc_windows_gnu aarch64_unknown_linux_gnu x86_64_unknown_linux_gnu; do
    for v in CFLAGS CXXFLAGS; do
        n="${v}_$t"; [ -n "${!n:-}" ] && export "$n=${!n} $FMAP"
    done
done

# Linux : paquet .deb seulement (ni AppImage ni binaire seul).

# Fonctions Linux facultatives : KCONNECT_FEATURES="vaapi" (amd64) ou "v4l2" (Pi 4) ; voir
# scripts/vaapi-env.sh et scripts/arm64/env.sh. L'onglet Web (fonction « web ») est par défaut :
# aide kconnect-webview (wry, WebKitGTK 4.1 / WebView2), livrée à côté de kconnect.
FEATURES=${KCONNECT_FEATURES:-}

# Cible Linux : KCONNECT_TARGET=aarch64-unknown-linux-gnu pour le Raspberry Pi 4 (compilation croisée
# zig, racine arm64 : source scripts/arm64/env.sh d'abord) ; défaut : la machine (amd64).
LTARGET=${KCONNECT_TARGET:-}

linux() {
    local deps="libc6 (>= 2.36), libgl1, libegl1, libxkbcommon-x11-0, libxcursor1, libxi6, libxrandr2"
    local recs="gnome-keyring | keepassxc"
    # onglet Web : WebKitGTK recommandé, pas exigé (kconnect démarre sans, l'onglet Web le signale)
    recs="$recs, libwebkit2gtk-4.1-0, gstreamer1.0-plugins-good, gstreamer1.0-libav"
    if [ -n "$FEATURES" ]; then
        case ",$FEATURES," in *,vaapi,*) deps="$deps, libva2, libva-drm2, libgbm1"; recs="$recs, va-driver-all";; esac
    fi
    # sans cible croisée : architecture de la machine (construction native arm64 par GitHub Actions)
    local debarch bin=target/release/kconnect targ=()
    debarch=$(dpkg --print-architecture)
    if [ -n "$LTARGET" ]; then
        targ=(--target "$LTARGET"); bin=target/$LTARGET/release/kconnect
        case "$LTARGET" in aarch64-*) debarch=arm64 ;; esac
    fi
    if [ -n "$FEATURES" ]; then
        cargo build --release "${targ[@]}" -p kconnect -p kconnect-webview --features "kconnect/$FEATURES"
    else
        cargo build --release "${targ[@]}" -p kconnect -p kconnect-webview
    fi
    local helper=${bin%/kconnect}/kconnect-webview

    # .deb
    local deb=$TOOLS/deb
    rm -rf "$deb"
    install -Dm755 "$bin" "$deb/usr/bin/kconnect"
    install -Dm755 "$helper" "$deb/usr/bin/kconnect-webview"
    install -Dm644 packaging/kconnect.desktop "$deb/usr/share/applications/kconnect.desktop"
    install -Dm644 packaging/kconnect.svg "$deb/usr/share/icons/hicolor/scalable/apps/kconnect.svg"
    install -Dm644 packaging/kconnect.png "$deb/usr/share/icons/hicolor/256x256/apps/kconnect.png"
    # autres tailles de l'icône (logo direction A, docs/logo/png ; le 16 px est redessiné, pas réduit)
    for t in 16 32 48 64 128 512; do
        install -Dm644 "docs/logo/png/kconnect-$t.png" "$deb/usr/share/icons/hicolor/${t}x${t}/apps/kconnect.png"
    done
    install -Dm644 README.md "$deb/usr/share/doc/kconnect/README.md"
    # licence : fichier copyright au format Debian (DEP-5) + texte complet de l'AGPL
    install -Dm644 LICENSE "$deb/usr/share/doc/kconnect/LICENSE"
    cat > "$deb/usr/share/doc/kconnect/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: kconnect
Source: https://github.com/komavil/kconnect

Files: *
Copyright: 2026 Gregory Roche and Claude Code
License: AGPL-3.0-or-later
 Full text: /usr/share/doc/kconnect/LICENSE
 or https://www.gnu.org/licenses/agpl-3.0.html
EOF
    mkdir -p "$deb/DEBIAN" && chmod 755 "$deb/DEBIAN"
    cat > "$deb/DEBIAN/control" <<EOF
Package: kconnect
Version: $DEBV
Architecture: $debarch
Maintainer: Gregory Roche <114733630+gregoryrochevirt@users.noreply.github.com>
Homepage: https://github.com/komavil/kconnect
Section: net
Priority: optional
Depends: $deps
Recommends: $recs
Description: unified SSH, SFTP/FTP/FTPS and RDP client
 SSH/Telnet terminal in tabs, SFTP/FTP/FTPS dual-pane file transfers with a
 queue and resume, RDP remote desktop, Web tab through the system web engine
 (WebKitGTK 4.1, recommended), built-in Pangolin client, connection tree, SSH
 key and credential manager, encrypted vault and portable mode, in French or
 English. Depending on the build: VA-API or V4L2 video decoding. Written in Rust.
EOF
    dpkg-deb --root-owner-group --build "$deb" "$DIST/kconnect_${V}_${debarch}.deb" >/dev/null
}

# Wintun (mode TUN Pangolin sous Windows) : zip officiel épinglé (empreinte publiée sur wintun.net,
# vérifiée le 2026-12-06). La licence des DLL précompilées permet de les distribuer avec un logiciel
# qui ne les utilise que par l'API de wintun.h : c'est le cas (kconnect-pangolin/src/tun_win.rs).
WINTUN_URL=https://www.wintun.net/builds/wintun-0.14.1.zip
WINTUN_SHA256=07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51

wintun() {
    local z=$TOOLS/wintun-0.14.1.zip
    [ -f "$z" ] || curl -fsSL -o "$z" "$WINTUN_URL"
    echo "$WINTUN_SHA256  $z" | sha256sum -c --quiet
    rm -rf "$TOOLS/wintun-x" && mkdir -p "$TOOLS/wintun-x" "$TOOLS/wintun"
    python3 -I -c "import zipfile,sys;zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$z" "$TOOLS/wintun-x"
    cp "$TOOLS/wintun-x/wintun/bin/amd64/wintun.dll" "$TOOLS/wintun-x/wintun/LICENSE.txt" "$TOOLS/wintun/"
}

windows() {
    local t=x86_64-pc-windows-gnu
    wintun
    # compilation croisée zig : kconnect.exe et l'aide de l'onglet Web kconnect-webview.exe (wry,
    # WebView2 ; chargeur WebView2Loader.dll du SDK Microsoft, fourni par webview2-com-sys)
    cargo build --release --target $t -p kconnect -p kconnect-webview
    local exe=target/$t/release/kconnect.exe
    local loader
    loader=$(find target/$t/release/build -path '*webview2-com-sys*/out/x64/WebView2Loader.dll' -printf '%T@ %p\n' | sort -nr | head -1 | cut -d' ' -f2-)
    [ -f "$loader" ] || { echo "WebView2Loader.dll introuvable" >&2; exit 1; }
    # fichiers posés à côté de kconnect.exe : aide Web + chargeur WebView2, wintun (+ licence)
    local extra=$TOOLS/extra
    rm -rf "$extra" && mkdir -p "$extra"
    cp target/$t/release/kconnect-webview.exe "$extra/kconnect-webview.exe"
    cp "$loader" "$extra/WebView2Loader.dll"
    cp "$TOOLS/wintun/wintun.dll" "$extra/wintun.dll"
    cp "$TOOLS/wintun/LICENSE.txt" "$extra/wintun-LICENSE.txt"
    cp LICENSE "$extra/LICENSE.txt"            # AGPL-3.0-or-later de kconnect
    KCONNECT_EXTRA=$extra KCONNECT_PAYLOAD=$ROOT/$exe cargo build --release --target $t -p kconnect-setup
    cp target/$t/release/kconnect-setup.exe "$DIST/kconnect-$V-windows-x64-setup.exe"

    # portable : le dossier kconnect-data/ à côté de l'exécutable active le mode portable
    local p=$TOOLS/portable/kconnect-$V-windows-x64-portable
    rm -rf "$TOOLS/portable"
    mkdir -p "$p/kconnect-data"
    cp "$exe" "$p/kconnect.exe"
    cp "$extra"/* "$p/"
    printf 'Portable mode: connections, encrypted vault and settings are stored in kconnect-data\\.\r\nCopy the whole folder to a USB drive; nothing is written anywhere else on the machine.\r\n\r\nMode portable : les connexions, le coffre chiffré et les réglages sont dans kconnect-data\\.\r\nCopier tout le dossier sur une clé USB ; rien n'"'"'est écrit ailleurs sur la machine.\r\n' > "$p/kconnect-data/README.txt"
    rm -f "$DIST/kconnect-$V-windows-x64-portable.zip"
    (cd "$TOOLS/portable" && python3 -m zipfile -c "$DIST/kconnect-$V-windows-x64-portable.zip" "kconnect-$V-windows-x64-portable")
}

case "$WHAT" in
    linux) linux ;;
    windows) windows ;;
    all) linux; windows ;;
    *) echo "usage : $0 [linux|windows|all]" >&2; exit 2 ;;
esac

cd "$DIST"
ls -d kconnect[_-]"$V"* | xargs sha256sum > SHA256SUMS
cat SHA256SUMS
