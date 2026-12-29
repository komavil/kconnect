# À sourcer avant un `cargo build` Linux amd64 sur une machine SANS paquets de développement
# (VM de l'agent : ni root, ni gcc, ni pkg-config). Les en-têtes et fichiers .pc viennent de
# paquets Debian extraits sans root dans $KC_SYSROOT :
#   mkdir -p $KC_SYSROOT/debs && cd $KC_SYSROOT/debs
#   apt-get download zlib1g-dev libfontconfig-dev libfreetype-dev libexpat1-dev libpng-dev \
#     libbrotli-dev libbz2-dev pkgconf pkgconf-bin libpkgconf3
#   for d in *.deb; do dpkg-deb -x $d ..; done
#   (puis faire pointer les liens libX.so cassés vers /usr/lib/x86_64-linux-gnu/libX.so.N)
# Sur une machine Debian normale : `apt install libfontconfig-dev zlib1g-dev pkg-config` suffit
# Racine Debian amd64 (~/build/sysroot) : en-têtes et .pc (WebKitGTK, VA-API…) pour la VM de build sans root.
KC_SYSROOT=${KC_SYSROOT:-$HOME/build/sysroot}
export PATH=$HOME/.local/bin:$HOME/.cargo/bin:$PATH
# zig cc active UBSan par défaut : -fno-sanitize=undefined.
# En-têtes de la racine en DERNIER recours (-idirafter) : les en-têtes de la glibc de zig (cible 2.36) passent avant
# ceux de Debian 13 (glibc 2.41), sinon le code C (aws-lc) référence __isoc23_sscanf / __isoc23_strtol, absents de
# la glibc visée, et l'édition de liens échoue.
export CFLAGS="-idirafter $KC_SYSROOT/usr/include -fno-sanitize=undefined" CXXFLAGS="-idirafter $KC_SYSROOT/usr/include -fno-sanitize=undefined"
export PKG_CONFIG="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/pkgconf-sysroot.sh"
export PKG_CONFIG_LIBDIR="$KC_SYSROOT/usr/lib/x86_64-linux-gnu/pkgconfig:$KC_SYSROOT/usr/share/pkgconfig"
export PKG_CONFIG_SYSROOT_DIR="$KC_SYSROOT"
# compilation à pleine puissance (autant de rustc que de cœurs : `cargo -j$(nproc)`, défaut de cargo)
export CARGO_INCREMENTAL=0
