# À sourcer avant `cargo build/test --features vaapi` sur une machine SANS paquets de développement
# (VM de l'agent). Sur une Debian normale : `apt install libva-dev libdrm-dev libgbm-dev
# libclang-dev pkg-config` suffit et ce fichier est inutile. En-têtes extraits sans root :
#   cd $KC_SYSROOT/debs && apt-get download libva-dev libdrm-dev libgbm-dev libclang1-19 \
#     libclang-common-19-dev pkgconf pkgconf-bin libpkgconf3 && for d in *.deb; do dpkg-deb -x $d ..; done
# Écrit le 2026-12-06 (étape 5, VA-API).
. "$(dirname "${BASH_SOURCE[0]}")/sysroot-env.sh"
export CROS_LIBVA_H_PATH="$KC_SYSROOT/usr/include"
export CROS_LIBVA_LIB_PATH="$KC_SYSROOT/usr/lib/x86_64-linux-gnu"
export LIBCLANG_PATH="$KC_SYSROOT/usr/lib/llvm-19/lib"
export BINDGEN_EXTRA_CLANG_ARGS="-I$KC_SYSROOT/usr/include -I$KC_SYSROOT/usr/lib/llvm-19/lib/clang/19/include"
