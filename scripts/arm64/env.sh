# À sourcer avant une compilation pour aarch64-unknown-linux-gnu (Raspberry Pi 4) sur la VM de build :
# pkg-config sur la racine arm64, compilation à pleine puissance (-j$(nproc)). 2026-12-06
export KC_SYSROOT_ARM64=${KC_SYSROOT_ARM64:-$HOME/build/sysroot-arm64}
export PATH=$HOME/.local/bin:$HOME/.cargo/bin:$PATH
export PKG_CONFIG_ALLOW_CROSS=1
export PKG_CONFIG_aarch64_unknown_linux_gnu="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/pkgconf-sysroot.sh"
export PKG_CONFIG_LIBDIR_aarch64_unknown_linux_gnu="$KC_SYSROOT_ARM64/usr/lib/aarch64-linux-gnu/pkgconfig:$KC_SYSROOT_ARM64/usr/share/pkgconfig"
export PKG_CONFIG_SYSROOT_DIR_aarch64_unknown_linux_gnu="$KC_SYSROOT_ARM64"
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-$(nproc)} CARGO_INCREMENTAL=0
# exécution des binaires arm64 (tests) : qemu-aarch64 en mode utilisateur, bibliothèques de la racine
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="qemu-aarch64 -L $KC_SYSROOT_ARM64"
# fonction v4l2 (v4l2r) : liaisons bindgen générées sur videodev2.h des en-têtes du noyau arm64
export LIBCLANG_PATH="$HOME/build/sysroot/usr/lib/llvm-19/lib"
export V4L2R_VIDEODEV2_H_PATH="$KC_SYSROOT_ARM64/usr/include/linux"
export BINDGEN_EXTRA_CLANG_ARGS_aarch64_unknown_linux_gnu="--target=aarch64-linux-gnu -I$KC_SYSROOT_ARM64/usr/include -I$KC_SYSROOT_ARM64/usr/include/aarch64-linux-gnu -I$HOME/build/sysroot/usr/lib/llvm-19/lib/clang/19/include"
# scripts de construction (hôte x86-64) : même réglage que scripts/sysroot-env.sh, limité à l'hôte.
# Sans -fno-sanitize=undefined, zig cc (-O0 des build-override) arme UBSan et le script de
# webrender s'arrête (« applying non-zero offset 1 to null pointer », SIGABRT).
KC_SYSROOT=${KC_SYSROOT:-$HOME/build/sysroot}
export CFLAGS_x86_64_unknown_linux_gnu="-I$KC_SYSROOT/usr/include -fno-sanitize=undefined"
export CXXFLAGS_x86_64_unknown_linux_gnu="-I$KC_SYSROOT/usr/include -fno-sanitize=undefined"
export PKG_CONFIG_x86_64_unknown_linux_gnu="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/pkgconf-sysroot.sh"
export PKG_CONFIG_LIBDIR_x86_64_unknown_linux_gnu="$KC_SYSROOT/usr/lib/x86_64-linux-gnu/pkgconfig:$KC_SYSROOT/usr/share/pkgconfig"
export PKG_CONFIG_SYSROOT_DIR_x86_64_unknown_linux_gnu="$KC_SYSROOT"
