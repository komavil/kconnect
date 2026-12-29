#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# pkg-config de la racine Debian extraite sans root (scripts/sysroot-env.sh, scripts/arm64/env.sh).
# Les options de compilation (--cflags, --libs) gardent le préfixe de la racine ; les variables
# (--variable=libdir…) sont rendues SANS ce préfixe : ce sont des chemins de la machine cible, que des
# crates comme x11-dl inscrivent dans le binaire pour dlopen (sinon le chemin de la racine de build y figurait).
KC_SYSROOT=${KC_SYSROOT:-$HOME/build/sysroot}
PC="$KC_SYSROOT/usr/bin/pkgconf"
export LD_LIBRARY_PATH="$KC_SYSROOT/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
case " $* " in
    *" --variable"*)
        sr=${PKG_CONFIG_SYSROOT_DIR:-}
        [ -n "$sr" ] || exec "$PC" "$@"
        out=$("$PC" "$@") || exit $?
        printf '%s\n' "$out" | sed "s#$sr##g"
        ;;
    *) exec "$PC" "$@" ;;
esac
