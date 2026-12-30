# kconnect: build from source

## Building

```sh
cargo build --release -p kconnect -p kconnect-webview         # Linux (libwebkit2gtk-4.1-dev, libgtk-3-dev)
rustup target add x86_64-pc-windows-gnu                       # Windows, cross-compiled with zig
cargo build --release --target x86_64-pc-windows-gnu -p kconnect
scripts/package.sh all                                        # dist/: .deb, setup.exe, portable zip, SHA256SUMS
```

`scripts/package.sh` builds the release files with build paths neutralised (`--remap-path-prefix`). The Web tab
helper `kconnect-webview` (wry) is built with `kconnect` and shipped next to it. A machine without development
packages can use a Debian root extracted without root rights (`scripts/arm64/sysroot.sh` with `ARCH=amd64`, then
`. scripts/sysroot-env.sh`).

Raspberry Pi 4 (aarch64), cross-compiled on x86-64 (zig + Debian 13 arm64 root):

```sh
rustup target add aarch64-unknown-linux-gnu
scripts/arm64/sysroot.sh
. scripts/arm64/env.sh
KCONNECT_TARGET=aarch64-unknown-linux-gnu KCONNECT_FEATURES=v4l2 scripts/package.sh linux
```

Feature `v4l2`: Raspberry Pi 4 hardware H.264 decoding (bcm2835-codec, stateful V4L2 M2M, `v4l2r` crate), with
automatic fallback to the Rust decoder. Feature `vaapi` (amd64): VA-API decoding.


Architecture and choices: [docs/architecture.md](architecture.md).
