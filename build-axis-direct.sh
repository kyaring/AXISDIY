#!/bin/sh
# Native Linux build matching mesh/native/build.sh sources and engine defines.
set -eu
src=$(realpath "$1")
out=$(realpath -m "$2")
mkdir -p "$out"
cd "$src"
arch=${TARGET_ARCH:-$(uname -m)}
if [ "${STATIC:-0}" = 1 ]; then
 compiler() { "${ZIG:-zig}" cc -target "$arch-linux-musl" "$@"; }
 link_flags='-static -s'
else
 [ "$arch" = "$(uname -m)" ] || { echo 'use STATIC=1 for cross builds' >&2; exit 2; }
 compiler() { "${CC:-cc}" "$@"; }
 link_flags=''
fi
case "$arch" in
 x86_64) set -- core/arch/x86_64/*elf.S ;;
 aarch64) set -- core/arch/aarch64/*linux64.S ;;
 *) echo "unsupported native architecture" >&2; exit 2 ;;
esac
compile() {
 compiler -D_GNU_SOURCE -O2 -Wall -Wextra -Wno-unused-parameter -ffunction-sections -fdata-sections \
 -Imesh/native -Ithird_party/mldsa-native/mldsa -Icore/include -Icore/src \
 -Icore/arch/aarch64 -Icore/arch/x86_64 -Iplatform/kernel -Iplatform/linux/kmod "$@"
}
compile -DAXIS_MESH_ENGINE -Dmain=axis_tun_main -c core/tools/axis-tun.c -o "$out/tun.o"
compile -DAXIS_MESH_ENGINE $link_flags -pthread -Wl,--gc-sections -o "$out/axis-mesh" \
 mesh/native/main.c mesh/native/keys.c mesh/native/lan.c mesh/native/hubkey.c \
 mesh/native/transport.c mesh/native/hub.c mesh/native/node.c mesh/native/stun.c \
 "$out/tun.o" core/src/*.c core/src/pq_asm.S "$@"
ln -sf axis-mesh "$out/axis-tun"
sha256sum "$out/axis-mesh"
