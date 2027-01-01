#!/usr/bin/env bash
# The C library records its versioned name (Linux SONAME, macOS install name) from
# PQCA_ABI_MAJOR, and a C program linked as a C user links it (-lpqc_agility) loads it through
# that name, as laid out in the release archive (the library and the versioned link).
set -euo pipefail
cd "$(dirname "$0")/.."

major=$(tr -d '\r' < crates/pqc-agility-ffi/src/abi.rs | sed -n 's/^pub const PQCA_ABI_MAJOR: c_int = \([0-9]*\);$/\1/p')
[ -n "$major" ] || { echo "PQCA_ABI_MAJOR not found in src/abi.rs"; exit 1; }
cargo build --locked -q -p pqc-agility-ffi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
case "$(uname -s)" in
  Linux)
    lib=libpqc_agility.so versioned=libpqc_agility.so.$major
    got=$(readelf -d "target/debug/$lib" | sed -n 's/.*Library soname: \[\(.*\)\]/\1/p')
    ;;
  Darwin)
    lib=libpqc_agility.dylib versioned=libpqc_agility.$major.dylib
    got=$(otool -D "target/debug/$lib" | tail -n 1)
    got=${got#@rpath/}
    # The linker's ad-hoc signature stays valid with the install name set (arm64 loads only
    # signed code); the release job checks the same for both Mac libraries.
    if [ "$(uname -m)" = arm64 ]; then codesign --verify --strict "target/debug/$lib"; fi
    ;;
  *) echo "no versioned name on $(uname -s)"; exit 0 ;;
esac
[ "$got" = "$versioned" ] || { echo "the library records '$got', expected '$versioned'"; exit 1; }

# The archive layout: the library under its plain name and the versioned name as a link to it.
mkdir "$work/lib"
cp "target/debug/$lib" "$work/lib/"
ln -s "$lib" "$work/lib/$versioned"
cat > "$work/main.c" <<'EOF'
#include <stdio.h>
#include "pqc_agility.h"
int main(void) {
  if (pqca_abi_major() != PQCA_ABI_MAJOR) return 1;
  printf("%d\n", pqca_abi_major());
  return 0;
}
EOF
cc -o "$work/main" "$work/main.c" -I crates/pqc-agility-ffi/include -L "$work/lib" -lpqc_agility \
  -Wl,-rpath,"$work/lib"
if [ "$(uname -s)" = Linux ]; then
  readelf -d "$work/main" | grep -F "Shared library: [$versioned]" >/dev/null \
    || { echo "the program does not record $versioned"; exit 1; }
fi
[ "$("$work/main")" = "$major" ] || { echo "the linked program did not load the library"; exit 1; }
echo "versioned name $versioned: recorded, linked and loaded"
