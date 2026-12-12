#!/usr/bin/env bash
# Build maid's desktop package on the machine it is for.
#
#   desktop/packaging/build.sh dmg        # macOS (Apple silicon): target/release/bundle/dmg/maid_*.dmg
#   desktop/packaging/build.sh appimage   # Linux x86-64:          target/release/bundle/appimage/maid_*.AppImage
#   desktop/packaging/build.sh plain      # just the window binary; it uses python3 from the PATH
#
# dmg and appimage carry their own Python with maid installed in it, so the person who downloads the
# package needs neither. That Python is a "python-build-standalone" archive (install_only build, 3.11
# or newer, for this machine's CPU and OS) that YOU choose and whose checksum YOU give:
#
#   PYTHON_ARCHIVE=/path/or/https-url/of/cpython-...-install_only_stripped.tar.gz
#   PYTHON_SHA256=<the sha256 published next to it>
#
# Nothing is unpacked unless the checksum matches. Needs: Rust (cargo), `cargo install tauri-cli`,
# and on Linux the webkit2gtk-4.1 development package.
set -euo pipefail

kind="${1:-}"
here="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$here/.." && pwd)"
cd "$here"

case "$kind" in
  plain)
    cargo build --release --locked
    echo "built: $here/target/release/maid-desktop (uses python3 from the PATH, or \$MAID_PYTHON)"
    exit 0 ;;
  dmg|appimage) ;;
  *) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac

: "${PYTHON_ARCHIVE:?set PYTHON_ARCHIVE to a python-build-standalone install_only archive (see the top of this script)}"
: "${PYTHON_SHA256:?set PYTHON_SHA256 to the checksum published for that archive}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
case "$PYTHON_ARCHIVE" in
  https://*) curl --fail --location --proto '=https' --tlsv1.2 -o "$work/python.tar.gz" "$PYTHON_ARCHIVE" ;;
  *) cp "$PYTHON_ARCHIVE" "$work/python.tar.gz" ;;
esac
if command -v sha256sum >/dev/null; then got="$(sha256sum "$work/python.tar.gz" | cut -d' ' -f1)"
else got="$(shasum -a 256 "$work/python.tar.gz" | cut -d' ' -f1)"; fi
if [ "$got" != "$PYTHON_SHA256" ]; then
  echo "checksum mismatch: the archive is $got, you gave $PYTHON_SHA256. Nothing was unpacked." >&2
  exit 1
fi

rm -rf "$here/python"
tar -xzf "$work/python.tar.gz" -C "$work"          # the archive holds one folder, python/
mv "$work/python" "$here/python"
# maid from this checkout, and its dependencies at the versions and hashes requirements.lock pins.
"$here/python/bin/python3" -m pip install --no-cache-dir --no-compile --require-hashes -r "$repo/requirements.lock"
"$here/python/bin/python3" -m pip install --no-cache-dir --no-compile --no-deps "$repo"
"$here/python/bin/python3" -m maid --version

cargo tauri build --config packaging/bundled-python.json --bundles "$kind"
echo "built: $(ls "$here"/target/release/bundle/"$kind"/* | head -n 3)"
