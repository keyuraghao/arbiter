#!/usr/bin/env bash
# Build the standalone bundle for Linux or macOS and smoke-test it. Run from the repository root inside the uv venv.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=$(python -c "import arbiter; print(arbiter.__version__)")
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)
rm -rf build/pyinstaller dist/arbiter
python -m PyInstaller --noconfirm --clean --distpath dist --workpath build/pyinstaller packaging/arbiter.spec

# smoke tests on the frozen binaries
./dist/arbiter/arbiter --version
./dist/arbiter/arbiter simulate -o build/smoke.pcapng --seconds 5
./dist/arbiter/arbiter read build/smoke.pcapng -Y "obd.vin" -c 1
if command -v timeout >/dev/null; then QT_QPA_PLATFORM=offscreen timeout 10 ./dist/arbiter/arbiter-gui --version >/dev/null 2>&1 || test $? -eq 124; fi

NAME="arbiter-${VERSION}-${OS}-${ARCH}"
cp packaging/README-bundle.txt dist/arbiter/README.txt
cp LICENSE dist/arbiter/
if [ "$OS" = "linux" ]; then
  cp packaging/linux/install.sh packaging/linux/uninstall.sh packaging/linux/arbiter.desktop dist/arbiter/
  mkdir -p dist/arbiter/icons
  for s in 16 32 48 64 128 256 512; do cp "src/arbiter/resources/icon-$s.png" "dist/arbiter/icons/arbiter-$s.png"; done
fi
if [ "$OS" = "darwin" ]; then
  # Ship the .app: it carries the icon and opens from Finder. The CLI lives inside it, at Contents/MacOS/arbiter.
  test -f dist/Arbiter.app/Contents/Resources/arbiter.icns || { echo "Arbiter.app has no icon" >&2; exit 1; }
  ./dist/Arbiter.app/Contents/MacOS/arbiter --version
  rm -rf dist/macos && mkdir -p dist/macos/arbiter
  cp -R dist/Arbiter.app dist/macos/arbiter/
  cp dist/arbiter/README.txt dist/arbiter/LICENSE dist/macos/arbiter/
  tar -C dist/macos -czf "dist/${NAME}.tar.gz" arbiter
else
  tar -C dist -czf "dist/${NAME}.tar.gz" arbiter
fi
( cd dist && if command -v sha256sum >/dev/null; then sha256sum "${NAME}.tar.gz"; else shasum -a 256 "${NAME}.tar.gz"; fi > "${NAME}.tar.gz.sha256" )
echo "built dist/${NAME}.tar.gz"
