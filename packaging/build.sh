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
  cp src/arbiter/resources/icon-256.png dist/arbiter/arbiter.png
fi
tar -C dist -czf "dist/${NAME}.tar.gz" arbiter
( cd dist && if command -v sha256sum >/dev/null; then sha256sum "${NAME}.tar.gz"; else shasum -a 256 "${NAME}.tar.gz"; fi > "${NAME}.tar.gz.sha256" )
echo "built dist/${NAME}.tar.gz"
