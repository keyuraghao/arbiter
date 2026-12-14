# Build the standalone Windows bundle (zip) and smoke-test it. Run from the repository root inside the uv venv.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$version = python -c "import arbiter; print(arbiter.__version__)"
Remove-Item -Recurse -Force build\pyinstaller, dist\arbiter -ErrorAction SilentlyContinue
python -m PyInstaller --noconfirm --clean --distpath dist --workpath build\pyinstaller packaging\arbiter.spec
python packaging\check_icon.py dist\arbiter\arbiter-gui.exe packaging\arbiter.ico
if ($LASTEXITCODE -ne 0) { throw "arbiter-gui.exe is missing the Arbiter icon" }
python packaging\check_icon.py dist\arbiter\arbiter.exe packaging\arbiter.ico
if ($LASTEXITCODE -ne 0) { throw "arbiter.exe is missing the Arbiter icon" }
.\dist\arbiter\arbiter.exe --version
.\dist\arbiter\arbiter.exe simulate -o build\smoke.pcapng --seconds 5
.\dist\arbiter\arbiter.exe read build\smoke.pcapng -Y "obd.vin" -c 1
Copy-Item packaging\README-bundle.txt dist\arbiter\README.txt
Copy-Item LICENSE dist\arbiter\
$name = "arbiter-$version-windows-x64"
Compress-Archive -Path dist\arbiter\* -DestinationPath "dist\$name.zip" -Force
(Get-FileHash "dist\$name.zip" -Algorithm SHA256).Hash.ToLower() + "  $name.zip" | Out-File -Encoding ascii "dist\$name.zip.sha256"
Write-Host "built dist\$name.zip"
