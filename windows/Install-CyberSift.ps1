# CyberSift for Windows — installer
#
# CyberSift is a Linux security toolkit: it reads /proc, dpkg, /etc/shadow and
# auth logs, so it runs on Windows inside WSL 2 (Ubuntu). This script installs
# it there and adds a "CyberSift" launcher to the Start menu.
#
# Run it with:  powershell -ExecutionPolicy Bypass -File windows\Install-CyberSift.ps1

$ErrorActionPreference = "Stop"

function Write-Step([string]$Text) {
    Write-Host ""
    Write-Host "==> $Text" -ForegroundColor Cyan
}

if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    Write-Host "WSL is not installed on this PC." -ForegroundColor Yellow
    Write-Host "Open PowerShell as Administrator and run:  wsl --install -d Ubuntu"
    Write-Host "After the reboot, run this script again."
    Start-Process "https://learn.microsoft.com/windows/wsl/install"
    exit 1
}

$distros = @()
try { $distros = @(wsl.exe -l -q 2>$null | ForEach-Object { ($_ -replace "`0", "").Trim() } | Where-Object { $_ }) } catch { }
if ($distros.Count -eq 0) {
    Write-Host "No Linux distribution is installed for WSL." -ForegroundColor Yellow
    Write-Host "Open PowerShell as Administrator and run:  wsl --install -d Ubuntu"
    Write-Host "After the reboot, run this script again."
    exit 1
}

Write-Step "Installing CyberSift inside WSL (your Linux password may be asked once)"
$install = @'
sudo apt-get update &&
sudo apt-get install -y git build-essential libssl-dev libpcap-dev &&
if [ -d "$HOME/MatrixCyber-9" ]; then
  cd "$HOME/MatrixCyber-9" && git pull --ff-only
else
  git clone https://github.com/MentorXZE/MatrixCyber-9.git "$HOME/MatrixCyber-9"
  cd "$HOME/MatrixCyber-9"
fi &&
./install.sh
'@
wsl.exe -e bash -lc $install
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installation failed. Open Ubuntu from the Start menu and follow README.md." -ForegroundColor Red
    exit 1
}

Write-Step "Adding the CyberSift launcher to the Start menu"
$launcher = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\CyberSift.cmd"
$body = @'
@echo off
title CyberSift
wsl.exe -e cybershift %*
echo.
pause
'@
Set-Content -Path $launcher -Value $body -Encoding ASCII

Write-Step "Checking"
wsl.exe -e cybershift --version
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installed, but 'cybershift' did not run inside WSL." -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "Done. Search 'CyberSift' in the Start menu and click it." -ForegroundColor Green
Write-Host "Or open Ubuntu and type:  cybershift --help"
