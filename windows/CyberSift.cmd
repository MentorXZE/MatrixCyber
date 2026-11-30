@echo off
rem CyberSift for Windows — starter.
rem Runs the Linux build installed inside WSL 2. If this says "command not found"
rem or "no distribution", run windows\Install-CyberSift.ps1 first.
title CyberSift
wsl.exe -e cybershift %*
echo.
pause
