@echo off
rem Khabt - install or update on Windows (double-click)
chcp 65001 >nul
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install\windows\install.ps1"
pause
