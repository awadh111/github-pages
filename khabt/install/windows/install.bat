@echo off
rem Khabt installer / updater for Windows - double-click to run
chcp 65001 >nul
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"
pause
