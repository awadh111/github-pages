@echo off
rem WebSec Scanner - double-click to install (no admin rights needed)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
