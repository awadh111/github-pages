#Requires -Version 5.1
# WebSec Scanner - uninstaller
param([switch]$Quiet)
$ErrorActionPreference = 'Continue'
$AppName    = 'WebSecScanner'
$InstallDir = Join-Path $env:LOCALAPPDATA $AppName
$BinDir     = Join-Path $InstallDir 'bin'

Set-Location $env:TEMP
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($userPath) {
    $new = ($userPath -split ';' | Where-Object { $_ -and $_ -ne $BinDir }) -join ';'
    [Environment]::SetEnvironmentVariable('Path', $new, 'User')
}
Remove-Item (Join-Path ([Environment]::GetFolderPath('Programs')) 'WebSec Scanner.lnk') -Force -ErrorAction SilentlyContinue
Remove-Item "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$AppName" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
Write-Host '[+] WebSec Scanner has been removed. Your reports in Documents\WebSec were kept.' -ForegroundColor Green
if (-not $Quiet) { Read-Host 'Press Enter to close' | Out-Null }
