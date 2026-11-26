#Requires -Version 5.1
<#
  WebSec Scanner - Windows installer (no admin rights required)
  - Finds Python 3.8+ (offers to install it with winget if missing)
  - Copies the tool to %LOCALAPPDATA%\WebSecScanner
  - Adds the "websec" command to your user PATH
  - Creates a Start Menu shortcut and an entry in "Apps & features"
#>
param([switch]$Quiet)
$ErrorActionPreference = 'Stop'

$AppName    = 'WebSecScanner'
$InstallDir = Join-Path $env:LOCALAPPDATA $AppName
$AppDir     = Join-Path $InstallDir 'app'
$BinDir     = Join-Path $InstallDir 'bin'
# websec_scanner\ sits next to this script (release zip) or two levels up (git checkout: packaging\windows\)
$SrcRoot    = $PSScriptRoot
if (-not (Test-Path (Join-Path $SrcRoot 'websec_scanner'))) { $SrcRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot) }

function Info($m) { Write-Host "[*] $m" -ForegroundColor Cyan }
function Good($m) { Write-Host "[+] $m" -ForegroundColor Green }
function Warn($m) { Write-Host "[!] $m" -ForegroundColor Yellow }
function Fail($m) {
    Write-Host "[-] $m" -ForegroundColor Red
    if (-not $Quiet) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
}

function Find-Python {
    $candidates = @(
        @('py', '-3'), @('python'), @('python3')
    )
    foreach ($c in $candidates) {
        $exe = $c[0]
        $extra = @($c | Select-Object -Skip 1)
        if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
        try {
            $out = & $exe @extra -c "import sys;print('%d.%d' % sys.version_info[:2]);print(sys.executable)" 2>$null
            if ($LASTEXITCODE -eq 0 -and $out -and $out.Count -ge 2) {
                if ([version]$out[0] -ge [version]'3.8') { return $out[1].Trim() }
            }
        } catch { }
    }
    foreach ($p in (Get-ChildItem "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe", "$env:ProgramFiles\Python3*\python.exe" -ErrorAction SilentlyContinue)) {
        return $p.FullName
    }
    return $null
}

Write-Host ''
Write-Host '  WebSec Scanner - Windows installer' -ForegroundColor White
Write-Host '  For authorized security testing only' -ForegroundColor DarkGray
Write-Host ''

if (-not (Test-Path (Join-Path $SrcRoot 'websec_scanner\__init__.py'))) {
    Fail "websec_scanner folder not found next to the installer ($SrcRoot)."
}
$Version = (Select-String -Path (Join-Path $SrcRoot 'websec_scanner\__init__.py') -Pattern '__version__\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value

# 1) Python
Info 'Looking for Python 3.8+ ...'
$Python = Find-Python
if (-not $Python) {
    Warn 'Python 3.8+ was not found.'
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        $ans = if ($Quiet) { 'y' } else { Read-Host 'Install Python 3.12 now using winget? [Y/n]' }
        if ($ans -eq '' -or $ans -match '^(y|yes)$') {
            winget install -e --id Python.Python.3.12 --scope user --silent --accept-package-agreements --accept-source-agreements
            $env:Path = [Environment]::GetEnvironmentVariable('Path', 'User') + ';' + [Environment]::GetEnvironmentVariable('Path', 'Machine')
            $Python = Find-Python
        }
    }
    if (-not $Python) { Fail 'Please install Python 3.8+ from https://www.python.org/downloads/ (tick "Add python.exe to PATH") and run this installer again.' }
}
Good "Python: $Python"

# 2) Copy files
Info "Installing to $InstallDir"
if (Test-Path $AppDir) { Remove-Item $AppDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $AppDir, $BinDir | Out-Null
Copy-Item (Join-Path $SrcRoot 'websec_scanner') $AppDir -Recurse -Force
Get-ChildItem $AppDir -Recurse -Directory -Filter '__pycache__' | Remove-Item -Recurse -Force
foreach ($f in 'README.md', 'LICENSE') {
    if (Test-Path (Join-Path $SrcRoot $f)) { Copy-Item (Join-Path $SrcRoot $f) $InstallDir -Force }
}
Copy-Item (Join-Path $PSScriptRoot 'uninstall.ps1') $InstallDir -Force

# 3) Command shim: websec.cmd
$shim = @"
@echo off
setlocal
set "PYTHONPATH=%~dp0..\app;%PYTHONPATH%"
set "PYTHONIOENCODING=utf-8"
"$Python" -X utf8 -m websec_scanner %*
exit /b %ERRORLEVEL%
"@
Set-Content -Path (Join-Path $BinDir 'websec.cmd') -Value $shim -Encoding ASCII
Copy-Item (Join-Path $BinDir 'websec.cmd') (Join-Path $BinDir 'websec-scanner.cmd') -Force

# 4) PATH (user)
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (-not $userPath) { $userPath = '' }
if (($userPath -split ';') -notcontains $BinDir) {
    [Environment]::SetEnvironmentVariable('Path', ($userPath.TrimEnd(';') + ';' + $BinDir).TrimStart(';'), 'User')
    Good 'Added websec to your PATH'
}
$env:Path = "$BinDir;$env:Path"

# 5) Start Menu shortcut (opens the interactive console)
$WorkDir = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WebSec'
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$StartMenu = Join-Path ([Environment]::GetFolderPath('Programs')) 'WebSec Scanner.lnk'
$wsh = New-Object -ComObject WScript.Shell
$lnk = $wsh.CreateShortcut($StartMenu)
$lnk.TargetPath = "$env:SystemRoot\System32\cmd.exe"
$lnk.Arguments = "/k `"$BinDir\websec.cmd`""
$lnk.WorkingDirectory = $WorkDir
$lnk.Description = 'WebSec Scanner interactive console'
$lnk.IconLocation = "$env:SystemRoot\System32\shell32.dll,47"
$lnk.Save()

# 6) Apps & features entry
$key = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$AppName"
New-Item -Path $key -Force | Out-Null
Set-ItemProperty $key DisplayName 'WebSec Scanner'
Set-ItemProperty $key DisplayVersion $Version
Set-ItemProperty $key Publisher 'WebSec Scanner'
Set-ItemProperty $key InstallLocation $InstallDir
Set-ItemProperty $key UninstallString "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$InstallDir\uninstall.ps1`""
Set-ItemProperty $key NoModify 1 -Type DWord
Set-ItemProperty $key NoRepair 1 -Type DWord

# 7) Smoke test
$v = & (Join-Path $BinDir 'websec.cmd') --version 2>&1
if ($LASTEXITCODE -ne 0) { Fail "Installed, but 'websec --version' failed: $v" }
Good "Installed $v"
Write-Host ''
Write-Host '  Open a NEW terminal (cmd / PowerShell / Windows Terminal) and run:' -ForegroundColor White
Write-Host '    websec -h' -ForegroundColor Green
Write-Host '    websec -u https://your-site.com -y --open' -ForegroundColor Green
Write-Host '    websec                      (interactive console)' -ForegroundColor Green
Write-Host "  Or use the Start Menu shortcut 'WebSec Scanner'. Reports are saved in: $WorkDir\reports" -ForegroundColor DarkGray
Write-Host ''
if (-not $Quiet) { Read-Host 'Press Enter to close' | Out-Null }
