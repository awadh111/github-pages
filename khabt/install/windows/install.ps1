# خبت — مثبّت ومحدّث ويندوز (Windows 10/11)
# التثبيت أو التحديث: انقر مرتين على «تثبيت-أو-تحديث-ويندوز.bat» في المجلد الرئيسي
# يحدّث تلقائياً من النسخة السابقة «نواة» وينقل محادثاتك وإعداداتك.
param([switch]$Quiet)
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$Root     = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$BaseDir  = Join-Path $env:LOCALAPPDATA 'Khabt'
$AppDir   = Join-Path $BaseDir 'app'
$OldBase  = Join-Path $env:LOCALAPPDATA 'Nawah'
$Programs = [Environment]::GetFolderPath('Programs')
$Desktop  = [Environment]::GetFolderPath('Desktop')
$Startup  = [Environment]::GetFolderPath('Startup')
$LnkName  = 'خبت.lnk'

function Say([string]$m, [string]$c = 'Cyan') { Write-Host $m -ForegroundColor $c }
function Has([string]$cmd) { [bool](Get-Command $cmd -ErrorAction SilentlyContinue) }
function Refresh-Path { $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User') }
function Ask([string]$q, [bool]$default = $true) {
  if ($Quiet) { return $default }
  $a = Read-Host "$q (Y/n)"
  if ([string]::IsNullOrWhiteSpace($a)) { return $default }
  return ($a -notmatch '^[nNلا]')
}
function Stop-AppProcesses([string]$pattern) {
  Get-CimInstance Win32_Process -Filter "Name='node.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like $pattern } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

Write-Host ''
Say '  ╔════════════════════════════════════╗' 'Yellow'
Say '  ║     خبت — Khabt AI   الإصدار 2.3    ║' 'Yellow'
Say '  ╚════════════════════════════════════╝' 'Yellow'
Write-Host ''

$isUpdate = (Test-Path $AppDir) -or (Test-Path $OldBase)
$hadStartup = (Test-Path (Join-Path $Startup $LnkName)) -or (Test-Path (Join-Path $Startup 'Nawah.lnk'))
if ($isUpdate) { Say '▸ تم العثور على نسخة سابقة — سيتم التحديث مع الحفاظ على محادثاتك وإعداداتك' 'Green' }

# ── 1) Node.js 18+ ──
$needNode = $true
if (Has 'node') {
  $major = [int]((node -v).TrimStart('v').Split('.')[0])
  if ($major -ge 18) { $needNode = $false; Say "✓ Node.js موجود ($(node -v))" 'Green' }
}
if ($needNode) {
  if (-not (Has 'winget')) {
    Say '✗ لم يُعثر على winget. ثبّت Node.js LTS يدوياً من https://nodejs.org ثم أعد تشغيل المثبّت.' 'Red'
    Read-Host 'اضغط Enter للخروج'; exit 1
  }
  Say '▸ تثبيت Node.js LTS...'
  winget install -e --id OpenJS.NodeJS.LTS --accept-package-agreements --accept-source-agreements --silent
  Refresh-Path
  if (-not (Has 'node')) {
    $guess = Join-Path $env:ProgramFiles 'nodejs\node.exe'
    if (Test-Path $guess) { $env:Path += ";$(Split-Path $guess)" } else { Say '✗ تعذّر العثور على Node.js بعد التثبيت. أعد تشغيل الجهاز ثم المثبّت.' 'Red'; exit 1 }
  }
  Say "✓ تم تثبيت Node.js ($(node -v))" 'Green'
}
$NodeExe = (Get-Command node).Source

# ── 2) Ollama ──
$ollamaExe = Join-Path $env:LOCALAPPDATA 'Programs\Ollama\ollama.exe'
if ((Has 'ollama') -or (Test-Path $ollamaExe)) {
  Say '✓ Ollama موجود' 'Green'
} elseif (Ask 'هل تريد تثبيت Ollama لتشغيل النماذج على جهازك بدون إنترنت؟') {
  if (Has 'winget') {
    Say '▸ تثبيت Ollama...'
    winget install -e --id Ollama.Ollama --accept-package-agreements --accept-source-agreements --silent
    Refresh-Path
    Say '✓ تم تثبيت Ollama' 'Green'
  } else {
    Say '! نزّل Ollama يدوياً من https://ollama.com/download' 'Yellow'
    Start-Process 'https://ollama.com/download'
  }
}

# ── 3) إيقاف النسخ القديمة وإزالة «نواة» ──
Say '▸ إيقاف النسخة السابقة إن كانت تعمل...'
Stop-AppProcesses '*Khabt\app\server.js*'
Stop-AppProcesses '*Nawah\app\server.js*'
Start-Sleep -Milliseconds 600
foreach ($f in @($Programs, $Desktop, $Startup)) {
  Remove-Item (Join-Path $f 'Nawah.lnk') -Force -ErrorAction SilentlyContinue
}
Remove-Item 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Nawah' -Recurse -Force -ErrorAction SilentlyContinue
if (Test-Path $OldBase) { Remove-Item -Recurse -Force $OldBase -ErrorAction SilentlyContinue; Say '✓ تمت إزالة «نواة» القديمة (بياناتك محفوظة وستُنقل تلقائياً)' 'Green' }

# ── 4) نسخ ملفات التطبيق ──
Say "▸ نسخ الملفات إلى $AppDir"
if (Test-Path $AppDir) { Remove-Item -Recurse -Force $AppDir }
New-Item -ItemType Directory -Force -Path $AppDir | Out-Null
foreach ($item in 'server.js', 'package.json', 'src', 'public', 'README.md') {
  Copy-Item -Path (Join-Path $Root $item) -Destination $AppDir -Recurse -Force
}
Copy-Item (Join-Path $PSScriptRoot 'uninstall.ps1') $BaseDir -Force

# ── 5) المشغّل (بدون نافذة سوداء) ──
$vbs = @"
' Khabt launcher - runs the local server hidden and opens the app window
Set sh = CreateObject("WScript.Shell")
nodeExe = "$NodeExe"
appDir = "$AppDir"
extra = " --open"
If WScript.Arguments.Count > 0 Then
  If WScript.Arguments(0) = "/bg" Then extra = ""
End If
sh.CurrentDirectory = appDir
sh.Run """" & nodeExe & """ """ & appDir & "\server.js""" & extra, 0, False
"@
$Launcher = Join-Path $BaseDir 'khabt.vbs'
Set-Content -Path $Launcher -Value $vbs -Encoding Unicode

# ── 6) الاختصارات ──
$ws = New-Object -ComObject WScript.Shell
$icon = Join-Path $AppDir 'public\icon.ico'
function New-Shortcut([string]$path, [string]$launchArgs = '') {
  $s = $ws.CreateShortcut($path)
  $s.TargetPath = Join-Path $env:WINDIR 'System32\wscript.exe'
  $s.Arguments = "`"$Launcher`" $launchArgs".Trim()
  $s.WorkingDirectory = $AppDir
  $s.IconLocation = "$icon,0"
  $s.Description = 'Khabt - local AI platform'
  $s.Save()
}
New-Shortcut (Join-Path $Programs $LnkName)
New-Shortcut (Join-Path $Desktop $LnkName)
Say '✓ تم إنشاء اختصار «خبت» في قائمة ابدأ وسطح المكتب' 'Green'

$wantStartup = if ($isUpdate) { $hadStartup } else { Ask 'هل تريد تشغيل خبت تلقائياً في الخلفية عند بدء ويندوز؟' }
Remove-Item (Join-Path $Startup $LnkName) -Force -ErrorAction SilentlyContinue
if ($wantStartup) { New-Shortcut (Join-Path $Startup $LnkName) '/bg'; Say '✓ سيعمل خبت تلقائياً عند تسجيل الدخول' 'Green' }

# ── 7) تسجيل في «التطبيقات المثبتة» ──
$reg = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Khabt'
New-Item -Path $reg -Force | Out-Null
Set-ItemProperty $reg -Name DisplayName -Value 'خبت - Khabt AI'
Set-ItemProperty $reg -Name DisplayVersion -Value '2.5.0'
Set-ItemProperty $reg -Name Publisher -Value 'Khabt'
Set-ItemProperty $reg -Name DisplayIcon -Value $icon
Set-ItemProperty $reg -Name InstallLocation -Value $BaseDir
Set-ItemProperty $reg -Name UninstallString -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$BaseDir\uninstall.ps1`""
Set-ItemProperty $reg -Name NoModify -Value 1 -Type DWord
Set-ItemProperty $reg -Name NoRepair -Value 1 -Type DWord

Write-Host ''
Say '══════════════════════════════════════' 'Green'
Say '  للصوت بدون إنترنت: الإعدادات ← الصوت ← حمّل النموذجين مرة واحدة' 'Yellow'
if ($isUpdate) { Say '  ✓ تم التحديث إلى خبت 2.3!' 'Green' } else { Say '  ✓ اكتمل التثبيت!' 'Green' }
Say '  شغّل «خبت» من سطح المكتب أو قائمة ابدأ.' 'Green'
Say '  الواجهة: http://127.0.0.1:3939' 'Green'
Say '══════════════════════════════════════' 'Green'
if ($isUpdate -or (Ask 'تشغيل خبت الآن؟')) { Start-Process (Join-Path $env:WINDIR 'System32\wscript.exe') "`"$Launcher`"" }
