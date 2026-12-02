# خبت — إزالة التثبيت من ويندوز
$ErrorActionPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
$BaseDir = Join-Path $env:LOCALAPPDATA 'Khabt'
$DataDir = Join-Path $env:APPDATA 'Khabt'

Write-Host 'إزالة خبت...' -ForegroundColor Cyan
Get-CimInstance Win32_Process -Filter "Name='node.exe'" |
  Where-Object { $_.CommandLine -like "*Khabt\app\server.js*" } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force }

foreach ($f in @([Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Startup'))) {
  Remove-Item (Join-Path $f 'خبت.lnk') -Force
}
Remove-Item 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Khabt' -Recurse -Force

$a = Read-Host 'حذف المحادثات والإعدادات أيضاً؟ (y/N)'
if ($a -match '^[yYنعم]') {
  Remove-Item $DataDir -Recurse -Force
  Remove-Item (Join-Path $env:APPDATA 'Nawah') -Recurse -Force
  Write-Host '✓ تم حذف البيانات' -ForegroundColor Green
} else { Write-Host "تم الإبقاء على بياناتك في: $DataDir" -ForegroundColor Yellow }

Write-Host 'ملاحظة: Ollama والنماذج المحمّلة لم تُحذف — يمكنك إزالتها من «التطبيقات المثبتة».' -ForegroundColor Yellow
Start-Process cmd.exe "/c timeout /t 2 >nul & rmdir /s /q `"$BaseDir`"" -WindowStyle Hidden
Write-Host '✓ تمت الإزالة' -ForegroundColor Green
Start-Sleep 2
