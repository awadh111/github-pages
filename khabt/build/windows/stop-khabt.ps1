# يوقف خادم خبت (أو «نواة» القديمة) إن كان يعمل — يُستدعى من المثبّت وأداة الإزالة
$ErrorActionPreference = 'SilentlyContinue'
Get-CimInstance Win32_Process -Filter "Name='node.exe'" |
  Where-Object { $_.CommandLine -like '*Khabt*server.js*' -or $_.CommandLine -like '*Nawah*server.js*' } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
