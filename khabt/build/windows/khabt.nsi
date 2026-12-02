; ═══════════════════════════════════════════════════════════════
;  مثبّت خبت لويندوز — Khabt-Setup.exe
;  يثبّت لكل مستخدم (بدون صلاحيات مدير) في %LOCALAPPDATA%\Programs\Khabt
;  ويحتوي على مشغّل Node.js، فلا حاجة لتثبيت أي شيء آخر.
;  البيانات (المحادثات والإعدادات ونماذج الصوت) في %APPDATA%\Khabt ولا تُمس عند التحديث.
; ═══════════════════════════════════════════════════════════════
Unicode true
ManifestDPIAware true
SetCompressor /SOLID lzma
SetCompressorDictSize 64

!ifndef VERSION
  !define VERSION "2.5.0"
!endif
!define APPKEY   "Khabt"
!define APPNAME  "خبت"
!define LNK      "خبت.lnk"
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Khabt"
!define STAGE    "stage"

Name "${APPNAME}"
Caption "مثبّت ${APPNAME} ${VERSION}"
OutFile "..\..\dist\Khabt-Setup-${VERSION}.exe"
InstallDir "$LOCALAPPDATA\Programs\Khabt"
InstallDirRegKey HKCU "Software\Khabt" "InstallDir"
RequestExecutionLevel user
BrandingText "${APPNAME} ${VERSION} — ذكاء اصطناعي على جهازك"
ShowInstDetails show
ShowUninstDetails show

VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=1033 "ProductName" "Khabt"
VIAddVersionKey /LANG=1033 "FileDescription" "Khabt Setup"
VIAddVersionKey /LANG=1033 "CompanyName" "Khabt"
VIAddVersionKey /LANG=1033 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1033 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=1033 "LegalCopyright" "Khabt"

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"
!include "x64.nsh"

!define MUI_ICON   "..\..\public\icon.ico"
!define MUI_UNICON "..\..\public\icon.ico"
!define MUI_WELCOMEFINISHPAGE_BITMAP   "wizard.bmp"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "wizard.bmp"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_BITMAP "header.bmp"
!define MUI_ABORTWARNING
!define MUI_ABORTWARNING_TEXT "هل تريد إلغاء تثبيت خبت؟"
!define MUI_COMPONENTSPAGE_SMALLDESC

!define MUI_WELCOMEPAGE_TITLE "مرحباً بك في خبت"
!define MUI_WELCOMEPAGE_TEXT "سيثبّت هذا البرنامج «خبت» — منصة ذكاء اصطناعي تعمل على جهازك بالكامل.$\r$\n$\r$\nلا يحتاج التثبيت صلاحيات المدير، ولا تحتاج لتثبيت Node.js أو أي برنامج آخر.$\r$\n$\r$\nإذا كانت لديك نسخة سابقة من خبت أو «نواة» فسيتم تحديثها مع الحفاظ على محادثاتك وإعداداتك ونماذج الصوت.$\r$\n$\r$\nاضغط «التالي» للمتابعة."
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_TITLE "تم تثبيت خبت"
!define MUI_FINISHPAGE_TEXT "تم تثبيت خبت بنجاح.$\r$\n$\r$\nستجد أيقونة «خبت» على سطح المكتب وفي قائمة ابدأ."
!define MUI_FINISHPAGE_RUN "$INSTDIR\Khabt.exe"
!define MUI_FINISHPAGE_RUN_TEXT "تشغيل خبت الآن"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "Arabic"

; ─────────────────────────── أدوات مساعدة ───────────────────────────

!macro StopKhabt
  DetailPrint "إيقاف خبت إن كان يعمل..."
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File "stop-khabt.ps1"
  nsExec::Exec '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "$PLUGINSDIR\stop-khabt.ps1"'
  Pop $0
  Sleep 800
!macroend

Var HasOllama
Var WingetPath

Function FindOllama
  StrCpy $HasOllama "0"
  ${If} ${FileExists} "$LOCALAPPDATA\Programs\Ollama\ollama.exe"
    StrCpy $HasOllama "1"
  ${Else}
    SearchPath $0 "ollama.exe"
    ${If} $0 != ""
      StrCpy $HasOllama "1"
    ${EndIf}
  ${EndIf}
FunctionEnd

; ─────────────────────────── الأقسام ───────────────────────────

Section "خبت (مطلوب)" SecMain
  SectionIn RO
  !insertmacro StopKhabt

  ; إزالة نسخ التثبيت القديمة (سكربت PowerShell) — البيانات في %APPDATA% لا تُمس
  ${If} ${FileExists} "$LOCALAPPDATA\Khabt\app\server.js"
    DetailPrint "إزالة النسخة القديمة من خبت..."
    RMDir /r "$LOCALAPPDATA\Khabt"
  ${EndIf}
  ${If} ${FileExists} "$LOCALAPPDATA\Nawah\*.*"
    DetailPrint "إزالة «نواة» القديمة (بياناتك ستُنقل تلقائياً)..."
    RMDir /r "$LOCALAPPDATA\Nawah"
  ${EndIf}
  Delete "$SMPROGRAMS\Nawah.lnk"
  Delete "$DESKTOP\Nawah.lnk"
  Delete "$SMSTARTUP\Nawah.lnk"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Nawah"

  ; تحديث نظيف لملفات البرنامج
  RMDir /r "$INSTDIR\app"
  RMDir /r "$INSTDIR\runtime"

  SetOutPath "$INSTDIR"
  File "${STAGE}\Khabt.exe"
  SetOutPath "$INSTDIR\runtime"
  File "${STAGE}\runtime\node.exe"
  SetOutPath "$INSTDIR\app"
  File /r "${STAGE}\app\*.*"
  SetOutPath "$INSTDIR"

  WriteUninstaller "$INSTDIR\Uninstall Khabt.exe"

  ; اختصار قائمة ابدأ (يُعاد إنشاؤه دائماً حتى يأخذ الأيقونة الجديدة)
  Delete "$SMPROGRAMS\${LNK}"
  CreateShortCut "$SMPROGRAMS\${LNK}" "$INSTDIR\Khabt.exe" "" "$INSTDIR\Khabt.exe" 0 SW_SHOWNORMAL "" "خبت — ذكاء اصطناعي على جهازك"
  Delete "$SMSTARTUP\${LNK}"

  ; التسجيل في «التطبيقات المثبتة»
  WriteRegStr HKCU "Software\Khabt" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayName" "خبت - Khabt AI"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTKEY}" "Publisher" "Khabt"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayIcon" "$INSTDIR\Khabt.exe,0"
  WriteRegStr HKCU "${UNINSTKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTKEY}" "UninstallString" '"$INSTDIR\Uninstall Khabt.exe"'
  WriteRegStr HKCU "${UNINSTKEY}" "QuietUninstallString" '"$INSTDIR\Uninstall Khabt.exe" /S'
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKCU "${UNINSTKEY}" "EstimatedSize" "$0"
SectionEnd

Section "أيقونة على سطح المكتب" SecDesktop
  Delete "$DESKTOP\${LNK}"
  CreateShortCut "$DESKTOP\${LNK}" "$INSTDIR\Khabt.exe" "" "$INSTDIR\Khabt.exe" 0 SW_SHOWNORMAL "" "خبت — ذكاء اصطناعي على جهازك"
SectionEnd

Section /o "تشغيل تلقائي في الخلفية عند بدء ويندوز" SecStartup
  CreateShortCut "$SMSTARTUP\${LNK}" "$INSTDIR\Khabt.exe" "/bg" "$INSTDIR\Khabt.exe" 0 SW_SHOWMINIMIZED "" "خبت (خلفية)"
SectionEnd

Section "تثبيت Ollama (لتشغيل النماذج بدون إنترنت)" SecOllama
  Call FindOllama
  ${If} $HasOllama == "1"
    DetailPrint "Ollama موجود مسبقاً ✓"
    Return
  ${EndIf}
  StrCpy $WingetPath "$LOCALAPPDATA\Microsoft\WindowsApps\winget.exe"
  ${If} ${FileExists} $WingetPath
    DetailPrint "تنزيل وتثبيت Ollama عبر winget (قد يستغرق عدة دقائق)..."
    nsExec::ExecToLog '"$WingetPath" install -e --id Ollama.Ollama --accept-package-agreements --accept-source-agreements --silent --disable-interactivity'
    Pop $0
    Call FindOllama
    ${If} $HasOllama == "1"
      DetailPrint "تم تثبيت Ollama ✓"
    ${Else}
      DetailPrint "تعذّر تثبيت Ollama تلقائياً — سيُفتح موقع التنزيل"
      ExecShell "open" "https://ollama.com/download/windows"
    ${EndIf}
  ${Else}
    DetailPrint "winget غير متوفر — سيُفتح موقع تنزيل Ollama"
    ExecShell "open" "https://ollama.com/download/windows"
  ${EndIf}
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecMain}    "ملفات خبت ومشغّل Node.js المرفق."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "أيقونة خبت على سطح المكتب."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecStartup} "يعمل خبت بصمت عند تسجيل الدخول لتكون الردود أسرع."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecOllama}  "محرك تشغيل النماذج على جهازك. يحتاج إنترنت أثناء التثبيت فقط."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "خبت يحتاج ويندوز 64-بت (Windows 10 أو أحدث)."
    Abort
  ${EndIf}
  ; إن كان التشغيل التلقائي مفعّلاً سابقاً نُبقيه مفعّلاً
  ${If} ${FileExists} "$SMSTARTUP\${LNK}"
  ${OrIf} ${FileExists} "$SMSTARTUP\Nawah.lnk"
    SectionSetFlags ${SecStartup} ${SF_SELECTED}
  ${EndIf}
  ; إخفاء خيار Ollama إن كان مثبتاً
  Call FindOllama
  ${If} $HasOllama == "1"
    SectionSetFlags ${SecOllama} 0
    SectionSetText ${SecOllama} ""
  ${EndIf}
FunctionEnd

; ─────────────────────────── الإزالة ───────────────────────────

Section "Uninstall"
  !insertmacro StopKhabt
  Delete "$SMPROGRAMS\${LNK}"
  Delete "$DESKTOP\${LNK}"
  Delete "$SMSTARTUP\${LNK}"
  RMDir /r "$INSTDIR\app"
  RMDir /r "$INSTDIR\runtime"
  Delete "$INSTDIR\Khabt.exe"
  Delete "$INSTDIR\Uninstall Khabt.exe"
  SetOutPath "$TEMP"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "${UNINSTKEY}"
  DeleteRegKey HKCU "Software\Khabt"

  ${IfNot} ${Silent}
    MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "هل تريد أيضاً حذف محادثاتك وإعداداتك ونماذج الصوت؟$\r$\n(اختر «لا» للاحتفاظ بها إن كنت ستعيد التثبيت)" IDNO keep
      RMDir /r "$APPDATA\Khabt"
    keep:
  ${EndIf}
SectionEnd
