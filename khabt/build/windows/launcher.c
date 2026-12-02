// Khabt.exe — مشغّل خبت على ويندوز
// يشغّل الخادم المحلي (node.exe المرفق + app\server.js) بدون نافذة سوداء ويفتح واجهة التطبيق.
//   Khabt.exe        → يشغّل الخادم (إن لم يكن يعمل) ويفتح النافذة
//   Khabt.exe /bg    → يشغّل الخادم في الخلفية فقط (يُستخدم عند بدء ويندوز)
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <wchar.h>

#define TITLE L"خبت"
#define MAXP 4096

static wchar_t g_dir[MAXP];

static int exists(const wchar_t *p) {
  DWORD a = GetFileAttributesW(p);
  return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static void join(wchar_t *out, const wchar_t *a, const wchar_t *b) {
  _snwprintf(out, MAXP - 1, L"%ls\\%ls", a, b);
  out[MAXP - 1] = 0;
}

static int findNode(wchar_t *out) {
  join(out, g_dir, L"runtime\\node.exe");
  if (exists(out)) return 1;
  // احتياطي: Node.js مثبّت على الجهاز
  wchar_t *part;
  if (SearchPathW(NULL, L"node.exe", NULL, MAXP, out, &part)) return 1;
  wchar_t pf[MAXP];
  if (GetEnvironmentVariableW(L"ProgramFiles", pf, MAXP)) {
    join(out, pf, L"nodejs\\node.exe");
    if (exists(out)) return 1;
  }
  return 0;
}

static int findApp(wchar_t *appDir, wchar_t *serverJs) {
  join(appDir, g_dir, L"app");
  join(serverJs, appDir, L"server.js");
  if (exists(serverJs)) return 1;
  // وضع التطوير: Khabt.exe بجانب server.js مباشرة
  wcscpy(appDir, g_dir);
  join(serverJs, appDir, L"server.js");
  return exists(serverJs);
}

// سجل التشغيل: %APPDATA%\Khabt\launcher.log (يُقصّ إذا تجاوز 1MB)
static HANDLE openLog(wchar_t *logPath) {
  wchar_t base[MAXP];
  if (!GetEnvironmentVariableW(L"APPDATA", base, MAXP)) return INVALID_HANDLE_VALUE;
  wchar_t dir[MAXP];
  join(dir, base, L"Khabt");
  CreateDirectoryW(dir, NULL);
  join(logPath, dir, L"launcher.log");
  SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
  WIN32_FILE_ATTRIBUTE_DATA fad;
  DWORD disp = OPEN_ALWAYS;
  if (GetFileAttributesExW(logPath, GetFileExInfoStandard, &fad) && (fad.nFileSizeHigh || fad.nFileSizeLow > 1024 * 1024))
    disp = CREATE_ALWAYS;
  HANDLE h = CreateFileW(logPath, FILE_APPEND_DATA | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, disp, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h != INVALID_HANDLE_VALUE) {
    SYSTEMTIME t; GetLocalTime(&t);
    char line[128];
    int n = wsprintfA(line, "\r\n==== %04d-%02d-%02d %02d:%02d:%02d ====\r\n", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
    DWORD w; WriteFile(h, line, n, &w, NULL);
  }
  return h;
}

int WINAPI wWinMain(HINSTANCE hi, HINSTANCE hp, LPWSTR cmd, int show) {
  (void)hi; (void)hp; (void)show;
  int bg = cmd && (wcsstr(cmd, L"/bg") || wcsstr(cmd, L"--bg"));

  GetModuleFileNameW(NULL, g_dir, MAXP);
  wchar_t *slash = wcsrchr(g_dir, L'\\');
  if (slash) *slash = 0;

  wchar_t node[MAXP], appDir[MAXP], serverJs[MAXP];
  if (!findApp(appDir, serverJs)) {
    MessageBoxW(NULL, L"ملفات خبت غير موجودة بجانب البرنامج.\nأعد تثبيت خبت من ملف Khabt-Setup.exe", TITLE, MB_ICONERROR);
    return 2;
  }
  if (!findNode(node)) {
    MessageBoxW(NULL, L"لم يُعثر على مشغّل Node.js المرفق مع خبت.\nأعد تثبيت خبت من ملف Khabt-Setup.exe", TITLE, MB_ICONERROR);
    return 3;
  }

  static wchar_t cl[MAXP * 3];
  _snwprintf(cl, MAXP * 3 - 1, L"\"%ls\" \"%ls\"%ls", node, serverJs, bg ? L"" : L" --open");

  wchar_t logPath[MAXP] = L"";
  HANDLE log = openLog(logPath);

  STARTUPINFOW si; ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
  if (log != INVALID_HANDLE_VALUE) {
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = NULL;
    si.hStdOutput = log;
    si.hStdError = log;
  }
  SetEnvironmentVariableW(L"KHABT_LAUNCHER", L"exe");
  PROCESS_INFORMATION pi;
  if (!CreateProcessW(node, cl, NULL, NULL, log != INVALID_HANDLE_VALUE, CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, NULL, appDir, &si, &pi)) {
    wchar_t msg[512];
    _snwprintf(msg, 511, L"تعذّر تشغيل خبت (رمز الخطأ %lu).", GetLastError());
    MessageBoxW(NULL, msg, TITLE, MB_ICONERROR);
    if (log != INVALID_HANDLE_VALUE) CloseHandle(log);
    return 4;
  }
  if (log != INVALID_HANDLE_VALUE) CloseHandle(log);
  CloseHandle(pi.hThread);

  // إذا توقف الخادم بخطأ خلال الثواني الأولى نُظهر رسالة بدل الصمت
  if (!bg && WaitForSingleObject(pi.hProcess, 6000) == WAIT_OBJECT_0) {
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    if (code != 0) {
      if (MessageBoxW(NULL, L"توقف خبت بسبب خطأ أثناء التشغيل.\nهل تريد فتح سجل التشغيل لمعرفة السبب؟", TITLE, MB_ICONWARNING | MB_YESNO) == IDYES && logPath[0])
        ShellExecuteW(NULL, L"open", L"notepad.exe", logPath, NULL, SW_SHOWNORMAL);
    }
  }
  CloseHandle(pi.hProcess);
  return 0;
}
