#define UNICODE
#define _UNICODE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <shellapi.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <dwmapi.h>

#include "version.h"

#define REPO      L"DevX-Cipher/7zip-plugin"
#define API_URL   L"https://api.github.com/repos/" REPO L"/releases/latest"
#define DESC_URL  L"https://raw.githubusercontent.com/" REPO L"/HEAD/plugins.txt"
#define DL_PREFIX L"https://github.com/" REPO L"/releases/download/"
#define APP_REPO  L"DevX-Cipher/7zip-plugin-manager"
#define APP_API   L"https://api.github.com/repos/" APP_REPO L"/releases/latest"
#define APP_DL    L"https://github.com/" APP_REPO L"/releases/download/"
#ifndef BCRYPT_SHA256_ALG_HANDLE
#define BCRYPT_SHA256_ALG_HANDLE ((BCRYPT_ALG_HANDLE)0x00000041)
#endif
#define MAXP 64
#define TEXTMAX 262144
#define VISIBLE 5
#define WM_TRAY (WM_APP+1)
#define WM_DONE (WM_APP+2)
#define WM_SHOWME (WM_APP+3)
#define WM_RESTART (WM_APP+4)
#define RUN_KEY L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"

static UINT taskbarMsg;
typedef struct { WCHAR id[68], name[64], desc[128], ver[32], file[68], url[300], sha[72], have[32]; } Plugin;
static Plugin P[MAXP];
static int count, updates, busy;
static WCHAR text[TEXTMAX], dir[MAX_PATH], action[128];
static HWND wnd, kids[MAXP * 4 + 4];
static int nkids;
static NOTIFYICONDATAW nid;
static int fresh, top;
static WCHAR freshName[64];
static HICON baseIcon, badgeIcon, bigIcon;
static int badgeN;
static WCHAR appVer[32], appUrl[300], appSha[72];
static HANDLE one;
static BOOL report;
static int progress = -1;
#define WM_PROGRESS (WM_APP+5)

#ifdef _MSC_VER
#pragma function(memset)
#endif
void* memset(void* d, int c, size_t n) { volatile BYTE* p = d; while (n--) *p++ = (BYTE)c; return d; }

static BYTE* Download(const WCHAR* url, DWORD* len) {
  static WCHAR host[256], path[2048];
  URL_COMPONENTS u; HINTERNET s, c = 0, r = 0; BYTE* buf = 0;
  DWORD status = 0, sz = sizeof status, got = 0, total = 0, cap = 32u << 20;
  memset(&u, 0, sizeof u); u.dwStructSize = sizeof u;
  u.lpszHostName = host; u.dwHostNameLength = 256; u.lpszUrlPath = path; u.dwUrlPathLength = 2048;
  if (!WinHttpCrackUrl(url, 0, 0, &u) || u.nScheme != INTERNET_SCHEME_HTTPS) return 0;
  s = WinHttpOpen(L"PluginMgr", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, 0, 0, 0);
  if (s) c = WinHttpConnect(s, host, u.nPort, 0);
  if (c) r = WinHttpOpenRequest(c, L"GET", path, 0, 0, 0, WINHTTP_FLAG_SECURE);
  if (r && WinHttpSendRequest(r, 0, 0, 0, 0, 0, 0) && WinHttpReceiveResponse(r, 0) &&
    WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, 0, &status, &sz, 0) &&
    status == 200 && (buf = HeapAlloc(GetProcessHeap(), 0, cap)) != 0) {
    BOOL ok;
    DWORD size = 0, ssz = sizeof size;
    WinHttpQueryHeaders(r, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER, 0, &size, &ssz, 0);
    while ((ok = WinHttpReadData(r, buf + total, cap - total < 4096 ? cap - total : 4096, &got)) && got) {
      total += got;
      if (report && size) PostMessageW(wnd, WM_PROGRESS, MulDiv(total, 100, size), 0);
    }
    if (!ok || total >= cap) { HeapFree(GetProcessHeap(), 0, buf); buf = 0; }
  }
  if (r) WinHttpCloseHandle(r);
  if (c) WinHttpCloseHandle(c);
  if (s) WinHttpCloseHandle(s);
  *len = total;
  return buf;
}

static BOOL SafeName(const WCHAR* f) {
  int n = lstrlenW(f);
  if (n < 5 || n > 64 || f[0] == '.' || lstrcmpiW(f + n - 4, L".dll")) return FALSE;
  for (; *f; f++) if (*f == '\\' || *f == '/' || *f == ':') return FALSE;
  return TRUE;
}

static void PathFor(WCHAR* out, const WCHAR* file, const WCHAR* suffix) {
  wsprintfW(out, L"%s\\Formats\\%s%s", dir, file, suffix);
}

static BOOL HashOk(BYTE* data, DWORD len, const WCHAR* want) {
  BYTE h[32]; WCHAR hex[65]; int i;
  if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, 0, 0, data, len, h, 32)) return FALSE;
  for (i = 0; i < 32; i++) wsprintfW(hex + i * 2, L"%02x", h[i]);
  return !lstrcmpiW(hex, want);
}

static const WCHAR* Find(const WCHAR* s, const WCHAR* key) {
  for (; *s; s++) {
    int i = 0;
    while (key[i] && s[i] == key[i]) i++;
    if (!key[i]) return s + i;
  }
  return 0;
}

static BOOL Field(const WCHAR** p, const WCHAR* key, WCHAR* out, int max) {
  const WCHAR* s = Find(*p, key);
  int n = 0;
  if (!s) return FALSE;
  if (*s == '"') for (s++; *s && *s != '"' && n < max - 1; s++) out[n++] = *s;
  out[n] = 0; *p = s;
  return TRUE;
}

static BOOL Fetch(const WCHAR* url, BOOL cached) {
  WCHAR path[MAX_PATH + 64];
  DWORD len = 0, io = 0; int n = 0; BYTE* raw = 0; HANDLE f;
  DWORD e = GetEnvironmentVariableW(L"LOCALAPPDATA", path, MAX_PATH);
  if (!e || e >= MAX_PATH) path[0] = 0;
  else wsprintfW(path + e, L"\\%s", lstrcmpW(url, API_URL) ? L"PluginMgr-desc.txt" : L"PluginMgr-list.json");

  if (cached) {
    f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (f != INVALID_HANDLE_VALUE) {
      len = GetFileSize(f, 0);
      if (len < TEXTMAX && (raw = HeapAlloc(GetProcessHeap(), 0, len + 1)) != 0 &&
        !ReadFile(f, raw, len, &io, 0)) io = 0;
      len = io;
      CloseHandle(f);
    }
  }
  else {
    raw = Download(url, &len);
    if (raw && len < TEXTMAX) {
      f = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
      if (f != INVALID_HANDLE_VALUE) { WriteFile(f, raw, len, &io, 0); CloseHandle(f); }
    }
  }
  if (raw&& len < TEXTMAX) n = MultiByteToWideChar(CP_UTF8, 0, (char*)raw, len, text, TEXTMAX - 1);
  if (raw) HeapFree(GetProcessHeap(), 0, raw);
  text[n] = 0;
  return n > 0;
}

static BOOL Matches(const WCHAR* path, const WCHAR* sha) {
  BOOL same = FALSE; DWORD size, got = 0; BYTE* d;
  HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, 0, OPEN_EXISTING, 0, 0);
  if (f == INVALID_HANDLE_VALUE) return FALSE;
  size = GetFileSize(f, 0);
  d = size < (32u << 20) ? HeapAlloc(GetProcessHeap(), 0, size + 1) : 0;
  if (d) {
    same = ReadFile(f, d, size, &got, 0) && got == size && HashOk(d, size, sha);
    HeapFree(GetProcessHeap(), 0, d);
  }
  CloseHandle(f);
  return same;
}

static BOOL Load(BOOL cached) {
  DWORD sz = sizeof dir, one_ = 1, known = 0, ksz = sizeof known;
  const WCHAR* p; WCHAR tag[32], digest[80], path[MAX_PATH + 80];
  int i;
  count = updates = fresh = 0;
  if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\7-Zip", L"Path", RRF_RT_REG_SZ, 0, dir, &sz)) return FALSE;
  if (!Fetch(API_URL, cached)) return FALSE;
  p = text;
  if (!Field(&p, L"\"tag_name\":", tag, 32) || !(p = Find(p, L"\"assets\":"))) return FALSE;
  while (count < MAXP) {
    Plugin* x = &P[count];
    if (!Field(&p, L"\"name\":", x->file, 68) || !Field(&p, L"\"digest\":", digest, 80) ||
      !Field(&p, L"\"browser_download_url\":", x->url, 300)) break;
    if (!SafeName(x->file) || lstrlenW(digest) != 71 || Find(x->url, DL_PREFIX) != x->url + lstrlenW(DL_PREFIX)) continue;
    lstrcpyW(x->sha, digest + 7);
    lstrcpyW(x->id, x->file);
    lstrcpyW(x->ver, tag);
    {
      WCHAR key[80]; const WCHAR* v = Find(text, L"\"body\":");
      int n = 0;
      lstrcpyW(key, L"- ");
      lstrcpynW(key + 2, x->file, lstrlenW(x->file) - 3);
      lstrcatW(key, L" ");
      if (v && (v = Find(v, key)) != 0) {
        for (; *v && *v != '\\' && *v != '"' && n < 31; v++) x->ver[n++] = *v;
        x->ver[n] = 0;
      }
    }
    lstrcpynW(x->name, x->file, lstrlenW(x->file) - 3 < 64 ? lstrlenW(x->file) - 3 : 64);
    lstrcpyW(x->desc, L"7-Zip format plugin");
    x->have[0] = 0;
    PathFor(path, x->file, L"");
    if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) {
      lstrcpyW(x->have, Matches(path, x->sha) ? x->ver : L"old");
      if (lstrcmpW(x->have, x->ver)) updates++;
    }
    count++;
  }

  if (Fetch(DESC_URL, cached)) {
    WCHAR* q = text;
    while (*q) {
      WCHAR* file = q, * ver = 0, * desc = 0;
      for (; *q && *q != '\n'; q++) {
        if (*q == '\r') *q = 0;
        else if (*q == '|' && !desc) {
          *q = 0;
          if (!ver) ver = q + 1; else desc = q + 1;
        }
      }
      if (*q) *q++ = 0;
      for (i = 0; desc && i < count; i++)
        if (!lstrcmpiW(file, P[i].name)) lstrcpynW(P[i].desc, desc, 128);
    }
  }
  RegGetValueW(HKEY_CURRENT_USER, L"Software\\PluginMgr", L".started", RRF_RT_REG_DWORD, 0, &known, &ksz);
  for (i = 0; i < count; i++) {
    if (known && RegGetValueW(HKEY_CURRENT_USER, L"Software\\PluginMgr", P[i].file, RRF_RT_ANY, 0, 0, 0)) {
      fresh++; lstrcpyW(freshName, P[i].name);
    }
    RegSetKeyValueW(HKEY_CURRENT_USER, L"Software\\PluginMgr", P[i].file, REG_DWORD, &one_, 4);
  }
  if (count) RegSetKeyValueW(HKEY_CURRENT_USER, L"Software\\PluginMgr", L".started", REG_DWORD, &one_, 4);
  return count > 0;
}

static BOOL Install(Plugin* x) {
  WCHAR tmp[MAX_PATH + 80], dst[MAX_PATH + 80];
  DWORD len, put = 0; HANDLE f; BOOL ok = FALSE;
  BYTE* d = Download(x->url, &len);
  if (!d) return FALSE;
  wsprintfW(dst, L"%s\\Formats", dir);
  CreateDirectoryW(dst, 0);   
  PathFor(dst, x->file, L""); PathFor(tmp, x->file, L".new");
  if (HashOk(d, len, x->sha)) {
    f = CreateFileW(tmp, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    if (f != INVALID_HANDLE_VALUE) {
      ok = WriteFile(f, d, len, &put, 0) && put == len;
      CloseHandle(f);
      ok = ok && MoveFileExW(tmp, dst, MOVEFILE_REPLACE_EXISTING);
      if (!ok) DeleteFileW(tmp);
    }
  }
  HeapFree(GetProcessHeap(), 0, d);
  return ok;
}

static unsigned long long VerNum(const WCHAR* s) {
  unsigned long long v = 0; int part, n;
  if (*s == 'v') s++;
  for (part = 0; part < 3; part++) {
    for (n = 0; *s >= '0' && *s <= '9'; s++) n = n * 10 + *s - '0';
    v = v << 16 | (n & 0xFFFF);
    if (*s == '.') s++;
  }
  return v;
}

static BOOL CheckApp(void) {
  DWORD len; int n; const WCHAR* p; WCHAR digest[80];
  BYTE* raw = Download(APP_API, &len);
  if (!raw) return FALSE;
  n = len < TEXTMAX ? MultiByteToWideChar(CP_UTF8, 0, (char*)raw, len, text, TEXTMAX - 1) : 0;
  text[n] = 0;
  HeapFree(GetProcessHeap(), 0, raw);
  p = text;
  if (!Field(&p, L"\"tag_name\":", appVer, 32) || VerNum(appVer) <= VerNum(APP_VER) ||
    !(p = Find(p, L"\"assets\":")) || !(p = Find(p, L"\"name\":\"pm.exe\"")) ||
    !Field(&p, L"\"digest\":", digest, 80) || !Field(&p, L"\"browser_download_url\":", appUrl, 300) ||
    lstrlenW(digest) != 71 || Find(appUrl, APP_DL) != appUrl + lstrlenW(APP_DL)) {
    appVer[0] = 0; return FALSE;
  }
  lstrcpyW(appSha, digest + 7);
  return TRUE;
}

static BOOL SelfUpdate(void) {
  static WCHAR exe[MAX_PATH], tmp[MAX_PATH + 8], old[MAX_PATH + 8];
  DWORD len, put = 0, n = GetModuleFileNameW(0, exe, MAX_PATH);
  HANDLE f; BOOL ok = FALSE; BYTE* d;
  if (!n || n >= MAX_PATH || !CheckApp()) return FALSE;
  wsprintfW(tmp, L"%s.new", exe); wsprintfW(old, L"%s.old", exe);
  report = TRUE;
  d = Download(appUrl, &len);
  report = FALSE;
  if (!d) return FALSE;
  if (HashOk(d, len, appSha)) {
    f = CreateFileW(tmp, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    if (f != INVALID_HANDLE_VALUE) {
      ok = WriteFile(f, d, len, &put, 0) && put == len;
      CloseHandle(f);
      if (ok && (ok = MoveFileExW(exe, old, MOVEFILE_REPLACE_EXISTING)) != 0) {
        ok = MoveFileExW(tmp, exe, 0);
        if (!ok) MoveFileExW(old, exe, 0);
      }
      if (!ok) DeleteFileW(tmp);
    }
  }
  HeapFree(GetProcessHeap(), 0, d);
  return ok;
}

static BOOL RunElevated(const WCHAR* args) {
  static WCHAR exe[MAX_PATH];
  SHELLEXECUTEINFOW s; DWORD code = 1;
  memset(&s, 0, sizeof s); s.cbSize = sizeof s;
  GetModuleFileNameW(0, exe, MAX_PATH);
  s.lpVerb = L"runas"; s.lpFile = exe; s.lpParameters = args; s.nShow = SW_SHOWNORMAL;
  s.fMask = SEE_MASK_NOCLOSEPROCESS;
  if (ShellExecuteExW(&s) && s.hProcess) {
    WaitForSingleObject(s.hProcess, INFINITE);
    GetExitCodeProcess(s.hProcess, &code);
    CloseHandle(s.hProcess);
  }
  return code == 0;
}

static void Elevated(const WCHAR* verb, const WCHAR* id) {
  int i, failed = 0; WCHAR path[MAX_PATH + 80];
  if (!Load(FALSE)) failed = 1;
  for (i = 0; i < count; i++) {
    Plugin* x = &P[i];
    if (!lstrcmpW(verb, L"/update")) {
      if (x->have[0] && lstrcmpW(x->have, x->ver) && !Install(x)) failed = 1;
    }
    else if (!lstrcmpW(x->id, id)) {
      if (!lstrcmpW(verb, L"/install")) failed |= !Install(x);
      else { PathFor(path, x->file, L""); failed |= !DeleteFileW(path); }
    }
  }
  if (failed) MessageBoxW(0, L"That did not finish. Close 7-Zip, check your connection and try again.", L"Plugin manager", MB_ICONWARNING);
}

static DWORD WINAPI Worker(void* unused) {
  if (!lstrcmpW(action, L"/selfupdate")) {
    if (SelfUpdate() || RunElevated(action)) {
      Sleep(800);  
      PostMessageW(wnd, WM_RESTART, 0, 0); return 0;
    }
    MessageBoxW(0, L"The manager could not be updated.", L"Plugin manager", MB_ICONWARNING);
  }
  else if (action[0]) RunElevated(action);
  CheckApp();
  PostMessageW(wnd, WM_DONE, Load(FALSE) || Load(TRUE), 0);
  return 0;
}

typedef struct { WCHAR name[64], desc[128], status[80]; int old; } Row;
static Row rows[MAXP];
static int nrows, loaded = 1, dpi = 96, answer;
static HFONT fNormal, fBold, fSmall, fTitle;
static COLORREF cBg, cCard, cInk, cDim, cLine, cAcc, cOn, cWarn, cHot;
static HWND hot, toast;
static WNDPROC oldButton;
static BOOL dark;
static WCHAR popTitle[96], popText[160];
#define S(v) MulDiv(v, dpi, 96)

static LRESULT CALLBACK Hover(HWND h, UINT m, WPARAM w, LPARAM l) {
  if (m == WM_MOUSEMOVE && hot != h) {
    TRACKMOUSEEVENT t = { sizeof t, TME_LEAVE, h, 0 };
    hot = h; TrackMouseEvent(&t); InvalidateRect(h, 0, FALSE);
  }
  else if (m == WM_MOUSELEAVE) { hot = 0; InvalidateRect(h, 0, FALSE); }
  return CallWindowProcW(oldButton, h, m, w, l);
}

static HWND Make(HWND parent, const WCHAR* t, int x, int y, int w, int id, int look) {
  HWND c = CreateWindowW(L"BUTTON", t, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
    S(x), S(y), S(w), S(26), parent, (HMENU)(INT_PTR)id, 0, 0);
  SetWindowLongPtrW(c, GWLP_USERDATA, look);
  oldButton = (WNDPROC)SetWindowLongPtrW(c, GWLP_WNDPROC, (LONG_PTR)Hover);
  return c;
}

static void Clear(void) { while (nkids) DestroyWindow(kids[--nkids]); }

static void Fill(HDC dc, RECT* r, COLORREF c) { SetDCBrushColor(dc, c); FillRect(dc, r, GetStockObject(DC_BRUSH)); }

static BOOL Inside(int x, int y, int w, int h, int r) {
  int dx, dy;
  if (x < 0 || y < 0 || x > w || y > h) return FALSE;
  dx = x < r ? r - x : x > w - r ? x - (w - r) : 0;
  dy = y < r ? r - y : y > h - r ? y - (h - r) : 0;
  return dx * dx + dy * dy <= r * r;
}

static void Round(HDC dc, RECT* rc, COLORREF fill, COLORREF edge) {
  int w = rc->right - rc->left, h = rc->bottom - rc->top;
  int W = w * 8, H = h * 8, R = S(5) * 8, x, y, i, j;
  BITMAPINFO bi; DWORD* px = 0; HDC m; HBITMAP bmp; HGDIOBJ old;
  if (w <= 0 || h <= 0) return;
  if (R > W / 2) R = W / 2;
  if (R > H / 2) R = H / 2;
  memset(&bi, 0, sizeof bi);
  bi.bmiHeader.biSize = sizeof bi.bmiHeader;
  bi.bmiHeader.biWidth = w; bi.bmiHeader.biHeight = -h;
  bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
  m = CreateCompatibleDC(dc);
  bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void**)&px, 0, 0);
  if (bmp) {
    old = SelectObject(m, bmp);
    BitBlt(m, 0, 0, w, h, dc, rc->left, rc->top, SRCCOPY);
    GdiFlush();
    for (y = 0; y < h; y++) for (x = 0; x < w; x++) {
      int out = 0, in = 0; DWORD* p = &px[y * w + x];
      if (x > 0 && y > 0 && x < w - 1 && y < h - 1 &&
        !((x <= R / 8 || x >= w - 1 - R / 8) && (y <= R / 8 || y >= h - 1 - R / 8))) {
        *p = (GetRValue(fill) << 16) | (GetGValue(fill) << 8) | GetBValue(fill);
        continue;
      }
      for (j = 1; j < 8; j += 2) for (i = 1; i < 8; i += 2) {
        int sx = x * 8 + i, sy = y * 8 + j;
        if (Inside(sx, sy, W, H, R)) {
          out++;
          if (Inside(sx - 8, sy - 8, W - 16, H - 16, R > 8 ? R - 8 : 0)) in++;
        }
      }
#define MIX(bg, e, f) (((bg) * (16 - out) + (e) * (out - in) + (f) * in + 8) / 16)
      * p = (MIX((*p >> 16) & 255, GetRValue(edge), GetRValue(fill)) << 16) |
        (MIX((*p >> 8) & 255, GetGValue(edge), GetGValue(fill)) << 8) |
        MIX(*p & 255, GetBValue(edge), GetBValue(fill));
#undef MIX
    }
    BitBlt(dc, rc->left, rc->top, w, h, m, 0, 0, SRCCOPY);
    SelectObject(m, old); DeleteObject(bmp);
  }
  DeleteDC(m);
}

static void Text(HDC dc, const WCHAR* t, HFONT f, COLORREF c, int x, int y, int w) {
  RECT r;
  SetRect(&r, S(x), S(y), S(x + w), S(y + 26));
  SetBkMode(dc, TRANSPARENT); SelectObject(dc, f); SetTextColor(dc, c);
  DrawTextW(dc, t, -1, &r, DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS);
}

static void Place(void) {
  int i;
  if (top > nrows - VISIBLE) top = nrows - VISIBLE;
  if (top < 0) top = 0;
  for (i = 0; i < nrows; i++) {
    HWND b = GetDlgItem(wnd, 100 + i);
    SetWindowPos(b, 0, S(342), S(58 + (i - top) * 56), 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOREDRAW);
    ShowWindow(b, i >= top && i < top + VISIBLE ? SW_SHOWNA : SW_HIDE);
  }
  RedrawWindow(wnd, 0, 0, RDW_INVALIDATE | RDW_NOERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
}

static void Paint(void) {
  PAINTSTRUCT ps; RECT r, card, s; int i;
  HDC screen = BeginPaint(wnd, &ps), dc = CreateCompatibleDC(screen);
  HBITMAP bmp;
  GetClientRect(wnd, &r);
  bmp = CreateCompatibleBitmap(screen, r.right, r.bottom);
  SelectObject(dc, bmp);
  SetBkMode(dc, TRANSPARENT);
  Fill(dc, &r, cBg);
  Text(dc, busy && !nrows ? L"Checking..." : loaded ? L"Plugins" : L"List unavailable", fTitle, cInk, 14, 10, 150);
  for (i = top; i < nrows && i < top + VISIBLE; i++) {
    int y = 46 + (i - top) * 56;
    SetRect(&card, S(12), S(y), S(426), S(y + 50));
    Round(dc, &card, cCard, cLine);
    Text(dc, rows[i].name, fBold, cInk, 22, y + 3, 200);
    Text(dc, rows[i].desc, fSmall, cDim, 22, y + 22, 200);
    SetRect(&s, S(226), S(y), S(332), S(y + 50));
    SelectObject(dc, fSmall); SetTextColor(dc, rows[i].old ? cWarn : cDim);
    DrawTextW(dc, rows[i].status, -1, &s, DT_SINGLELINE | DT_RIGHT | DT_VCENTER);
  }
  if (progress >= 0) {
    SetRect(&s, S(12), S(40), S(12) + MulDiv(S(414), progress, 100), S(43));
    Fill(dc, &s, cAcc);
  }
  if (nrows > VISIBLE) {
    int track = r.bottom - S(52), h = MulDiv(track, VISIBLE, nrows);
    int y = S(46) + MulDiv(track - h, top, nrows - VISIBLE);
    SetRect(&s, r.right - S(9), y, r.right - S(5), y + h);
    Round(dc, &s, cDim, cDim);
  }
  BitBlt(screen, 0, 0, r.right, r.bottom, dc, 0, 0, SRCCOPY);
  DeleteDC(dc); DeleteObject(bmp);
  EndPaint(wnd, &ps);
}

static void DrawButton(DRAWITEMSTRUCT* d) {
  int look = (int)GetWindowLongPtrW(d->hwndItem, GWLP_USERDATA);
  int off = d->itemState & ODS_DISABLED, over = hot == d->hwndItem && !off;
  WCHAR t[32]; RECT r = d->rcItem;
  COLORREF fill = (look & 1) ? cAcc : over ? cHot : cCard;
  HDC dc = CreateCompatibleDC(d->hDC);
  HBITMAP bmp = CreateCompatibleBitmap(d->hDC, r.right, r.bottom);
  SelectObject(dc, bmp);
  Fill(dc, &r, (look & 2) ? cCard : cBg);
  Round(dc, &r, fill, (look & 1) ? (over ? cInk : cAcc) : cLine);
  GetWindowTextW(d->hwndItem, t, 32);
  SetBkMode(dc, TRANSPARENT);
  SetTextColor(dc, off ? cDim : (look & 1) ? cOn : cInk);
  SelectObject(dc, fNormal);
  DrawTextW(dc, t, -1, &r, DT_SINGLELINE | DT_CENTER | DT_VCENTER);
  if (d->itemState & ODS_FOCUS && !(d->itemState & ODS_NOFOCUSRECT)) { InflateRect(&r, -3, -3); DrawFocusRect(dc, &r); }
  BitBlt(d->hDC, 0, 0, d->rcItem.right, d->rcItem.bottom, dc, 0, 0, SRCCOPY);
  DeleteDC(dc); DeleteObject(bmp);
}

static HFONT Font(int size, int weight) {
  return CreateFontW(-S(size), 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI Variable Text");
}

static void Frame(HWND h) {
  int round = 2;
  DwmSetWindowAttribute(h, 20, &dark, sizeof dark);      /* dark title bar */
  DwmSetWindowAttribute(h, 33, &round, sizeof round);    /* rounded corners */
  DwmSetWindowAttribute(h, 35, &cBg, sizeof cBg);        /* title bar colour */
}

static void Theme(void) {
  DWORD light = 1, sz = sizeof light; HDC dc = GetDC(0);
  dpi = GetDeviceCaps(dc, LOGPIXELSX); ReleaseDC(0, dc);
  RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
    L"AppsUseLightTheme", RRF_RT_REG_DWORD, 0, &light, &sz);
  dark = !light;
  cBg = dark ? RGB(32, 32, 32) : RGB(243, 243, 243);
  cCard = dark ? RGB(43, 43, 43) : RGB(255, 255, 255);
  cHot = dark ? RGB(55, 55, 55) : RGB(246, 246, 246);
  cInk = dark ? RGB(255, 255, 255) : RGB(26, 26, 26);
  cDim = dark ? RGB(197, 197, 197) : RGB(96, 96, 96);
  cLine = dark ? RGB(61, 61, 61) : RGB(222, 222, 222);
  cAcc = dark ? RGB(96, 205, 255) : RGB(0, 95, 184);
  cOn = dark ? RGB(0, 0, 0) : RGB(255, 255, 255);
  cWarn = dark ? RGB(252, 225, 0) : RGB(157, 93, 0);
  fNormal = Font(13, FW_NORMAL); fBold = Font(13, FW_SEMIBOLD); fSmall = Font(12, FW_NORMAL); fTitle = Font(18, FW_SEMIBOLD);
  {
    HMODULE ux = LoadLibraryExW(L"uxtheme.dll", 0, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (ux) {
      typedef int (WINAPI* SetMode)(int);
      typedef void (WINAPI* Flush)(void);
      SetMode setMode = (SetMode)GetProcAddress(ux, MAKEINTRESOURCEA(135));
      Flush flush = (Flush)GetProcAddress(ux, MAKEINTRESOURCEA(136));
      if (setMode && flush) { setMode(dark ? 2 : 3); flush(); }
    }
  }
  Frame(wnd);
}

static void Start(const WCHAR* args) {
  HANDLE t; int i;
  if (busy) return;
  busy = 1;
  lstrcpynW(action, args, 128);
  for (i = 0; i < nkids; i++) if (GetDlgCtrlID(kids[i]) != 3) EnableWindow(kids[i], FALSE);
  InvalidateRect(wnd, 0, FALSE);
  t = CreateThread(0, 0, Worker, 0, 0, 0);
  if (t) CloseHandle(t); else busy = 0;
}

static void Build(BOOL ok) {
  int i; RECT r;
  Clear();
  loaded = ok; nrows = count;
  kids[nkids++] = Make(wnd, L"Check now", 170, 10, 80, 2, 0);
  kids[nkids++] = Make(wnd, L"Update all", 256, 10, 80, 1, 0);
  if (!updates) EnableWindow(GetDlgItem(wnd, 1), FALSE);
  kids[nkids++] = Make(wnd, L"To tray", 342, 10, 84, 3, 0);
  if (appVer[0]) kids[nkids++] = Make(wnd, L"Update app", 84, 10, 80, 4, 1);
  for (i = 0; i < count; i++) {
    Plugin* x = &P[i]; Row* w = &rows[i];
    w->old = x->have[0] && lstrcmpW(x->have, x->ver);
    lstrcpynW(w->name, x->name, 64); lstrcpynW(w->desc, x->desc, 128);
    if (!x->have[0]) lstrcpyW(w->status, L"Not installed");
    else wsprintfW(w->status, w->old ? L"Update %s" : L"Installed %s", x->ver);
    kids[nkids++] = Make(wnd, !x->have[0] ? L"Install" : w->old ? L"Update" : L"Remove", 342, 58 + i * 56, 76, 100 + i,
      !x->have[0] || w->old ? 3 : 2);
  }
  SetRect(&r, 0, 0, S(440), S(52 + (count < VISIBLE ? count : VISIBLE) * 56));
  AdjustWindowRect(&r, (DWORD)GetWindowLongW(wnd, GWL_STYLE), FALSE);
  SetWindowPos(wnd, 0, 0, 0, r.right - r.left, r.bottom - r.top, SWP_NOMOVE | SWP_NOZORDER);
  Place();
}

static void Show(void) { ShowWindow(wnd, SW_RESTORE); SetForegroundWindow(wnd); }

static LRESULT CALLBACK Pop(HWND h, UINT m, WPARAM w, LPARAM l) {
  if (m == WM_PAINT) {
    PAINTSTRUCT ps; RECT r; HDC dc = BeginPaint(h, &ps);
    GetClientRect(h, &r); Fill(dc, &r, cBg);
    Text(dc, popTitle, fBold, cInk, 20, 16, 320);
    Text(dc, popText, fNormal, cDim, 20, 46, 320);
    EndPaint(h, &ps); return 0;
  }
  if (m == WM_DRAWITEM) { DrawButton((DRAWITEMSTRUCT*)l); return TRUE; }
  if (m == WM_COMMAND || m == WM_CLOSE) {
    int id = m == WM_CLOSE ? IDCANCEL : LOWORD(w);
    if (id == IDOK) id = GetDlgCtrlID(GetFocus());
    if (id != 10 && id != 11 && id != IDCANCEL) return 0;
    answer = id == 10;
    if (h == toast) { toast = 0; if (answer) Show(); }
    else { EnableWindow(wnd, TRUE); }
    DestroyWindow(h); return 0;
  }
  return DefWindowProcW(h, m, w, l);
}

static HWND Popup(const WCHAR* yes, const WCHAR* no, BOOL isToast) {
  RECT r, area; int w = S(360), h = S(136), x, y; HWND p;
  if (isToast) {
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &area, 0);
    x = area.right - w - S(16); y = area.bottom - h - S(16);
  }
  else {
    GetWindowRect(wnd, &r);
    x = (r.left + r.right - w) / 2; y = (r.top + r.bottom - h) / 2;
  }
  p = CreateWindowExW(isToast ? WS_EX_TOPMOST | WS_EX_TOOLWINDOW : WS_EX_TOOLWINDOW, L"PluginPop", L"",
    WS_POPUP | WS_BORDER | WS_CLIPCHILDREN, x, y, w, h, isToast ? 0 : wnd, 0, 0, 0);
  Frame(p);
  Make(p, yes, 132, 88, 100, 10, 1);
  Make(p, no, 240, 88, 100, 11, 0);
  ShowWindow(p, isToast ? SW_SHOWNOACTIVATE : SW_SHOW);
  return p;
}

static BOOL Confirm(const WCHAR* name) {
  HWND p; MSG msg;
  wsprintfW(popTitle, L"Remove %.60s?", name);
  lstrcpyW(popText, L"You can install it again later.");
  answer = 0;
  EnableWindow(wnd, FALSE);
  p = Popup(L"Remove", L"Cancel", FALSE);
  SetFocus(GetDlgItem(p, 11));
  while (IsWindow(p) && GetMessageW(&msg, 0, 0, 0) > 0)
    if (!IsDialogMessageW(p, &msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
  SetForegroundWindow(wnd);
  return answer;
}

static HICON MakeBadge(int n) {
  static const BYTE g[11][5] = {
    { 7,5,5,5,7 },{ 2,6,2,2,7 },{ 7,1,7,4,7 },{ 7,1,7,1,7 },{ 5,5,7,1,1 },
    { 7,4,7,1,7 },{ 7,4,7,5,7 },{ 7,1,1,1,1 },{ 7,5,7,5,7 },{ 7,5,7,1,7 },{ 0,2,7,2,0 } };
  int sz = GetSystemMetrics(SM_CXSMICON), u = (sz + 8) / 16, x, y, k;
  int idx[2], cnt, tw, H, W, x0, y0, tx, ty;
  BITMAPINFO bi; DWORD* px = 0; HDC dc = CreateCompatibleDC(0);
  HBITMAP col, mask; ICONINFO ii; HICON out = 0; HGDIOBJ old;

  if (u < 1) u = 1;
  if (n > 9) { idx[0] = 9; idx[1] = 10; cnt = 2; }
  else { idx[0] = n; cnt = 1; }
  tw = cnt * 3 * u + (cnt - 1) * u;
  H = 5 * u + 6; W = tw + 6; if (W < H) W = H;
  x0 = sz - W; y0 = sz - H;
  tx = x0 + (W - tw) / 2; ty = y0 + (H - 5 * u) / 2;

  memset(&bi, 0, sizeof bi);
  bi.bmiHeader.biSize = sizeof bi.bmiHeader;
  bi.bmiHeader.biWidth = sz; bi.bmiHeader.biHeight = -sz;
  bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
  col = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void**)&px, 0, 0);
  if (!col) { DeleteDC(dc); return 0; }
  old = SelectObject(dc, col);
  DrawIconEx(dc, 0, 0, baseIcon, sz, sz, 0, 0, DI_NORMAL);
  GdiFlush();

  for (y = y0; y < sz; y++) for (x = x0; x < sz; x++) {
    int px2 = 2 * x + 1, py2 = 2 * y + 1;
    int c1 = 2 * x0 + H, c2 = 2 * (x0 + W) - H, cy = 2 * y0 + H;
    int dx = px2 < c1 ? c1 - px2 : px2 > c2 ? px2 - c2 : 0, dy = py2 - cy;
    if (dx * dx + dy * dy <= H * H) px[y * sz + x] = 0xFFE81123;
  }
  for (k = 0; k < cnt; k++) {
    int row, bit, gx = tx + k * 4 * u;
    for (row = 0; row < 5; row++) for (bit = 0; bit < 3; bit++)
      if (g[idx[k]][row] & (4 >> bit)) {
        int a, b;
        for (b = 0; b < u; b++) for (a = 0; a < u; a++) {
          int X = gx + bit * u + a, Y = ty + row * u + b;
          if (X >= 0 && X < sz && Y >= 0 && Y < sz) px[Y * sz + X] = 0xFFFFFFFF;
        }
      }
  }

  mask = CreateBitmap(sz, sz, 1, 1, 0);
  ii.fIcon = TRUE; ii.xHotspot = ii.yHotspot = 0; ii.hbmMask = mask; ii.hbmColor = col;
  out = CreateIconIndirect(&ii);
  SelectObject(dc, old); DeleteObject(col); DeleteObject(mask); DeleteDC(dc);
  return out;
}

static void UpdateTray(void) {
  if (updates) {
    int n = updates > 9 ? 10 : updates;
    if (!badgeIcon || badgeN != n) {
      if (badgeIcon) DestroyIcon(badgeIcon);
      badgeIcon = MakeBadge(n); badgeN = n;
    }
  }
  nid.hIcon = updates && badgeIcon ? badgeIcon : baseIcon;
  if (updates) wsprintfW(nid.szTip, L"7-Zip plugin manager - %d update%s", updates, updates == 1 ? L"" : L"s");
  else lstrcpyW(nid.szTip, L"7-Zip plugin manager");
  nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
  if (!Shell_NotifyIconW(NIM_MODIFY, &nid)) Shell_NotifyIconW(NIM_ADD, &nid);
}

static void Balloon(void) {
  nid.uFlags = NIF_INFO;
  nid.hBalloonIcon = bigIcon;
  nid.dwInfoFlags = NIIF_USER | NIIF_LARGE_ICON;
  Shell_NotifyIconW(NIM_MODIFY, &nid);
  nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
}

static void Notify(void) {
  static WCHAR told[MAXP][72];
  int i;
  for (i = 0; i < count; i++)
    if (rows[i].old && lstrcmpW(told[i], P[i].sha)) break;
  if (i == count && !fresh) return;
  if (i < count) {
    lstrcpyW(told[i], P[i].sha);
    lstrcpyW(nid.szInfoTitle, L"Plugin update available");
    wsprintfW(nid.szInfo, L"%.60s %.31s is ready to install.", P[i].name, P[i].ver);
  }
  else {
    lstrcpyW(nid.szInfoTitle, L"New plugin available");
    wsprintfW(nid.szInfo, L"%.60s can now be installed.", freshName);
  }
  Balloon();
}

static void AutoStart(BOOL on) {
  static WCHAR exe[MAX_PATH], cmd[MAX_PATH + 16];
  DWORD n;
  if (!on) { RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN_KEY, L"PluginMgr"); return; }
  n = GetModuleFileNameW(0, exe, MAX_PATH);
  if (!n || n >= MAX_PATH) return;
  wsprintfW(cmd, L"\"%s\" /tray", exe);
  RegSetKeyValueW(HKEY_CURRENT_USER, RUN_KEY, L"PluginMgr", REG_SZ, cmd,
    (lstrlenW(cmd) + 1) * sizeof(WCHAR));
}

static LRESULT CALLBACK Proc(HWND h, UINT m, WPARAM w, LPARAM l) {
  if (taskbarMsg && m == taskbarMsg) {
    Shell_NotifyIconW(NIM_ADD, &nid);
    UpdateTray();
    return 0;
  }
  switch (m) {
  case WM_COMMAND: {
    int id = LOWORD(w); WCHAR a[128];
    if (id == 3) ShowWindow(h, SW_HIDE);
    else if (id == 1) Start(L"/update");
    else if (id == 2) Start(L"");
    else if (id == 4) Start(L"/selfupdate");
    else if (id >= 100 && id < 100 + count && !busy) {
      Plugin* x = &P[id - 100];
      BOOL rem = x->have[0] && !lstrcmpW(x->have, x->ver);
      WCHAR key[40];
      lstrcpynW(key, x->id, 40);
      if (rem && !Confirm(x->name)) return 0;
      wsprintfW(a, L"%s \"%s\"", rem ? L"/remove" : L"/install", key);
      Start(a);
    }
    return 0;
  }
  case WM_PAINT: Paint(); return 0;
  case WM_PROGRESS: {
    WCHAR t[16];
    progress = (int)w;
    wsprintfW(t, L"%d%%", progress);
    SetWindowTextW(GetDlgItem(h, 4), t);
    InvalidateRect(h, 0, FALSE);
    return 0;
  }
  case WM_DRAWITEM: DrawButton((DRAWITEMSTRUCT*)l); return TRUE;
  case WM_MOUSEWHEEL:
    top += GET_WHEEL_DELTA_WPARAM(w) > 0 ? -1 : 1;
    Place(); return 0;
  case WM_LBUTTONDOWN:
    if (nrows > VISIBLE && (short)LOWORD(l) >= S(426)) SetCapture(h);
    /* fall through */
  case WM_MOUSEMOVE:
    if (GetCapture() == h) {
      RECT c; GetClientRect(h, &c);
      top = ((short)HIWORD(l) - S(46)) * (nrows - VISIBLE + 1) / (c.bottom - S(52));
      Place();
    }
    return 0;
  case WM_LBUTTONUP: ReleaseCapture(); return 0;
  case WM_DONE: {
    static BOOL toldApp;
    busy = 0; progress = -1; Build((BOOL)w); UpdateTray();
    if (fresh || (updates && GetForegroundWindow() != h)) Notify();
    if (appVer[0] && !toldApp) {
      toldApp = TRUE;
      lstrcpyW(nid.szInfoTitle, L"Manager update available");
      wsprintfW(nid.szInfo, L"Open the manager and click Update app to get %s.", appVer);
      Balloon();
    }
    return 0;
  }
  case WM_RESTART: {
    static WCHAR exe[MAX_PATH];
    GetModuleFileNameW(0, exe, MAX_PATH);
    CloseHandle(one);
    ShellExecuteW(0, 0, exe, 0, 0, SW_SHOWNORMAL);
    DestroyWindow(h); return 0;
  }
  case WM_TIMER: Start(L""); return 0;
  case WM_SHOWME: Show(); return 0;
  case WM_TRAY:
    if (l == WM_LBUTTONUP || l == WM_LBUTTONDBLCLK || l == NIN_BALLOONUSERCLICK) Show();
    else if (l == WM_RBUTTONUP) {
      HMENU menu = CreatePopupMenu(); POINT pt; int c;
      AppendMenuW(menu, 0, 1, L"Open"); AppendMenuW(menu, 0, 2, L"Check now");
      if (appVer[0]) {
        WCHAR item[64];
        wsprintfW(item, L"Update manager to %s", appVer);
        AppendMenuW(menu, 0, 4, item);
      }
      AppendMenuW(menu, 0, 3, L"Exit");
      GetCursorPos(&pt); SetForegroundWindow(h);
      c = TrackPopupMenu(menu, TPM_RETURNCMD, pt.x, pt.y, 0, h, 0);
      DestroyMenu(menu);
      if (c == 1) Show();
      else if (c == 2) Start(L"");
      else if (c == 3) { AutoStart(FALSE); DestroyWindow(h); }
      else if (c == 4) Start(L"/selfupdate");
    }
    return 0;
  case WM_SIZE: if (w == SIZE_MINIMIZED) ShowWindow(h, SW_HIDE); return 0;
  case WM_CLOSE: ShowWindow(h, SW_HIDE); return 0;
  case WM_DESTROY: Shell_NotifyIconW(NIM_DELETE, &nid); PostQuitMessage(0); return 0;
  }
  return DefWindowProcW(h, m, w, l);
}

void WINAPI WinEntry(void) {
  int argc = 0; WCHAR** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
  WNDCLASSW wc; MSG msg;
  SetProcessDPIAware();
  if (argc > 1 && !lstrcmpW(argv[1], L"/selfupdate")) ExitProcess(SelfUpdate() ? 0 : 1);
  if (argc > 1 && (!lstrcmpW(argv[1], L"/update") || (argc > 2 &&
    (!lstrcmpW(argv[1], L"/install") || !lstrcmpW(argv[1], L"/remove"))))) {
    Elevated(argv[1], argc > 2 ? argv[2] : L"");
    ExitProcess(0);
  }
  {
    BOOL tray = argc > 1 && !lstrcmpW(argv[1], L"/tray");
    one = CreateMutexW(0, FALSE, L"PluginMgrOne");
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
      if (!tray) PostMessageW(FindWindowW(L"PluginMgr", 0), WM_SHOWME, 0, 0);
      ExitProcess(0);
    }
  }
  {
    static WCHAR old[MAX_PATH + 8];
    DWORD n = GetModuleFileNameW(0, old, MAX_PATH);
    if (n && n < MAX_PATH) { lstrcatW(old, L".old"); DeleteFileW(old); }
  }
  AutoStart(TRUE);
  taskbarMsg = RegisterWindowMessageW(L"TaskbarCreated");
  RegisterApplicationRestart(L"/tray", 8 /* RESTART_NO_REBOOT */);

  memset(&wc, 0, sizeof wc);
  wc.lpfnWndProc = Proc; wc.hInstance = GetModuleHandleW(0); wc.lpszClassName = L"PluginMgr";
  wc.hCursor = LoadCursorW(0, (LPCWSTR)IDC_ARROW);
  wc.hIcon = LoadIconW(wc.hInstance, MAKEINTRESOURCEW(1));
  wc.hbrBackground = 0;
  RegisterClassW(&wc);
  wc.lpfnWndProc = Pop; wc.lpszClassName = L"PluginPop";
  RegisterClassW(&wc);
  wnd = CreateWindowExW(WS_EX_COMPOSITED, L"PluginMgr", L"7-Zip plugin manager", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN,
    CW_USEDEFAULT, CW_USEDEFAULT, 486, 200, 0, 0, wc.hInstance, 0);
  Theme();
  nid.cbSize = sizeof nid; nid.hWnd = wnd; nid.uID = 1; nid.uCallbackMessage = WM_TRAY;
  nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
  baseIcon = (HICON)LoadImageW(wc.hInstance, MAKEINTRESOURCEW(1), IMAGE_ICON,
    GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0);
  nid.hIcon = baseIcon;
  bigIcon = (HICON)LoadImageW(wc.hInstance, MAKEINTRESOURCEW(1), IMAGE_ICON,
    GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), 0);
  lstrcpyW(nid.szTip, L"7-Zip plugin manager");
  Shell_NotifyIconW(NIM_ADD, &nid);
  Load(TRUE);
  Build(TRUE);
  UpdateTray();
  if (!(argc > 1 && !lstrcmpW(argv[1], L"/tray"))) ShowWindow(wnd, SW_SHOW);
  SetTimer(wnd, 1, 5 * 60 * 1000, 0);
  Start(L"");
  while (GetMessageW(&msg, 0, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
  ExitProcess(0);
}