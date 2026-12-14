// Tiny lock screen, plain Win32. Build: build.cmd
// lock.exe        -> tray icon (first run asks for password)
// lock.exe --lock -> tray icon + lock now
#define WIN32_LEAN_AND_MEAN
#ifndef UNICODE
#define UNICODE
#endif
#include <windows.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <bcrypt.h>
#include <wincrypt.h>

#define WM_TRAY  (WM_APP + 1)
#define WM_PWKEY (WM_APP + 2) // redraw dots
#define WM_PWCHK (WM_APP + 3) // Enter pressed
#define WM_PWRES (WM_APP + 4) // check done, wParam = ok
#define ID_EDIT  2
#define ID_MSG   3
#define MAXMON   16

static HINSTANCE hi;
static HWND tray, scr[MAXMON], prim, edit, msgw;
static int nscr, locked, dpi = 96;
static HHOOK hook;
static HFONT fBig, fMid, fSmall;
static NOTIFYICONDATAW nid;
static UINT taskbarMsg;
static WCHAR pwPath[MAX_PATH], pwDir[MAX_PATH];
static const WCHAR polKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";

#define S(x) MulDiv((x), dpi, 96)

// ---------- task manager policy ----------
static void taskMgr(int block) {
    HKEY k;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, polKey, 0, 0, 0, KEY_SET_VALUE, 0, &k, 0)) return;
    DWORD one = 1;
    if (block) RegSetValueExW(k, L"DisableTaskMgr", 0, REG_DWORD, (BYTE *)&one, 4);
    else RegDeleteValueW(k, L"DisableTaskMgr");
    RegCloseKey(k);
}

// ---------- password: PBKDF2-SHA1, 100k, "b64salt:b64hash" ----------
static int derive(const WCHAR *pw, BYTE *salt, BYTE *out) {
    char u8[1024];
    int n = WideCharToMultiByte(CP_UTF8, 0, pw, -1, u8, sizeof u8, 0, 0) - 1;
    BCRYPT_ALG_HANDLE a;
    if (n < 0 || BCryptOpenAlgorithmProvider(&a, BCRYPT_SHA1_ALGORITHM, 0, BCRYPT_ALG_HANDLE_HMAC_FLAG)) return 0;
    NTSTATUS s = BCryptDeriveKeyPBKDF2(a, (BYTE *)u8, n, salt, 16, 100000, out, 32, 0);
    BCryptCloseAlgorithmProvider(a, 0);
    SecureZeroMemory(u8, sizeof u8);
    return s == 0;
}

static int checkPw(const WCHAR *pw) {
    char f[256] = {0};
    DWORD r = 0;
    HANDLE h = CreateFileW(pwPath, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    ReadFile(h, f, sizeof f - 1, &r, 0);
    CloseHandle(h);
    char *c = f;
    while (*c && *c != ':') c++;
    if (!*c) return 0;
    *c++ = 0;
    BYTE salt[16], want[32], got[32];
    DWORD ls = 16, lw = 32;
    if (!CryptStringToBinaryA(f, 0, CRYPT_STRING_BASE64, salt, &ls, 0, 0) || ls != 16) return 0;
    if (!CryptStringToBinaryA(c, 0, CRYPT_STRING_BASE64, want, &lw, 0, 0) || lw != 32) return 0;
    if (!derive(pw, salt, got)) return 0;
    BYTE d = 0;
    for (int i = 0; i < 32; i++) d |= want[i] ^ got[i];
    return d == 0;
}

// ---------- prompt box ----------
static WCHAR pbuf[256];
static int pdone;

static LRESULT CALLBACK promptProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_COMMAND && LOWORD(w) == IDOK) { GetDlgItemTextW(h, ID_EDIT, pbuf, 256); pdone = 1; return 0; }
    if (m == WM_CLOSE) { pdone = 2; return 0; }
    return DefWindowProcW(h, m, w, l);
}

static int prompt(const WCHAR *text) { // 1 = got text in pbuf
    pbuf[0] = 0; pdone = 0;
    int W = S(300), H = S(130);
    HWND h = CreateWindowExW(WS_EX_TOPMOST | WS_EX_DLGMODALFRAME, L"LkPrompt", L"Lock", WS_CAPTION | WS_SYSMENU,
        (GetSystemMetrics(SM_CXSCREEN) - W) / 2, (GetSystemMetrics(SM_CYSCREEN) - H) / 2, W, H, 0, 0, hi, 0);
    HWND c[3];
    c[0] = CreateWindowW(L"STATIC", text, WS_CHILD | WS_VISIBLE, S(10), S(10), S(260), S(18), h, 0, hi, 0);
    c[1] = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", 0, WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
        S(10), S(30), S(265), S(22), h, (HMENU)ID_EDIT, hi, 0);
    c[2] = CreateWindowW(L"BUTTON", L"OK", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
        S(200), S(58), S(75), S(24), h, (HMENU)IDOK, hi, 0);
    for (int i = 0; i < 3; i++) SendMessageW(c[i], WM_SETFONT, (WPARAM)fSmall, 0);
    ShowWindow(h, SW_SHOW);
    SetForegroundWindow(h);
    SetFocus(c[1]);
    MSG msg;
    while (!pdone && GetMessageW(&msg, 0, 0, 0))
        if (!IsDialogMessageW(h, &msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    DestroyWindow(h);
    return pdone == 1 && pbuf[0];
}

static void msgBox(const WCHAR *t) { MessageBoxW(0, t, L"Lock", MB_TOPMOST); }

static int setPassword(void) {
    WCHAR a[256];
    if (!prompt(L"New password:")) return 0;
    lstrcpyW(a, pbuf);
    int ok = prompt(L"Repeat password:") && !lstrcmpW(a, pbuf);
    if (!ok) { SecureZeroMemory(a, sizeof a); msgBox(L"No match."); return 0; }
    BYTE salt[16], hash[32];
    BCryptGenRandom(0, salt, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    ok = derive(a, salt, hash);
    SecureZeroMemory(a, sizeof a);
    SecureZeroMemory(pbuf, sizeof pbuf);
    if (!ok) return 0;
    char out[200], *p = out;
    DWORD n = 100;
    CryptBinaryToStringA(salt, 16, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, p, &n);
    p += n; *p++ = ':'; n = 100;
    CryptBinaryToStringA(hash, 32, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, p, &n);
    p += n;
    CreateDirectoryW(pwDir, 0);
    HANDLE h = CreateFileW(pwPath, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    WriteFile(h, out, (DWORD)(p - out), &n, 0);
    CloseHandle(h);
    return 1;
}

// ---------- keyboard hook: whitelist, only keys needed to type a password ----------
static int isMod(DWORD v) {
    return v == VK_SHIFT || v == VK_LSHIFT || v == VK_RSHIFT || v == VK_CONTROL || v == VK_LCONTROL ||
           v == VK_RCONTROL || v == VK_MENU || v == VK_LMENU || v == VK_RMENU || v == VK_CAPITAL || v == VK_NUMLOCK;
}

static int isChar(DWORD v) {
    return (v >= '0' && v <= '9') || (v >= 'A' && v <= 'Z') ||
           (v >= VK_NUMPAD0 && v <= VK_DIVIDE) ||           // numpad digits and + - * / .
           (v >= VK_OEM_1 && v <= VK_OEM_3) || (v >= VK_OEM_4 && v <= VK_OEM_8) || v == VK_OEM_102 ||
           v == VK_SPACE || v == VK_PACKET;
}

// Password is typed straight into the hook, so it works no matter which window has focus.
static WCHAR pw[256];
static volatile int pwLen, checking;
static int capsOn;
static BYTE down[256];

static void addChar(KBDLLHOOKSTRUCT *k) {
    WCHAR c[4];
    int n = 1;
    if (k->vkCode == VK_PACKET) c[0] = (WCHAR)k->scanCode;
    else {
        BYTE ks[256] = {0};
        static const BYTE mods[] = {VK_SHIFT, VK_LSHIFT, VK_RSHIFT, VK_CONTROL, VK_LCONTROL,
                                    VK_RCONTROL, VK_MENU, VK_LMENU, VK_RMENU};
        for (int i = 0; i < (int)sizeof mods; i++)
            if (GetAsyncKeyState(mods[i]) & 0x8000) ks[mods[i]] = 0x80;
        if (capsOn) ks[VK_CAPITAL] = 1;
        HKL kl = GetKeyboardLayout(GetWindowThreadProcessId(GetForegroundWindow(), 0));
        n = ToUnicodeEx(k->vkCode, k->scanCode, ks, c, 4, 4 /*keep kb state*/, kl);
    }
    for (int i = 0; i < n; i++)
        if (c[i] >= 0x20 && pwLen < 255) pw[pwLen++] = c[i];
}

static LRESULT CALLBACK hookProc(int code, WPARAM w, LPARAM l) {
    if (code < 0 || !locked) return CallNextHookEx(hook, code, w, l);
    KBDLLHOOKSTRUCT *k = (KBDLLHOOKSTRUCT *)l;
    DWORD v = k->vkCode & 0xFF;
    int isDown = w == WM_KEYDOWN || w == WM_SYSKEYDOWN;
    if (v == VK_CAPITAL && isDown && !down[v]) capsOn ^= 1;
    down[v] = (BYTE)isDown;
    if (isMod(v)) return CallNextHookEx(hook, code, w, l);
    if (isDown && !checking) {
        int alt = k->flags & LLKHF_ALTDOWN;
        int altGr = (GetAsyncKeyState(VK_RMENU) & 0x8000) && (GetAsyncKeyState(VK_LCONTROL) & 0x8000);
        if (v == VK_RETURN) { if (pwLen) { checking = 1; PostMessageW(tray, WM_PWCHK, 0, 0); } }
        else if (v == VK_BACK) { if (pwLen) pwLen--; }
        else if (v == VK_ESCAPE) pwLen = 0;
        else if (isChar(v) && (!alt || altGr)) addChar(k);
        PostMessageW(tray, WM_PWKEY, 0, 0);
    }
    return 1; // swallow every other key: Win, Tab, F-keys, Alt combos, media...
}

// turn off Sticky/Filter/Toggle keys hotkeys while locked (they open Settings)
static STICKYKEYS sk = {sizeof sk};
static FILTERKEYS fk = {sizeof fk};
static TOGGLEKEYS tk = {sizeof tk};

static void accessHotkeys(int off) {
    if (off) {
        SystemParametersInfoW(SPI_GETSTICKYKEYS, sizeof sk, &sk, 0);
        SystemParametersInfoW(SPI_GETFILTERKEYS, sizeof fk, &fk, 0);
        SystemParametersInfoW(SPI_GETTOGGLEKEYS, sizeof tk, &tk, 0);
        STICKYKEYS s = sk; FILTERKEYS f = fk; TOGGLEKEYS t = tk;
        s.dwFlags &= ~(SKF_HOTKEYACTIVE | SKF_CONFIRMHOTKEY);
        f.dwFlags &= ~(FKF_HOTKEYACTIVE | FKF_CONFIRMHOTKEY);
        t.dwFlags &= ~(TKF_HOTKEYACTIVE | TKF_CONFIRMHOTKEY);
        SystemParametersInfoW(SPI_SETSTICKYKEYS, sizeof s, &s, 0);
        SystemParametersInfoW(SPI_SETFILTERKEYS, sizeof f, &f, 0);
        SystemParametersInfoW(SPI_SETTOGGLEKEYS, sizeof t, &t, 0);
    } else {
        SystemParametersInfoW(SPI_SETSTICKYKEYS, sizeof sk, &sk, 0);
        SystemParametersInfoW(SPI_SETFILTERKEYS, sizeof fk, &fk, 0);
        SystemParametersInfoW(SPI_SETTOGGLEKEYS, sizeof tk, &tk, 0);
    }
}

// ---------- lock screens ----------
static HBRUSH boxBrush;

static DWORD WINAPI checkThread(void *p) { // PBKDF2 off the hook thread
    PostMessageW(tray, WM_PWRES, checkPw(pw), 0);
    return 0;
}

static void showDots(void) {
    WCHAR d[256];
    int n = pwLen;
    for (int i = 0; i < n; i++) d[i] = 0x25CF;
    d[n] = 0;
    SetWindowTextW(edit, d);
    if (n) SetWindowTextW(msgw, L"");
}

static LRESULT CALLBACK scrProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_CTLCOLORSTATIC:
        SetTextColor((HDC)w, (HWND)l == msgw ? RGB(205, 92, 92) : RGB(255, 255, 255));
        SetBkColor((HDC)w, (HWND)l == edit ? RGB(40, 40, 40) : 0);
        return (LRESULT)((HWND)l == edit ? boxBrush : GetStockObject(BLACK_BRUSH));
    case WM_CLOSE: return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static BOOL CALLBACK monProc(HMONITOR hm, HDC dc, LPRECT r, LPARAM p) {
    if (nscr >= MAXMON) return FALSE;
    MONITORINFO mi = {sizeof mi};
    GetMonitorInfoW(hm, &mi);
    HWND h = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"LkScreen", 0, WS_POPUP,
        r->left, r->top, r->right - r->left, r->bottom - r->top, 0, 0, hi, 0);
    scr[nscr++] = h;
    if (mi.dwFlags & MONITORINFOF_PRIMARY) prim = h;
    return TRUE;
}

static HWND child(const WCHAR *cls, DWORD st, DWORD ex, int x, int y, int w, int hgt, HFONT f) {
    HWND c = CreateWindowExW(ex, cls, 0, WS_CHILD | WS_VISIBLE | st, x, y, w, hgt, prim, 0, hi, 0);
    SendMessageW(c, WM_SETFONT, (WPARAM)f, 0);
    return c;
}

static void guard(void) {
    for (int i = 0; i < nscr; i++)
        SetWindowPos(scr[i], HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    if (GetForegroundWindow() != prim) SetForegroundWindow(prim); // nice to have, typing works anyway
    static int t;
    if (++t % 20 == 0) { // re-arm hook every 5 s, in case Windows dropped it
        HHOOK n = SetWindowsHookExW(WH_KEYBOARD_LL, hookProc, hi, 0);
        if (n) { UnhookWindowsHookEx(hook); hook = n; }
    }
    if (t % 4) return; // proc scan once a second
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe = {sizeof pe};
    for (BOOL ok = Process32FirstW(s, &pe); ok; ok = Process32NextW(s, &pe))
        if (!lstrcmpiW(pe.szExeFile, L"taskmgr.exe")) {
            HANDLE p = OpenProcess(PROCESS_TERMINATE, 0, pe.th32ProcessID);
            if (p) { TerminateProcess(p, 0); CloseHandle(p); }
        }
    CloseHandle(s);
}

static void lock(void) {
    if (locked) return;
    locked = 1;
    taskMgr(1);
    accessHotkeys(1);
    pwLen = 0; checking = 0;
    capsOn = GetKeyState(VK_CAPITAL) & 1;
    for (int i = 0; i < 256; i++) down[i] = 0;
    hook = SetWindowsHookExW(WH_KEYBOARD_LL, hookProc, hi, 0);
    nscr = 0; prim = 0;
    EnumDisplayMonitors(0, 0, monProc, 0);
    if (!prim) prim = scr[0];
    RECT r;
    GetClientRect(prim, &r);
    int cx = r.right / 2, cy = r.bottom / 2;
    SetWindowTextW(child(L"STATIC", SS_CENTER, 0, cx - S(200), cy - S(90), S(400), S(50), fBig), L"Locked");
    edit = child(L"STATIC", SS_CENTER | SS_CENTERIMAGE, 0, cx - S(150), cy - S(20), S(300), S(36), fMid);
    msgw = child(L"STATIC", SS_CENTER, 0, cx - S(150), cy + S(25), S(300), S(24), fSmall);
    SetWindowTextW(msgw, L"Type password, Enter");
    for (int i = 0; i < nscr; i++) ShowWindow(scr[i], SW_SHOW);
    SetForegroundWindow(prim);
    SetTimer(tray, 1, 250, 0);
}

static void unlock(void) {
    KillTimer(tray, 1);
    locked = 0;
    for (int i = 0; i < nscr; i++) DestroyWindow(scr[i]);
    nscr = 0; prim = edit = msgw = 0;
    UnhookWindowsHookEx(hook);
    SecureZeroMemory(pw, sizeof pw);
    pwLen = 0; checking = 0;
    accessHotkeys(0);
    taskMgr(0);
}

// ---------- tray ----------
static void changePw(void) {
    if (!prompt(L"Current password:")) return;
    int ok = checkPw(pbuf);
    SecureZeroMemory(pbuf, sizeof pbuf);
    if (!ok) { msgBox(L"Wrong password."); return; }
    if (setPassword()) msgBox(L"Password changed.");
}

static LRESULT CALLBACK trayProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == taskbarMsg) { Shell_NotifyIconW(NIM_ADD, &nid); return 0; }
    switch (m) {
    case WM_TRAY:
        if (l == WM_LBUTTONDBLCLK) lock();
        else if (l == WM_RBUTTONUP && !locked) {
            POINT p;
            GetCursorPos(&p);
            HMENU mn = CreatePopupMenu();
            AppendMenuW(mn, 0, 10, L"Lock");
            AppendMenuW(mn, 0, 11, L"Change password");
            AppendMenuW(mn, MF_SEPARATOR, 0, 0);
            AppendMenuW(mn, 0, 12, L"Exit");
            SetForegroundWindow(h);
            int c = TrackPopupMenu(mn, TPM_RETURNCMD | TPM_NONOTIFY, p.x, p.y, 0, h, 0);
            DestroyMenu(mn);
            if (c == 10) lock();
            else if (c == 11) changePw();
            else if (c == 12) PostQuitMessage(0);
        }
        return 0;
    case WM_PWKEY: if (locked) showDots(); return 0;
    case WM_PWCHK: {
        pw[pwLen] = 0;
        HANDLE t = CreateThread(0, 0, checkThread, 0, 0, 0);
        if (t) CloseHandle(t); else checking = 0;
        return 0;
    }
    case WM_PWRES:
        if (!locked) return 0;
        if (w) { unlock(); return 0; }
        SecureZeroMemory(pw, sizeof pw);
        pwLen = 0;
        showDots();
        SetWindowTextW(msgw, L"Wrong password");
        checking = 0;
        return 0;
    case WM_TIMER: guard(); return 0;
    case WM_QUERYENDSESSION: return TRUE;
    case WM_ENDSESSION: if (w) taskMgr(0); return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

// tray icon: padlock glyph from Segoe MDL2 Assets, white or black to match the taskbar
static HICON lockIcon(int sz, int dark) {
    BITMAPINFO bi = {{sizeof(BITMAPINFOHEADER), sz, -sz, 1, 32}};
    DWORD *px;
    HDC dc = CreateCompatibleDC(0);
    HBITMAP color = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&px, 0, 0);
    HGDIOBJ oldB = SelectObject(dc, color);
    HFONT f = CreateFontW(-sz, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0,
                          ANTIALIASED_QUALITY, 0, L"Segoe MDL2 Assets");
    HGDIOBJ oldF = SelectObject(dc, f);
    RECT r = {0, 0, sz, sz};
    SetTextColor(dc, RGB(255, 255, 255));
    SetBkMode(dc, TRANSPARENT);
    DrawTextW(dc, L"\xE72E", 1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOCLIP);
    GdiFlush();
    for (int i = 0; i < sz * sz; i++) { // GDI leaves alpha empty: coverage -> alpha
        DWORD a = px[i] & 0xFF;
        px[i] = (a << 24) | (dark ? 0 : 0xFFFFFF);
    }
    SelectObject(dc, oldF); SelectObject(dc, oldB);
    HBITMAP mask = CreateBitmap(sz, sz, 1, 1, 0);
    ICONINFO ii = {TRUE, 0, 0, mask, color};
    HICON icon = CreateIconIndirect(&ii);
    DeleteObject(mask); DeleteObject(color); DeleteObject(f); DeleteDC(dc);
    return icon;
}

static int lightTaskbar(void) {
    DWORD v = 0, n = sizeof v;
    RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                 L"SystemUsesLightTheme", RRF_RT_REG_DWORD, 0, &v, &n);
    return v != 0;
}

static void reg(const WCHAR *name, WNDPROC p, HBRUSH bg) {
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = p; wc.hInstance = hi; wc.lpszClassName = name;
    wc.hCursor = LoadCursorW(0, (LPCWSTR)IDC_ARROW); wc.hbrBackground = bg;
    RegisterClassW(&wc);
}

static HFONT font(int pt) {
    return CreateFontW(-MulDiv(pt, dpi, 72), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0,
                       CLEARTYPE_QUALITY, 0, L"Segoe UI");
}

int WINAPI wWinMain(HINSTANCE h, HINSTANCE p, LPWSTR cmd, int show) {
    hi = h;
    if (CreateMutexW(0, TRUE, L"Local\\TinyLockMutex") && GetLastError() == ERROR_ALREADY_EXISTS) return 0;
    SetProcessDPIAware();
    HDC dc = GetDC(0); dpi = GetDeviceCaps(dc, LOGPIXELSY); ReleaseDC(0, dc);
    fBig = font(28); fMid = font(14); fSmall = font(10);
    boxBrush = CreateSolidBrush(RGB(40, 40, 40));
    taskMgr(0); // clean up after crash

    GetEnvironmentVariableW(L"APPDATA", pwDir, MAX_PATH);
    lstrcatW(pwDir, L"\\lock");
    lstrcpyW(pwPath, pwDir);
    lstrcatW(pwPath, L"\\pw.dat");

    reg(L"LkPrompt", promptProc, (HBRUSH)(COLOR_BTNFACE + 1));
    reg(L"LkScreen", scrProc, (HBRUSH)GetStockObject(BLACK_BRUSH));
    reg(L"LkTray", trayProc, 0);

    if (GetFileAttributesW(pwPath) == INVALID_FILE_ATTRIBUTES && !setPassword()) return 0;

    tray = CreateWindowW(L"LkTray", 0, 0, 0, 0, 0, 0, 0, 0, hi, 0);
    taskbarMsg = RegisterWindowMessageW(L"TaskbarCreated");
    nid.cbSize = sizeof nid; nid.hWnd = tray; nid.uID = 1;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY;
    nid.hIcon = lockIcon(GetSystemMetrics(SM_CXSMICON), lightTaskbar());
    lstrcpyW(nid.szTip, L"Lock (double-click)");
    Shell_NotifyIconW(NIM_ADD, &nid);

    // free startup memory
    SetProcessWorkingSetSize(GetCurrentProcess(), (SIZE_T)-1, (SIZE_T)-1);

    for (WCHAR *c = cmd; *c; c++)
        if (c[0] == '-' && c[1] == '-' && c[2] == 'l') { lock(); break; }

    MSG m;
    while (GetMessageW(&m, 0, 0, 0)) { TranslateMessage(&m); DispatchMessageW(&m); }
    if (locked) unlock();
    Shell_NotifyIconW(NIM_DELETE, &nid);
    return 0;
}

// no C runtime: own entry + memset/memcpy the compiler may emit
void *memset(void *d, int c, size_t n) { volatile char *p = d; while (n--) *p++ = (char)c; return d; }
void *memcpy(void *d, const void *s, size_t n) { char *a = d; const char *b = s; while (n--) *a++ = *b++; return d; }
void entry(void) { ExitProcess(wWinMain(GetModuleHandleW(0), 0, GetCommandLineW(), SW_SHOWDEFAULT)); }
