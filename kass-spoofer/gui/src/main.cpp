#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <cstdio>
#include <string>

#include "ioctl.h"

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

/* ------------------------------------------------------------------ */
/*  Constants                                                          */
/* ------------------------------------------------------------------ */

#define WND_CLASS   L"KassSpooferGUI"
#define WND_TITLE   L"Kass Spoofer"
#define WND_W       520
#define WND_H       640

#define IDC_BTN_SPOOF     101
#define IDC_BTN_REVERT    102
#define IDC_BTN_REGEN     103
#define IDC_STATUS_LABEL  104
#define IDC_VALUES_TEXT   105
#define IDC_SUBSYS_TEXT   106
#define IDC_TIMER_REFRESH 1

/* Colors */
#define CLR_BG          RGB(24, 24, 32)
#define CLR_PANEL       RGB(32, 34, 44)
#define CLR_TEXT        RGB(220, 220, 230)
#define CLR_DIM         RGB(120, 125, 140)
#define CLR_GREEN       RGB(80, 220, 120)
#define CLR_RED         RGB(220, 80, 80)
#define CLR_ACCENT      RGB(100, 140, 255)
#define CLR_BTN_SPOOF   RGB(60, 180, 100)
#define CLR_BTN_REVERT  RGB(200, 70, 70)
#define CLR_BTN_REGEN   RGB(80, 120, 220)

/* ------------------------------------------------------------------ */
/*  Driver communication (inline — reuses shared ioctl.h)              */
/* ------------------------------------------------------------------ */

static const wchar_t* DRIVER_PATH_MARKER = L"C:\\hwid-shield\\kass-spoofer\\kass_active.marker";

static HANDLE g_hDevice = INVALID_HANDLE_VALUE;
static bool g_Active = false;
static KASS_STATUS g_Status = {};
static wchar_t g_DriverPath[MAX_PATH] = {};

static bool OpenDevice()
{
    if (g_hDevice != INVALID_HANDLE_VALUE) return true;
    g_hDevice = CreateFileW(KASS_WIN32_NAME, GENERIC_READ | GENERIC_WRITE,
                            0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    return g_hDevice != INVALID_HANDLE_VALUE;
}

static void CloseDevice()
{
    if (g_hDevice != INVALID_HANDLE_VALUE) {
        CloseHandle(g_hDevice);
        g_hDevice = INVALID_HANDLE_VALUE;
    }
}

static bool SendIoctl(ULONG code, void* in, ULONG inSz, void* out, ULONG outSz)
{
    DWORD ret = 0;
    return DeviceIoControl(g_hDevice, code, in, inSz, out, outSz, &ret, nullptr) != FALSE;
}

static bool ServiceExists()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, L"KassMonitor", SERVICE_QUERY_STATUS);
    bool exists = svc != nullptr;
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return exists;
}

static bool InstallService()
{
    if (g_DriverPath[0] == L'\0') return false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) return false;
    SC_HANDLE svc = CreateServiceW(scm, L"KassMonitor", L"System Hardware Monitor",
        SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
        SERVICE_ERROR_NORMAL, g_DriverPath, nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!svc && GetLastError() == ERROR_SERVICE_EXISTS) {
        CloseServiceHandle(scm);
        return true;
    }
    bool ok = svc != nullptr;
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

static bool StartDriver()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, L"KassMonitor", SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc) { CloseServiceHandle(scm); return false; }

    SERVICE_STATUS ss{};
    QueryServiceStatus(svc, &ss);
    if (ss.dwCurrentState == SERVICE_RUNNING) {
        CloseServiceHandle(svc); CloseServiceHandle(scm);
        return true;
    }

    BOOL ok = StartServiceW(svc, 0, nullptr);
    if (!ok && GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) ok = TRUE;
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok != FALSE;
}

static bool StopDriver()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, L"KassMonitor", SERVICE_STOP);
    if (!svc) { CloseServiceHandle(scm); return false; }
    SERVICE_STATUS ss{};
    ControlService(svc, SERVICE_CONTROL_STOP, &ss);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return true;
}

static void WriteMarker()
{
    HANDLE h = CreateFileW(DRIVER_PATH_MARKER, GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN, nullptr);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

static void DeleteMarker()
{
    DeleteFileW(DRIVER_PATH_MARKER);
}

static bool MarkerExists()
{
    return GetFileAttributesW(DRIVER_PATH_MARKER) != INVALID_FILE_ATTRIBUTES;
}

static void CleanupOnStart()
{
    if (MarkerExists()) {
        if (OpenDevice()) {
            SendIoctl(IOCTL_KASS_SHUTDOWN, nullptr, 0, nullptr, 0);
            CloseDevice();
        }
        StopDriver();
        DeleteMarker();
    }
}

static bool DoSpoof()
{
    if (!ServiceExists()) {
        if (!InstallService()) return false;
    }
    if (!StartDriver()) return false;
    if (!OpenDevice()) return false;

    KASS_CONFIG cfg{};
    cfg.Magic = KASS_MAGIC;
    cfg.Version = (KASS_VERSION_MAJOR << 16) | KASS_VERSION_MINOR;
    cfg.Flags = KASS_FLAG_ALL;
    cfg.Seed = 0;

    if (!SendIoctl(IOCTL_KASS_INITIALIZE, &cfg, sizeof(cfg), nullptr, 0))
        return false;

    WriteMarker();
    g_Active = true;
    return true;
}

static bool DoRevert()
{
    if (g_hDevice != INVALID_HANDLE_VALUE)
        SendIoctl(IOCTL_KASS_SHUTDOWN, nullptr, 0, nullptr, 0);
    CloseDevice();
    StopDriver();
    DeleteMarker();
    g_Active = false;
    memset(&g_Status, 0, sizeof(g_Status));
    return true;
}

static bool DoRegen()
{
    if (!g_Active || g_hDevice == INVALID_HANDLE_VALUE) return false;
    return SendIoctl(IOCTL_KASS_REGENERATE, nullptr, 0, nullptr, 0);
}

static bool RefreshStatus()
{
    if (!g_Active) return false;
    if (g_hDevice == INVALID_HANDLE_VALUE && !OpenDevice()) return false;
    return SendIoctl(IOCTL_KASS_GET_STATUS, nullptr, 0, &g_Status, sizeof(g_Status));
}

/* ------------------------------------------------------------------ */
/*  GUI helpers                                                        */
/* ------------------------------------------------------------------ */

static HFONT g_FontTitle, g_FontBody, g_FontMono, g_FontBtn;
static HBRUSH g_BrBg, g_BrPanel;

static void CreateFonts()
{
    g_FontTitle = CreateFontW(-20, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET,
        0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    g_FontBody = CreateFontW(-14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
        0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    g_FontMono = CreateFontW(-13, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
        0, 0, CLEARTYPE_QUALITY, 0, L"Consolas");
    g_FontBtn = CreateFontW(-15, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET,
        0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
}

struct OwnerBtn {
    HWND hwnd;
    int id;
    COLORREF bg;
    const wchar_t* text;
};

static OwnerBtn g_Btns[3];
static int g_BtnCount = 0;

static HWND CreateBtn(HWND parent, int id, const wchar_t* text, int x, int y, int w, int h, COLORREF bg)
{
    HWND btn = CreateWindowW(L"BUTTON", text,
        WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
        x, y, w, h, parent, (HMENU)(INT_PTR)id, nullptr, nullptr);
    g_Btns[g_BtnCount++] = { btn, id, bg, text };
    return btn;
}

static void DrawButton(LPDRAWITEMSTRUCT di)
{
    for (int i = 0; i < g_BtnCount; i++) {
        if (di->CtlID == (UINT)g_Btns[i].id) {
            COLORREF bg = g_Btns[i].bg;
            if (di->itemState & ODS_SELECTED) {
                bg = RGB(GetRValue(bg)*3/4, GetGValue(bg)*3/4, GetBValue(bg)*3/4);
            }
            HBRUSH br = CreateSolidBrush(bg);
            HPEN pen = CreatePen(PS_SOLID, 1, bg);
            SelectObject(di->hDC, br);
            SelectObject(di->hDC, pen);
            RoundRect(di->hDC, di->rcItem.left, di->rcItem.top,
                      di->rcItem.right, di->rcItem.bottom, 12, 12);

            SetBkMode(di->hDC, TRANSPARENT);
            SetTextColor(di->hDC, RGB(255, 255, 255));
            SelectObject(di->hDC, g_FontBtn);
            DrawTextW(di->hDC, g_Btns[i].text, -1, &di->rcItem,
                      DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            DeleteObject(br);
            DeleteObject(pen);
            break;
        }
    }
}

/* ------------------------------------------------------------------ */
/*  Custom paint                                                       */
/* ------------------------------------------------------------------ */

static void PaintStatus(HDC hdc, RECT* rc)
{
    SetBkMode(hdc, TRANSPARENT);

    /* Title */
    SelectObject(hdc, g_FontTitle);
    SetTextColor(hdc, CLR_TEXT);
    RECT rTitle = { 30, 20, rc->right - 30, 55 };
    DrawTextW(hdc, L"Kass Spoofer", -1, &rTitle, DT_LEFT | DT_SINGLELINE);

    /* Status indicator */
    HBRUSH dot = CreateSolidBrush(g_Active ? CLR_GREEN : CLR_RED);
    SelectObject(hdc, dot);
    SelectObject(hdc, GetStockObject(NULL_PEN));
    Ellipse(hdc, 30, 70, 44, 84);
    DeleteObject(dot);

    SelectObject(hdc, g_FontBody);
    SetTextColor(hdc, g_Active ? CLR_GREEN : CLR_RED);
    RECT rSt = { 52, 68, 300, 88 };
    DrawTextW(hdc, g_Active ? L"ACTIVE" : L"INACTIVE", -1, &rSt, DT_LEFT | DT_SINGLELINE);

    if (g_Active && g_Status.Active) {
        /* Subsystem panel */
        HBRUSH panelBr = CreateSolidBrush(CLR_PANEL);
        RECT rPanel = { 20, 160, rc->right - 20, 290 };
        FillRect(hdc, &rPanel, panelBr);
        DeleteObject(panelBr);

        SelectObject(hdc, g_FontBody);
        SetTextColor(hdc, CLR_DIM);
        RECT rH = { 30, 165, 300, 185 };
        DrawTextW(hdc, L"SUBSYSTEMS", -1, &rH, DT_LEFT | DT_SINGLELINE);

        const wchar_t* names[] = { L"Storage", L"SMBIOS", L"Network", L"Registry", L"GPU" };
        for (int i = 0; i < 5; i++) {
            int y = 190 + i * 19;
            COLORREF clr = (g_Status.SubsystemStatus[i] == KASS_SUB_ACTIVE) ? CLR_GREEN :
                           (g_Status.SubsystemStatus[i] == KASS_SUB_ERROR) ? CLR_RED : CLR_DIM;
            HBRUSH sDot = CreateSolidBrush(clr);
            SelectObject(hdc, sDot);
            Ellipse(hdc, 36, y + 3, 46, y + 13);
            DeleteObject(sDot);

            SetTextColor(hdc, CLR_TEXT);
            RECT rN = { 54, y, 200, y + 18 };
            DrawTextW(hdc, names[i], -1, &rN, DT_LEFT | DT_SINGLELINE);
        }

        /* Intercept count */
        SetTextColor(hdc, CLR_ACCENT);
        wchar_t icBuf[64];
        _snwprintf_s(icBuf, 64, L"Intercepts: %u", g_Status.InterceptCount);
        RECT rIc = { rc->right - 200, 165, rc->right - 30, 185 };
        DrawTextW(hdc, icBuf, -1, &rIc, DT_RIGHT | DT_SINGLELINE);

        /* Spoofed values panel */
        panelBr = CreateSolidBrush(CLR_PANEL);
        RECT rVPanel = { 20, 300, rc->right - 20, 580 };
        FillRect(hdc, &rVPanel, panelBr);
        DeleteObject(panelBr);

        SetTextColor(hdc, CLR_DIM);
        RECT rVH = { 30, 305, 300, 325 };
        DrawTextW(hdc, L"SPOOFED VALUES", -1, &rVH, DT_LEFT | DT_SINGLELINE);

        SelectObject(hdc, g_FontMono);
        SetTextColor(hdc, CLR_TEXT);

        struct { wchar_t value[128]; } rows[9];
        memset(rows, 0, sizeof(rows));

        /* Format values */
        MultiByteToWideChar(CP_ACP, 0, g_Status.DiskSerial, -1, rows[0].value, 128);

        _snwprintf_s(rows[1].value, 128,
            L"%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
            g_Status.BiosUuid[0], g_Status.BiosUuid[1], g_Status.BiosUuid[2], g_Status.BiosUuid[3],
            g_Status.BiosUuid[4], g_Status.BiosUuid[5], g_Status.BiosUuid[6], g_Status.BiosUuid[7],
            g_Status.BiosUuid[8], g_Status.BiosUuid[9], g_Status.BiosUuid[10], g_Status.BiosUuid[11],
            g_Status.BiosUuid[12], g_Status.BiosUuid[13], g_Status.BiosUuid[14], g_Status.BiosUuid[15]);

        _snwprintf_s(rows[2].value, 128, L"%02X:%02X:%02X:%02X:%02X:%02X",
            g_Status.MacAddress[0], g_Status.MacAddress[1], g_Status.MacAddress[2],
            g_Status.MacAddress[3], g_Status.MacAddress[4], g_Status.MacAddress[5]);

        wcsncpy_s(rows[3].value, 128, g_Status.GpuHardwareId, _TRUNCATE);
        _snwprintf_s(rows[4].value, 128, L"0x%08X", g_Status.EdidSerial);
        MultiByteToWideChar(CP_ACP, 0, g_Status.RamSerial, -1, rows[5].value, 128);
        _snwprintf_s(rows[6].value, 128, L"0x%016llX", g_Status.NtfsSerial);
        MultiByteToWideChar(CP_ACP, 0, g_Status.InstallDate, -1, rows[7].value, 128);
        MultiByteToWideChar(CP_ACP, 0, g_Status.MachineGuid, -1, rows[8].value, 128);

        const wchar_t* labels[] = {
            L"Disk Serial", L"BIOS UUID", L"MAC Address", L"GPU ID", L"EDID Serial",
            L"RAM Serial", L"NTFS Serial", L"Install Date", L"Machine GUID"
        };

        for (int i = 0; i < 9; i++) {
            int y = 330 + i * 27;
            SetTextColor(hdc, CLR_DIM);
            SelectObject(hdc, g_FontBody);
            RECT rL = { 30, y, 150, y + 20 };
            DrawTextW(hdc, labels[i], -1, &rL, DT_LEFT | DT_SINGLELINE);

            SetTextColor(hdc, CLR_TEXT);
            SelectObject(hdc, g_FontMono);
            RECT rV = { 155, y, rc->right - 30, y + 20 };
            DrawTextW(hdc, rows[i].value, -1, &rV, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
    }
}

/* ------------------------------------------------------------------ */
/*  Window procedure                                                   */
/* ------------------------------------------------------------------ */

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE:
        g_BrBg = CreateSolidBrush(CLR_BG);
        g_BrPanel = CreateSolidBrush(CLR_PANEL);
        CreateFonts();

        CreateBtn(hwnd, IDC_BTN_SPOOF,  L"  SPOOF  ",  30, 100, 140, 42, CLR_BTN_SPOOF);
        CreateBtn(hwnd, IDC_BTN_REVERT, L"  REVERT  ", 185, 100, 140, 42, CLR_BTN_REVERT);
        CreateBtn(hwnd, IDC_BTN_REGEN,  L"  REGEN  ",  340, 100, 140, 42, CLR_BTN_REGEN);

        CleanupOnStart();
        SetTimer(hwnd, IDC_TIMER_REFRESH, 2000, nullptr);
        return 0;

    case WM_TIMER:
        if (wp == IDC_TIMER_REFRESH && g_Active) {
            RefreshStatus();
            InvalidateRect(hwnd, nullptr, TRUE);
        }
        return 0;

    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDC_BTN_SPOOF:
            if (!g_Active) {
                if (DoSpoof()) {
                    RefreshStatus();
                    InvalidateRect(hwnd, nullptr, TRUE);
                } else {
                    MessageBoxW(hwnd, L"Failed to activate spoofing.\n\nMake sure:\n"
                        L"1. Running as Administrator\n"
                        L"2. Test signing is enabled\n"
                        L"3. kass.sys is at the expected path",
                        L"Error", MB_ICONERROR);
                }
            }
            break;
        case IDC_BTN_REVERT:
            if (g_Active) {
                DoRevert();
                InvalidateRect(hwnd, nullptr, TRUE);
            }
            break;
        case IDC_BTN_REGEN:
            if (g_Active) {
                DoRegen();
                RefreshStatus();
                InvalidateRect(hwnd, nullptr, TRUE);
            }
            break;
        }
        return 0;

    case WM_DRAWITEM:
        DrawButton((LPDRAWITEMSTRUCT)lp);
        return TRUE;

    case WM_CTLCOLORSTATIC:
        SetBkColor((HDC)wp, CLR_BG);
        SetTextColor((HDC)wp, CLR_TEXT);
        return (LRESULT)g_BrBg;

    case WM_ERASEBKGND: {
        HDC hdc = (HDC)wp;
        RECT rc;
        GetClientRect(hwnd, &rc);
        FillRect(hdc, &rc, g_BrBg);
        return 1;
    }

    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        PaintStatus(hdc, &rc);
        EndPaint(hwnd, &ps);
        return 0;
    }

    case WM_QUERYENDSESSION:
    case WM_ENDSESSION:
        if (g_Active) DoRevert();
        return TRUE;

    case WM_CLOSE:
        if (g_Active) DoRevert();
        DestroyWindow(hwnd);
        return 0;

    case WM_DESTROY:
        KillTimer(hwnd, IDC_TIMER_REFRESH);
        DeleteObject(g_BrBg);
        DeleteObject(g_BrPanel);
        DeleteObject(g_FontTitle);
        DeleteObject(g_FontBody);
        DeleteObject(g_FontMono);
        DeleteObject(g_FontBtn);
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcW(hwnd, msg, wp, lp);
}

/* ------------------------------------------------------------------ */
/*  Entry point                                                        */
/* ------------------------------------------------------------------ */

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR lpCmd, int nShow)
{
    /* Find kass.sys relative to this exe */
    wchar_t exePath[MAX_PATH];
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    wchar_t* lastSlash = wcsrchr(exePath, L'\\');
    if (lastSlash) *(lastSlash + 1) = L'\0';
    _snwprintf_s(g_DriverPath, MAX_PATH, L"%skass.sys", exePath);

    /* If kass.sys not next to exe, check the standard build output */
    if (GetFileAttributesW(g_DriverPath) == INVALID_FILE_ATTRIBUTES) {
        wcscpy_s(g_DriverPath, L"C:\\hwid-shield\\kass-spoofer\\bin\\Release\\x64\\kass.sys");
    }

    InitCommonControls();

    WNDCLASSEXW wc = {};
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = WndProc;
    wc.hInstance     = hInst;
    wc.hCursor       = LoadCursor(nullptr, IDC_ARROW);
    wc.lpszClassName = WND_CLASS;
    wc.hbrBackground = nullptr;
    wc.hIcon         = LoadIcon(nullptr, IDI_SHIELD);
    wc.hIconSm       = LoadIcon(nullptr, IDI_SHIELD);
    RegisterClassExW(&wc);

    int sX = (GetSystemMetrics(SM_CXSCREEN) - WND_W) / 2;
    int sY = (GetSystemMetrics(SM_CYSCREEN) - WND_H) / 2;

    HWND hwnd = CreateWindowExW(0, WND_CLASS, WND_TITLE,
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        sX, sY, WND_W, WND_H, nullptr, nullptr, hInst, nullptr);

    ShowWindow(hwnd, nShow);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    return (int)msg.wParam;
}
