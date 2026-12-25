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
#include <cstring>
#include <string>
#include <vector>
#include <thread>

#include "ioctl.h"
#include "cleaner.h"

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

/* ================================================================== */
/*  Constants & IDs                                                    */
/* ================================================================== */

#define WND_CLASS   L"KassSpooferGUI"
#define WND_TITLE   L"Kass Spoofer v2.0"
#define WND_W       700
#define WND_H       720

#define IDC_TAB          100
#define IDC_BTN_SPOOF    101
#define IDC_BTN_REVERT   102
#define IDC_BTN_REGEN    103
#define IDC_BTN_STOP     104
#define IDC_BTN_CLEAN    110
#define IDC_PROGRESS     120
#define IDC_TIMER        200
#define IDC_STATUS       300
#define IDC_LISTVIEW     400

#define TAB_DASHBOARD    0
#define TAB_BEFOREAFTER  1
#define TAB_CLEANER      2
#define TAB_LOGS         3

/* ================================================================== */
/*  Dark theme colors                                                  */
/* ================================================================== */

#define CLR_BG          RGB(18, 18, 24)
#define CLR_PANEL       RGB(28, 28, 38)
#define CLR_BORDER      RGB(45, 45, 60)
#define CLR_TEXT         RGB(220, 220, 230)
#define CLR_DIM         RGB(120, 120, 140)
#define CLR_ACCENT       RGB(80, 140, 255)
#define CLR_GREEN        RGB(50, 205, 100)
#define CLR_RED          RGB(220, 60, 60)
#define CLR_ORANGE       RGB(255, 165, 0)
#define CLR_BTN          RGB(40, 100, 220)
#define CLR_BTN_HOVER    RGB(55, 120, 240)
#define CLR_BTN_DANGER   RGB(180, 50, 50)
#define CLR_TAB_ACTIVE   RGB(80, 140, 255)
#define CLR_TAB_INACTIVE RGB(50, 50, 65)
#define CLR_HEADER       RGB(140, 180, 255)

/* ================================================================== */
/*  Globals                                                            */
/* ================================================================== */

static HWND    g_hWnd       = NULL;
static HWND    g_hTab       = NULL;
static HWND    g_hProgress  = NULL;
static HWND    g_hStatus    = NULL;
static HANDLE  g_hDevice    = INVALID_HANDLE_VALUE;
static HFONT   g_hFont      = NULL;
static HFONT   g_hFontBold  = NULL;
static HFONT   g_hFontSmall = NULL;
static HFONT   g_hFontMono  = NULL;
static HBRUSH  g_hBrBg      = NULL;
static HBRUSH  g_hBrPanel   = NULL;
static int     g_CurrentTab  = TAB_DASHBOARD;
static BOOL    g_Active      = FALSE;
static KASS_STATUS g_Status  = {};

/* Cleaner state */
static std::vector<bool> g_CleanerEnabled;
static bool g_CleanerRunning = false;
static int  g_CleanerProgress = 0;
static wchar_t g_CleanerStatus[256] = L"Ready";

/* Log buffer */
static std::vector<std::wstring> g_Logs;

/* Before/after data */
static kass::SystemCleaner::HardwareIds g_OriginalIds = {};
static bool g_OriginalIdsRead = false;

/* Dirty shutdown marker */
static const wchar_t* DIRTY_FILE = L"C:\\ProgramData\\KassSpoofer\\dirty.flag";

/* ================================================================== */
/*  Driver communication                                               */
/* ================================================================== */

static bool OpenDriver()
{
    if (g_hDevice != INVALID_HANDLE_VALUE) return true;
    g_hDevice = CreateFileW(KASS_WIN32_NAME, GENERIC_READ | GENERIC_WRITE,
                            0, NULL, OPEN_EXISTING, 0, NULL);
    return g_hDevice != INVALID_HANDLE_VALUE;
}

static void CloseDriver()
{
    if (g_hDevice != INVALID_HANDLE_VALUE) {
        CloseHandle(g_hDevice);
        g_hDevice = INVALID_HANDLE_VALUE;
    }
}

static bool SendIoctl(ULONG code, void* in, ULONG inSz,
                      void* out, ULONG outSz, ULONG* ret = NULL)
{
    DWORD r = 0;
    BOOL ok = DeviceIoControl(g_hDevice, code, in, inSz, out, outSz, &r, NULL);
    if (ret) *ret = r;
    return ok != FALSE;
}

#define IOCTL_KASS_CLEAN_TRACES \
    CTL_CODE(KASS_DEVICE_TYPE, 0x811, METHOD_BUFFERED, FILE_ANY_ACCESS)

static bool DoCleanTraces()
{
    if (g_hDevice == INVALID_HANDLE_VALUE) return false;
    return SendIoctl(IOCTL_KASS_CLEAN_TRACES, NULL, 0, NULL, 0);
}

static bool DoSpoof()
{
    if (!OpenDriver()) return false;
    KASS_CONFIG cfg = {};
    cfg.Magic   = KASS_MAGIC;
    cfg.Version = (KASS_VERSION_MAJOR << 16) | KASS_VERSION_MINOR;
    cfg.Flags   = KASS_FLAG_ALL;
    cfg.Seed    = 0;
    return SendIoctl(IOCTL_KASS_INITIALIZE, &cfg, sizeof(cfg), NULL, 0);
}

static bool DoRevert()
{
    if (g_hDevice == INVALID_HANDLE_VALUE) return false;
    return SendIoctl(IOCTL_KASS_SHUTDOWN, NULL, 0, NULL, 0);
}

static bool DoRegen()
{
    if (g_hDevice == INVALID_HANDLE_VALUE) return false;
    return SendIoctl(IOCTL_KASS_REGENERATE, NULL, 0, NULL, 0);
}

static bool DoGetStatus()
{
    if (g_hDevice == INVALID_HANDLE_VALUE) return false;
    ULONG bytes = 0;
    return SendIoctl(IOCTL_KASS_GET_STATUS, NULL, 0, &g_Status, sizeof(g_Status), &bytes);
}

static void AddLog(const wchar_t* fmt, ...)
{
    wchar_t buf[512];
    va_list args;
    va_start(args, fmt);
    vswprintf_s(buf, fmt, args);
    va_end(args);

    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t line[600];
    swprintf_s(line, L"[%02d:%02d:%02d] %s", st.wHour, st.wMinute, st.wSecond, buf);
    g_Logs.push_back(line);
    if (g_Logs.size() > 500) g_Logs.erase(g_Logs.begin());
}

/* ================================================================== */
/*  Drawing helpers                                                    */
/* ================================================================== */

static void FillRect2(HDC hdc, int x, int y, int w, int h, COLORREF clr)
{
    RECT r = { x, y, x + w, y + h };
    HBRUSH br = CreateSolidBrush(clr);
    FillRect(hdc, &r, br);
    DeleteObject(br);
}

static void DrawRoundPanel(HDC hdc, int x, int y, int w, int h)
{
    HBRUSH br = CreateSolidBrush(CLR_PANEL);
    HPEN pen = CreatePen(PS_SOLID, 1, CLR_BORDER);
    HGDIOBJ oldBr = SelectObject(hdc, br);
    HGDIOBJ oldPen = SelectObject(hdc, pen);
    RoundRect(hdc, x, y, x + w, y + h, 8, 8);
    SelectObject(hdc, oldBr);
    SelectObject(hdc, oldPen);
    DeleteObject(br);
    DeleteObject(pen);
}

static void DrawText2(HDC hdc, int x, int y, const wchar_t* text,
                      COLORREF clr, HFONT font = NULL)
{
    SetTextColor(hdc, clr);
    SetBkMode(hdc, TRANSPARENT);
    if (font) SelectObject(hdc, font);
    TextOutW(hdc, x, y, text, (int)wcslen(text));
}

static void DrawStatusDot(HDC hdc, int x, int y, COLORREF clr)
{
    HBRUSH br = CreateSolidBrush(clr);
    HGDIOBJ old = SelectObject(hdc, br);
    Ellipse(hdc, x, y, x + 10, y + 10);
    SelectObject(hdc, old);
    DeleteObject(br);
}

static void DrawButton(HDC hdc, int x, int y, int w, int h,
                       const wchar_t* label, COLORREF bg)
{
    HBRUSH br = CreateSolidBrush(bg);
    HPEN pen = CreatePen(PS_SOLID, 1, bg);
    HGDIOBJ oldBr = SelectObject(hdc, br);
    HGDIOBJ oldPen = SelectObject(hdc, pen);
    RoundRect(hdc, x, y, x + w, y + h, 6, 6);
    SelectObject(hdc, oldBr);
    SelectObject(hdc, oldPen);
    DeleteObject(br);
    DeleteObject(pen);

    SetTextColor(hdc, RGB(255, 255, 255));
    SetBkMode(hdc, TRANSPARENT);
    SelectObject(hdc, g_hFontBold);
    RECT r = { x, y, x + w, y + h };
    DrawTextW(hdc, label, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

static void DrawProgressBar(HDC hdc, int x, int y, int w, int h, int percent)
{
    FillRect2(hdc, x, y, w, h, CLR_BORDER);
    if (percent > 0) {
        int filled = (w * percent) / 100;
        FillRect2(hdc, x, y, filled, h, CLR_ACCENT);
    }
}

/* ================================================================== */
/*  Tab content renderers                                              */
/* ================================================================== */

static void DrawDashboard(HDC hdc, RECT* rc)
{
    int x = rc->left + 20, y = rc->top + 10;

    /* Title */
    DrawText2(hdc, x, y, L"SUBSYSTEM STATUS", CLR_HEADER, g_hFontBold);
    y += 30;

    DrawRoundPanel(hdc, x, y, rc->right - rc->left - 40, 130);

    static const wchar_t* names[] = {
        L"Storage", L"SMBIOS", L"Network", L"Registry", L"GPU",
        L"WMI Hook", L"DKOM", L"EFI Spoof"
    };

    int px = x + 15, py = y + 12;
    for (int i = 0; i < 8; i++) {
        COLORREF dotClr;
        if (i < 5) {
            ULONG bit = 1u << i;
            dotClr = (g_Status.Active && (g_Status.Flags & bit)) ? CLR_GREEN :
                     (g_Status.Active ? CLR_RED : CLR_DIM);
        } else {
            dotClr = g_Status.Active ? CLR_GREEN : CLR_DIM;
        }
        DrawStatusDot(hdc, px, py + 2, dotClr);
        DrawText2(hdc, px + 16, py, names[i], CLR_TEXT, g_hFont);

        if (i == 3) { px = x + 15 + 300; py = y + 12; }
        else py += 26;
    }

    y += 145;

    /* Intercept counter + status */
    DrawRoundPanel(hdc, x, y, rc->right - rc->left - 40, 50);
    wchar_t buf[128];
    swprintf_s(buf, L"Intercepts: %u", g_Status.InterceptCount);
    DrawText2(hdc, x + 15, y + 8, buf, CLR_ACCENT, g_hFontBold);
    DrawText2(hdc, x + 15, y + 28, g_Status.Active ? L"Spoofing ACTIVE" : L"Spoofing INACTIVE",
              g_Status.Active ? CLR_GREEN : CLR_DIM, g_hFont);
    y += 65;

    /* Spoofed values preview */
    DrawText2(hdc, x, y, L"SPOOFED VALUES", CLR_HEADER, g_hFontBold);
    y += 25;
    DrawRoundPanel(hdc, x, y, rc->right - rc->left - 40, 170);

    int vx = x + 15, vy = y + 10;
    char rowValues[6][80] = {};

    sprintf_s(rowValues[0], "%s", g_Status.DiskSerial);
    sprintf_s(rowValues[1], "%02X:%02X:%02X:%02X:%02X:%02X",
        g_Status.MacAddress[0], g_Status.MacAddress[1], g_Status.MacAddress[2],
        g_Status.MacAddress[3], g_Status.MacAddress[4], g_Status.MacAddress[5]);
    sprintf_s(rowValues[2], "%02X%02X%02X%02X-%02X%02X-%02X%02X",
        g_Status.BiosUuid[0], g_Status.BiosUuid[1], g_Status.BiosUuid[2],
        g_Status.BiosUuid[3], g_Status.BiosUuid[4], g_Status.BiosUuid[5],
        g_Status.BiosUuid[6], g_Status.BiosUuid[7]);
    sprintf_s(rowValues[3], "0x%08X", g_Status.EdidSerial);
    sprintf_s(rowValues[4], "%s", g_Status.RamSerial);
    sprintf_s(rowValues[5], "%s", g_Status.MachineGuid);

    static const wchar_t* labels[] = {
        L"Disk Serial", L"MAC Address", L"BIOS UUID",
        L"EDID Serial", L"RAM Serial", L"Machine GUID"
    };
    for (int i = 0; i < 6; i++) {
        DrawText2(hdc, vx, vy, labels[i], CLR_DIM, g_hFont);
        wchar_t wval[128];
        MultiByteToWideChar(CP_UTF8, 0, rowValues[i], -1, wval, 128);
        DrawText2(hdc, vx + 130, vy, wval, CLR_TEXT, g_hFontMono);
        vy += 24;
    }
}

static void DrawBeforeAfter(HDC hdc, RECT* rc)
{
    int x = rc->left + 20, y = rc->top + 10;

    DrawText2(hdc, x, y, L"HARDWARE ID COMPARISON", CLR_HEADER, g_hFontBold);
    y += 30;

    DrawRoundPanel(hdc, x, y, rc->right - rc->left - 40, 30);
    DrawText2(hdc, x + 15, y + 7, L"IDENTIFIER", CLR_DIM, g_hFontBold);
    DrawText2(hdc, x + 170, y + 7, L"ORIGINAL", CLR_DIM, g_hFontBold);
    DrawText2(hdc, x + 420, y + 7, L"SPOOFED", CLR_DIM, g_hFontBold);
    y += 35;

    struct Row {
        const wchar_t* label;
        char original[80];
        char spoofed[80];
    } rows[] = {
        { L"Disk Serial",   "", "" },
        { L"MAC Address",   "", "" },
        { L"BIOS UUID",     "", "" },
        { L"EDID Serial",   "", "" },
        { L"RAM Serial",    "", "" },
        { L"NTFS Serial",   "", "" },
        { L"Install Date",  "", "" },
        { L"Machine GUID",  "", "" },
    };

    /* Fill original values */
    strncpy_s(rows[0].original, g_OriginalIds.machineGuid[0] ?
        "(cached at startup)" : "N/A", 79);
    strncpy_s(rows[1].original, g_OriginalIds.macAddress, 79);
    strncpy_s(rows[2].original, g_OriginalIds.biosUuid, 79);
    strncpy_s(rows[3].original, g_OriginalIds.edidSerial, 79);
    strncpy_s(rows[4].original, g_OriginalIds.ramSerial, 79);
    strncpy_s(rows[5].original, g_OriginalIds.ntfsSerial, 79);
    strncpy_s(rows[6].original, g_OriginalIds.installDate, 79);
    strncpy_s(rows[7].original, g_OriginalIds.machineGuid, 79);

    /* Fill spoofed values */
    strncpy_s(rows[0].spoofed, g_Status.DiskSerial, 79);
    sprintf_s(rows[1].spoofed, "%02X:%02X:%02X:%02X:%02X:%02X",
        g_Status.MacAddress[0], g_Status.MacAddress[1], g_Status.MacAddress[2],
        g_Status.MacAddress[3], g_Status.MacAddress[4], g_Status.MacAddress[5]);
    sprintf_s(rows[2].spoofed, "%02X%02X%02X%02X-%02X%02X-%02X%02X",
        g_Status.BiosUuid[0], g_Status.BiosUuid[1], g_Status.BiosUuid[2],
        g_Status.BiosUuid[3], g_Status.BiosUuid[4], g_Status.BiosUuid[5],
        g_Status.BiosUuid[6], g_Status.BiosUuid[7]);
    sprintf_s(rows[3].spoofed, "0x%08X", g_Status.EdidSerial);
    strncpy_s(rows[4].spoofed, g_Status.RamSerial, 79);
    sprintf_s(rows[5].spoofed, "0x%016llX", g_Status.NtfsSerial);
    strncpy_s(rows[6].spoofed, g_Status.InstallDate, 79);
    strncpy_s(rows[7].spoofed, g_Status.MachineGuid, 79);

    int panelH = 8 * 32 + 10;
    DrawRoundPanel(hdc, x, y, rc->right - rc->left - 40, panelH);

    for (int i = 0; i < 8; i++) {
        int ry = y + 8 + i * 32;
        COLORREF rowBg = (i % 2 == 0) ? CLR_PANEL : RGB(32, 32, 44);
        if (i % 2 == 1)
            FillRect2(hdc, x + 2, ry - 2, rc->right - rc->left - 44, 30, rowBg);

        DrawText2(hdc, x + 15, ry + 4, rows[i].label, CLR_ACCENT, g_hFontBold);

        wchar_t wOrig[128], wSpoof[128];
        MultiByteToWideChar(CP_UTF8, 0, rows[i].original, -1, wOrig, 128);
        MultiByteToWideChar(CP_UTF8, 0, rows[i].spoofed, -1, wSpoof, 128);

        DrawText2(hdc, x + 170, ry + 4, wOrig, CLR_DIM, g_hFontMono);
        DrawText2(hdc, x + 420, ry + 4,
                  g_Status.Active ? wSpoof : L"---",
                  g_Status.Active ? CLR_GREEN : CLR_DIM, g_hFontMono);
    }
}

static void DrawCleaner(HDC hdc, RECT* rc)
{
    int x = rc->left + 20, y = rc->top + 10;

    DrawText2(hdc, x, y, L"SYSTEM CLEANER", CLR_HEADER, g_hFontBold);
    DrawText2(hdc, x, y + 20,
        L"Remove leftover AC fingerprints and cached hardware data",
        CLR_DIM, g_hFontSmall);
    y += 48;

    auto cats = kass::SystemCleaner::GetCategories();
    if (g_CleanerEnabled.empty())
        for (auto& c : cats) g_CleanerEnabled.push_back(c.enabled);

    int panelH = (int)cats.size() * 42 + 10;
    DrawRoundPanel(hdc, x, y, rc->right - rc->left - 40, panelH);

    for (size_t i = 0; i < cats.size(); i++) {
        int ry = y + 8 + (int)i * 42;

        /* Checkbox */
        COLORREF boxClr = g_CleanerEnabled[i] ? CLR_ACCENT : CLR_BORDER;
        HPEN pen = CreatePen(PS_SOLID, 2, boxClr);
        HBRUSH br = CreateSolidBrush(g_CleanerEnabled[i] ? CLR_ACCENT : CLR_PANEL);
        HGDIOBJ oldPen = SelectObject(hdc, pen);
        HGDIOBJ oldBr = SelectObject(hdc, br);
        Rectangle(hdc, x + 15, ry + 4, x + 29, ry + 18);
        SelectObject(hdc, oldPen);
        SelectObject(hdc, oldBr);
        DeleteObject(pen);
        DeleteObject(br);

        if (g_CleanerEnabled[i]) {
            /* Checkmark */
            HPEN checkPen = CreatePen(PS_SOLID, 2, RGB(255, 255, 255));
            SelectObject(hdc, checkPen);
            MoveToEx(hdc, x + 18, ry + 11, NULL);
            LineTo(hdc, x + 21, ry + 15);
            LineTo(hdc, x + 27, ry + 7);
            DeleteObject(checkPen);
        }

        COLORREF nameClr = cats[i].dangerous ? CLR_ORANGE : CLR_TEXT;
        DrawText2(hdc, x + 38, ry + 2, cats[i].name, nameClr, g_hFontBold);
        DrawText2(hdc, x + 38, ry + 20, cats[i].description, CLR_DIM, g_hFontSmall);
    }

    y += panelH + 15;

    /* Clean button */
    DrawButton(hdc, x, y, 200, 36,
               g_CleanerRunning ? L"CLEANING..." : L"CLEAN SELECTED",
               g_CleanerRunning ? CLR_DIM : CLR_BTN);
    y += 48;

    /* Progress */
    if (g_CleanerRunning || g_CleanerProgress > 0) {
        DrawProgressBar(hdc, x, y, rc->right - rc->left - 40, 8, g_CleanerProgress);
        y += 15;
        DrawText2(hdc, x, y, g_CleanerStatus, CLR_DIM, g_hFontSmall);
    }
}

static void DrawLogsTab(HDC hdc, RECT* rc)
{
    int x = rc->left + 20, y = rc->top + 10;

    DrawText2(hdc, x, y, L"ACTIVITY LOG", CLR_HEADER, g_hFontBold);
    y += 30;

    int panelH = rc->bottom - y - 20;
    DrawRoundPanel(hdc, x, y, rc->right - rc->left - 40, panelH);

    int ly = y + 8;
    int maxLines = (panelH - 16) / 18;
    int startIdx = (int)g_Logs.size() > maxLines ?
                   (int)g_Logs.size() - maxLines : 0;

    for (int i = startIdx; i < (int)g_Logs.size() && (ly + 18) < (y + panelH); i++) {
        DrawText2(hdc, x + 12, ly, g_Logs[i].c_str(), CLR_DIM, g_hFontMono);
        ly += 18;
    }

    if (g_Logs.empty())
        DrawText2(hdc, x + 12, ly, L"No activity yet.", CLR_DIM, g_hFontSmall);
}

/* ================================================================== */
/*  Custom tab drawing                                                 */
/* ================================================================== */

static void DrawTabs(HDC hdc, int x, int y, int totalW)
{
    static const wchar_t* tabNames[] = {
        L"Dashboard", L"Before / After", L"Cleaner", L"Logs"
    };
    int tabW = totalW / 4;

    for (int i = 0; i < 4; i++) {
        int tx = x + i * tabW;
        COLORREF bg = (i == g_CurrentTab) ? CLR_TAB_ACTIVE : CLR_TAB_INACTIVE;
        FillRect2(hdc, tx, y, tabW - 2, 32, bg);

        SetTextColor(hdc, (i == g_CurrentTab) ? RGB(255, 255, 255) : CLR_DIM);
        SetBkMode(hdc, TRANSPARENT);
        SelectObject(hdc, g_hFontBold);
        RECT r = { tx, y, tx + tabW - 2, y + 32 };
        DrawTextW(hdc, tabNames[i], -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
}

/* ================================================================== */
/*  Action button bar                                                  */
/* ================================================================== */

struct BtnDef { int x; int w; const wchar_t* label; COLORREF clr; int id; };

static BtnDef g_Buttons[] = {
    {  20, 110, L"SPOOF",    CLR_BTN,        IDC_BTN_SPOOF  },
    { 140, 110, L"REVERT",   CLR_BTN_DANGER, IDC_BTN_REVERT },
    { 260, 110, L"REGEN",    CLR_BTN,        IDC_BTN_REGEN  },
    { 380, 110, L"STOP",     CLR_BTN_DANGER, IDC_BTN_STOP   },
};

static void DrawActionBar(HDC hdc, int y)
{
    for (auto& b : g_Buttons) {
        COLORREF clr = b.clr;
        if (b.id == IDC_BTN_SPOOF && g_Status.Active) clr = CLR_DIM;
        DrawButton(hdc, b.x, y, b.w, 34, b.label, clr);
    }
}

static int HitTestButton(int mx, int my, int barY)
{
    if (my < barY || my > barY + 34) return 0;
    for (auto& b : g_Buttons) {
        if (mx >= b.x && mx <= b.x + b.w)
            return b.id;
    }
    return 0;
}

/* ================================================================== */
/*  Cleaner checkbox hit test                                          */
/* ================================================================== */

static int HitTestCleanerCheckbox(int mx, int my, RECT* tabRc)
{
    int x = tabRc->left + 20, y = tabRc->top + 58;
    for (size_t i = 0; i < g_CleanerEnabled.size(); i++) {
        int ry = y + 8 + (int)i * 42;
        if (mx >= x + 10 && mx <= x + 35 && my >= ry && my <= ry + 22)
            return (int)i;
    }
    return -1;
}

/* ================================================================== */
/*  Dirty shutdown protection                                          */
/* ================================================================== */

static void CreateDirtyFlag()
{
    CreateDirectoryW(L"C:\\ProgramData\\KassSpoofer", NULL);
    HANDLE h = CreateFileW(DIRTY_FILE, GENERIC_WRITE, 0, NULL,
                           CREATE_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

static void RemoveDirtyFlag()
{
    DeleteFileW(DIRTY_FILE);
}

static bool CheckDirtyShutdown()
{
    return GetFileAttributesW(DIRTY_FILE) != INVALID_FILE_ATTRIBUTES;
}

static bool EnsureDriverService();

/* ================================================================== */
/*  Window procedure                                                   */
/* ================================================================== */

static int g_ActionBarY = 0;
static RECT g_TabContentRc = {};

static LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg) {
    case WM_CREATE: {
        /* Read original IDs before spoofing */
        g_OriginalIds = kass::SystemCleaner::ReadOriginalIds();
        g_OriginalIdsRead = true;

        /* Check for dirty shutdown */
        if (CheckDirtyShutdown()) {
            AddLog(L"Dirty shutdown detected! Previous session did not revert cleanly.");
        }

        SetTimer(hWnd, IDC_TIMER, 1000, NULL);
        AddLog(L"Kass Spoofer v2.0 initialized.");
        AddLog(L"Driver: 16 modules, 36KB. Elite tier.");

        EnsureDriverService();
        Sleep(500);

        if (OpenDriver()) {
            AddLog(L"Driver connection established.");
            if (DoCleanTraces())
                AddLog(L"Vuln driver traces cleaned (PiDDB + MmUnloaded).");
            DoGetStatus();
            if (g_Status.Active) {
                g_Active = TRUE;
                CreateDirtyFlag();
                AddLog(L"Spoofing already active from previous session.");
            }
        } else {
            AddLog(L"Driver not loaded. Start the KassMonitor service first.");
        }
        return 0;
    }

    case WM_TIMER:
        if (wParam == IDC_TIMER) {
            if (g_hDevice != INVALID_HANDLE_VALUE) {
                DoGetStatus();
                g_Active = g_Status.Active;
            }
            InvalidateRect(hWnd, NULL, FALSE);
        }
        return 0;

    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hWnd, &ps);

        RECT cr;
        GetClientRect(hWnd, &cr);

        /* Double buffer */
        HDC memDC = CreateCompatibleDC(hdc);
        HBITMAP memBmp = CreateCompatibleBitmap(hdc, cr.right, cr.bottom);
        SelectObject(memDC, memBmp);

        /* Background */
        FillRect2(memDC, 0, 0, cr.right, cr.bottom, CLR_BG);

        /* Title bar area */
        DrawText2(memDC, 20, 12, L"KASS SPOOFER", RGB(255, 255, 255), g_hFontBold);
        DrawText2(memDC, 170, 14, L"v2.0  |  Elite Tier  |  16 Modules",
                  CLR_DIM, g_hFontSmall);

        /* Action buttons */
        g_ActionBarY = 42;
        DrawActionBar(memDC, g_ActionBarY);

        /* Tab bar */
        int tabY = 90;
        DrawTabs(memDC, 0, tabY, cr.right);

        /* Tab content area */
        g_TabContentRc.left = 0;
        g_TabContentRc.top = tabY + 36;
        g_TabContentRc.right = cr.right;
        g_TabContentRc.bottom = cr.bottom - 24;

        switch (g_CurrentTab) {
        case TAB_DASHBOARD:   DrawDashboard(memDC, &g_TabContentRc); break;
        case TAB_BEFOREAFTER: DrawBeforeAfter(memDC, &g_TabContentRc); break;
        case TAB_CLEANER:     DrawCleaner(memDC, &g_TabContentRc); break;
        case TAB_LOGS:        DrawLogsTab(memDC, &g_TabContentRc); break;
        }

        /* Status bar */
        FillRect2(memDC, 0, cr.bottom - 24, cr.right, 24, RGB(22, 22, 32));
        wchar_t statusText[128];
        swprintf_s(statusText, L"  %s  |  Intercepts: %u",
                   g_Active ? L"ACTIVE" : L"INACTIVE", g_Status.InterceptCount);
        DrawText2(memDC, 4, cr.bottom - 20, statusText,
                  g_Active ? CLR_GREEN : CLR_DIM, g_hFontSmall);

        BitBlt(hdc, 0, 0, cr.right, cr.bottom, memDC, 0, 0, SRCCOPY);
        DeleteObject(memBmp);
        DeleteDC(memDC);
        EndPaint(hWnd, &ps);
        return 0;
    }

    case WM_LBUTTONDOWN: {
        int mx = LOWORD(lParam), my = HIWORD(lParam);

        /* Tab click */
        RECT cr;
        GetClientRect(hWnd, &cr);
        int tabY = 90;
        if (my >= tabY && my <= tabY + 32) {
            int tabW = cr.right / 4;
            int newTab = mx / tabW;
            if (newTab >= 0 && newTab < 4) {
                g_CurrentTab = newTab;
                InvalidateRect(hWnd, NULL, FALSE);
            }
            return 0;
        }

        /* Action button click */
        int btnId = HitTestButton(mx, my, g_ActionBarY);
        if (btnId == IDC_BTN_SPOOF && !g_Status.Active) {
            if (DoSpoof()) {
                CreateDirtyFlag();
                AddLog(L"Spoofing activated. All subsystems online.");
                DoGetStatus();
            } else {
                AddLog(L"Spoof failed. Is the driver loaded?");
            }
            InvalidateRect(hWnd, NULL, FALSE);
        }
        else if (btnId == IDC_BTN_REVERT) {
            if (DoRevert()) {
                RemoveDirtyFlag();
                AddLog(L"Reverted to original hardware IDs.");
                DoGetStatus();
            }
            InvalidateRect(hWnd, NULL, FALSE);
        }
        else if (btnId == IDC_BTN_REGEN) {
            if (DoRegen()) {
                AddLog(L"All identifiers regenerated.");
                DoGetStatus();
            }
            InvalidateRect(hWnd, NULL, FALSE);
        }
        else if (btnId == IDC_BTN_STOP) {
            if (DoRevert()) {
                RemoveDirtyFlag();
                AddLog(L"Spoofing stopped and originals restored.");
                DoGetStatus();
            }
            InvalidateRect(hWnd, NULL, FALSE);
        }

        /* Cleaner tab interactions */
        if (g_CurrentTab == TAB_CLEANER) {
            /* Checkbox toggle */
            int cbIdx = HitTestCleanerCheckbox(mx, my, &g_TabContentRc);
            if (cbIdx >= 0 && cbIdx < (int)g_CleanerEnabled.size()) {
                g_CleanerEnabled[cbIdx] = !g_CleanerEnabled[cbIdx];
                InvalidateRect(hWnd, NULL, FALSE);
                return 0;
            }

            /* Clean button */
            int btnX = g_TabContentRc.left + 20;
            auto cats = kass::SystemCleaner::GetCategories();
            int panelH = (int)cats.size() * 42 + 10;
            int btnY = g_TabContentRc.top + 58 + panelH + 15;

            if (mx >= btnX && mx <= btnX + 200 && my >= btnY && my <= btnY + 36
                && !g_CleanerRunning) {
                g_CleanerRunning = true;
                g_CleanerProgress = 0;
                AddLog(L"System cleaner started.");

                std::vector<bool> enabled = g_CleanerEnabled;
                std::thread([enabled]() {
                    auto results = kass::SystemCleaner::RunClean(enabled,
                        [](const wchar_t* status, int pct) {
                            wcsncpy_s(g_CleanerStatus, status, 255);
                            g_CleanerProgress = pct;
                            if (g_hWnd) PostMessage(g_hWnd, WM_USER + 1, 0, 0);
                        });

                    for (auto& r : results) {
                        AddLog(L"%s: %s", r.category.c_str(), r.detail.c_str());
                    }
                    g_CleanerRunning = false;
                    AddLog(L"System cleaning complete.");
                    if (g_hWnd) PostMessage(g_hWnd, WM_USER + 1, 0, 0);
                }).detach();
            }
        }
        return 0;
    }

    case WM_USER + 1:
        InvalidateRect(hWnd, NULL, FALSE);
        return 0;

    case WM_ENDSESSION:
    case WM_CLOSE:
        if (g_Status.Active) {
            DoRevert();
            RemoveDirtyFlag();
            AddLog(L"Auto-revert on close.");
        }
        CloseDriver();
        KillTimer(hWnd, IDC_TIMER);
        DestroyWindow(hWnd);
        return 0;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;

    case WM_ERASEBKGND:
        return 1;

    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
        SetTextColor((HDC)wParam, CLR_TEXT);
        SetBkColor((HDC)wParam, CLR_BG);
        return (LRESULT)g_hBrBg;
    }

    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

/* ================================================================== */
/*  Admin elevation + service management                               */
/* ================================================================== */

static BOOL IsRunAsAdmin()
{
    BOOL admin = FALSE;
    PSID adminGroup = NULL;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup)) {
        CheckTokenMembership(NULL, adminGroup, &admin);
        FreeSid(adminGroup);
    }
    return admin;
}

static BOOL ElevateIfNeeded(HINSTANCE hInst)
{
    if (IsRunAsAdmin()) return TRUE;

    wchar_t exePath[MAX_PATH];
    GetModuleFileNameW(hInst, exePath, MAX_PATH);

    SHELLEXECUTEINFOW sei = { sizeof(sei) };
    sei.lpVerb = L"runas";
    sei.lpFile = exePath;
    sei.nShow  = SW_SHOWNORMAL;
    if (ShellExecuteExW(&sei)) {
        ExitProcess(0);
    }
    return FALSE;
}

static void GetDriverPath(wchar_t* driverPath, DWORD maxLen)
{
    wchar_t exeDir[MAX_PATH];
    GetModuleFileNameW(NULL, exeDir, MAX_PATH);
    wchar_t* slash = wcsrchr(exeDir, L'\\');
    if (slash) *(slash + 1) = 0;
    swprintf_s(driverPath, maxLen, L"%skass.sys", exeDir);
}

static bool EnsureDriverService()
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm) return false;

    wchar_t driverPath[MAX_PATH];
    GetDriverPath(driverPath, MAX_PATH);

    if (GetFileAttributesW(driverPath) == INVALID_FILE_ATTRIBUTES) {
        CloseServiceHandle(scm);
        return false;
    }

    SC_HANDLE svc = OpenServiceW(scm, L"KassMonitor", SERVICE_ALL_ACCESS);

    if (!svc) {
        svc = CreateServiceW(scm, L"KassMonitor", L"Kass HWID Monitor",
            SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL, driverPath, NULL, NULL, NULL, NULL, NULL);
        if (!svc) { CloseServiceHandle(scm); return false; }
        AddLog(L"Driver service installed: %s", driverPath);
    } else {
        /* Update path in case it moved */
        ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE, driverPath, NULL, NULL, NULL, NULL, NULL, NULL);
    }

    SERVICE_STATUS ss;
    QueryServiceStatus(svc, &ss);
    if (ss.dwCurrentState != SERVICE_RUNNING) {
        if (StartServiceW(svc, 0, NULL)) {
            AddLog(L"Driver service started.");
        } else {
            DWORD err = GetLastError();
            if (err == ERROR_SERVICE_ALREADY_RUNNING)
                AddLog(L"Driver service already running.");
            else
                AddLog(L"Driver service start failed (error %u).", err);
        }
    } else {
        AddLog(L"Driver service already running.");
    }

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return true;
}

/* ================================================================== */
/*  WinMain                                                            */
/* ================================================================== */

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR, int nShow)
{
    if (!ElevateIfNeeded(hInst)) {
        MessageBoxW(NULL, L"Kass Spoofer requires administrator privileges.",
                    L"Kass Spoofer", MB_ICONERROR);
        return 1;
    }

    InitCommonControls();

    g_hFont      = CreateFontW(-14, 0, 0, 0, FW_NORMAL, 0, 0, 0,
                               DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    g_hFontBold  = CreateFontW(-14, 0, 0, 0, FW_BOLD, 0, 0, 0,
                               DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    g_hFontSmall = CreateFontW(-11, 0, 0, 0, FW_NORMAL, 0, 0, 0,
                               DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    g_hFontMono  = CreateFontW(-12, 0, 0, 0, FW_NORMAL, 0, 0, 0,
                               DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Consolas");
    g_hBrBg      = CreateSolidBrush(CLR_BG);
    g_hBrPanel   = CreateSolidBrush(CLR_PANEL);

    WNDCLASSEXW wc = { sizeof(wc) };
    wc.lpfnWndProc   = WndProc;
    wc.hInstance      = hInst;
    wc.hCursor        = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground  = g_hBrBg;
    wc.lpszClassName  = WND_CLASS;
    wc.hIcon          = LoadIcon(NULL, IDI_SHIELD);
    RegisterClassExW(&wc);

    int sw = GetSystemMetrics(SM_CXSCREEN);
    int sh = GetSystemMetrics(SM_CYSCREEN);

    g_hWnd = CreateWindowExW(
        0, WND_CLASS, WND_TITLE,
        WS_OVERLAPPEDWINDOW & ~WS_THICKFRAME & ~WS_MAXIMIZEBOX,
        (sw - WND_W) / 2, (sh - WND_H) / 2, WND_W, WND_H,
        NULL, NULL, hInst, NULL);

    ShowWindow(g_hWnd, nShow);
    UpdateWindow(g_hWnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    DeleteObject(g_hFont);
    DeleteObject(g_hFontBold);
    DeleteObject(g_hFontSmall);
    DeleteObject(g_hFontMono);
    DeleteObject(g_hBrBg);
    DeleteObject(g_hBrPanel);

    return (int)msg.wParam;
}
