#include "core/AuditLogger.h"
#include "ui/GuiHost.h"
#include "ui/MainView.h"

#include <Windows.h>
#include <wil/resource.h>
#include <cwchar>

int WINAPI wWinMain(
    _In_ HINSTANCE hInstance,
    _In_opt_ HINSTANCE,
    _In_ PWSTR lpCmdLine,
    _In_ int) {

    const bool isElevatedRelaunch = (lpCmdLine && std::wcsstr(lpCmdLine, L"--elevated-relaunch") != nullptr);
    wil::unique_handle singleInstanceMutex;
    const int maxAttempts = isElevatedRelaunch ? 60 : 1;         

    for (int attempt = 0; attempt < maxAttempts; ++attempt) {
        HANDLE hMutex = CreateMutexW(nullptr, TRUE, L"Local\\IronCleaner_SingleInstance_Mutex");
        if (hMutex && GetLastError() != ERROR_ALREADY_EXISTS) {
            singleInstanceMutex.reset(hMutex);
            break;
        }
        if (hMutex) {
            CloseHandle(hMutex);
        }
        if (isElevatedRelaunch) {
            Sleep(50);
        }
    }

    if (!singleInstanceMutex) {
        if (HWND existingHwnd = FindWindowW(L"IronCleanerWindowClass", nullptr)) {
            if (IsIconic(existingHwnd)) {
                ShowWindow(existingHwnd, SW_RESTORE);
            }
            SetForegroundWindow(existingHwnd);
        }
        return 0;
    }

    const auto comInit = wil::CoInitializeEx(COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    IronCleaner::Core::AuditLogger::Instance().Initialize();

    IronCleaner::UI::GuiHost host;
    if (!host.Initialize(hInstance, L"IronCleaner", 1120, 720)) {
        MessageBoxW(nullptr, L"Failed to initialize IronCleaner DirectX 11 GUI.", L"IronCleaner Error", MB_ICONERROR | MB_OK);
        return 1;
    }

    {
        IronCleaner::UI::MainView mainView;
        mainView.Initialize(host.GetHwnd());

        host.Run([&mainView]() {
            mainView.Render();
            });
    }

    host.Shutdown();
    IronCleaner::Core::AuditLogger::Instance().Shutdown();
    return 0;
}