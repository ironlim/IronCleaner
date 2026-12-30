#pragma once

#include <Windows.h>
#include <d3d11.h>
#include <wil/com.h>
#include <functional>
#include <string>

struct ImFont;

namespace IronCleaner::UI {

    class GuiHost {
    public:
        GuiHost() = default;
        ~GuiHost();

        GuiHost(const GuiHost&) = delete;
        GuiHost& operator=(const GuiHost&) = delete;

        bool Initialize(HINSTANCE hInstance, const std::wstring& title, int width, int height);
        void Run(const std::function<void()>& renderCallback);
        void Shutdown();

        HWND GetHwnd() const noexcept { return m_hwnd; }

        static ImFont* GetFontBody() noexcept;
        static ImFont* GetFontSemibold() noexcept;
        static ImFont* GetFontLarge() noexcept;
        static ImFont* GetFontMono() noexcept;
        static float GetDpiScale() noexcept;

    private:
        bool CreateDeviceD3D(HWND hWnd);
        void CleanupDeviceD3D();
        void CreateRenderTarget();
        void CleanupRenderTarget();
        void ApplyModernStyle(float dpiScale);
        void LoadFonts(float dpiScale);
        void EnableDarkTitleBar(HWND hWnd);

        static LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

        HWND m_hwnd = nullptr;
        WNDCLASSEXW m_wc{};
        wil::com_ptr<ID3D11Device> m_pd3dDevice;
        wil::com_ptr<ID3D11DeviceContext> m_pd3dDeviceContext;
        wil::com_ptr<IDXGISwapChain> m_pSwapChain;
        wil::com_ptr<ID3D11RenderTargetView> m_mainRenderTargetView;
        bool m_swapChainOccluded = false;
        UINT m_resizeWidth = 0;
        UINT m_resizeHeight = 0;
        float m_dpiScale = 1.0f;
        float m_pendingDpiScale = 0.0f;
        ImFont* m_fontBody = nullptr;
        ImFont* m_fontSemibold = nullptr;
        ImFont* m_fontLarge = nullptr;
        ImFont* m_fontMono = nullptr;
        bool m_initialized = false;
    };

}   