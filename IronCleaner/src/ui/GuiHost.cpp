#include "ui/GuiHost.h"
#include "common/StringUtils.h"
#include "resource.h"
#include "rules/PathResolver.h"

#include <dwmapi.h>
#include <imgui.h>
#include <imgui_impl_dx11.h>
#include <imgui_impl_win32.h>
#include <cmath>
#include <filesystem>

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(
    HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

namespace IronCleaner::UI {

    namespace {
        GuiHost* g_guiHostInstance = nullptr;
    }

    GuiHost::~GuiHost() {
        Shutdown();
    }

    bool GuiHost::Initialize(HINSTANCE hInstance, const std::wstring& title, int width, int height) {
        g_guiHostInstance = this;

        ImGui_ImplWin32_EnableDpiAwareness();

        HICON hIconBig = static_cast<HICON>(LoadImageW(
            hInstance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
            GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR | LR_SHARED));
        HICON hIconSmall = static_cast<HICON>(LoadImageW(
            hInstance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
            GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR | LR_SHARED));

        m_wc = {
            sizeof(WNDCLASSEXW),
            CS_CLASSDC,
            WndProc,
            0L,
            0L,
            hInstance,
            hIconBig,
            LoadCursorW(nullptr, IDC_ARROW),
            nullptr,
            nullptr,
            L"IronCleanerWindowClass",
            hIconSmall
        };

        if (!RegisterClassExW(&m_wc)) {
            return false;
        }

        const float initialDpiScale = ImGui_ImplWin32_GetDpiScaleForHwnd(GetDesktopWindow());
        const int scaledWidth = static_cast<int>(static_cast<float>(width) * initialDpiScale);
        const int scaledHeight = static_cast<int>(static_cast<float>(height) * initialDpiScale);

        m_hwnd = CreateWindowW(
            m_wc.lpszClassName,
            title.c_str(),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            scaledWidth,
            scaledHeight,
            nullptr,
            nullptr,
            m_wc.hInstance,
            nullptr);

        if (!m_hwnd) {
            return false;
        }

        EnableDarkTitleBar(m_hwnd);

        if (!CreateDeviceD3D(m_hwnd)) {
            CleanupDeviceD3D();
            DestroyWindow(m_hwnd);
            m_hwnd = nullptr;
            return false;
        }

        ShowWindow(m_hwnd, SW_SHOWDEFAULT);
        UpdateWindow(m_hwnd);

        IMGUI_CHECKVERSION();
        ImGui::CreateContext();
        ImGuiIO& io = ImGui::GetIO();
        io.IniFilename = nullptr;         
        io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
        io.ConfigFlags |= ImGuiConfigFlags_DockingEnable;

        m_dpiScale = ImGui_ImplWin32_GetDpiScaleForHwnd(m_hwnd);
        if (m_dpiScale < 0.75f) {
            m_dpiScale = 1.0f;
        }

        ApplyModernStyle(m_dpiScale);
        LoadFonts(m_dpiScale);

        ImGui_ImplWin32_Init(m_hwnd);
        ImGui_ImplDX11_Init(m_pd3dDevice.get(), m_pd3dDeviceContext.get());

        m_initialized = true;
        return true;
    }

    void GuiHost::Run(const std::function<void()>& renderCallback) {
        if (!m_initialized) {
            return;
        }

        bool done = false;
        while (!done) {
            MSG msg{};
            while (PeekMessageW(&msg, nullptr, 0U, 0U, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
                if (msg.message == WM_QUIT) {
                    done = true;
                }
            }
            if (done) {
                break;
            }

            if (m_swapChainOccluded && m_pSwapChain->Present(0, DXGI_PRESENT_TEST) == DXGI_STATUS_OCCLUDED) {
                Sleep(10);
                continue;
            }
            m_swapChainOccluded = false;

            if (m_pendingDpiScale > 0.0f) {
                const float newScale = m_pendingDpiScale;
                m_pendingDpiScale = 0.0f;
                if (std::abs(newScale - m_dpiScale) > 0.01f) {
                    m_dpiScale = newScale;
                    ImGui::GetStyle() = ImGuiStyle();
                    ApplyModernStyle(m_dpiScale);
                    ImGui_ImplDX11_InvalidateDeviceObjects();
                    LoadFonts(m_dpiScale);
                    ImGui_ImplDX11_CreateDeviceObjects();
                }
            }

            if (m_resizeWidth != 0 && m_resizeHeight != 0) {
                CleanupRenderTarget();
                m_pSwapChain->ResizeBuffers(0, m_resizeWidth, m_resizeHeight, DXGI_FORMAT_UNKNOWN, 0);
                m_resizeWidth = 0;
                m_resizeHeight = 0;
                CreateRenderTarget();
            }

            ImGui_ImplDX11_NewFrame();
            ImGui_ImplWin32_NewFrame();
            ImGui::NewFrame();

            if (renderCallback) {
                renderCallback();
            }

            ImGui::Render();
            constexpr float clearColor[4] = { 0.059f, 0.059f, 0.063f, 1.00f };
            ID3D11RenderTargetView* rtv = m_mainRenderTargetView.get();
            if (rtv) {
                m_pd3dDeviceContext->OMSetRenderTargets(1, &rtv, nullptr);
                m_pd3dDeviceContext->ClearRenderTargetView(rtv, clearColor);
                ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
            }

            const HRESULT hr = m_pSwapChain->Present(1, 0);       
            m_swapChainOccluded = (hr == DXGI_STATUS_OCCLUDED);
        }
    }

    void GuiHost::Shutdown() {
        if (!m_initialized) {
            return;
        }
        m_initialized = false;

        ImGui_ImplDX11_Shutdown();
        ImGui_ImplWin32_Shutdown();
        ImGui::DestroyContext();

        CleanupDeviceD3D();
        if (m_hwnd) {
            DestroyWindow(m_hwnd);
            m_hwnd = nullptr;
        }
        UnregisterClassW(m_wc.lpszClassName, m_wc.hInstance);
        m_fontBody = nullptr;
        m_fontSemibold = nullptr;
        m_fontLarge = nullptr;
        m_fontMono = nullptr;
        g_guiHostInstance = nullptr;
    }

    ImFont* GuiHost::GetFontBody() noexcept {
        return g_guiHostInstance ? g_guiHostInstance->m_fontBody : nullptr;
    }

    ImFont* GuiHost::GetFontSemibold() noexcept {
        return g_guiHostInstance ? g_guiHostInstance->m_fontSemibold : nullptr;
    }

    ImFont* GuiHost::GetFontLarge() noexcept {
        return g_guiHostInstance ? g_guiHostInstance->m_fontLarge : nullptr;
    }

    ImFont* GuiHost::GetFontMono() noexcept {
        return g_guiHostInstance ? g_guiHostInstance->m_fontMono : nullptr;
    }

    float GuiHost::GetDpiScale() noexcept {
        return g_guiHostInstance ? g_guiHostInstance->m_dpiScale : 1.0f;
    }

    bool GuiHost::CreateDeviceD3D(HWND hWnd) {
        DXGI_SWAP_CHAIN_DESC sd{};
        sd.BufferCount = 2;
        sd.BufferDesc.Width = 0;
        sd.BufferDesc.Height = 0;
        sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
        sd.BufferDesc.RefreshRate.Numerator = 60;
        sd.BufferDesc.RefreshRate.Denominator = 1;
        sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
        sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
        sd.OutputWindow = hWnd;
        sd.SampleDesc.Count = 1;
        sd.SampleDesc.Quality = 0;
        sd.Windowed = TRUE;
        sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

        UINT createDeviceFlags = 0;
        D3D_FEATURE_LEVEL featureLevel{};
        constexpr D3D_FEATURE_LEVEL featureLevelArray[2] = {
            D3D_FEATURE_LEVEL_11_0,
            D3D_FEATURE_LEVEL_10_0
        };

        HRESULT res = D3D11CreateDeviceAndSwapChain(
            nullptr,
            D3D_DRIVER_TYPE_HARDWARE,
            nullptr,
            createDeviceFlags,
            featureLevelArray,
            2,
            D3D11_SDK_VERSION,
            &sd,
            m_pSwapChain.put(),
            m_pd3dDevice.put(),
            &featureLevel,
            m_pd3dDeviceContext.put());

        if (res == DXGI_ERROR_UNSUPPORTED) {
            res = D3D11CreateDeviceAndSwapChain(
                nullptr,
                D3D_DRIVER_TYPE_WARP,
                nullptr,
                createDeviceFlags,
                featureLevelArray,
                2,
                D3D11_SDK_VERSION,
                &sd,
                m_pSwapChain.put(),
                m_pd3dDevice.put(),
                &featureLevel,
                m_pd3dDeviceContext.put());
        }

        if (FAILED(res)) {
            return false;
        }

        CreateRenderTarget();
        return true;
    }

    void GuiHost::CleanupDeviceD3D() {
        CleanupRenderTarget();
        m_pSwapChain.reset();
        m_pd3dDeviceContext.reset();
        m_pd3dDevice.reset();
    }

    void GuiHost::CreateRenderTarget() {
        wil::com_ptr<ID3D11Texture2D> backBuffer;
        if (SUCCEEDED(m_pSwapChain->GetBuffer(0, IID_PPV_ARGS(backBuffer.put())))) {
            m_pd3dDevice->CreateRenderTargetView(backBuffer.get(), nullptr, m_mainRenderTargetView.put());
        }
    }

    void GuiHost::CleanupRenderTarget() {
        m_mainRenderTargetView.reset();
    }

    void GuiHost::ApplyModernStyle(float dpiScale) {
        ImGui::StyleColorsDark();
        ImGuiStyle& style = ImGui::GetStyle();

        style.WindowRounding = 8.0f;
        style.ChildRounding = 8.0f;
        style.PopupRounding = 6.0f;
        style.FrameRounding = 5.0f;
        style.GrabRounding = 4.0f;
        style.TabRounding = 5.0f;
        style.ScrollbarRounding = 5.0f;

        style.WindowPadding = ImVec2(14.0f, 12.0f);
        style.FramePadding = ImVec2(10.0f, 4.0f);
        style.CellPadding = ImVec2(8.0f, 4.0f);
        style.ItemSpacing = ImVec2(8.0f, 5.0f);
        style.ItemInnerSpacing = ImVec2(6.0f, 4.0f);
        style.IndentSpacing = 18.0f;
        style.ScrollbarSize = 9.0f;
        style.GrabMinSize = 10.0f;

        style.WindowBorderSize = 1.0f;
        style.ChildBorderSize = 1.0f;
        style.PopupBorderSize = 1.0f;
        style.FrameBorderSize = 1.0f;
        style.TabBarBorderSize = 1.0f;
        style.TabBarOverlineSize = 2.0f;

        ImVec4* colors = style.Colors;
        colors[ImGuiCol_Text] = ImVec4(0.929f, 0.929f, 0.929f, 1.00f);           
        colors[ImGuiCol_TextDisabled] = ImVec4(0.522f, 0.522f, 0.545f, 1.00f);   
        colors[ImGuiCol_WindowBg] = ImVec4(0.059f, 0.059f, 0.063f, 1.00f);        
        colors[ImGuiCol_ChildBg] = ImVec4(0.078f, 0.078f, 0.082f, 1.00f);        
        colors[ImGuiCol_PopupBg] = ImVec4(0.098f, 0.098f, 0.106f, 0.99f);        
        colors[ImGuiCol_Border] = ImVec4(0.929f, 0.929f, 0.929f, 0.09f);         
        colors[ImGuiCol_BorderShadow] = ImVec4(0.00f, 0.00f, 0.00f, 0.00f);

        colors[ImGuiCol_FrameBg] = ImVec4(0.118f, 0.118f, 0.125f, 1.00f);
        colors[ImGuiCol_FrameBgHovered] = ImVec4(0.157f, 0.157f, 0.169f, 1.00f);
        colors[ImGuiCol_FrameBgActive] = ImVec4(0.188f, 0.188f, 0.204f, 1.00f);

        colors[ImGuiCol_TitleBg] = ImVec4(0.078f, 0.078f, 0.082f, 1.00f);
        colors[ImGuiCol_TitleBgActive] = ImVec4(0.098f, 0.098f, 0.106f, 1.00f);
        colors[ImGuiCol_MenuBarBg] = ImVec4(0.078f, 0.078f, 0.082f, 1.00f);

        colors[ImGuiCol_Button] = ImVec4(0.137f, 0.137f, 0.145f, 1.00f);         
        colors[ImGuiCol_ButtonHovered] = ImVec4(0.176f, 0.176f, 0.192f, 1.00f);
        colors[ImGuiCol_ButtonActive] = ImVec4(0.118f, 0.118f, 0.129f, 1.00f);

        colors[ImGuiCol_CheckMark] = ImVec4(0.376f, 0.647f, 0.980f, 1.00f);      
        colors[ImGuiCol_SliderGrab] = ImVec4(0.376f, 0.647f, 0.980f, 1.00f);
        colors[ImGuiCol_SliderGrabActive] = ImVec4(0.510f, 0.741f, 0.992f, 1.00f);
        colors[ImGuiCol_PlotHistogram] = ImVec4(0.231f, 0.510f, 0.965f, 1.00f);

        colors[ImGuiCol_Header] = ImVec4(0.118f, 0.118f, 0.129f, 1.00f);
        colors[ImGuiCol_HeaderHovered] = ImVec4(0.157f, 0.157f, 0.173f, 1.00f);
        colors[ImGuiCol_HeaderActive] = ImVec4(0.188f, 0.188f, 0.208f, 1.00f);

        colors[ImGuiCol_Separator] = ImVec4(0.929f, 0.929f, 0.929f, 0.08f);
        colors[ImGuiCol_SeparatorHovered] = ImVec4(0.376f, 0.647f, 0.980f, 0.45f);
        colors[ImGuiCol_SeparatorActive] = ImVec4(0.376f, 0.647f, 0.980f, 0.75f);

        colors[ImGuiCol_ScrollbarBg] = ImVec4(0.059f, 0.059f, 0.063f, 0.00f);
        colors[ImGuiCol_ScrollbarGrab] = ImVec4(0.235f, 0.235f, 0.255f, 0.80f);
        colors[ImGuiCol_ScrollbarGrabHovered] = ImVec4(0.314f, 0.314f, 0.345f, 0.95f);
        colors[ImGuiCol_ScrollbarGrabActive] = ImVec4(0.392f, 0.392f, 0.431f, 1.00f);

        colors[ImGuiCol_Tab] = ImVec4(0.078f, 0.078f, 0.082f, 1.00f);
        colors[ImGuiCol_TabHovered] = ImVec4(0.137f, 0.137f, 0.149f, 1.00f);
        colors[ImGuiCol_TabSelected] = ImVec4(0.137f, 0.137f, 0.145f, 1.00f);
        colors[ImGuiCol_TabSelectedOverline] = ImVec4(0.376f, 0.647f, 0.980f, 1.00f);

        colors[ImGuiCol_TableHeaderBg] = ImVec4(0.098f, 0.098f, 0.106f, 1.00f);
        colors[ImGuiCol_TableBorderStrong] = ImVec4(0.929f, 0.929f, 0.929f, 0.10f);
        colors[ImGuiCol_TableBorderLight] = ImVec4(0.929f, 0.929f, 0.929f, 0.05f);
        colors[ImGuiCol_TableRowBg] = ImVec4(0.00f, 0.00f, 0.00f, 0.00f);
        colors[ImGuiCol_TableRowBgAlt] = ImVec4(1.00f, 1.00f, 1.00f, 0.018f);

        colors[ImGuiCol_ModalWindowDimBg] = ImVec4(0.02f, 0.02f, 0.03f, 0.68f);

        style.ScaleAllSizes(dpiScale);
    }

    void GuiHost::LoadFonts(float dpiScale) {
        ImGuiIO& io = ImGui::GetIO();
        io.Fonts->Clear();

        ImFontConfig cfg{};
        cfg.OversampleH = 2;
        cfg.OversampleV = 2;
        cfg.PixelSnapH = true;

        const std::wstring fontsDirW = Rules::GetKnownFolderPath(FOLDERID_Fonts);
        const std::filesystem::path fontsDir = fontsDirW.empty()
            ? std::filesystem::path(L"C:\\Windows\\Fonts")
            : std::filesystem::path(fontsDirW);

        const std::filesystem::path segoeRegular = fontsDir / L"segoeui.ttf";
        const std::filesystem::path segoeSemibold = fontsDir / L"seguisb.ttf";
        const std::filesystem::path consolasMono = fontsDir / L"consola.ttf";
        const std::filesystem::path cjkFontTtc = fontsDir / L"msyh.ttc";
        const std::filesystem::path cjkFontTtf = fontsDir / L"msyh.ttf";

        std::error_code ec;
        std::string cjkFallbackUtf8;
        if (std::filesystem::exists(cjkFontTtc, ec)) {
            cjkFallbackUtf8 = StringUtils::WideToUtf8(cjkFontTtc.wstring());
        }
        else if (std::filesystem::exists(cjkFontTtf, ec)) {
            cjkFallbackUtf8 = StringUtils::WideToUtf8(cjkFontTtf.wstring());
        }

        auto mergeCjkGlyphs = [&](float pxSize) {
            if (cjkFallbackUtf8.empty()) {
                return;
            }
            ImFontConfig mergeCfg{};
            mergeCfg.MergeMode = true;
            mergeCfg.OversampleH = 1;
            mergeCfg.OversampleV = 1;
            mergeCfg.PixelSnapH = true;
            io.Fonts->AddFontFromFileTTF(
                cjkFallbackUtf8.c_str(), pxSize, &mergeCfg,
                io.Fonts->GetGlyphRangesChineseSimplifiedCommon());
            };

        if (std::filesystem::exists(segoeRegular, ec)) {
            const std::string pathUtf8 = StringUtils::WideToUtf8(segoeRegular.wstring());
            m_fontBody = io.Fonts->AddFontFromFileTTF(pathUtf8.c_str(), 16.0f * dpiScale, &cfg);
            mergeCjkGlyphs(16.0f * dpiScale);
        }
        else {
            m_fontBody = io.Fonts->AddFontDefault();
        }

        if (std::filesystem::exists(segoeSemibold, ec)) {
            const std::string pathUtf8 = StringUtils::WideToUtf8(segoeSemibold.wstring());
            m_fontSemibold = io.Fonts->AddFontFromFileTTF(pathUtf8.c_str(), 16.5f * dpiScale, &cfg);
            m_fontLarge = io.Fonts->AddFontFromFileTTF(pathUtf8.c_str(), 21.0f * dpiScale, &cfg);
        }
        else {
            m_fontSemibold = m_fontBody;
            m_fontLarge = m_fontBody;
        }

        if (std::filesystem::exists(consolasMono, ec)) {
            const std::string pathUtf8 = StringUtils::WideToUtf8(consolasMono.wstring());
            m_fontMono = io.Fonts->AddFontFromFileTTF(pathUtf8.c_str(), 14.5f * dpiScale, &cfg);
            mergeCjkGlyphs(15.0f * dpiScale);
        }
        else {
            m_fontMono = m_fontBody;
        }
    }

    void GuiHost::EnableDarkTitleBar(HWND hWnd) {
        constexpr DWORD DWMWA_USE_IMMERSIVE_DARK_MODE_ATTR = 20;
        constexpr DWORD DWMWA_USE_IMMERSIVE_DARK_MODE_OLD = 19;
        const BOOL useDarkMode = TRUE;
        if (FAILED(DwmSetWindowAttribute(hWnd, DWMWA_USE_IMMERSIVE_DARK_MODE_ATTR, &useDarkMode, sizeof(useDarkMode)))) {
            DwmSetWindowAttribute(hWnd, DWMWA_USE_IMMERSIVE_DARK_MODE_OLD, &useDarkMode, sizeof(useDarkMode));
        }
    }

    LRESULT WINAPI GuiHost::WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
        if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam)) {
            return true;
        }

        switch (msg) {
        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
            const float scale = g_guiHostInstance ? g_guiHostInstance->m_dpiScale : 1.0f;
            mmi->ptMinTrackSize.x = static_cast<LONG>(940.0f * scale);
            mmi->ptMinTrackSize.y = static_cast<LONG>(620.0f * scale);
            return 0;
        }
        case WM_DPICHANGED: {
            const float newScale = static_cast<float>(HIWORD(wParam)) / 96.0f;
            if (g_guiHostInstance && newScale >= 0.75f && newScale <= 4.0f) {
                g_guiHostInstance->m_pendingDpiScale = newScale;
            }
            if (const auto* suggested = reinterpret_cast<const RECT*>(lParam)) {
                SetWindowPos(
                    hWnd,
                    nullptr,
                    suggested->left,
                    suggested->top,
                    suggested->right - suggested->left,
                    suggested->bottom - suggested->top,
                    SWP_NOZORDER | SWP_NOACTIVATE);
            }
            return 0;
        }
        case WM_SIZE:
            if (wParam == SIZE_MINIMIZED) {
                return 0;
            }
            if (g_guiHostInstance) {
                g_guiHostInstance->m_resizeWidth = static_cast<UINT>(LOWORD(lParam));
                g_guiHostInstance->m_resizeHeight = static_cast<UINT>(HIWORD(lParam));
            }
            return 0;
        case WM_SYSCOMMAND:
            if ((wParam & 0xfff0) == SC_KEYMENU) {
                return 0;
            }
            break;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            break;
        }
        return DefWindowProcW(hWnd, msg, wParam, lParam);
    }

}   