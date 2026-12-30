#include "ui/MainView.h"
#include "common/StringUtils.h"
#include "core/AuditLogger.h"
#include "rules/CleanRule.h"
#include "rules/PathResolver.h"
#include "ui/GuiHost.h"
#include <ShlObj.h>
#include <ShObjIdl.h>
#include <shellapi.h>
#include <wil/com.h>
#include <wil/resource.h>
#include <imgui.h>
#include <algorithm>
#include <array>
#include <cmath>
#include <format>
#include <unordered_set>

namespace IronCleaner::UI {

    namespace {

        void DrawAutoScrollText(
            ImDrawList* dl,
            const ImVec2& minPos,
            const ImVec2& maxPos,
            ImU32 color,
            const char* text,
            float dpiScale) {

            const float availW = maxPos.x - minPos.x;
            const float textW = ImGui::CalcTextSize(text).x;

            float offsetX = 0.0f;
            if (textW > availW && availW > 1.0f) {
                const float overflow = textW - availW + 8.0f * dpiScale;
                const float speed = 34.0f * dpiScale;
                constexpr float pauseStart = 1.8f;
                constexpr float pauseEnd = 1.4f;
                const float scrollDur = overflow / speed;
                const float cycle = pauseStart + scrollDur + pauseEnd + scrollDur;
                const float t = static_cast<float>(std::fmod(ImGui::GetTime(), static_cast<double>(cycle)));

                if (t < pauseStart) {
                    offsetX = 0.0f;
                }
                else if (t < pauseStart + scrollDur) {
                    offsetX = ((t - pauseStart) / scrollDur) * overflow;
                }
                else if (t < pauseStart + scrollDur + pauseEnd) {
                    offsetX = overflow;
                }
                else {
                    offsetX = (1.0f - (t - pauseStart - scrollDur - pauseEnd) / scrollDur) * overflow;
                }
            }

            dl->PushClipRect(minPos, maxPos, true);
            dl->AddText(ImVec2(minPos.x - offsetX, minPos.y), color, text);
            dl->PopClipRect();
        }

    }

    MainView::MainView() = default;

    MainView::~MainView() {
        SaveCurrentConfig();
        m_scanner.Cancel();
        m_largeFileScanner.Cancel();
        m_cleaner.Cancel();
        m_dismRunner.Cancel();
    }

    void MainView::Initialize(HWND mainHwnd) {
        m_hwnd = mainHwnd;
        m_isAdmin = (IsUserAnAdmin() == TRUE);

        m_pathGuard.Initialize();
        m_configManager.Initialize();
        m_rules = Rules::BuildDefaultRules();

        auto& logger = Core::AuditLogger::Instance();
        logger.Log(LogLevel::Info, std::format("IronCleaner v1.0 initialized by Ironlim ({} safety rules loaded).", m_rules.size()));

        const bool configLoaded = m_configManager.Load(m_config);
        RefreshAvailableDrives(configLoaded && !m_config.selectedDrives.empty());
        RefreshRecycleBinStats();

        if (configLoaded) {
            std::unordered_set<std::string> enabledSet(
                m_config.enabledRuleIds.begin(), m_config.enabledRuleIds.end());
            std::unordered_set<std::string> knownSet(
                m_config.knownRuleIds.begin(), m_config.knownRuleIds.end());
            m_preservedAdminEnabledRuleIds.clear();
            for (auto& rule : m_rules) {
                if (rule.requiresAdmin && !m_isAdmin) {
                    if (enabledSet.contains(rule.id)) {
                        m_preservedAdminEnabledRuleIds.insert(rule.id);
                    }
                    rule.enabled = false;
                }
                else if (knownSet.empty() && rule.category == RuleCategory::MultiDrive) {
                }
                else if (!knownSet.empty() && !knownSet.contains(rule.id)) {
                }
                else {
                    rule.enabled = enabledSet.contains(rule.id);
                }
            }
            m_pathGuard.SetCustomExclusions(m_config.customExclusions);
            logger.Log(LogLevel::Info, std::format(
                "Loaded user settings from {} ({} custom exclusion(s), {} drive(s) detected).",
                StringUtils::WideToUtf8(m_configManager.GetConfigFilePath().wstring()),
                m_config.customExclusions.size(),
                m_drives.size()));
        }
        else {
            SaveCurrentConfig();
        }
        logger.Log(LogLevel::Info, m_isAdmin
            ? "Privilege level: Administrator (all system rules unlocked)."
            : "Privilege level: Standard User (system-level rules require elevation).");
        logger.Log(LogLevel::Info, std::format("Audit log directory: {}", StringUtils::WideToUtf8(logger.GetLogDirectory().wstring())));
    }

    void MainView::Render() {
        PollBackgroundWorkers();

        const ImGuiViewport* viewport = ImGui::GetMainViewport();
        ImGui::SetNextWindowPos(viewport->WorkPos);
        ImGui::SetNextWindowSize(viewport->WorkSize);

        constexpr ImGuiWindowFlags rootFlags =
            ImGuiWindowFlags_NoDecoration |
            ImGuiWindowFlags_NoMove |
            ImGuiWindowFlags_NoResize |
            ImGuiWindowFlags_NoSavedSettings |
            ImGuiWindowFlags_NoBringToFrontOnFocus |
            ImGuiWindowFlags_NoScrollbar |
            ImGuiWindowFlags_NoScrollWithMouse;

        const float s = GuiHost::GetDpiScale();
        ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0.0f);
        if (ImGui::Begin("IronCleanerRoot", nullptr, rootFlags)) {
            RenderHeaderBar();
            ImGui::Dummy(ImVec2(0.0f, 2.0f * s));
            ImGui::Separator();
            ImGui::Dummy(ImVec2(0.0f, 2.0f * s));

            const float footerHeight = ImGui::GetFrameHeightWithSpacing() + 10.0f * s;
            ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.0f, 0.0f, 0.0f, 0.0f));
            if (ImGui::BeginChild("MainContentRegion", ImVec2(0.0f, -footerHeight),
                ImGuiChildFlags_None, ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse)) {
                if (ImGui::BeginTabBar("MainTabs")) {
                    if (ImGui::BeginTabItem("  Disk Cleaner  ")) {
                        ImGui::Dummy(ImVec2(0.0f, 6.0f * s));
                        RenderCleanerTab();
                        ImGui::EndTabItem();
                    }
                    if (ImGui::BeginTabItem("  Large Files  ")) {
                        ImGui::Dummy(ImVec2(0.0f, 6.0f * s));
                        RenderLargeFilesTab();
                        ImGui::EndTabItem();
                    }
                    if (ImGui::BeginTabItem("  Exclusions  ")) {
                        ImGui::Dummy(ImVec2(0.0f, 6.0f * s));
                        RenderExclusionsTab();
                        ImGui::EndTabItem();
                    }
                    if (ImGui::BeginTabItem("  Audit Logs  ")) {
                        ImGui::Dummy(ImVec2(0.0f, 6.0f * s));
                        RenderLogsTab();
                        ImGui::EndTabItem();
                    }
                    if (ImGui::BeginTabItem("  Settings  ")) {
                        ImGui::Dummy(ImVec2(0.0f, 6.0f * s));
                        RenderSettingsTab();
                        ImGui::EndTabItem();
                    }
                    ImGui::EndTabBar();
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleColor();

            RenderStatusBar();
        }
        ImGui::PopStyleVar(2);
        ImGui::End();

        RenderAboutModal();
        RenderConfirmCleanModal();
        RenderEmptyRecycleBinModal();
        RenderRecycleLargeFileModal();
    }

    void MainView::RenderHeaderBar() {
        const float s = GuiHost::GetDpiScale();
        const ImGuiStyle& style = ImGui::GetStyle();
        ImFont* fontSemibold = GuiHost::GetFontSemibold();
        ImFont* fontMono = GuiHost::GetFontMono();

        ImGui::AlignTextToFramePadding();
        if (fontSemibold) {
            ImGui::PushFont(fontSemibold);
        }
        ImGui::TextUnformatted("IronCleaner");
        if (fontSemibold) {
            ImGui::PopFont();
        }
        ImGui::SameLine(0.0f, 12.0f * s);
        ImGui::TextColored(ImVec4(0.631f, 0.631f, 0.651f, 1.00f), "Make sure you're not a deadbrain");

        const char* privText = m_isAdmin ? "[Administrator]" : "[Standard User]";
        const float privWidth = ImGui::CalcTextSize(privText).x;
        const float aboutWidth = ImGui::CalcTextSize("About").x + style.FramePadding.x * 2.0f;
        const float adminBtnWidth = m_isAdmin
            ? 0.0f
            : (ImGui::CalcTextSize("Run as Admin").x + style.FramePadding.x * 2.0f + style.ItemSpacing.x);
        const float rightGroupWidth = privWidth + style.ItemSpacing.x + adminBtnWidth + aboutWidth;

        const float rightCursorX = ImGui::GetWindowContentRegionMax().x - rightGroupWidth;
        if (rightCursorX > ImGui::GetCursorPosX() + 16.0f * s) {
            ImGui::SameLine(rightCursorX);
        }
        else {
            ImGui::SameLine();
        }

        const bool isBusy = (m_workerState != WorkerState::Idle) ||
            m_largeFileScanner.IsRunning() ||
            m_dismRunner.IsRunning();

        if (m_isAdmin) {
            ImGui::TextColored(ImVec4(0.298f, 0.765f, 0.541f, 1.00f), "%s", privText);
        }
        else {
            ImGui::TextColored(ImVec4(0.898f, 0.690f, 0.286f, 1.00f), "%s", privText);
            ImGui::SameLine();
            ImGui::BeginDisabled(isBusy);
            if (ImGui::Button("Run as Admin")) {
                RelaunchAsAdministrator();
            }
            ImGui::EndDisabled();
        }

        ImGui::SameLine();
        if (ImGui::Button("About")) {
            m_showAboutModal = true;
        }

        ImGui::Dummy(ImVec2(0.0f, 4.0f * s));

        const float btnHeight = 28.0f * s;
        ImGui::BeginDisabled(isBusy);

        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.929f, 0.929f, 0.929f, 1.00f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(1.000f, 1.000f, 1.000f, 1.00f));
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.820f, 0.820f, 0.840f, 1.00f));
        ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.059f, 0.059f, 0.063f, 1.00f));
        ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(1.000f, 1.000f, 1.000f, 0.15f));
        if (fontSemibold) {
            ImGui::PushFont(fontSemibold);
        }
        if (ImGui::Button("Smart Clean (Safe Mode)", ImVec2(184.0f * s, btnHeight))) {
            ApplySmartCleanSelection();
            StartScan(true);
        }
        if (fontSemibold) {
            ImGui::PopFont();
        }
        ImGui::PopStyleColor(5);
        if (ImGui::IsItemHovered()) {
            ImGui::SetTooltip("Automatically selects & scans only Safe temporary/cache rules,\nthen asks for 1-click confirmation before cleaning.");
        }

        ImGui::SameLine();
        if (ImGui::Button("Scan Selected", ImVec2(124.0f * s, btnHeight))) {
            StartScan(false);
        }

        ImGui::SameLine();
        const bool hasSelectedFiles = std::ranges::any_of(m_previewFiles, [](const ScannedFile& f) { return f.selected; });
        ImGui::BeginDisabled(!hasSelectedFiles);
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.580f, 0.173f, 0.192f, 1.00f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.710f, 0.216f, 0.239f, 1.00f));
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.490f, 0.145f, 0.161f, 1.00f));
        ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0.898f, 0.282f, 0.302f, 0.35f));
        if (ImGui::Button("Clean Selected", ImVec2(124.0f * s, btnHeight))) {
            m_smartCleanPendingConfirm = false;
            m_showConfirmCleanModal = true;
        }
        ImGui::PopStyleColor(4);
        ImGui::EndDisabled();

        ImGui::EndDisabled();

        if (m_workerState != WorkerState::Idle) {
            ImGui::SameLine();
            if (ImGui::Button("Cancel", ImVec2(88.0f * s, btnHeight))) {
                CancelActiveTask();
            }
        }

        const std::string modeMeta = std::format("Mode: {}  |  Cooldown: {}h",
            m_config.useRecycleBin ? "Move to Recycle Bin" : "Permanent Delete",
            m_config.defaultCooldownHours);

        if (fontMono) {
            ImGui::PushFont(fontMono);
        }
        const float metaWidth = ImGui::CalcTextSize(modeMeta.c_str()).x;
        const float metaX = ImGui::GetWindowContentRegionMax().x - metaWidth;
        if (metaX > ImGui::GetCursorPosX() + 16.0f * s) {
            ImGui::SameLine(metaX);
        }
        else {
            ImGui::SameLine(0.0f, 16.0f * s);
        }
        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("%s", modeMeta.c_str());
        if (fontMono) {
            ImGui::PopFont();
        }
    }

    void MainView::RenderCleanerTab() {
        const float s = GuiHost::GetDpiScale();
        const ImGuiStyle& style = ImGui::GetStyle();
        ImFont* fontSemibold = GuiHost::GetFontSemibold();
        ImFont* fontMono = GuiHost::GetFontMono();

        RenderDriveSelectorBar();
        ImGui::Dummy(ImVec2(0.0f, 6.0f * s));

        const float totalAvailX = ImGui::GetContentRegionAvail().x;
        const float leftPaneWidth = std::clamp(totalAvailX * 0.40f, 400.0f * s, 500.0f * s);
        constexpr ImGuiChildFlags panelFlags = ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding;
        constexpr ImGuiWindowFlags lockedContainerFlags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse;

        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12.0f * s, 12.0f * s));
        if (ImGui::BeginChild("RulesLeftPane", ImVec2(leftPaneWidth, 0.0f), panelFlags, lockedContainerFlags)) {
            ImGui::AlignTextToFramePadding();
            if (fontSemibold) {
                ImGui::PushFont(fontSemibold);
            }
            ImGui::TextUnformatted("Cleanup Categories");
            if (fontSemibold) {
                ImGui::PopFont();
            }

            const float smartBtnW = ImGui::CalcTextSize("Smart Preset").x + style.FramePadding.x * 2.0f;
            const float clearBtnW = ImGui::CalcTextSize("Clear All").x + style.FramePadding.x * 2.0f;
            const float headerRightX = ImGui::GetWindowContentRegionMax().x - (smartBtnW + clearBtnW + style.ItemSpacing.x);
            if (headerRightX > ImGui::GetCursorPosX() + 8.0f * s) {
                ImGui::SameLine(headerRightX);
            }
            else {
                ImGui::SameLine();
            }

            if (ImGui::Button("Smart Preset")) {
                ApplySmartCleanSelection();
                SaveCurrentConfig();
            }
            ImGui::SameLine();
            if (ImGui::Button("Clear All")) {
                for (auto& rule : m_rules) {
                    rule.enabled = false;
                }
                SaveCurrentConfig();
            }

            ImGui::Dummy(ImVec2(0.0f, 4.0f * s));
            ImGui::Separator();
            ImGui::Dummy(ImVec2(0.0f, 4.0f * s));

            ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.0f, 0.0f, 0.0f, 0.0f));
            if (ImGui::BeginChild("RulesScrollArea", ImVec2(0.0f, 0.0f), ImGuiChildFlags_None)) {
                constexpr std::array<RuleCategory, 5> categories = {
                       RuleCategory::WindowsSystem,
                       RuleCategory::WebBrowsers,
                       RuleCategory::DeveloperTools,
                       RuleCategory::Applications,
                       RuleCategory::MultiDrive
                };

                const float rowHeight = ImGui::GetFrameHeight();
                const float checkboxWidth = rowHeight;
                const float metaColWidth = 86.0f * s;

                for (size_t catIdx = 0; catIdx < categories.size(); ++catIdx) {
                    const RuleCategory cat = categories[catIdx];
                    if (catIdx > 0) {
                        ImGui::Dummy(ImVec2(0.0f, 8.0f * s));
                    }

                    if (fontSemibold) {
                        ImGui::PushFont(fontSemibold);
                    }
                    const bool open = ImGui::CollapsingHeader(GetCategoryName(cat), ImGuiTreeNodeFlags_DefaultOpen);
                    if (fontSemibold) {
                        ImGui::PopFont();
                    }

                    if (open) {
                        ImGui::Dummy(ImVec2(0.0f, 2.0f * s));
                        for (size_t i = 0; i < m_rules.size(); ++i) {
                            auto& rule = m_rules[i];
                            if (rule.category != cat) {
                                continue;
                            }

                            ImGui::PushID(static_cast<int>(i));

                            const bool disabledByPrivilege = (rule.requiresAdmin && !m_isAdmin);
                            if (disabledByPrivilege) {
                                rule.enabled = false;
                                ImGui::BeginDisabled();
                            }

                            if (ImGui::Checkbox("##check", &rule.enabled)) {
                                SaveCurrentConfig();
                            }
                            if (disabledByPrivilege) {
                                ImGui::EndDisabled();
                            }

                            ImGui::SameLine(0.0f, 8.0f * s);

                            const float rowAvail = ImGui::GetContentRegionAvail().x;
                            const float nameWidth = std::max(80.0f * s, rowAvail - metaColWidth - 14.0f * s);
                            const bool isSelected = (m_selectedRuleIndex == static_cast<int>(i));

                            const ImVec2 nameStart = ImGui::GetCursorScreenPos();
                            if (ImGui::Selectable("##rule_row", isSelected, ImGuiSelectableFlags_AllowOverlap, ImVec2(nameWidth, rowHeight))) {
                                m_selectedRuleIndex = static_cast<int>(i);
                                RefreshSelectedRulePreview();
                            }

                            if (ImGui::IsItemHovered()) {
                                ImGui::BeginTooltip();
                                ImGui::PushTextWrapPos(380.0f * s);
                                if (fontSemibold) {
                                    ImGui::PushFont(fontSemibold);
                                }
                                ImGui::TextUnformatted(rule.name.c_str());
                                if (fontSemibold) {
                                    ImGui::PopFont();
                                }
                                ImGui::TextColored(ImVec4(0.631f, 0.631f, 0.651f, 1.00f), "%s", rule.description.c_str());
                                ImGui::Spacing();
                                ImGui::TextDisabled("Risk: %s  |  Min Age: %dh%s",
                                    GetRiskLabel(rule.risk),
                                    rule.minAgeHours,
                                    rule.requiresAdmin ? "  |  Requires Admin" : "");
                                ImGui::PopTextWrapPos();
                                ImGui::EndTooltip();
                            }

                            ImDrawList* dl = ImGui::GetWindowDrawList();
                            ImU32 dotColor = IM_COL32(76, 195, 138, 220);
                            if (rule.risk == RiskLevel::Moderate) {
                                dotColor = IM_COL32(229, 176, 73, 220);
                            }
                            else if (rule.risk == RiskLevel::Advanced) {
                                dotColor = IM_COL32(229, 72, 77, 220);
                            }
                            const float dotRadius = 3.5f * s;
                            const float textPadY = (rowHeight - ImGui::GetTextLineHeight()) * 0.5f;
                            dl->AddCircleFilled(
                                ImVec2(nameStart.x + 8.0f * s, nameStart.y + rowHeight * 0.5f),
                                dotRadius, dotColor);

                            const ImVec2 textMin(nameStart.x + 18.0f * s, nameStart.y + textPadY);
                            const ImVec2 textMax(nameStart.x + nameWidth - 4.0f * s, nameStart.y + rowHeight);
                            const ImU32 titleColor = disabledByPrivilege
                                ? ImGui::GetColorU32(ImGuiCol_TextDisabled)
                                : ImGui::GetColorU32(ImGuiCol_Text);
                            DrawAutoScrollText(dl, textMin, textMax, titleColor, rule.name.c_str(), s);

                            ImGui::SameLine(0.0f, 8.0f * s);
                            std::string metaText;
                            ImVec4 metaColor(0.522f, 0.522f, 0.545f, 1.00f);

                            if (disabledByPrivilege) {
                                metaText = "(Admin)";
                            }
                            else if (rule.skippedDueToRunningApp) {
                                metaText = "(Running)";
                                metaColor = ImVec4(0.898f, 0.690f, 0.286f, 1.00f);
                            }
                            else if (rule.matchedBytes > 0) {
                                metaText = StringUtils::FormatBytes(rule.matchedBytes);
                                metaColor = ImVec4(0.298f, 0.765f, 0.541f, 1.00f);
                            }
                            else {
                                metaText = std::format("[{}]", GetRiskLabel(rule.risk));
                            }

                            if (fontMono) {
                                ImGui::PushFont(fontMono);
                            }
                            const float metaTextW = ImGui::CalcTextSize(metaText.c_str()).x;
                            const float colRightEdge = ImGui::GetCursorPosX() + metaColWidth - 6.0f * s;
                            if (colRightEdge - metaTextW > ImGui::GetCursorPosX()) {
                                ImGui::SetCursorPosX(colRightEdge - metaTextW);
                            }
                            ImGui::AlignTextToFramePadding();
                            ImGui::TextColored(metaColor, "%s", metaText.c_str());
                            if (fontMono) {
                                ImGui::PopFont();
                            }

                            ImGui::PopID();
                        }
                        (void)checkboxWidth;
                    }
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleColor();
        }
        ImGui::EndChild();
        ImGui::PopStyleVar();

        ImGui::SameLine(0.0f, 10.0f * s);

        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12.0f * s, 12.0f * s));
        if (ImGui::BeginChild("PreviewRightPane", ImVec2(0.0f, 0.0f), panelFlags, lockedContainerFlags)) {
            ImGui::AlignTextToFramePadding();
            if (fontSemibold) {
                ImGui::PushFont(fontSemibold);
            }
            ImGui::TextUnformatted("Scan Summary & File Preview");
            if (fontSemibold) {
                ImGui::PopFont();
            }

            if (m_recycleBinStats.valid) {
                const std::string rbLabel = std::format("Recycle Bin: {}", StringUtils::FormatBytes(m_recycleBinStats.totalBytes));
                const bool canEmptyRb = (m_recycleBinStats.itemCount > 0 || m_recycleBinStats.totalBytes > 0) &&
                    (m_workerState == WorkerState::Idle) && !m_dismRunner.IsRunning();
                const float emptyBtnW = ImGui::CalcTextSize("Empty").x + style.FramePadding.x * 2.0f;
                if (fontMono) {
                    ImGui::PushFont(fontMono);
                }
                const float rbLabelW = ImGui::CalcTextSize(rbLabel.c_str()).x;
                if (fontMono) {
                    ImGui::PopFont();
                }
                const float rbRightX = ImGui::GetWindowContentRegionMax().x - (rbLabelW + style.ItemSpacing.x + emptyBtnW);
                if (rbRightX > ImGui::GetCursorPosX() + 12.0f * s) {
                    ImGui::SameLine(rbRightX);
                    if (fontMono) {
                        ImGui::PushFont(fontMono);
                    }
                    ImGui::AlignTextToFramePadding();
                    ImGui::TextDisabled("%s", rbLabel.c_str());
                    if (fontMono) {
                        ImGui::PopFont();
                    }
                    ImGui::SameLine();
                    ImGui::BeginDisabled(!canEmptyRb);
                    if (ImGui::Button("Empty")) {
                        m_showEmptyRecycleModal = true;
                    }
                    ImGui::EndDisabled();
                }
            }

            ImGui::Dummy(ImVec2(0.0f, 6.0f * s));
            RenderSummaryCards();
            ImGui::Dummy(ImVec2(0.0f, 6.0f * s));
            RenderCategoryBreakdownBar();

            if (m_selectedRuleIndex >= 0 && m_selectedRuleIndex < static_cast<int>(m_rules.size())) {
                const auto& selected = m_rules[static_cast<size_t>(m_selectedRuleIndex)];
                ImGui::Dummy(ImVec2(0.0f, 6.0f * s));

                ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.098f, 0.098f, 0.106f, 1.00f));
                ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 8.0f * s);
                ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12.0f * s, 10.0f * s));
                if (ImGui::BeginChild("RuleDetailsCard", ImVec2(0.0f, 0.0f),
                    ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding | ImGuiChildFlags_AutoResizeY,
                    lockedContainerFlags)) {
                    if (fontSemibold) {
                        ImGui::PushFont(fontSemibold);
                    }
                    ImGui::Text("Rule Details: %s", selected.name.c_str());
                    if (fontSemibold) {
                        ImGui::PopFont();
                    }
                    ImGui::TextColored(ImVec4(0.631f, 0.631f, 0.651f, 1.00f), "%s", selected.description.c_str());

                    if (m_selectedRuleIsDynamicScan) {
                        ImGui::TextDisabled("Dynamic multi-drive rule: target folders are discovered automatically during Scan.");
                    }
                    else if (m_selectedRuleResolvedPaths.empty()) {
                        ImGui::TextDisabled("Detected on this PC: None (folder does not exist or app not installed)");
                    }
                    else {
                        ImGui::TextDisabled("Detected target folders on this PC (%zu):", m_selectedRuleResolvedPaths.size());
                        if (fontMono) {
                            ImGui::PushFont(fontMono);
                        }
                        const size_t showLimit = std::min<size_t>(m_selectedRuleResolvedPaths.size(), 2);
                        for (size_t idx = 0; idx < showLimit; ++idx) {
                            ImGui::BulletText("%s", StringUtils::WideToUtf8(m_selectedRuleResolvedPaths[idx].wstring()).c_str());
                        }
                        if (m_selectedRuleResolvedPaths.size() > showLimit) {
                            ImGui::TextDisabled("... and %zu more folder(s).", m_selectedRuleResolvedPaths.size() - showLimit);
                        }
                        if (fontMono) {
                            ImGui::PopFont();
                        }
                    }
                }
                ImGui::EndChild();
                ImGui::PopStyleVar(2);
                ImGui::PopStyleColor();
            }

            ImGui::Dummy(ImVec2(0.0f, 8.0f * s));
            const float ruleChkW = ImGui::GetFrameHeight() + style.ItemInnerSpacing.x +
                ImGui::CalcTextSize("Selected Rule Only").x;
            const float selAllW = ImGui::CalcTextSize("Select All Files").x + style.FramePadding.x * 2.0f;
            const float unselW = ImGui::CalcTextSize("Unselect All").x + style.FramePadding.x * 2.0f;
            const float filterW = std::max(120.0f * s,
                ImGui::GetContentRegionAvail().x - ruleChkW - selAllW - unselW - style.ItemSpacing.x * 3.0f);

            ImGui::SetNextItemWidth(filterW);
            ImGui::InputTextWithHint("##FilterFiles", "Filter preview files...", m_fileFilterBuf, sizeof(m_fileFilterBuf));
            ImGui::SameLine();
            ImGui::Checkbox("Selected Rule Only", &m_filterBySelectedRule);
            if (ImGui::IsItemHovered()) {
                ImGui::SetTooltip("Show only files belonging to the rule currently clicked on the left.");
            }
            ImGui::SameLine();
            if (ImGui::Button("Select All Files")) {
                for (auto& f : m_previewFiles) {
                    f.selected = true;
                }
            }
            ImGui::SameLine();
            if (ImGui::Button("Unselect All")) {
                for (auto& f : m_previewFiles) {
                    f.selected = false;
                }
            }

            ImGui::Dummy(ImVec2(0.0f, 4.0f * s));

            std::wstring pendingExcludeDir;

            constexpr ImGuiTableFlags tableFlags =
                ImGuiTableFlags_BordersInnerH |
                ImGuiTableFlags_BordersOuter |
                ImGuiTableFlags_RowBg |
                ImGuiTableFlags_Sortable |
                ImGuiTableFlags_ScrollY |
                ImGuiTableFlags_PadOuterX;

            if (ImGui::BeginTable("PreviewFilesTable", 4, tableFlags)) {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("Use", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_NoSort, 34.0f * s, 0);
                ImGui::TableSetupColumn("Rule", ImGuiTableColumnFlags_WidthFixed, 155.0f * s, 1);
                ImGui::TableSetupColumn("File Path", ImGuiTableColumnFlags_WidthStretch, 0.0f, 2);
                ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_PreferSortDescending, 86.0f * s, 3);
                ImGui::TableHeadersRow();

                if (ImGuiTableSortSpecs* sortSpecs = ImGui::TableGetSortSpecs(); sortSpecs && sortSpecs->SpecsDirty) {
                    if (sortSpecs->SpecsCount > 0 && !m_previewFiles.empty()) {
                        const ImGuiTableColumnSortSpecs& spec = sortSpecs->Specs[0];
                        const bool ascending = (spec.SortDirection == ImGuiSortDirection_Ascending);
                        std::ranges::sort(m_previewFiles, [&](const ScannedFile& a, const ScannedFile& b) {
                            switch (spec.ColumnUserID) {
                            case 1:
                                return ascending ? (a.ruleName < b.ruleName) : (a.ruleName > b.ruleName);
                            case 2:
                                return ascending ? (a.fullPath < b.fullPath) : (a.fullPath > b.fullPath);
                            case 3:
                            default:
                                return ascending ? (a.sizeBytes < b.sizeBytes) : (a.sizeBytes > b.sizeBytes);
                            }
                            });
                    }
                    sortSpecs->SpecsDirty = false;
                }

                if (m_previewFiles.empty()) {
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    ImGui::TextDisabled("-");
                    ImGui::TableSetColumnIndex(1);
                    ImGui::TextDisabled("--");
                    ImGui::TableSetColumnIndex(2);
                    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
                    ImGui::TextWrapped("Click 'Scan Selected' or 'Smart Clean' to analyze reclaimable space.");
                    ImGui::PopStyleColor();
                    ImGui::TableSetColumnIndex(3);
                    ImGui::TextDisabled("0 B");
                }
                else {
                    const std::wstring filterWideLower = StringUtils::ToLower(StringUtils::Utf8ToWide(m_fileFilterBuf));
                    const std::string activeRuleFilterId =
                        (m_filterBySelectedRule && m_selectedRuleIndex >= 0 && m_selectedRuleIndex < static_cast<int>(m_rules.size()))
                        ? m_rules[static_cast<size_t>(m_selectedRuleIndex)].id
                        : std::string{};

                    std::vector<size_t> visibleIndices;
                    visibleIndices.reserve(m_previewFiles.size());
                    for (size_t i = 0; i < m_previewFiles.size(); ++i) {
                        if (!activeRuleFilterId.empty() && m_previewFiles[i].ruleId != activeRuleFilterId) {
                            continue;
                        }
                        if (!filterWideLower.empty()) {
                            const std::wstring lowerPath = StringUtils::ToLower(m_previewFiles[i].fullPath.wstring());
                            if (lowerPath.find(filterWideLower) == std::wstring::npos) {
                                continue;
                            }
                        }
                        visibleIndices.push_back(i);
                    }

                    ImGuiListClipper clipper;
                    clipper.Begin(static_cast<int>(visibleIndices.size()));
                    while (clipper.Step()) {
                        for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
                            const size_t fileIdx = visibleIndices[static_cast<size_t>(row)];
                            auto& file = m_previewFiles[fileIdx];
                            const std::string utf8Path = StringUtils::WideToUtf8(file.fullPath.wstring());
                            const std::string sizeStr = StringUtils::FormatBytes(file.sizeBytes);

                            ImGui::TableNextRow();
                            ImGui::PushID(static_cast<int>(fileIdx));

                            ImGui::TableSetColumnIndex(0);
                            ImGui::Checkbox("##sel", &file.selected);

                            ImGui::TableSetColumnIndex(1);
                            ImGui::AlignTextToFramePadding();
                            ImGui::TextUnformatted(file.ruleName.c_str());
                            if (ImGui::IsItemHovered()) {
                                ImGui::SetTooltip("%s", file.ruleName.c_str());
                            }
                            ImGui::OpenPopupOnItemClick("FileRowCtx", ImGuiPopupFlags_MouseButtonRight);

                            ImGui::TableSetColumnIndex(2);
                            ImGui::AlignTextToFramePadding();
                            if (fontMono) {
                                ImGui::PushFont(fontMono);
                            }
                            ImGui::TextColored(ImVec4(0.76f, 0.77f, 0.80f, 1.00f), "%s", utf8Path.c_str());
                            if (fontMono) {
                                ImGui::PopFont();
                            }
                            if (ImGui::IsItemHovered()) {
                                ImGui::SetTooltip("%s\n(Right-click for actions)", utf8Path.c_str());
                            }
                            ImGui::OpenPopupOnItemClick("FileRowCtx", ImGuiPopupFlags_MouseButtonRight);

                            ImGui::TableSetColumnIndex(3);
                            ImGui::AlignTextToFramePadding();
                            if (fontMono) {
                                ImGui::PushFont(fontMono);
                            }
                            const float colAvail = ImGui::GetContentRegionAvail().x;
                            const float sizeW = ImGui::CalcTextSize(sizeStr.c_str()).x;
                            if (colAvail > sizeW) {
                                ImGui::SetCursorPosX(ImGui::GetCursorPosX() + colAvail - sizeW);
                            }
                            ImGui::TextUnformatted(sizeStr.c_str());
                            if (fontMono) {
                                ImGui::PopFont();
                            }
                            ImGui::OpenPopupOnItemClick("FileRowCtx", ImGuiPopupFlags_MouseButtonRight);

                            if (ImGui::BeginPopup("FileRowCtx")) {
                                if (ImGui::MenuItem("Open File Location")) {
                                    OpenInExplorerSelect(file.fullPath);
                                }
                                if (ImGui::MenuItem("Exclude Parent Folder")) {
                                    pendingExcludeDir = file.fullPath.parent_path().wstring();
                                }
                                if (ImGui::MenuItem("Copy Full Path")) {
                                    ImGui::SetClipboardText(utf8Path.c_str());
                                }
                                ImGui::EndPopup();
                            }

                            ImGui::PopID();
                        }
                    }
                }
                ImGui::EndTable();
            }

            if (!pendingExcludeDir.empty()) {
                ExcludeFolderAndPrunePreview(pendingExcludeDir);
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleVar();
    }

    void MainView::RenderDriveSelectorBar() {
        const float s = GuiHost::GetDpiScale();
        const ImGuiStyle& style = ImGui::GetStyle();
        ImFont* fontSemibold = GuiHost::GetFontSemibold();
        ImFont* fontMono = GuiHost::GetFontMono();

        constexpr ImGuiChildFlags barFlags =
            ImGuiChildFlags_Borders |
            ImGuiChildFlags_AlwaysUseWindowPadding |
            ImGuiChildFlags_AutoResizeY;
        constexpr ImGuiWindowFlags lockedFlags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse;

        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12.0f * s, 8.0f * s));
        if (ImGui::BeginChild("DriveSelectorBar", ImVec2(0.0f, 0.0f), barFlags, lockedFlags)) {
            ImGui::AlignTextToFramePadding();
            if (fontSemibold) {
                ImGui::PushFont(fontSemibold);
            }
            ImGui::TextUnformatted("Target Drives");
            if (fontSemibold) {
                ImGui::PopFont();
            }

            std::vector<std::string> selectedLetters;
            std::uint64_t selectedFreeTotal = 0;
            for (const auto& drv : m_drives) {
                if (!drv.selected) {
                    continue;
                }
                std::string letter = StringUtils::WideToUtf8(drv.rootPath);
                if (!letter.empty() && letter.back() == '\\') {
                    letter.pop_back();
                }
                selectedLetters.push_back(std::move(letter));
                selectedFreeTotal += drv.freeBytes;
            }

            std::string previewText;
            if (m_drives.empty()) {
                previewText = "No drives detected";
            }
            else if (selectedLetters.empty()) {
                previewText = "No drives selected";
            }
            else if (selectedLetters.size() == 1) {
                previewText = std::format("{}  ({} free)",
                    selectedLetters[0], StringUtils::FormatBytes(selectedFreeTotal));
            }
            else if (selectedLetters.size() == m_drives.size()) {
                if (selectedLetters.size() <= 5) {
                    std::string joined;
                    for (size_t i = 0; i < selectedLetters.size(); ++i) {
                        if (i > 0) {
                            joined += ", ";
                        }
                        joined += selectedLetters[i];
                    }
                    previewText = std::format("All Drives ({})", joined);
                }
                else {
                    previewText = std::format("All Drives ({} selected)", selectedLetters.size());
                }
            }
            else {
                std::string joined;
                const size_t shown = std::min<size_t>(selectedLetters.size(), 4);
                for (size_t i = 0; i < shown; ++i) {
                    if (i > 0) {
                        joined += ", ";
                    }
                    joined += selectedLetters[i];
                }
                if (selectedLetters.size() > shown) {
                    joined += std::format(", +{}", selectedLetters.size() - shown);
                }
                previewText = std::format("{} selected ({})", selectedLetters.size(), joined);
            }

            const float refreshW = ImGui::CalcTextSize("Refresh Drives").x + style.FramePadding.x * 2.0f;
            const float contentMaxX = ImGui::GetWindowContentRegionMax().x;
            const float refreshX = contentMaxX - refreshW;

            bool selectionChanged = false;
            const bool isBusy = (m_workerState != WorkerState::Idle);
            ImGui::BeginDisabled(isBusy);

            ImGui::SameLine(0.0f, 12.0f * s);
            const float comboW = std::clamp(320.0f * s, 200.0f * s, std::max(200.0f * s, refreshX - ImGui::GetCursorPosX() - 16.0f * s));
            ImGui::SetNextItemWidth(comboW);
            ImGui::SetNextWindowSizeConstraints(ImVec2(440.0f * s, 0.0f), ImVec2(540.0f * s, 320.0f * s));

            if (ImGui::BeginCombo("##TargetDrivesCombo", previewText.c_str(), ImGuiComboFlags_HeightLarge)) {
                if (ImGui::Button("Select All")) {
                    for (auto& d : m_drives) {
                        d.selected = true;
                    }
                    selectionChanged = true;
                }
                ImGui::SameLine();
                if (ImGui::Button("Fixed Only")) {
                    for (auto& d : m_drives) {
                        d.selected = !d.isRemovable;
                    }
                    selectionChanged = true;
                }
                ImGui::SameLine();
                if (ImGui::Button("Clear")) {
                    for (auto& d : m_drives) {
                        d.selected = false;
                    }
                    selectionChanged = true;
                }

                ImGui::Dummy(ImVec2(0.0f, 2.0f * s));
                ImGui::Separator();
                ImGui::Dummy(ImVec2(0.0f, 2.0f * s));

                if (m_drives.empty()) {
                    ImGui::TextDisabled("No local or removable drives available.");
                }
                else if (ImGui::BeginTable("DriveDropdownTable", 3,
                    ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH)) {
                    ImGui::TableSetupColumn("Use", ImGuiTableColumnFlags_WidthFixed, 28.0f * s);
                    ImGui::TableSetupColumn("Drive", ImGuiTableColumnFlags_WidthStretch);
                    ImGui::TableSetupColumn("Space", ImGuiTableColumnFlags_WidthFixed, 178.0f * s);

                    for (size_t i = 0; i < m_drives.size(); ++i) {
                        auto& drv = m_drives[i];
                        std::string letter = StringUtils::WideToUtf8(drv.rootPath);
                        if (!letter.empty() && letter.back() == '\\') {
                            letter.pop_back();
                        }
                        const std::string volUtf8 = StringUtils::WideToUtf8(drv.volumeLabel);
                        std::string driveTitle = letter;
                        if (!volUtf8.empty()) {
                            driveTitle += "  (" + volUtf8 + ")";
                        }
                        else if (drv.isRemovable) {
                            driveTitle += "  (Removable)";
                        }

                        const std::string spaceText = std::format("{} / {}",
                            StringUtils::FormatBytes(drv.freeBytes),
                            StringUtils::FormatBytes(drv.totalBytes));

                        ImGui::TableNextRow();
                        ImGui::PushID(static_cast<int>(i));

                        ImGui::TableSetColumnIndex(0);
                        if (ImGui::Checkbox("##drv_chk", &drv.selected)) {
                            selectionChanged = true;
                        }

                        ImGui::TableSetColumnIndex(1);
                        ImGui::AlignTextToFramePadding();
                        ImGui::TextUnformatted(driveTitle.c_str());
                        if (ImGui::IsItemHovered()) {
                            const std::uint64_t usedBytes = (drv.totalBytes > drv.freeBytes) ? (drv.totalBytes - drv.freeBytes) : 0;
                            const double usedPct = (drv.totalBytes > 0)
                                ? (static_cast<double>(usedBytes) * 100.0 / static_cast<double>(drv.totalBytes))
                                : 0.0;
                            ImGui::BeginTooltip();
                            ImGui::TextUnformatted(driveTitle.c_str());
                            ImGui::TextDisabled("Type: %s", drv.isRemovable ? "Removable Drive" : "Local Fixed Disk");
                            ImGui::Text("Free: %s  /  Total: %s (%.1f%% used)",
                                StringUtils::FormatBytes(drv.freeBytes).c_str(),
                                StringUtils::FormatBytes(drv.totalBytes).c_str(),
                                usedPct);
                            ImGui::EndTooltip();
                        }

                        ImGui::TableSetColumnIndex(2);
                        ImGui::AlignTextToFramePadding();
                        if (fontMono) {
                            ImGui::PushFont(fontMono);
                        }
                        const float textW = ImGui::CalcTextSize(spaceText.c_str()).x;
                        const float cellAvail = ImGui::GetContentRegionAvail().x;
                        if (cellAvail > textW) {
                            ImGui::SetCursorPosX(ImGui::GetCursorPosX() + cellAvail - textW);
                        }
                        ImGui::TextDisabled("%s", spaceText.c_str());
                        if (fontMono) {
                            ImGui::PopFont();
                        }

                        ImGui::PopID();
                    }

                    ImGui::EndTable();
                }

                ImGui::EndCombo();
            }

            const std::string barMeta = std::format("{} / {} drives  |  {} free",
                selectedLetters.size(), m_drives.size(), StringUtils::FormatBytes(selectedFreeTotal));
            if (fontMono) {
                ImGui::PushFont(fontMono);
            }
            const float barMetaW = ImGui::CalcTextSize(barMeta.c_str()).x;
            const float afterComboX = ImGui::GetCursorPosX();
            if (afterComboX + 16.0f * s + barMetaW + 16.0f * s < refreshX) {
                ImGui::SameLine(0.0f, 16.0f * s);
                ImGui::AlignTextToFramePadding();
                ImGui::TextDisabled("%s", barMeta.c_str());
            }
            if (fontMono) {
                ImGui::PopFont();
            }

            ImGui::SameLine(refreshX);
            if (ImGui::Button("Refresh Drives")) {
                RefreshAvailableDrives(true);
                RefreshSelectedRulePreview();
            }

            ImGui::EndDisabled();

            if (selectionChanged) {
                SyncSelectedDrivesToConfig();
                SaveCurrentConfig();
                RefreshSelectedRulePreview();
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleVar();
    }

    void MainView::RenderSummaryCards() {
        const float s = GuiHost::GetDpiScale();
        ImFont* fontLarge = GuiHost::GetFontLarge();

        const float gap = 10.0f * s;
        const float cardWidth = (ImGui::GetContentRegionAvail().x - gap * 2.0f) / 3.0f;
        const float cardHeight = 64.0f * s;

        auto drawStatCard = [&](const char* id, const char* label, const std::string& value, const ImVec4& valueColor) {
            ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.098f, 0.098f, 0.106f, 1.00f));
            ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 6.0f * s);
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12.0f * s, 8.0f * s));
            if (ImGui::BeginChild(id, ImVec2(cardWidth, cardHeight),
                ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding,
                ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse)) {
                ImGui::TextColored(ImVec4(0.631f, 0.631f, 0.651f, 1.00f), "%s", label);
                if (fontLarge) {
                    ImGui::PushFont(fontLarge);
                }
                ImGui::TextColored(valueColor, "%s", value.c_str());
                if (fontLarge) {
                    ImGui::PopFont();
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleVar(2);
            ImGui::PopStyleColor();
            };

        const ImVec4 reclaimColor = (m_scanSummary.totalBytes > 0)
            ? ImVec4(0.376f, 0.647f, 0.980f, 1.00f)
            : ImVec4(0.929f, 0.929f, 0.929f, 1.00f);

        drawStatCard(
            "StatCardReclaim",
            "Reclaimable Space",
            StringUtils::FormatBytes(m_scanSummary.totalBytes),
            reclaimColor);

        ImGui::SameLine(0.0f, gap);
        drawStatCard(
            "StatCardFiles",
            "Matched Files",
            std::to_string(m_scanSummary.totalFiles),
            ImVec4(0.929f, 0.929f, 0.929f, 1.00f));

        ImGui::SameLine(0.0f, gap);
        drawStatCard(
            "StatCardSkipped",
            "Skipped Protected",
            std::to_string(m_scanSummary.skippedFiles),
            ImVec4(0.631f, 0.631f, 0.651f, 1.00f));
    }

    void MainView::RenderCategoryBreakdownBar() {
        const float s = GuiHost::GetDpiScale();
        ImFont* fontMono = GuiHost::GetFontMono();

        std::array<std::uint64_t, 5> catBytes = { 0, 0, 0, 0, 0 };
        std::uint64_t total = 0;
        for (const auto& rule : m_rules) {
            const size_t idx = static_cast<size_t>(rule.category);
            if (idx < catBytes.size()) {
                catBytes[idx] += rule.matchedBytes;
                total += rule.matchedBytes;
            }
        }

        constexpr std::array<ImU32, 5> catColors = {
            IM_COL32(59, 130, 246, 255),     
            IM_COL32(45, 212, 191, 255),    
            IM_COL32(229, 169, 60, 255),      
            IM_COL32(139, 149, 165, 255),    
            IM_COL32(76, 195, 138, 255)       
        };

        const float barWidth = ImGui::GetContentRegionAvail().x;
        const float barHeight = 8.0f * s;
        const ImVec2 p0 = ImGui::GetCursorScreenPos();
        const ImVec2 p1(p0.x + barWidth, p0.y + barHeight);
        ImDrawList* dl = ImGui::GetWindowDrawList();

        dl->AddRectFilled(p0, p1, IM_COL32(35, 35, 38, 255), 4.0f * s);

        if (total > 0) {
            float xCursor = p0.x;
            for (size_t i = 0; i < catBytes.size(); ++i) {
                if (catBytes[i] == 0) {
                    continue;
                }
                const float share = static_cast<float>(catBytes[i]) / static_cast<float>(total);
                const float segW = std::max(3.0f * s, barWidth * share);
                const float segEnd = std::min(p1.x, xCursor + segW);
                dl->AddRectFilled(ImVec2(xCursor, p0.y), ImVec2(segEnd, p1.y), catColors[i], 3.0f * s);
                xCursor = segEnd + 2.0f * s;
                if (xCursor >= p1.x) {
                    break;
                }
            }
        }

        ImGui::Dummy(ImVec2(barWidth, barHeight));

        if (total > 0) {
            ImGui::Dummy(ImVec2(0.0f, 2.0f * s));
            if (fontMono) {
                ImGui::PushFont(fontMono);
            }
            bool first = true;
            constexpr std::array<RuleCategory, 5> cats = {
                        RuleCategory::WindowsSystem,
                        RuleCategory::WebBrowsers,
                        RuleCategory::DeveloperTools,
                        RuleCategory::Applications,
                        RuleCategory::MultiDrive
            };
            const float maxLegendX = ImGui::GetWindowContentRegionMax().x;
            for (size_t i = 0; i < cats.size(); ++i) {
                if (catBytes[i] == 0) {
                    continue;
                }
                const std::string legendText = std::format("{}: {}",
                    GetCategoryName(cats[i]), StringUtils::FormatBytes(catBytes[i]));
                const float itemW = 12.0f * s + ImGui::CalcTextSize(legendText.c_str()).x;
                if (!first && (ImGui::GetCursorPosX() + 14.0f * s + itemW < maxLegendX)) {
                    ImGui::SameLine(0.0f, 14.0f * s);
                }
                first = false;
                const ImVec2 dotPos = ImGui::GetCursorScreenPos();
                const float lineH = ImGui::GetTextLineHeight();
                dl->AddCircleFilled(ImVec2(dotPos.x + 4.0f * s, dotPos.y + lineH * 0.5f), 3.5f * s, catColors[i]);
                ImGui::SetCursorPosX(ImGui::GetCursorPosX() + 12.0f * s);
                ImGui::TextDisabled("%s", legendText.c_str());
            }
            if (fontMono) {
                ImGui::PopFont();
            }
        }
    }
    void MainView::RenderLargeFilesTab() {
        const float s = GuiHost::GetDpiScale();
        const ImGuiStyle& style = ImGui::GetStyle();
        ImFont* fontSemibold = GuiHost::GetFontSemibold();
        ImFont* fontMono = GuiHost::GetFontMono();

        constexpr ImGuiChildFlags cardFlags = ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding;
        constexpr ImGuiWindowFlags lockedFlags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse;

        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(16.0f * s, 14.0f * s));
        if (ImGui::BeginChild("LargeFilesCard", ImVec2(0.0f, 0.0f), cardFlags, lockedFlags)) {
            ImGui::AlignTextToFramePadding();
            if (fontSemibold) {
                ImGui::PushFont(fontSemibold);
            }
            ImGui::TextUnformatted("Large File Analyzer (Read-Only Top 200)");
            if (fontSemibold) {
                ImGui::PopFont();
            }
            ImGui::SameLine(0.0f, 12.0f * s);
            ImGui::TextDisabled("Scans selected Target Drives without ever auto-deleting anything.");

            ImGui::Dummy(ImVec2(0.0f, 6.0f * s));

            static constexpr const char* kThresholdLabels[] = { "100 MB", "250 MB", "500 MB", "1 GB" };
            static constexpr std::uint64_t kThresholdBytes[] = {
                100ULL * 1024ULL * 1024ULL,
                250ULL * 1024ULL * 1024ULL,
                500ULL * 1024ULL * 1024ULL,
                1024ULL * 1024ULL * 1024ULL
            };

            const bool lfRunning = m_largeFileScanner.IsRunning();
            const bool otherBusy = (m_workerState != WorkerState::Idle) || m_dismRunner.IsRunning();

            ImGui::BeginDisabled(lfRunning || otherBusy);
            ImGui::AlignTextToFramePadding();
            ImGui::TextUnformatted("Minimum Size:");
            ImGui::SameLine();
            ImGui::SetNextItemWidth(110.0f * s);
            ImGui::Combo("##LargeFileMinSize", &m_largeFileMinSizeIdx, kThresholdLabels, 4);
            ImGui::SameLine();
            if (ImGui::Button("Scan Large Files")) {
                SyncSelectedDrivesToConfig();
                if (m_config.selectedDrives.empty()) {
                    Core::AuditLogger::Instance().Log(LogLevel::Warning, "Select at least one drive in Target Drives first.");
                }
                else {
                    m_largeFiles.clear();
                    m_largeFileScanner.Start(
                        m_config.selectedDrives,
                        kThresholdBytes[m_largeFileMinSizeIdx],
                        m_config.customExclusions);
                }
            }
            ImGui::EndDisabled();

            if (lfRunning) {
                ImGui::SameLine();
                if (ImGui::Button("Cancel")) {
                    m_largeFileScanner.RequestCancel();
                }
                const auto prog = m_largeFileScanner.GetLiveProgress();
                ImGui::SameLine(0.0f, 12.0f * s);
                if (fontMono) {
                    ImGui::PushFont(fontMono);
                }
                ImGui::AlignTextToFramePadding();
                ImGui::TextDisabled("Scanning %s | %llu dirs | %llu matches",
                    prog.currentDriveUtf8.c_str(), prog.dirsScanned, prog.filesFound);
                if (fontMono) {
                    ImGui::PopFont();
                }
            }
            else if (!m_largeFiles.empty()) {
                ImGui::SameLine(0.0f, 12.0f * s);
                if (fontMono) {
                    ImGui::PushFont(fontMono);
                }
                ImGui::AlignTextToFramePadding();
                ImGui::TextDisabled("Showing Top %zu largest files", m_largeFiles.size());
                if (fontMono) {
                    ImGui::PopFont();
                }
            }

            ImGui::Dummy(ImVec2(0.0f, 6.0f * s));
            ImGui::Separator();
            ImGui::Dummy(ImVec2(0.0f, 6.0f * s));

            constexpr ImGuiTableFlags tableFlags =
                ImGuiTableFlags_BordersInnerH |
                ImGuiTableFlags_BordersOuter |
                ImGuiTableFlags_RowBg |
                ImGuiTableFlags_ScrollY |
                ImGuiTableFlags_PadOuterX;

            if (ImGui::BeginTable("LargeFilesTable", 3, tableFlags)) {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("File Path", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, 96.0f * s);
                ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 138.0f * s);
                ImGui::TableHeadersRow();

                if (m_largeFiles.empty()) {
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
                    ImGui::TextWrapped("Click 'Scan Large Files' to locate the largest files across your selected drives.");
                    ImGui::PopStyleColor();
                    ImGui::TableSetColumnIndex(1);
                    ImGui::TextDisabled("--");
                    ImGui::TableSetColumnIndex(2);
                    ImGui::TextDisabled("--");
                }
                else {
                    ImGuiListClipper clipper;
                    clipper.Begin(static_cast<int>(m_largeFiles.size()));
                    while (clipper.Step()) {
                        for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
                            const auto& item = m_largeFiles[static_cast<size_t>(row)];
                            const std::string utf8Path = StringUtils::WideToUtf8(item.fullPath.wstring());
                            const std::string sizeStr = StringUtils::FormatBytes(item.sizeBytes);

                            ImGui::TableNextRow();
                            ImGui::PushID(row);

                            ImGui::TableSetColumnIndex(0);
                            ImGui::AlignTextToFramePadding();
                            if (fontMono) {
                                ImGui::PushFont(fontMono);
                            }
                            ImGui::TextUnformatted(utf8Path.c_str());
                            if (fontMono) {
                                ImGui::PopFont();
                            }
                            if (ImGui::IsItemHovered()) {
                                ImGui::SetTooltip("%s", utf8Path.c_str());
                            }
                            ImGui::OpenPopupOnItemClick("LargeFileCtx", ImGuiPopupFlags_MouseButtonRight);

                            ImGui::TableSetColumnIndex(1);
                            ImGui::AlignTextToFramePadding();
                            if (fontMono) {
                                ImGui::PushFont(fontMono);
                            }
                            const float colAvail = ImGui::GetContentRegionAvail().x;
                            const float sizeW = ImGui::CalcTextSize(sizeStr.c_str()).x;
                            if (colAvail > sizeW) {
                                ImGui::SetCursorPosX(ImGui::GetCursorPosX() + colAvail - sizeW);
                            }
                            ImGui::TextColored(ImVec4(0.376f, 0.647f, 0.980f, 1.00f), "%s", sizeStr.c_str());
                            if (fontMono) {
                                ImGui::PopFont();
                            }

                            ImGui::TableSetColumnIndex(2);
                            if (ImGui::Button("Open")) {
                                OpenInExplorerSelect(item.fullPath);
                            }
                            ImGui::SameLine();
                            if (ImGui::Button("Recycle")) {
                                m_pendingRecycleLargeFile = item.fullPath;
                                m_pendingRecycleLargeSize = item.sizeBytes;
                                m_showRecycleLargeFileModal = true;
                            }

                            if (ImGui::BeginPopup("LargeFileCtx")) {
                                if (ImGui::MenuItem("Open File Location")) {
                                    OpenInExplorerSelect(item.fullPath);
                                }
                                if (ImGui::MenuItem("Copy Full Path")) {
                                    ImGui::SetClipboardText(utf8Path.c_str());
                                }
                                if (ImGui::MenuItem("Move to Recycle Bin...")) {
                                    m_pendingRecycleLargeFile = item.fullPath;
                                    m_pendingRecycleLargeSize = item.sizeBytes;
                                    m_showRecycleLargeFileModal = true;
                                }
                                ImGui::EndPopup();
                            }

                            ImGui::PopID();
                        }
                    }
                }
                ImGui::EndTable();
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleVar();
        (void)style;
    }

    void MainView::RenderExclusionsTab() {
        const float s = GuiHost::GetDpiScale();
        const ImGuiStyle& style = ImGui::GetStyle();
        ImFont* fontSemibold = GuiHost::GetFontSemibold();
        ImFont* fontMono = GuiHost::GetFontMono();

        constexpr ImGuiChildFlags cardFlags = ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding;
        constexpr ImGuiWindowFlags lockedFlags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse;
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(16.0f * s, 14.0f * s));
        if (ImGui::BeginChild("ExclusionsCard", ImVec2(0.0f, 0.0f), cardFlags, lockedFlags)) {
            if (fontSemibold) {
                ImGui::PushFont(fontSemibold);
            }
            ImGui::TextUnformatted("Protected Paths & Custom Exclusions");
            if (fontSemibold) {
                ImGui::PopFont();
            }
            ImGui::Dummy(ImVec2(0.0f, 2.0f * s));
            ImGui::TextColored(ImVec4(0.631f, 0.631f, 0.651f, 1.00f),
                "IronCleaner enforces hardcoded protection for Windows, Program Files, Desktop, Documents, and Symlinks.");
            ImGui::TextDisabled("You can add extra folders below that will NEVER be scanned or deleted.");

            ImGui::Dummy(ImVec2(0.0f, 8.0f * s));
            ImGui::Separator();
            ImGui::Dummy(ImVec2(0.0f, 8.0f * s));

            auto tryAddExclusion = [this](const std::wstring& folderPath) {
                if (folderPath.empty()) {
                    return;
                }
                const std::wstring lowerNew = StringUtils::ToLower(folderPath);
                for (const auto& existing : m_config.customExclusions) {
                    if (StringUtils::ToLower(existing) == lowerNew) {
                        return;
                    }
                }
                m_config.customExclusions.push_back(folderPath);
                m_pathGuard.SetCustomExclusions(m_config.customExclusions);
                SaveCurrentConfig();
                Core::AuditLogger::Instance().Log(
                    LogLevel::Info,
                    std::format("Added custom exclusion: {}", StringUtils::WideToUtf8(folderPath)));
                };

            const float browseW = ImGui::CalcTextSize("Browse Folder...").x + style.FramePadding.x * 2.0f;
            const float addW = ImGui::CalcTextSize("Add Exclusion").x + style.FramePadding.x * 2.0f;
            const float inputW = std::max(220.0f * s, ImGui::GetContentRegionAvail().x - browseW - addW - style.ItemSpacing.x * 2.0f);

            ImGui::SetNextItemWidth(inputW);
            ImGui::InputTextWithHint("##NewExclusion", "e.g. D:\\Work\\ImportantTemp", m_newExclusionBuf, sizeof(m_newExclusionBuf));
            ImGui::SameLine();
            if (ImGui::Button("Browse Folder...")) {
                const std::wstring picked = PickFolderDialog();
                if (!picked.empty()) {
                    tryAddExclusion(picked);
                }
            }
            ImGui::SameLine();
            if (ImGui::Button("Add Exclusion")) {
                const std::string input(m_newExclusionBuf);
                if (!input.empty()) {
                    tryAddExclusion(StringUtils::Utf8ToWide(input));
                    m_newExclusionBuf[0] = '\0';
                }
            }

            ImGui::Dummy(ImVec2(0.0f, 8.0f * s));

            ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.098f, 0.098f, 0.106f, 1.00f));
            ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 8.0f * s);
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12.0f * s, 12.0f * s));
            if (ImGui::BeginChild("ExclusionsList", ImVec2(0.0f, 0.0f), cardFlags, lockedFlags)) {
                if (m_config.customExclusions.empty()) {
                    ImGui::TextDisabled("No custom exclusions added yet.");
                }
                else {
                    constexpr ImGuiTableFlags tableFlags =
                        ImGuiTableFlags_BordersInnerH |
                        ImGuiTableFlags_RowBg |
                        ImGuiTableFlags_ScrollY;

                    int removeIdx = -1;
                    if (ImGui::BeginTable("ExclusionsTable", 2, tableFlags)) {
                        ImGui::TableSetupColumn("Path", ImGuiTableColumnFlags_WidthStretch);
                        ImGui::TableSetupColumn("Action", ImGuiTableColumnFlags_WidthFixed, 92.0f * s);

                        for (size_t i = 0; i < m_config.customExclusions.size(); ++i) {
                            const std::string utf8Path = StringUtils::WideToUtf8(m_config.customExclusions[i]);
                            ImGui::TableNextRow();
                            ImGui::PushID(static_cast<int>(i));

                            ImGui::TableSetColumnIndex(0);
                            ImGui::AlignTextToFramePadding();
                            if (fontMono) {
                                ImGui::PushFont(fontMono);
                            }
                            ImGui::TextUnformatted(utf8Path.c_str());
                            if (fontMono) {
                                ImGui::PopFont();
                            }
                            if (ImGui::IsItemHovered()) {
                                ImGui::SetTooltip("%s", utf8Path.c_str());
                            }

                            ImGui::TableSetColumnIndex(1);
                            const float removeW = ImGui::CalcTextSize("Remove").x + style.FramePadding.x * 2.0f;
                            const float cellAvail = ImGui::GetContentRegionAvail().x;
                            if (cellAvail > removeW) {
                                ImGui::SetCursorPosX(ImGui::GetCursorPosX() + cellAvail - removeW);
                            }
                            if (ImGui::Button("Remove")) {
                                removeIdx = static_cast<int>(i);
                            }

                            ImGui::PopID();
                        }
                        ImGui::EndTable();
                    }

                    if (removeIdx >= 0) {
                        m_config.customExclusions.erase(m_config.customExclusions.begin() + removeIdx);
                        m_pathGuard.SetCustomExclusions(m_config.customExclusions);
                        SaveCurrentConfig();
                    }
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleVar(2);
            ImGui::PopStyleColor();
        }
        ImGui::EndChild();
        ImGui::PopStyleVar();
    }

    void MainView::RenderLogsTab() {
        const float s = GuiHost::GetDpiScale();
        const ImGuiStyle& style = ImGui::GetStyle();
        ImFont* fontSemibold = GuiHost::GetFontSemibold();
        ImFont* fontMono = GuiHost::GetFontMono();

        constexpr ImGuiChildFlags cardFlags = ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding;
        constexpr ImGuiWindowFlags lockedFlags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse;
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(16.0f * s, 14.0f * s));
        if (ImGui::BeginChild("AuditLogsCard", ImVec2(0.0f, 0.0f), cardFlags, lockedFlags)) {
            ImGui::AlignTextToFramePadding();
            if (fontSemibold) {
                ImGui::PushFont(fontSemibold);
            }
            ImGui::TextUnformatted("Real-Time Safety & Audit Log");
            if (fontSemibold) {
                ImGui::PopFont();
            }

            const float openW = ImGui::CalcTextSize("Open Log Folder").x + style.FramePadding.x * 2.0f;
            const float clearW = ImGui::CalcTextSize("Clear Display").x + style.FramePadding.x * 2.0f;
            const float rightX = ImGui::GetWindowContentRegionMax().x - (openW + clearW + style.ItemSpacing.x);
            if (rightX > ImGui::GetCursorPosX() + 12.0f * s) {
                ImGui::SameLine(rightX);
            }
            else {
                ImGui::SameLine();
            }

            if (ImGui::Button("Open Log Folder")) {
                const auto logDir = Core::AuditLogger::Instance().GetLogDirectory();
                ShellExecuteW(m_hwnd, L"open", logDir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            }
            ImGui::SameLine();
            if (ImGui::Button("Clear Display")) {
                Core::AuditLogger::Instance().ClearUiEntries();
            }

            ImGui::Dummy(ImVec2(0.0f, 6.0f * s));
            ImGui::Separator();
            ImGui::Dummy(ImVec2(0.0f, 6.0f * s));

            const auto logs = Core::AuditLogger::Instance().GetUiEntries();

            ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.059f, 0.059f, 0.063f, 1.00f));
            ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 8.0f * s);
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12.0f * s, 10.0f * s));
            if (ImGui::BeginChild("AuditLogScroll", ImVec2(0.0f, 0.0f), cardFlags, lockedFlags)) {
                if (fontMono) {
                    ImGui::PushFont(fontMono);
                }

                constexpr ImGuiTableFlags tableFlags =
                    ImGuiTableFlags_RowBg |
                    ImGuiTableFlags_BordersInnerH |
                    ImGuiTableFlags_ScrollY;

                if (ImGui::BeginTable("AuditLogTable", 3, tableFlags)) {
                    ImGui::TableSetupColumn("Time", ImGuiTableColumnFlags_WidthFixed, 86.0f * s);
                    ImGui::TableSetupColumn("Level", ImGuiTableColumnFlags_WidthFixed, 78.0f * s);
                    ImGui::TableSetupColumn("Message", ImGuiTableColumnFlags_WidthStretch);

                    for (size_t row = 0; row < logs.size(); ++row) {
                        const auto& entry = logs[row];
                        ImVec4 color(0.840f, 0.840f, 0.860f, 1.00f);
                        const char* tag = "INFO";
                        switch (entry.level) {
                        case LogLevel::Cleaned:
                            color = ImVec4(0.298f, 0.765f, 0.541f, 1.00f);
                            tag = "CLEANED";
                            break;
                        case LogLevel::Skipped:
                            color = ImVec4(0.631f, 0.631f, 0.651f, 1.00f);
                            tag = "SKIPPED";
                            break;
                        case LogLevel::Warning:
                            color = ImVec4(0.898f, 0.690f, 0.286f, 1.00f);
                            tag = "WARN";
                            break;
                        case LogLevel::Error:
                            color = ImVec4(0.898f, 0.282f, 0.302f, 1.00f);
                            tag = "ERROR";
                            break;
                        default:
                            break;
                        }

                        ImGui::TableNextRow();
                        ImGui::TableSetColumnIndex(0);
                        ImGui::TextDisabled("%s", entry.timestamp.c_str());

                        ImGui::TableSetColumnIndex(1);
                        ImGui::TextColored(color, "%s", tag);

                        ImGui::TableSetColumnIndex(2);
                        ImGui::TextWrapped("%s", entry.message.c_str());
                    }

                    if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY()) {
                        ImGui::SetScrollHereY(1.0f);
                    }
                    ImGui::EndTable();
                }

                if (fontMono) {
                    ImGui::PopFont();
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleVar(2);
            ImGui::PopStyleColor();
        }
        ImGui::EndChild();
        ImGui::PopStyleVar();
    }

    void MainView::RenderSettingsTab() {
        const float s = GuiHost::GetDpiScale();
        ImFont* fontSemibold = GuiHost::GetFontSemibold();
        ImFont* fontMono = GuiHost::GetFontMono();

        constexpr ImGuiChildFlags cardFlags =
            ImGuiChildFlags_Borders |
            ImGuiChildFlags_AlwaysUseWindowPadding |
            ImGuiChildFlags_AutoResizeY;
        constexpr ImGuiWindowFlags lockedFlags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse;

        ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.0f, 0.0f, 0.0f, 0.0f));
        if (ImGui::BeginChild("SettingsScrollArea", ImVec2(0.0f, 0.0f), ImGuiChildFlags_None)) {
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(16.0f * s, 14.0f * s));
            if (ImGui::BeginChild("SettingsSafetyCard", ImVec2(0.0f, 0.0f), cardFlags, lockedFlags)) {
                if (fontSemibold) {
                    ImGui::PushFont(fontSemibold);
                }
                ImGui::TextUnformatted("Safety & Deletion Preferences");
                if (fontSemibold) {
                    ImGui::PopFont();
                }
                ImGui::Dummy(ImVec2(0.0f, 4.0f * s));
                ImGui::Separator();
                ImGui::Dummy(ImVec2(0.0f, 8.0f * s));

                bool changed = false;
                if (ImGui::Checkbox("Move deleted files to Recycle Bin (Recommended)", &m_config.useRecycleBin)) {
                    changed = true;
                }
                if (!m_config.useRecycleBin) {
                    ImGui::SameLine(0.0f, 12.0f * s);
                    ImGui::TextColored(ImVec4(0.898f, 0.282f, 0.302f, 1.00f), "Warning: Files will be permanently erased!");
                }

                ImGui::Dummy(ImVec2(0.0f, 4.0f * s));
                if (ImGui::Checkbox("Skip application caches while that software is running", &m_config.skipRunningApps)) {
                    changed = true;
                }

                ImGui::Dummy(ImVec2(0.0f, 10.0f * s));
                ImGui::SetNextItemWidth(280.0f * s);
                if (ImGui::SliderInt("File Cooldown Age (Hours)", &m_config.defaultCooldownHours, 0, 168, "%d hours")) {
                    changed = true;
                }
                ImGui::Dummy(ImVec2(0.0f, 2.0f * s));
                ImGui::TextDisabled("Files modified more recently than this threshold are skipped to avoid disrupting active installs or updates.");

                if (changed) {
                    SaveCurrentConfig();
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleVar();

            ImGui::Dummy(ImVec2(0.0f, 10.0f * s));

            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(16.0f * s, 14.0f * s));
            if (ImGui::BeginChild("SettingsMaintenanceCard", ImVec2(0.0f, 0.0f), cardFlags, lockedFlags)) {
                if (fontSemibold) {
                    ImGui::PushFont(fontSemibold);
                }
                ImGui::TextUnformatted("System Maintenance (Windows Official)");
                if (fontSemibold) {
                    ImGui::PopFont();
                }
                ImGui::Dummy(ImVec2(0.0f, 4.0f * s));
                ImGui::Separator();
                ImGui::Dummy(ImVec2(0.0f, 8.0f * s));

                const bool anyBusy = (m_workerState != WorkerState::Idle) || m_largeFileScanner.IsRunning() || m_dismRunner.IsRunning();

                ImGui::AlignTextToFramePadding();
                ImGui::TextUnformatted("Windows Recycle Bin:");
                ImGui::SameLine(0.0f, 8.0f * s);
                if (fontMono) {
                    ImGui::PushFont(fontMono);
                }
                ImGui::TextColored(ImVec4(0.631f, 0.631f, 0.651f, 1.00f), "%s (%llu items)",
                    StringUtils::FormatBytes(m_recycleBinStats.totalBytes).c_str(),
                    m_recycleBinStats.itemCount);
                if (fontMono) {
                    ImGui::PopFont();
                }
                ImGui::SameLine(0.0f, 12.0f * s);
                const bool canEmpty = !anyBusy && (m_recycleBinStats.itemCount > 0 || m_recycleBinStats.totalBytes > 0);
                ImGui::BeginDisabled(!canEmpty);
                if (ImGui::Button("Empty Recycle Bin")) {
                    m_showEmptyRecycleModal = true;
                }
                ImGui::EndDisabled();

                ImGui::Dummy(ImVec2(0.0f, 8.0f * s));
                ImGui::AlignTextToFramePadding();
                ImGui::TextUnformatted("Windows Component Store (WinSxS / DISM):");
                ImGui::SameLine(0.0f, 12.0f * s);
                const bool canRunDism = m_isAdmin && !anyBusy;
                ImGui::BeginDisabled(!canRunDism);
                if (ImGui::Button("Run DISM Component Cleanup")) {
                    m_dismRunner.StartComponentCleanup();
                }
                ImGui::EndDisabled();
                if (!m_isAdmin) {
                    ImGui::SameLine();
                    ImGui::TextDisabled("(Requires Administrator)");
                }
                if (m_dismRunner.IsRunning()) {
                    ImGui::Dummy(ImVec2(0.0f, 4.0f * s));
                    ImGui::ProgressBar(m_dismRunner.GetProgressPercent() / 100.0f, ImVec2(260.0f * s, 0.0f));
                    ImGui::SameLine();
                    ImGui::TextDisabled("%s", m_dismRunner.GetLastLine().c_str());
                }
                else {
                    ImGui::TextDisabled("Runs official Microsoft DISM /Online /Cleanup-Image /StartComponentCleanup to reclaim superseded Windows Update files safely.");
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleVar();

            ImGui::Dummy(ImVec2(0.0f, 10.0f * s));

            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(16.0f * s, 14.0f * s));
            if (ImGui::BeginChild("SettingsStorageCard", ImVec2(0.0f, 0.0f), cardFlags, lockedFlags)) {
                if (fontSemibold) {
                    ImGui::PushFont(fontSemibold);
                }
                ImGui::TextUnformatted("Configuration Storage");
                if (fontSemibold) {
                    ImGui::PopFont();
                }
                ImGui::Dummy(ImVec2(0.0f, 4.0f * s));
                ImGui::Separator();
                ImGui::Dummy(ImVec2(0.0f, 8.0f * s));

                ImGui::TextColored(ImVec4(0.631f, 0.631f, 0.651f, 1.00f), "Lifetime Stats:");
                ImGui::SameLine(0.0f, 8.0f * s);
                if (fontMono) {
                    ImGui::PushFont(fontMono);
                }
                ImGui::TextColored(ImVec4(0.298f, 0.765f, 0.541f, 1.00f), "%s freed  |  %llu files removed  |  %llu cleanup run(s)",
                    StringUtils::FormatBytes(m_config.lifetimeFreedBytes).c_str(),
                    m_config.lifetimeDeletedFiles,
                    m_config.totalCleanRuns);
                if (fontMono) {
                    ImGui::PopFont();
                }

                ImGui::Dummy(ImVec2(0.0f, 4.0f * s));
                ImGui::TextColored(ImVec4(0.631f, 0.631f, 0.651f, 1.00f), "Config file:");
                ImGui::SameLine(0.0f, 8.0f * s);
                if (fontMono) {
                    ImGui::PushFont(fontMono);
                }
                ImGui::TextUnformatted(StringUtils::WideToUtf8(m_configManager.GetConfigFilePath().wstring()).c_str());
                if (fontMono) {
                    ImGui::PopFont();
                }

                ImGui::Dummy(ImVec2(0.0f, 10.0f * s));
                if (ImGui::Button("Open Config Folder")) {
                    const auto cfgDir = m_configManager.GetConfigDirectory();
                    ShellExecuteW(m_hwnd, L"open", cfgDir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                }
                ImGui::SameLine();
                if (ImGui::Button("Reset to Safe Defaults")) {
                    ResetConfigToDefaults();
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleVar();
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
    }
    void MainView::RenderStatusBar() {
        const float s = GuiHost::GetDpiScale();
        ImFont* fontMono = GuiHost::GetFontMono();

        ImGui::Separator();
        ImGui::Dummy(ImVec2(0.0f, 4.0f * s));

        const char* creditText = "IronCleaner  |  Author: Ironlim";
        const float creditW = ImGui::CalcTextSize(creditText).x;
        const float maxLeftWidth = std::max(200.0f * s, ImGui::GetContentRegionAvail().x - creditW - 24.0f * s);

        ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.0f, 0.0f, 0.0f, 0.0f));
        if (ImGui::BeginChild("StatusBarLeft", ImVec2(maxLeftWidth, ImGui::GetFrameHeight()),
            ImGuiChildFlags_None, ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse)) {
            if (m_workerState == WorkerState::Scanning) {
                const auto prog = m_scanner.GetLiveProgress();
                const float ratio = (prog.rulesTotal > 0)
                    ? static_cast<float>(prog.rulesProcessed) / static_cast<float>(prog.rulesTotal)
                    : 0.0f;
                ImGui::ProgressBar(ratio, ImVec2(160.0f * s, 0.0f));
                ImGui::SameLine(0.0f, 12.0f * s);
                if (fontMono) {
                    ImGui::PushFont(fontMono);
                }
                ImGui::AlignTextToFramePadding();
                ImGui::Text("Scanning [%s] | %llu dirs | Found: %llu files (%s)",
                    prog.currentRuleName.c_str(),
                    prog.dirsScanned,
                    prog.filesFound,
                    StringUtils::FormatBytes(prog.bytesFound).c_str());
                if (fontMono) {
                    ImGui::PopFont();
                }
            }
            else if (m_workerState == WorkerState::Cleaning) {
                const auto prog = m_cleaner.GetLiveProgress();
                const float ratio = (prog.totalFiles > 0)
                    ? static_cast<float>(prog.processedFiles) / static_cast<float>(prog.totalFiles)
                    : 0.0f;
                ImGui::ProgressBar(ratio, ImVec2(160.0f * s, 0.0f));
                ImGui::SameLine(0.0f, 12.0f * s);
                if (fontMono) {
                    ImGui::PushFont(fontMono);
                }
                ImGui::AlignTextToFramePadding();
                ImGui::Text("Cleaning %llu / %llu | Freed: %s (%llu locked/skipped)",
                    prog.processedFiles, prog.totalFiles,
                    StringUtils::FormatBytes(prog.freedBytes).c_str(),
                    prog.failedOrLockedFiles);
                if (fontMono) {
                    ImGui::PopFont();
                }
            }
            else if (m_dismRunner.IsRunning()) {
                const float pct = m_dismRunner.GetProgressPercent();
                ImGui::ProgressBar(pct / 100.0f, ImVec2(160.0f * s, 0.0f));
                ImGui::SameLine(0.0f, 12.0f * s);
                if (fontMono) {
                    ImGui::PushFont(fontMono);
                }
                ImGui::AlignTextToFramePadding();
                ImGui::Text("DISM WinSxS Cleanup (%.1f%%) | %s", pct, m_dismRunner.GetLastLine().c_str());
                if (fontMono) {
                    ImGui::PopFont();
                }
            }
            else if (m_largeFileScanner.IsRunning()) {
                const auto prog = m_largeFileScanner.GetLiveProgress();
                if (fontMono) {
                    ImGui::PushFont(fontMono);
                }
                ImGui::AlignTextToFramePadding();
                ImGui::Text("Large File Scan [%s] | %llu dirs | %llu matches",
                    prog.currentDriveUtf8.c_str(), prog.dirsScanned, prog.filesFound);
                if (fontMono) {
                    ImGui::PopFont();
                }
            }
            else if (m_workerState == WorkerState::Cancelling) {
                ImGui::AlignTextToFramePadding();
                ImGui::TextColored(ImVec4(0.898f, 0.690f, 0.286f, 1.00f), "Status: Cancelling active task safely...");
            }
            else if (m_hasCompletedClean) {
                if (fontMono) {
                    ImGui::PushFont(fontMono);
                }
                ImGui::AlignTextToFramePadding();
                ImGui::TextColored(ImVec4(0.298f, 0.765f, 0.541f, 1.00f),
                    "Last Clean: Removed %llu files, Freed %s in %.2fs (%llu locked/skipped)",
                    m_cleanSummary.deletedFiles,
                    StringUtils::FormatBytes(m_cleanSummary.freedBytes).c_str(),
                    m_cleanSummary.elapsedSeconds,
                    m_cleanSummary.failedOrLockedFiles);
                if (fontMono) {
                    ImGui::PopFont();
                }
            }
            else {
                ImGui::AlignTextToFramePadding();
                ImGui::TextColored(ImVec4(0.631f, 0.631f, 0.651f, 1.00f), "Status: Ready");
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();

        ImGui::SameLine(ImGui::GetWindowContentRegionMax().x - creditW);
        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("%s", creditText);
    }

    void MainView::RenderConfirmCleanModal() {
        const float s = GuiHost::GetDpiScale();
        ImFont* fontSemibold = GuiHost::GetFontSemibold();
        ImFont* fontMono = GuiHost::GetFontMono();

        if (m_showConfirmCleanModal) {
            ImGui::OpenPopup("Confirm Disk Cleanup");
            m_showConfirmCleanModal = false;
        }

        const ImVec2 center = ImGui::GetMainViewport()->GetCenter();
        ImGui::SetNextWindowPos(center, ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
        ImGui::SetNextWindowSize(ImVec2(480.0f * s, 0.0f), ImGuiCond_Appearing);

        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(24.0f * s, 20.0f * s));
        if (ImGui::BeginPopupModal("Confirm Disk Cleanup", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
            std::uint64_t selectedCount = 0;
            std::uint64_t selectedBytes = 0;
            for (const auto& f : m_previewFiles) {
                if (f.selected) {
                    ++selectedCount;
                    selectedBytes += f.sizeBytes;
                }
            }

            if (fontSemibold) {
                ImGui::PushFont(fontSemibold);
            }
            if (m_smartCleanPendingConfirm) {
                ImGui::TextColored(ImVec4(0.298f, 0.765f, 0.541f, 1.00f), "Smart Clean (Safe Mode) Ready");
            }
            else {
                ImGui::TextUnformatted("Confirm Selected Cleanup");
            }
            if (fontSemibold) {
                ImGui::PopFont();
            }

            ImGui::Dummy(ImVec2(0.0f, 4.0f * s));
            ImGui::Separator();
            ImGui::Dummy(ImVec2(0.0f, 8.0f * s));

            ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.078f, 0.078f, 0.082f, 1.00f));
            ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 8.0f * s);
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(14.0f * s, 12.0f * s));
            if (ImGui::BeginChild("ConfirmSummaryBox", ImVec2(432.0f * s, 0.0f),
                ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding | ImGuiChildFlags_AutoResizeY,
                ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse)) {
                if (ImGui::BeginTable("ConfirmSummaryTable", 2, ImGuiTableFlags_BordersInnerH)) {
                    ImGui::TableSetupColumn("Metric", ImGuiTableColumnFlags_WidthStretch);
                    ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthFixed, 210.0f * s);

                    auto addRow = [&](const char* label, const std::string& val, const ImVec4& valColor) {
                        ImGui::TableNextRow();
                        ImGui::TableSetColumnIndex(0);
                        ImGui::TextColored(ImVec4(0.631f, 0.631f, 0.651f, 1.00f), "%s", label);
                        ImGui::TableSetColumnIndex(1);
                        if (fontMono) {
                            ImGui::PushFont(fontMono);
                        }
                        const float w = ImGui::CalcTextSize(val.c_str()).x;
                        const float avail = ImGui::GetContentRegionAvail().x;
                        if (avail > w) {
                            ImGui::SetCursorPosX(ImGui::GetCursorPosX() + avail - w);
                        }
                        ImGui::TextColored(valColor, "%s", val.c_str());
                        if (fontMono) {
                            ImGui::PopFont();
                        }
                        };

                    addRow("Files to remove", std::to_string(selectedCount), ImVec4(0.929f, 0.929f, 0.929f, 1.00f));
                    addRow("Estimated space to free", StringUtils::FormatBytes(selectedBytes), ImVec4(0.376f, 0.647f, 0.980f, 1.00f));
                    addRow("Deletion method",
                        m_config.useRecycleBin ? "Recycle Bin (Recoverable)" : "PERMANENT DELETE",
                        m_config.useRecycleBin ? ImVec4(0.298f, 0.765f, 0.541f, 1.00f) : ImVec4(0.898f, 0.282f, 0.302f, 1.00f));

                    ImGui::EndTable();
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleVar(2);
            ImGui::PopStyleColor();

            if (!m_config.useRecycleBin) {
                ImGui::Dummy(ImVec2(0.0f, 6.0f * s));
                ImGui::TextColored(ImVec4(0.898f, 0.282f, 0.302f, 1.00f),
                    "Warning: Permanent Delete is enabled in Settings.");
            }

            ImGui::Dummy(ImVec2(0.0f, 12.0f * s));

            const float proceedW = 140.0f * s;
            const float cancelW = 96.0f * s;
            const float btnH = 28.0f * s;
            const float actionsX = ImGui::GetWindowContentRegionMax().x - (proceedW + cancelW + ImGui::GetStyle().ItemSpacing.x);
            if (actionsX > ImGui::GetCursorPosX()) {
                ImGui::SetCursorPosX(actionsX);
            }

            if (ImGui::Button("Cancel", ImVec2(cancelW, btnH))) {
                m_smartCleanPendingConfirm = false;
                ImGui::CloseCurrentPopup();
            }
            ImGui::SameLine();

            if (m_config.useRecycleBin) {
                ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.929f, 0.929f, 0.929f, 1.00f));
                ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(1.000f, 1.000f, 1.000f, 1.00f));
                ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.820f, 0.820f, 0.840f, 1.00f));
                ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.059f, 0.059f, 0.063f, 1.00f));
            }
            else {
                ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.650f, 0.180f, 0.200f, 1.00f));
                ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.760f, 0.220f, 0.245f, 1.00f));
                ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.540f, 0.145f, 0.165f, 1.00f));
                ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.960f, 0.960f, 0.960f, 1.00f));
            }
            if (ImGui::Button("Proceed & Clean", ImVec2(proceedW, btnH))) {
                ImGui::CloseCurrentPopup();
                StartClean();
            }
            ImGui::PopStyleColor(4);

            ImGui::EndPopup();
        }
        ImGui::PopStyleVar();
    }

    void MainView::RenderEmptyRecycleBinModal() {
        const float s = GuiHost::GetDpiScale();
        ImFont* fontSemibold = GuiHost::GetFontSemibold();
        ImFont* fontMono = GuiHost::GetFontMono();

        if (m_showEmptyRecycleModal) {
            ImGui::OpenPopup("Confirm Empty Recycle Bin");
            m_showEmptyRecycleModal = false;
        }

        const ImVec2 center = ImGui::GetMainViewport()->GetCenter();
        ImGui::SetNextWindowPos(center, ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
        ImGui::SetNextWindowSize(ImVec2(420.0f * s, 0.0f), ImGuiCond_Appearing);

        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(20.0f * s, 16.0f * s));
        if (ImGui::BeginPopupModal("Confirm Empty Recycle Bin", nullptr,
            ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse)) {
            if (fontSemibold) {
                ImGui::PushFont(fontSemibold);
            }
            ImGui::TextUnformatted("Empty Windows Recycle Bin");
            if (fontSemibold) {
                ImGui::PopFont();
            }
            ImGui::Dummy(ImVec2(0.0f, 4.0f * s));
            ImGui::Separator();
            ImGui::Dummy(ImVec2(0.0f, 8.0f * s));

            if (fontMono) {
                ImGui::PushFont(fontMono);
            }
            ImGui::Text("Items: %llu  |  Size: %s",
                m_recycleBinStats.itemCount,
                StringUtils::FormatBytes(m_recycleBinStats.totalBytes).c_str());
            if (fontMono) {
                ImGui::PopFont();
            }
            ImGui::Dummy(ImVec2(0.0f, 4.0f * s));
            ImGui::TextColored(ImVec4(0.898f, 0.282f, 0.302f, 1.00f),
                "This permanently removes all files currently in the Recycle Bin.");

            ImGui::Dummy(ImVec2(0.0f, 12.0f * s));
            const float okW = 140.0f * s;
            const float cancelW = 96.0f * s;
            const float btnH = 28.0f * s;
            const float rightX = ImGui::GetWindowContentRegionMax().x - (okW + cancelW + ImGui::GetStyle().ItemSpacing.x);
            if (rightX > ImGui::GetCursorPosX()) {
                ImGui::SetCursorPosX(rightX);
            }
            if (ImGui::Button("Cancel", ImVec2(cancelW, btnH))) {
                ImGui::CloseCurrentPopup();
            }
            ImGui::SameLine();
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.650f, 0.180f, 0.200f, 1.00f));
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.760f, 0.220f, 0.245f, 1.00f));
            if (ImGui::Button("Empty Permanently", ImVec2(okW, btnH))) {
                ImGui::CloseCurrentPopup();
                if (Core::EmptyRecycleBinSafely(m_hwnd)) {
                    RefreshRecycleBinStats();
                    RefreshAvailableDrives(true);
                }
            }
            ImGui::PopStyleColor(2);
            ImGui::EndPopup();
        }
        ImGui::PopStyleVar();
    }

    void MainView::RenderRecycleLargeFileModal() {
        const float s = GuiHost::GetDpiScale();
        ImFont* fontSemibold = GuiHost::GetFontSemibold();
        ImFont* fontMono = GuiHost::GetFontMono();

        if (m_showRecycleLargeFileModal) {
            ImGui::OpenPopup("Confirm Recycle Large File");
            m_showRecycleLargeFileModal = false;
        }

        const ImVec2 center = ImGui::GetMainViewport()->GetCenter();
        ImGui::SetNextWindowPos(center, ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
        ImGui::SetNextWindowSize(ImVec2(480.0f * s, 0.0f), ImGuiCond_Appearing);

        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(20.0f * s, 16.0f * s));
        if (ImGui::BeginPopupModal("Confirm Recycle Large File", nullptr,
            ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse)) {
            if (fontSemibold) {
                ImGui::PushFont(fontSemibold);
            }
            ImGui::TextUnformatted("Move Large File to Recycle Bin");
            if (fontSemibold) {
                ImGui::PopFont();
            }
            ImGui::Dummy(ImVec2(0.0f, 4.0f * s));
            ImGui::Separator();
            ImGui::Dummy(ImVec2(0.0f, 8.0f * s));

            const std::string pathUtf8 = StringUtils::WideToUtf8(m_pendingRecycleLargeFile.wstring());
            ImGui::PushTextWrapPos(440.0f * s);
            if (fontMono) {
                ImGui::PushFont(fontMono);
            }
            ImGui::TextUnformatted(pathUtf8.c_str());
            ImGui::Dummy(ImVec2(0.0f, 4.0f * s));
            ImGui::TextColored(ImVec4(0.376f, 0.647f, 0.980f, 1.00f), "Size: %s",
                StringUtils::FormatBytes(m_pendingRecycleLargeSize).c_str());
            if (fontMono) {
                ImGui::PopFont();
            }
            ImGui::PopTextWrapPos();

            ImGui::Dummy(ImVec2(0.0f, 12.0f * s));
            const float okW = 148.0f * s;
            const float cancelW = 96.0f * s;
            const float btnH = 28.0f * s;
            const float rightX = ImGui::GetWindowContentRegionMax().x - (okW + cancelW + ImGui::GetStyle().ItemSpacing.x);
            if (rightX > ImGui::GetCursorPosX()) {
                ImGui::SetCursorPosX(rightX);
            }
            if (ImGui::Button("Cancel", ImVec2(cancelW, btnH))) {
                m_pendingRecycleLargeFile.clear();
                ImGui::CloseCurrentPopup();
            }
            ImGui::SameLine();
            if (ImGui::Button("Move to Recycle Bin", ImVec2(okW, btnH))) {
                const auto targetPath = m_pendingRecycleLargeFile;
                const auto targetSize = m_pendingRecycleLargeSize;
                m_pendingRecycleLargeFile.clear();
                ImGui::CloseCurrentPopup();

                if (Core::MoveSingleFileToRecycleBin(targetPath)) {
                    std::erase_if(m_largeFiles, [&targetPath](const LargeFileItem& item) {
                        return item.fullPath == targetPath;
                        });
                    Core::AuditLogger::Instance().Log(LogLevel::Cleaned, std::format(
                        "Moved large file to Recycle Bin: {} ({})",
                        StringUtils::WideToUtf8(targetPath.wstring()),
                        StringUtils::FormatBytes(targetSize)));
                    RefreshRecycleBinStats();
                    RefreshAvailableDrives(true);
                }
                else {
                    Core::AuditLogger::Instance().Log(LogLevel::Warning, std::format(
                        "Could not move file to Recycle Bin (file may be locked or too large for Recycle Bin): {}",
                        StringUtils::WideToUtf8(targetPath.wstring())));
                }
            }
            ImGui::EndPopup();
        }
        ImGui::PopStyleVar();
    }

    void MainView::PollBackgroundWorkers() {
        if (auto scanResult = m_scanner.ConsumeCompletedResult()) {
            m_workerState = WorkerState::Idle;
            m_scanSummary = scanResult->summary;
            m_previewFiles = std::move(scanResult->files);
            std::ranges::sort(m_previewFiles, [](const ScannedFile& a, const ScannedFile& b) {
                return a.sizeBytes > b.sizeBytes;
                });
            m_lastResolvedRoots = std::move(scanResult->resolvedRoots);

            for (auto& rule : m_rules) {
                rule.matchedFiles = 0;
                rule.matchedBytes = 0;
                rule.skippedDueToRunningApp = false;
                rule.skippedDueToPrivilege = false;

                if (const auto it = scanResult->perRuleMetrics.find(rule.id); it != scanResult->perRuleMetrics.end()) {
                    rule.matchedFiles = it->second.matchedFiles;
                    rule.matchedBytes = it->second.matchedBytes;
                    rule.skippedDueToRunningApp = it->second.skippedDueToRunningApp;
                    rule.skippedDueToPrivilege = it->second.skippedDueToPrivilege;
                }
            }

            if (m_smartCleanPendingConfirm && !scanResult->wasCancelled) {
                if (!m_previewFiles.empty()) {
                    m_showConfirmCleanModal = true;
                }
                else {
                    m_smartCleanPendingConfirm = false;
                    Core::AuditLogger::Instance().Log(LogLevel::Info, "Smart Clean: Your system is already clean (0 eligible files found).");
                }
            }
        }

        if (auto cleanResult = m_cleaner.ConsumeCompletedResult()) {
            m_workerState = WorkerState::Idle;
            m_smartCleanPendingConfirm = false;
            m_cleanSummary = cleanResult->summary;
            m_hasCompletedClean = true;

            std::unordered_set<std::wstring> removedSet;
            removedSet.reserve(cleanResult->deletedPaths.size());
            for (const auto& p : cleanResult->deletedPaths) {
                removedSet.insert(StringUtils::ToLower(p.wstring()));
            }

            std::erase_if(m_previewFiles, [&removedSet](const ScannedFile& item) {
                return removedSet.contains(StringUtils::ToLower(item.fullPath.wstring()));
                });

            RecalculateScanSummaryFromPreview();

            if (cleanResult->summary.deletedFiles > 0) {
                m_config.lifetimeFreedBytes += cleanResult->summary.freedBytes;
                m_config.lifetimeDeletedFiles += cleanResult->summary.deletedFiles;
                m_config.totalCleanRuns += 1;
                SaveCurrentConfig();
            }
            RefreshAvailableDrives(true);
            RefreshRecycleBinStats();
        }

        if (auto lfResult = m_largeFileScanner.ConsumeCompletedResult()) {
            m_largeFiles = std::move(lfResult->files);
        }

        if (auto dismResult = m_dismRunner.ConsumeCompletedResult()) {
            (void)dismResult;
            RefreshAvailableDrives(true);
        }
    }

    void MainView::StartScan(bool triggerSmartCleanAfter) {
        if (m_workerState != WorkerState::Idle) {
            return;
        }

        SyncSelectedDrivesToConfig();
        if (m_config.selectedDrives.empty()) {
            Core::AuditLogger::Instance().Log(
                LogLevel::Warning,
                "No target drives selected. Please select at least one drive in the Target Drives bar.");
            return;
        }

        m_previewFiles.clear();
        m_scanSummary = {};
        m_hasCompletedClean = false;
        m_smartCleanPendingConfirm = triggerSmartCleanAfter;

        if (m_scanner.Start(m_rules, m_pathGuard, m_config, m_isAdmin)) {
            m_workerState = WorkerState::Scanning;
        }
        else {
            m_smartCleanPendingConfirm = false;
        }
    }

    void MainView::StartClean() {
        if (m_workerState != WorkerState::Idle || m_previewFiles.empty()) {
            return;
        }

        if (m_cleaner.Start(m_previewFiles, m_rules, m_lastResolvedRoots, m_pathGuard, m_config)) {
            m_workerState = WorkerState::Cleaning;
        }
    }

    void MainView::CancelActiveTask() {
        if (m_workerState == WorkerState::Scanning) {
            m_workerState = WorkerState::Cancelling;
            m_smartCleanPendingConfirm = false;
            m_scanner.RequestCancel();
        }
        else if (m_workerState == WorkerState::Cleaning) {
            m_workerState = WorkerState::Cancelling;
            m_cleaner.RequestCancel();
        }
    }

    void MainView::RenderAboutModal() {
        const float s = GuiHost::GetDpiScale();
        ImFont* fontLarge = GuiHost::GetFontLarge();

        if (m_showAboutModal) {
            ImGui::OpenPopup("About IronCleaner");
            m_showAboutModal = false;
        }

        const ImVec2 center = ImGui::GetMainViewport()->GetCenter();
        ImGui::SetNextWindowPos(center, ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
        ImGui::SetNextWindowSize(ImVec2(320.0f * s, 0.0f), ImGuiCond_Appearing);

        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(20.0f * s, 16.0f * s));
        if (ImGui::BeginPopupModal("About IronCleaner", nullptr,
            ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse)) {
            if (fontLarge) {
                ImGui::PushFont(fontLarge);
            }
            ImGui::TextUnformatted("IronCleaner v1.0.0");
            if (fontLarge) {
                ImGui::PopFont();
            }
            ImGui::TextColored(ImVec4(0.631f, 0.631f, 0.651f, 1.00f), "Author: Ironlim");

            ImGui::Dummy(ImVec2(0.0f, 6.0f * s));
            ImGui::Separator();
            ImGui::Dummy(ImVec2(0.0f, 8.0f * s));

            ImGui::TextUnformatted("Go kys");

            ImGui::Dummy(ImVec2(0.0f, 12.0f * s));
            const float closeW = 96.0f * s;
            const float closeX = ImGui::GetWindowContentRegionMax().x - closeW;
            if (closeX > ImGui::GetCursorPosX()) {
                ImGui::SetCursorPosX(closeX);
            }
            if (ImGui::Button("Close", ImVec2(closeW, 28.0f * s))) {
                ImGui::CloseCurrentPopup();
            }
            ImGui::EndPopup();
        }
        ImGui::PopStyleVar();
    }

    void MainView::ApplySmartCleanSelection() {
        for (auto& rule : m_rules) {
            if (rule.requiresAdmin && !m_isAdmin) {
                rule.enabled = false;
                continue;
            }
            rule.enabled = (rule.smartCleanEligible && rule.risk == RiskLevel::Safe);
        }
    }

    void MainView::RelaunchAsAdministrator() {
        wchar_t exePath[MAX_PATH]{};
        if (GetModuleFileNameW(nullptr, exePath, MAX_PATH) == 0) {
            return;
        }

        SHELLEXECUTEINFOW sei{};
        sei.cbSize = sizeof(sei);
        sei.lpVerb = L"runas";
        sei.lpFile = exePath;
        sei.lpParameters = L"--elevated-relaunch";
        sei.hwnd = m_hwnd;
        sei.nShow = SW_SHOWNORMAL;

        if (ShellExecuteExW(&sei)) {
            PostQuitMessage(0);
        }
        else {
            Core::AuditLogger::Instance().Log(LogLevel::Warning, "Administrator elevation was cancelled by user.");
        }
    }

    void MainView::RefreshAvailableDrives(bool applySavedSelection) {
        std::unordered_set<std::wstring> prevSelectedLower;
        if (applySavedSelection) {
            if (!m_drives.empty()) {
                for (const auto& d : m_drives) {
                    if (d.selected) {
                        prevSelectedLower.insert(StringUtils::ToLower(d.rootPath));
                    }
                }
            }
            else {
                for (const auto& saved : m_config.selectedDrives) {
                    prevSelectedLower.insert(StringUtils::ToLower(saved));
                }
            }
        }

        m_drives = Rules::DetectSystemDrives();
        if (applySavedSelection && !prevSelectedLower.empty()) {
            for (auto& drv : m_drives) {
                drv.selected = prevSelectedLower.contains(StringUtils::ToLower(drv.rootPath));
            }
        }

        SyncSelectedDrivesToConfig();
    }

    void MainView::RefreshRecycleBinStats() {
        m_recycleBinStats = Core::QueryRecycleBinStats();
    }

    void MainView::SyncSelectedDrivesToConfig() {
        m_config.selectedDrives.clear();
        for (const auto& drv : m_drives) {
            if (drv.selected) {
                m_config.selectedDrives.push_back(drv.rootPath);
            }
        }
    }

    void MainView::RecalculateScanSummaryFromPreview() {
        m_scanSummary.totalFiles = m_previewFiles.size();
        m_scanSummary.totalBytes = 0;
        for (auto& rule : m_rules) {
            rule.matchedFiles = 0;
            rule.matchedBytes = 0;
        }
        for (const auto& item : m_previewFiles) {
            m_scanSummary.totalBytes += item.sizeBytes;
            for (auto& rule : m_rules) {
                if (rule.id == item.ruleId) {
                    rule.matchedFiles += 1;
                    rule.matchedBytes += item.sizeBytes;
                    break;
                }
            }
        }
    }

    void MainView::ExcludeFolderAndPrunePreview(const std::wstring& folderPath) {
        if (folderPath.empty()) {
            return;
        }
        std::wstring normExcl = StringUtils::ToLower(std::filesystem::path(folderPath).lexically_normal().wstring());
        while (normExcl.size() > 3 && normExcl.back() == L'\\') {
            normExcl.pop_back();
        }

        bool alreadyPresent = false;
        for (const auto& existing : m_config.customExclusions) {
            if (StringUtils::ToLower(existing) == normExcl) {
                alreadyPresent = true;
                break;
            }
        }
        if (!alreadyPresent) {
            m_config.customExclusions.push_back(folderPath);
            m_pathGuard.SetCustomExclusions(m_config.customExclusions);
            SaveCurrentConfig();
            Core::AuditLogger::Instance().Log(
                LogLevel::Info,
                std::format("Excluded folder from preview: {}", StringUtils::WideToUtf8(folderPath)));
        }

        std::erase_if(m_previewFiles, [&normExcl](const ScannedFile& item) {
            const std::wstring itemNorm = StringUtils::ToLower(item.fullPath.lexically_normal().wstring());
            return itemNorm == normExcl ||
                (itemNorm.size() > normExcl.size() && itemNorm.starts_with(normExcl) && itemNorm[normExcl.size()] == L'\\');
            });
        RecalculateScanSummaryFromPreview();
    }

    void MainView::OpenInExplorerSelect(const std::filesystem::path& filePath) const {
        if (filePath.empty()) {
            return;
        }
        const std::wstring args = std::format(L"/select,\"{}\"", filePath.wstring());
        ShellExecuteW(m_hwnd, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
    }

    void MainView::RefreshSelectedRulePreview() {
        m_selectedRuleResolvedPaths.clear();
        m_selectedRuleIsDynamicScan = false;
        if (m_selectedRuleIndex < 0 || m_selectedRuleIndex >= static_cast<int>(m_rules.size())) {
            return;
        }
        const auto& rule = m_rules[static_cast<size_t>(m_selectedRuleIndex)];
        const bool isHeavyDynamic = std::ranges::any_of(rule.pathTemplates, [](const std::wstring& tmpl) {
            return tmpl == L"{DRIVE_CACHES}" || tmpl == L"{DRIVE_SCAN}";
            });
        if (isHeavyDynamic) {
            m_selectedRuleIsDynamicScan = true;
            return;
        }
        const auto candidates = Rules::ResolveRuleDirectories(rule, m_config.selectedDrives);
        for (const auto& dir : candidates) {
            if (m_pathGuard.CanEnterDirectory(dir).has_value()) {
                m_selectedRuleResolvedPaths.push_back(dir);
            }
        }
    }

    void MainView::SaveCurrentConfig() {
        SyncSelectedDrivesToConfig();
        m_config.enabledRuleIds.clear();
        m_config.knownRuleIds.clear();
        for (const auto& rule : m_rules) {
            m_config.knownRuleIds.push_back(rule.id);
            const bool preserveAdminState = (rule.requiresAdmin && !m_isAdmin &&
                m_preservedAdminEnabledRuleIds.contains(rule.id));
            if (rule.enabled || preserveAdminState) {
                m_config.enabledRuleIds.push_back(rule.id);
            }
        }
        m_configManager.Save(m_config);
    }

    void MainView::ResetConfigToDefaults() {
        const auto savedFreed = m_config.lifetimeFreedBytes;
        const auto savedFiles = m_config.lifetimeDeletedFiles;
        const auto savedRuns = m_config.totalCleanRuns;

        m_config = AppConfig{};
        m_config.lifetimeFreedBytes = savedFreed;
        m_config.lifetimeDeletedFiles = savedFiles;
        m_config.totalCleanRuns = savedRuns;
        m_preservedAdminEnabledRuleIds.clear();

        m_rules = Rules::BuildDefaultRules();
        for (auto& rule : m_rules) {
            if (rule.requiresAdmin && !m_isAdmin) {
                rule.enabled = false;
            }
        }
        RefreshAvailableDrives(false);
        m_pathGuard.SetCustomExclusions(m_config.customExclusions);
        SaveCurrentConfig();
        Core::AuditLogger::Instance().Log(LogLevel::Info, "Settings and rule selections reset to safe defaults.");
    }

    std::wstring MainView::PickFolderDialog() const {
        wil::com_ptr<IFileOpenDialog> dialog;
        if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_ALL, IID_PPV_ARGS(dialog.put()))) || !dialog) {
            return {};
        }

        DWORD options = 0;
        if (SUCCEEDED(dialog->GetOptions(&options))) {
            dialog->SetOptions(options | FOS_PICKFOLDERS | FOS_PATHMUSTEXIST | FOS_FORCEFILESYSTEM);
        }
        dialog->SetTitle(L"Select Folder to Exclude from IronCleaner");

        if (FAILED(dialog->Show(m_hwnd))) {
            return {};
        }

        wil::com_ptr<IShellItem> item;
        if (FAILED(dialog->GetResult(item.put())) || !item) {
            return {};
        }

        wil::unique_cotaskmem_string pathPtr;
        if (FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &pathPtr)) || !pathPtr) {
            return {};
        }

        return std::wstring(pathPtr.get());
    }

    const char* MainView::GetCategoryName(RuleCategory category) {
        switch (category) {
        case RuleCategory::WindowsSystem:  return "Windows & System";
        case RuleCategory::WebBrowsers:    return "Web Browsers";
        case RuleCategory::DeveloperTools: return "Developer & GPU Caches";
        case RuleCategory::Applications:   return "Applications & Diagnostics";
        case RuleCategory::MultiDrive:     return "All Drives & Storage";
        default:                           return "Other";
        }
    }

    const char* MainView::GetRiskLabel(RiskLevel risk) {
        switch (risk) {
        case RiskLevel::Safe:     return "Safe";
        case RiskLevel::Moderate: return "Moderate";
        case RiskLevel::Advanced: return "Advanced";
        default:                  return "Unknown";
        }
    }

}   