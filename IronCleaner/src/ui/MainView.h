#pragma once

#include "common/Types.h"
#include "core/Cleaner.h"
#include "core/ConfigManager.h"
#include "core/Scanner.h"
#include "safety/PathGuard.h"

#include <Windows.h>
#include <string>
#include <unordered_set>
#include <vector>

namespace IronCleaner::UI {

    class MainView {
    public:
        MainView();
        ~MainView();

        void Initialize(HWND mainHwnd);
        void Render();

    private:
        void RenderHeaderBar();
        void RenderCleanerTab();
        void RenderLargeFilesTab();
        void RenderExclusionsTab();
        void RenderLogsTab();
        void RenderSettingsTab();
        void RenderDriveSelectorBar();
        void RenderSummaryCards();
        void RenderCategoryBreakdownBar();
        void RenderStatusBar();
        void RenderAboutModal();
        void RenderConfirmCleanModal();
        void RenderEmptyRecycleBinModal();
        void RenderRecycleLargeFileModal();

        void PollBackgroundWorkers();
        void StartScan(bool triggerSmartCleanAfter);
        void StartClean();
        void CancelActiveTask();

        void RefreshAvailableDrives(bool applySavedSelection);
        void RefreshRecycleBinStats();
        void SyncSelectedDrivesToConfig();
        void RecalculateScanSummaryFromPreview();
        void ExcludeFolderAndPrunePreview(const std::wstring& folderPath);
        void OpenInExplorerSelect(const std::filesystem::path& filePath) const;
        void ApplySmartCleanSelection();
        void RelaunchAsAdministrator();
        void RefreshSelectedRulePreview();
        void SaveCurrentConfig();
        void ResetConfigToDefaults();
        std::wstring PickFolderDialog() const;

        static const char* GetCategoryName(RuleCategory category);
        static const char* GetRiskLabel(RiskLevel risk);

        HWND m_hwnd = nullptr;
        bool m_isAdmin = false;
        bool m_showAboutModal = false;
        bool m_showConfirmCleanModal = false;
        bool m_showEmptyRecycleModal = false;
        bool m_showRecycleLargeFileModal = false;
        bool m_smartCleanPendingConfirm = false;
        bool m_hasCompletedClean = false;
        bool m_filterBySelectedRule = false;

        WorkerState m_workerState = WorkerState::Idle;
        AppConfig m_config;
        std::vector<DriveInfo> m_drives;
        std::vector<CleanRule> m_rules;
        std::vector<ScannedFile> m_previewFiles;
        std::vector<LargeFileItem> m_largeFiles;
        std::vector<std::filesystem::path> m_lastResolvedRoots;
        Safety::PathGuard m_pathGuard;
        Core::ConfigManager m_configManager;
        Core::Scanner m_scanner;
        Core::LargeFileScanner m_largeFileScanner;
        Core::Cleaner m_cleaner;
        Core::SystemMaintenanceRunner m_dismRunner;
        RecycleBinStats m_recycleBinStats;
        ScanSummary m_scanSummary;
        CleanSummary m_cleanSummary;
        std::vector<std::filesystem::path> m_selectedRuleResolvedPaths;
        bool m_selectedRuleIsDynamicScan = false;
        std::unordered_set<std::string> m_preservedAdminEnabledRuleIds;
        std::filesystem::path m_pendingRecycleLargeFile;
        std::uint64_t m_pendingRecycleLargeSize = 0;

        char m_newExclusionBuf[512]{};
        char m_fileFilterBuf[256]{};
        int m_selectedRuleIndex = -1;
        int m_largeFileMinSizeIdx = 2;         
    };

}   