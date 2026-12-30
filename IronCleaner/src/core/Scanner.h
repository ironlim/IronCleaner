#pragma once

#include "common/Types.h"
#include "safety/PathGuard.h"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace IronCleaner::Core {

    struct RuleScanMetrics {
        std::uint64_t matchedFiles = 0;
        std::uint64_t matchedBytes = 0;
        bool skippedDueToRunningApp = false;
        bool skippedDueToPrivilege = false;
    };

    struct ScanResult {
        ScanSummary summary;
        std::vector<ScannedFile> files;
        std::unordered_map<std::string, RuleScanMetrics> perRuleMetrics;
        std::vector<std::filesystem::path> resolvedRoots;
        bool wasCancelled = false;
    };

    struct ScanLiveProgress {
        std::uint64_t filesFound = 0;
        std::uint64_t bytesFound = 0;
        std::uint64_t skippedFiles = 0;
        std::uint64_t dirsScanned = 0;
        int rulesProcessed = 0;
        int rulesTotal = 0;
        std::string currentRuleName;
        std::string currentPathUtf8;
    };

    class Scanner {
    public:
        Scanner() = default;
        ~Scanner();

        Scanner(const Scanner&) = delete;
        Scanner& operator=(const Scanner&) = delete;

        bool Start(
            const std::vector<CleanRule>& rules,
            const Safety::PathGuard& guardSnapshot,
            const AppConfig& configSnapshot,
            bool isAdmin);

        void RequestCancel() noexcept;
        void Cancel();
        bool IsRunning() const noexcept;

        ScanLiveProgress GetLiveProgress() const;
        std::optional<ScanResult> ConsumeCompletedResult();

    private:
        void WorkerLoop(
            std::stop_token stopToken,
            std::vector<CleanRule> rules,
            Safety::PathGuard guard,
            AppConfig config,
            bool isAdmin);

        std::jthread m_worker;
        std::atomic<bool> m_running{ false };
        std::atomic<bool> m_hasCompletedResult{ false };

        std::atomic<std::uint64_t> m_liveFiles{ 0 };
        std::atomic<std::uint64_t> m_liveBytes{ 0 };
        std::atomic<std::uint64_t> m_liveSkipped{ 0 };
        std::atomic<std::uint64_t> m_liveDirs{ 0 };
        std::atomic<int> m_rulesProcessed{ 0 };
        std::atomic<int> m_rulesTotal{ 0 };

        mutable std::mutex m_statusMutex;
        std::string m_currentRuleName;
        std::string m_currentPathUtf8;

        mutable std::mutex m_resultMutex;
        std::optional<ScanResult> m_completedResult;
    };

    struct LargeFileScanResult {
        std::vector<LargeFileItem> files;
        std::uint64_t dirsScanned = 0;
        double elapsedSeconds = 0.0;
        bool wasCancelled = false;
    };

    struct LargeFileLiveProgress {
        std::uint64_t dirsScanned = 0;
        std::uint64_t filesFound = 0;
        std::string currentDriveUtf8;
    };

    class LargeFileScanner {
    public:
        LargeFileScanner() = default;
        ~LargeFileScanner();

        LargeFileScanner(const LargeFileScanner&) = delete;
        LargeFileScanner& operator=(const LargeFileScanner&) = delete;

        bool Start(
            const std::vector<std::wstring>& targetDrives,
            std::uint64_t minSizeBytes,
            const std::vector<std::wstring>& customExclusions);

        void RequestCancel() noexcept;
        void Cancel();
        bool IsRunning() const noexcept;

        LargeFileLiveProgress GetLiveProgress() const;
        std::optional<LargeFileScanResult> ConsumeCompletedResult();

    private:
        void WorkerLoop(
            std::stop_token stopToken,
            std::vector<std::wstring> targetDrives,
            std::uint64_t minSizeBytes,
            std::vector<std::wstring> customExclusionsLower);

        std::jthread m_worker;
        std::atomic<bool> m_running{ false };
        std::atomic<bool> m_hasCompletedResult{ false };
        std::atomic<std::uint64_t> m_dirsScanned{ 0 };
        std::atomic<std::uint64_t> m_filesFound{ 0 };

        mutable std::mutex m_statusMutex;
        std::string m_currentDriveUtf8;

        mutable std::mutex m_resultMutex;
        std::optional<LargeFileScanResult> m_completedResult;
    };

}   