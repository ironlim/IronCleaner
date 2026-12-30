#pragma once

#include "common/Types.h"
#include "safety/PathGuard.h"

#include <Windows.h>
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

    struct CleanResult {
        CleanSummary summary;
        std::vector<std::filesystem::path> deletedPaths;
        bool wasCancelled = false;
    };

    struct CleanLiveProgress {
        std::uint64_t processedFiles = 0;
        std::uint64_t totalFiles = 0;
        std::uint64_t deletedFiles = 0;
        std::uint64_t freedBytes = 0;
        std::uint64_t failedOrLockedFiles = 0;
        std::string currentFileUtf8;
    };

    class Cleaner {
    public:
        Cleaner() = default;
        ~Cleaner();

        Cleaner(const Cleaner&) = delete;
        Cleaner& operator=(const Cleaner&) = delete;

        bool Start(
            const std::vector<ScannedFile>& filesToClean,
            const std::vector<CleanRule>& rulesSnapshot,
            const std::vector<std::filesystem::path>& protectedRuleRoots,
            const Safety::PathGuard& guardSnapshot,
            const AppConfig& configSnapshot);

        void RequestCancel() noexcept;
        void Cancel();
        bool IsRunning() const noexcept;

        CleanLiveProgress GetLiveProgress() const;
        std::optional<CleanResult> ConsumeCompletedResult();

    private:
        void WorkerLoop(
            std::stop_token stopToken,
            std::vector<ScannedFile> filesToClean,
            std::unordered_map<std::string, CleanRule> rulesById,
            std::vector<std::filesystem::path> protectedRuleRoots,
            Safety::PathGuard guard,
            AppConfig config);

        void DeleteBatchToRecycleBin(
            const std::vector<ScannedFile>& batch,
            CleanResult& result,
            std::vector<std::filesystem::path>& touchedParentDirs);

        void DeleteSinglePermanently(
            const ScannedFile& item,
            CleanResult& result,
            std::vector<std::filesystem::path>& touchedParentDirs);

        void RemoveEmptySubdirectoriesSafely(
            const std::vector<std::filesystem::path>& touchedParentDirs,
            const std::vector<std::filesystem::path>& protectedRuleRoots,
            const Safety::PathGuard& guard);

        std::jthread m_worker;
        std::atomic<bool> m_running{ false };
        std::atomic<bool> m_hasCompletedResult{ false };

        std::atomic<std::uint64_t> m_processedFiles{ 0 };
        std::atomic<std::uint64_t> m_totalFiles{ 0 };
        std::atomic<std::uint64_t> m_deletedFiles{ 0 };
        std::atomic<std::uint64_t> m_freedBytes{ 0 };
        std::atomic<std::uint64_t> m_failedFiles{ 0 };

        mutable std::mutex m_statusMutex;
        std::string m_currentFileUtf8;

        mutable std::mutex m_resultMutex;
        std::optional<CleanResult> m_completedResult;
    };

    RecycleBinStats QueryRecycleBinStats();
    bool EmptyRecycleBinSafely(HWND ownerHwnd);
    bool MoveSingleFileToRecycleBin(const std::filesystem::path& filePath);

    struct DismResult {
        bool succeeded = false;
        DWORD exitCode = 0;
        double elapsedSeconds = 0.0;
    };

    class SystemMaintenanceRunner {
    public:
        SystemMaintenanceRunner() = default;
        ~SystemMaintenanceRunner();

        SystemMaintenanceRunner(const SystemMaintenanceRunner&) = delete;
        SystemMaintenanceRunner& operator=(const SystemMaintenanceRunner&) = delete;

        bool StartComponentCleanup();
        void Cancel();
        bool IsRunning() const noexcept { return m_running.load(); }
        float GetProgressPercent() const noexcept { return m_progressPercent.load(); }
        std::string GetLastLine() const;
        std::optional<DismResult> ConsumeCompletedResult();

    private:
        void WorkerLoop(std::stop_token stopToken);

        std::jthread m_worker;
        std::atomic<bool> m_running{ false };
        std::atomic<bool> m_hasCompletedResult{ false };
        std::atomic<float> m_progressPercent{ 0.0f };

        mutable std::mutex m_statusMutex;
        std::string m_lastLine;

        mutable std::mutex m_resultMutex;
        std::optional<DismResult> m_completedResult;
    };

}   