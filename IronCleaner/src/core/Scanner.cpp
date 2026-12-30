#include "core/Scanner.h"
#include "common/StringUtils.h"
#include "core/AuditLogger.h"
#include "rules/PathResolver.h"

#include <Windows.h>
#include <chrono>
#include <format>
#include <unordered_set>

namespace IronCleaner::Core {

    namespace {

        struct ScopedFindHandle {
            HANDLE handle = INVALID_HANDLE_VALUE;
            ~ScopedFindHandle() {
                if (handle != INVALID_HANDLE_VALUE) {
                    FindClose(handle);
                }
            }
        };

        bool MatchesPreFilterName(
            const std::wstring& fileNameLower,
            const std::vector<std::wstring>& includePatternsLower) {

            for (const auto& pat : includePatternsLower) {
                if (!pat.empty() && pat.front() == L'.') {
                    if (fileNameLower.size() > pat.size() && fileNameLower.ends_with(pat)) {
                        return true;
                    }
                }
                else if (Safety::PathGuard::MatchesWildcard(fileNameLower, pat)) {
                    return true;
                }
            }
            return false;
        }

        bool ShouldFastSkipDirName(const std::wstring& dirNameLower, bool isBroadDriveScan) {
            static const std::unordered_set<std::wstring> kAlwaysSkip = {
                L"$recycle.bin",
                L"system volume information",
                L"windowsapps",
                L"wpsystem",
                L"msocache",
                L"config.msi",
                L"recovery",
                L".git",
                L".svn",
                L".vs",
                L"node_modules"
            };
            if (kAlwaysSkip.contains(dirNameLower)) {
                return true;
            }
            if (isBroadDriveScan) {
                static const std::unordered_set<std::wstring> kBroadSkip = {
                    L"vcpkg_installed",
                    L"buildtrees",
                    L"packages",
                    L"__pycache__",
                    L".cargo",
                    L".rustup"
                };
                if (kBroadSkip.contains(dirNameLower)) {
                    return true;
                }
            }
            return false;
        }

    }  

    Scanner::~Scanner() {
        Cancel();
    }

    bool Scanner::Start(
        const std::vector<CleanRule>& rules,
        const Safety::PathGuard& guardSnapshot,
        const AppConfig& configSnapshot,
        bool isAdmin) {

        if (m_running.load()) {
            return false;
        }

        if (m_worker.joinable()) {
            m_worker.join();
        }

        m_liveFiles.store(0);
        m_liveBytes.store(0);
        m_liveSkipped.store(0);
        m_liveDirs.store(0);
        m_rulesProcessed.store(0);
        m_hasCompletedResult.store(false);

        int enabledCount = 0;
        for (const auto& r : rules) {
            if (r.enabled) {
                ++enabledCount;
            }
        }
        m_rulesTotal.store(enabledCount);

        {
            std::scoped_lock lock(m_resultMutex);
            m_completedResult.reset();
        }

        m_running.store(true);
        m_worker = std::jthread([this, rules, guardSnapshot, configSnapshot, isAdmin](std::stop_token st) {
            WorkerLoop(st, rules, guardSnapshot, configSnapshot, isAdmin);
            });

        return true;
    }

    void Scanner::RequestCancel() noexcept {
        if (m_worker.joinable()) {
            m_worker.request_stop();
        }
    }

    void Scanner::Cancel() {
        if (m_worker.joinable()) {
            m_worker.request_stop();
            m_worker.join();
        }
        m_running.store(false);
    }

    bool Scanner::IsRunning() const noexcept {
        return m_running.load();
    }

    ScanLiveProgress Scanner::GetLiveProgress() const {
        ScanLiveProgress progress;
        progress.filesFound = m_liveFiles.load();
        progress.bytesFound = m_liveBytes.load();
        progress.skippedFiles = m_liveSkipped.load();
        progress.dirsScanned = m_liveDirs.load();
        progress.rulesProcessed = m_rulesProcessed.load();
        progress.rulesTotal = m_rulesTotal.load();

        std::scoped_lock lock(m_statusMutex);
        progress.currentRuleName = m_currentRuleName;
        progress.currentPathUtf8 = m_currentPathUtf8;
        return progress;
    }

    std::optional<ScanResult> Scanner::ConsumeCompletedResult() {
        if (!m_hasCompletedResult.load()) {
            return std::nullopt;
        }

        std::scoped_lock lock(m_resultMutex);
        if (!m_completedResult.has_value()) {
            return std::nullopt;
        }

        std::optional<ScanResult> out = std::move(m_completedResult);
        m_completedResult.reset();
        m_hasCompletedResult.store(false);
        return out;
    }

    void Scanner::WorkerLoop(
        std::stop_token stopToken,
        std::vector<CleanRule> rules,
        Safety::PathGuard guard,
        AppConfig config,
        bool isAdmin) {

        const auto startTime = std::chrono::steady_clock::now();
        auto& logger = AuditLogger::Instance();
        std::string drivesList;
        for (size_t i = 0; i < config.selectedDrives.size(); ++i) {
            if (i > 0) {
                drivesList += ", ";
            }
            drivesList += StringUtils::WideToUtf8(config.selectedDrives[i]);
        }
        logger.Log(LogLevel::Info, std::format("Starting read-only disk scan on drives: {}", drivesList));

        ScanResult result;
        const auto runningProcs = Rules::GetRunningProcessesLower();
        std::unordered_set<std::wstring> seenFilesLower;

        for (const auto& rule : rules) {
            if (stopToken.stop_requested()) {
                result.wasCancelled = true;
                break;
            }

            if (!rule.enabled) {
                continue;
            }

            {
                std::scoped_lock lock(m_statusMutex);
                m_currentRuleName = rule.name;
                m_currentPathUtf8.clear();
            }

            RuleScanMetrics metrics;

            if (rule.requiresAdmin && !isAdmin) {
                metrics.skippedDueToPrivilege = true;
                result.perRuleMetrics[rule.id] = metrics;
                logger.Log(LogLevel::Skipped, std::format("Skipped '{}': Administrator privileges required.", rule.name));
                m_rulesProcessed.fetch_add(1);
                continue;
            }

            if (config.skipRunningApps && Rules::IsAnyTargetProcessRunning(rule, runningProcs)) {
                metrics.skippedDueToRunningApp = true;
                result.perRuleMetrics[rule.id] = metrics;
                logger.Log(LogLevel::Skipped, std::format("Skipped '{}': Target application is currently running.", rule.name));
                m_rulesProcessed.fetch_add(1);
                continue;
            }

            const auto targetDirs = Rules::ResolveRuleDirectories(rule, config.selectedDrives);
            std::uint64_t ruleSkippedCount = 0;

            const bool isBroadDriveScan = std::ranges::any_of(rule.pathTemplates, [](const std::wstring& t) {
                return t == L"{DRIVE_SCAN}";
                });
            const int maxRecursionDepth = isBroadDriveScan ? 6 : 12;

            std::vector<std::wstring> includePatternsLower;
            includePatternsLower.reserve(rule.includeExtensions.size());
            for (const auto& pat : rule.includeExtensions) {
                includePatternsLower.push_back(StringUtils::ToLower(pat));
            }

            FILETIME nowFt{};
            GetSystemTimeAsFileTime(&nowFt);
            ULARGE_INTEGER nowTicks{};
            nowTicks.LowPart = nowFt.dwLowDateTime;
            nowTicks.HighPart = nowFt.dwHighDateTime;
            constexpr std::uint64_t kTicksPerHour = 3600ULL * 10'000'000ULL;
            constexpr DWORD kCloudMask =
                FILE_ATTRIBUTE_OFFLINE |
                FILE_ATTRIBUTE_RECALL_ON_OPEN |
                FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;

            const int effectiveCooldownHours = std::max(rule.minAgeHours, config.defaultCooldownHours);

            for (const auto& rootDir : targetDirs) {
                if (stopToken.stop_requested()) {
                    result.wasCancelled = true;
                    break;
                }

                const auto rootVerdict = guard.CanEnterDirectory(rootDir);
                if (!rootVerdict.has_value()) {
                    logger.Log(LogLevel::Skipped, std::format(
                        "Guard blocked folder '{}': {}",
                        StringUtils::WideToUtf8(rootDir.wstring()), rootVerdict.error()));
                    continue;
                }

                result.resolvedRoots.push_back(rootDir);

                struct StackEntry {
                    std::filesystem::path dir;
                    int depth = 0;
                };
                std::vector<StackEntry> dirStack;
                dirStack.push_back({ rootDir, 0 });

                while (!dirStack.empty() && !stopToken.stop_requested()) {
                    const auto [currentDir, currentDepth] = std::move(dirStack.back());
                    dirStack.pop_back();

                    const std::uint64_t dirCount = m_liveDirs.fetch_add(1) + 1;
                    if ((dirCount & 63ULL) == 0ULL) {
                        std::scoped_lock lock(m_statusMutex);
                        m_currentPathUtf8 = StringUtils::WideToUtf8(currentDir.wstring());
                    }

                    std::wstring searchPattern = currentDir.wstring();
                    if (!searchPattern.empty() && searchPattern.back() != L'\\') {
                        searchPattern.push_back(L'\\');
                    }
                    searchPattern.push_back(L'*');

                    WIN32_FIND_DATAW ffd{};
                    HANDLE hFind = FindFirstFileExW(
                        searchPattern.c_str(),
                        FindExInfoBasic,
                        &ffd,
                        FindExSearchNameMatch,
                        nullptr,
                        FIND_FIRST_EX_LARGE_FETCH);
                    if (hFind == INVALID_HANDLE_VALUE) {
                        continue;
                    }
                    ScopedFindHandle findGuard{ hFind };

                    do {
                        if (stopToken.stop_requested()) {
                            result.wasCancelled = true;
                            break;
                        }

                        if (ffd.cFileName[0] == L'.' &&
                            (ffd.cFileName[1] == L'\0' || (ffd.cFileName[1] == L'.' && ffd.cFileName[2] == L'\0'))) {
                            continue;
                        }

                        if ((ffd.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | kCloudMask)) != 0) {
                            ++ruleSkippedCount;
                            m_liveSkipped.fetch_add(1);
                            continue;
                        }

                        if ((ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                            if (currentDepth >= maxRecursionDepth) {
                                continue;
                            }
                            const std::wstring dirNameLower = StringUtils::ToLower(ffd.cFileName);
                            if (ShouldFastSkipDirName(dirNameLower, isBroadDriveScan)) {
                                ++ruleSkippedCount;
                                m_liveSkipped.fetch_add(1);
                                continue;
                            }
                            const std::filesystem::path subDir = currentDir / ffd.cFileName;
                            if (guard.CanEnterDirectory(subDir).has_value()) {
                                dirStack.push_back({ subDir, currentDepth + 1 });
                            }
                            else {
                                ++ruleSkippedCount;
                                m_liveSkipped.fetch_add(1);
                            }
                            continue;
                        }

                        if (!includePatternsLower.empty()) {
                            const std::wstring nameLower = StringUtils::ToLower(ffd.cFileName);
                            if (!MatchesPreFilterName(nameLower, includePatternsLower)) {
                                continue;
                            }
                        }

                        if (effectiveCooldownHours > 0) {
                            ULARGE_INTEGER writeTicks{};
                            writeTicks.LowPart = ffd.ftLastWriteTime.dwLowDateTime;
                            writeTicks.HighPart = ffd.ftLastWriteTime.dwHighDateTime;
                            if (writeTicks.QuadPart > nowTicks.QuadPart ||
                                ((nowTicks.QuadPart - writeTicks.QuadPart) / kTicksPerHour) <
                                static_cast<std::uint64_t>(effectiveCooldownHours)) {
                                ++ruleSkippedCount;
                                m_liveSkipped.fetch_add(1);
                                continue;
                            }
                        }

                        const std::filesystem::path entryPath = currentDir / ffd.cFileName;
                        std::wstring dedupKey = StringUtils::ToLower(entryPath.lexically_normal().wstring());
                        std::ranges::replace(dedupKey, L'/', L'\\');
                        if (seenFilesLower.contains(dedupKey)) {
                            continue;
                        }

                        const auto fileVerdict = guard.CanCleanFile(entryPath, rule, effectiveCooldownHours);
                        if (!fileVerdict.has_value()) {
                            ++ruleSkippedCount;
                            m_liveSkipped.fetch_add(1);
                            continue;
                        }

                        seenFilesLower.insert(std::move(dedupKey));

                        const std::uint64_t fileSize =
                            (static_cast<std::uint64_t>(ffd.nFileSizeHigh) << 32) |
                            static_cast<std::uint64_t>(ffd.nFileSizeLow);

                        result.files.push_back(ScannedFile{
                            .ruleId = rule.id,
                            .ruleName = rule.name,
                            .fullPath = entryPath,
                            .sizeBytes = fileSize,
                            .selected = true
                            });

                        metrics.matchedFiles += 1;
                        metrics.matchedBytes += fileSize;
                        m_liveFiles.fetch_add(1);
                        m_liveBytes.fetch_add(fileSize);
                    } while (FindNextFileW(hFind, &ffd) != FALSE);
                }
            }

            result.perRuleMetrics[rule.id] = metrics;
            result.summary.totalFiles += metrics.matchedFiles;
            result.summary.totalBytes += metrics.matchedBytes;
            result.summary.skippedFiles += ruleSkippedCount;

            if (metrics.matchedFiles > 0) {
                logger.Log(LogLevel::Info, std::format(
                    "Scanned '{}': {} files ({}), {} protected/recent skipped.",
                    rule.name, metrics.matchedFiles, StringUtils::FormatBytes(metrics.matchedBytes), ruleSkippedCount));
            }

            m_rulesProcessed.fetch_add(1);
        }

        const auto endTime = std::chrono::steady_clock::now();
        result.summary.elapsedSeconds = std::chrono::duration<double>(endTime - startTime).count();

        if (result.wasCancelled) {
            logger.Log(LogLevel::Warning, std::format(
                "Scan cancelled after {:.2f}s. Partial results: {} files ({}).",
                result.summary.elapsedSeconds, result.summary.totalFiles, StringUtils::FormatBytes(result.summary.totalBytes)));
        }
        else {
            logger.Log(LogLevel::Info, std::format(
                "Scan completed in {:.2f}s: {} reclaimable files ({}), {} skipped.",
                result.summary.elapsedSeconds, result.summary.totalFiles,
                StringUtils::FormatBytes(result.summary.totalBytes), result.summary.skippedFiles));
        }

        {
            std::scoped_lock lock(m_resultMutex);
            m_completedResult = std::move(result);
        }
        m_hasCompletedResult.store(true);
        m_running.store(false);
}

LargeFileScanner::~LargeFileScanner() {
    Cancel();
}

bool LargeFileScanner::Start(
    const std::vector<std::wstring>& targetDrives,
    std::uint64_t minSizeBytes,
    const std::vector<std::wstring>& customExclusions) {

    if (m_running.load() || targetDrives.empty()) {
        return false;
    }
    if (m_worker.joinable()) {
        m_worker.join();
    }

    std::vector<std::wstring> exclLower;
    exclLower.reserve(customExclusions.size());
    for (const auto& ex : customExclusions) {
        if (!ex.empty()) {
            const std::wstring expanded = Rules::ExpandEnvironmentTokens(ex);
            std::wstring norm = StringUtils::ToLower(std::filesystem::path(expanded).lexically_normal().wstring());
            std::ranges::replace(norm, L'/', L'\\');
            while (norm.size() > 3 && norm.back() == L'\\') {
                norm.pop_back();
            }
            if (!norm.empty()) {
                exclLower.push_back(std::move(norm));
            }
        }
    }

    m_dirsScanned.store(0);
    m_filesFound.store(0);
    m_hasCompletedResult.store(false);
    {
        std::scoped_lock lock(m_resultMutex);
        m_completedResult.reset();
    }

    m_running.store(true);
    m_worker = std::jthread([this, targetDrives, minSizeBytes, exclLower = std::move(exclLower)](std::stop_token st) mutable {
        WorkerLoop(st, std::move(targetDrives), minSizeBytes, std::move(exclLower));
        });
    return true;
}

void LargeFileScanner::RequestCancel() noexcept {
    if (m_worker.joinable()) {
        m_worker.request_stop();
    }
}

void LargeFileScanner::Cancel() {
    if (m_worker.joinable()) {
        m_worker.request_stop();
        m_worker.join();
    }
    m_running.store(false);
}

bool LargeFileScanner::IsRunning() const noexcept {
    return m_running.load();
}

LargeFileLiveProgress LargeFileScanner::GetLiveProgress() const {
    LargeFileLiveProgress prog;
    prog.dirsScanned = m_dirsScanned.load();
    prog.filesFound = m_filesFound.load();
    std::scoped_lock lock(m_statusMutex);
    prog.currentDriveUtf8 = m_currentDriveUtf8;
    return prog;
}

std::optional<LargeFileScanResult> LargeFileScanner::ConsumeCompletedResult() {
    if (!m_hasCompletedResult.load()) {
        return std::nullopt;
    }
    std::scoped_lock lock(m_resultMutex);
    if (!m_completedResult.has_value()) {
        return std::nullopt;
    }
    std::optional<LargeFileScanResult> out = std::move(m_completedResult);
    m_completedResult.reset();
    m_hasCompletedResult.store(false);
    return out;
}

void LargeFileScanner::WorkerLoop(
    std::stop_token stopToken,
    std::vector<std::wstring> targetDrives,
    std::uint64_t minSizeBytes,
    std::vector<std::wstring> customExclusionsLower) {

    const auto startTime = std::chrono::steady_clock::now();
    LargeFileScanResult result;

    constexpr DWORD kCloudMask =
        FILE_ATTRIBUTE_OFFLINE |
        FILE_ATTRIBUTE_RECALL_ON_OPEN |
        FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;

    static const std::unordered_set<std::wstring> kSkipRootNames = {
        L"windows",
        L"program files",
        L"program files (x86)",
        L"$recycle.bin",
        L"system volume information",
        L"windowsapps",
        L"wpsystem",
        L"msocache",
        L"config.msi",
        L"recovery",
        L"boot",
        L"efi"
    };

    auto isCustomExcluded = [&](const std::filesystem::path& p) {
        if (customExclusionsLower.empty()) {
            return false;
        }
        std::wstring norm = StringUtils::ToLower(p.lexically_normal().wstring());
        std::ranges::replace(norm, L'/', L'\\');
        while (norm.size() > 3 && norm.back() == L'\\') {
            norm.pop_back();
        }
        for (const auto& ex : customExclusionsLower) {
            if (norm == ex || (norm.size() > ex.size() && norm.starts_with(ex) && (ex.back() == L'\\' || norm[ex.size()] == L'\\'))) {
                return true;
            }
        }
        return false;
        };

    for (const auto& drv : targetDrives) {
        if (stopToken.stop_requested()) {
            result.wasCancelled = true;
            break;
        }

        {
            std::scoped_lock lock(m_statusMutex);
            m_currentDriveUtf8 = StringUtils::WideToUtf8(drv);
        }

        struct Frame {
            std::filesystem::path dir;
            int depth = 0;
        };
        std::vector<Frame> stack;
        stack.push_back({ std::filesystem::path(drv), 0 });

        while (!stack.empty() && !stopToken.stop_requested()) {
            const auto [curDir, depth] = std::move(stack.back());
            stack.pop_back();
            m_dirsScanned.fetch_add(1);

            std::wstring searchPattern = curDir.wstring();
            if (!searchPattern.empty() && searchPattern.back() != L'\\') {
                searchPattern.push_back(L'\\');
            }
            searchPattern.push_back(L'*');

            WIN32_FIND_DATAW ffd{};
            HANDLE hFind = FindFirstFileExW(
                searchPattern.c_str(),
                FindExInfoBasic,
                &ffd,
                FindExSearchNameMatch,
                nullptr,
                FIND_FIRST_EX_LARGE_FETCH);
            if (hFind == INVALID_HANDLE_VALUE) {
                continue;
            }
            ScopedFindHandle findGuard{ hFind };

            do {
                if (stopToken.stop_requested()) {
                    result.wasCancelled = true;
                    break;
                }
                if (ffd.cFileName[0] == L'.' &&
                    (ffd.cFileName[1] == L'\0' || (ffd.cFileName[1] == L'.' && ffd.cFileName[2] == L'\0'))) {
                    continue;
                }
                if ((ffd.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | kCloudMask)) != 0) {
                    continue;
                }

                if ((ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                    if (depth >= 10) {
                        continue;
                    }
                    const std::wstring dirLower = StringUtils::ToLower(ffd.cFileName);
                    if ((depth == 0 && kSkipRootNames.contains(dirLower)) ||
                        ShouldFastSkipDirName(dirLower, true)) {
                        continue;
                    }
                    const std::filesystem::path sub = curDir / ffd.cFileName;
                    if (!isCustomExcluded(sub)) {
                        stack.push_back({ sub, depth + 1 });
                    }
                    continue;
                }

                const std::uint64_t sizeBytes =
                    (static_cast<std::uint64_t>(ffd.nFileSizeHigh) << 32) |
                    static_cast<std::uint64_t>(ffd.nFileSizeLow);
                if (sizeBytes < minSizeBytes) {
                    continue;
                }

                if (depth == 0) {
                    const std::wstring fnLower = StringUtils::ToLower(ffd.cFileName);
                    if (fnLower == L"pagefile.sys" || fnLower == L"hiberfil.sys" || fnLower == L"swapfile.sys") {
                        continue;
                    }
                }

                result.files.push_back(LargeFileItem{ curDir / ffd.cFileName, sizeBytes });
                m_filesFound.fetch_add(1);
            } while (FindNextFileW(hFind, &ffd) != FALSE);
        }
    }

    std::ranges::sort(result.files, [](const LargeFileItem& a, const LargeFileItem& b) {
        return a.sizeBytes > b.sizeBytes;
        });
    if (result.files.size() > 200) {
        result.files.resize(200);
    }

    result.dirsScanned = m_dirsScanned.load();
    result.elapsedSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - startTime).count();

    AuditLogger::Instance().Log(LogLevel::Info, std::format(
        "Large file scan finished in {:.2f}s ({} dirs scanned, top {} large files shown).",
        result.elapsedSeconds, result.dirsScanned, result.files.size()));

    {
        std::scoped_lock lock(m_resultMutex);
        m_completedResult = std::move(result);
    }
    m_hasCompletedResult.store(true);
    m_running.store(false);
}

}   