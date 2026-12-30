#include "core/Cleaner.h"
#include "common/StringUtils.h"
#include "core/AuditLogger.h"
#include "rules/PathResolver.h"

#include <Windows.h>
#include <ShObjIdl.h>
#include <shellapi.h>
#include <wil/com.h>
#include <wil/resource.h>
#include <algorithm>
#include <chrono>
#include <format>
#include <unordered_set>

namespace IronCleaner::Core {

    Cleaner::~Cleaner() {
        Cancel();
    }

    bool Cleaner::Start(
        const std::vector<ScannedFile>& filesToClean,
        const std::vector<CleanRule>& rulesSnapshot,
        const std::vector<std::filesystem::path>& protectedRuleRoots,
        const Safety::PathGuard& guardSnapshot,
        const AppConfig& configSnapshot) {

        if (m_running.load()) {
            return false;
        }

        if (m_worker.joinable()) {
            m_worker.join();
        }

        std::vector<ScannedFile> selectedFiles;
        selectedFiles.reserve(filesToClean.size());
        for (const auto& f : filesToClean) {
            if (f.selected) {
                selectedFiles.push_back(f);
            }
        }

        if (selectedFiles.empty()) {
            return false;
        }

        std::unordered_map<std::string, CleanRule> rulesById;
        for (const auto& r : rulesSnapshot) {
            rulesById[r.id] = r;
        }

        m_processedFiles.store(0);
        m_totalFiles.store(selectedFiles.size());
        m_deletedFiles.store(0);
        m_freedBytes.store(0);
        m_failedFiles.store(0);
        m_hasCompletedResult.store(false);

        {
            std::scoped_lock lock(m_resultMutex);
            m_completedResult.reset();
        }

        m_running.store(true);
        m_worker = std::jthread([this,
            files = std::move(selectedFiles),
            rulesMap = std::move(rulesById),
            protectedRuleRoots,
            guardSnapshot,
            configSnapshot](std::stop_token st) mutable {
                WorkerLoop(st, std::move(files), std::move(rulesMap), protectedRuleRoots, guardSnapshot, configSnapshot);
            });

        return true;
    }

    void Cleaner::RequestCancel() noexcept {
        if (m_worker.joinable()) {
            m_worker.request_stop();
        }
    }

    void Cleaner::Cancel() {
        if (m_worker.joinable()) {
            m_worker.request_stop();
            m_worker.join();
        }
        m_running.store(false);
    }

    bool Cleaner::IsRunning() const noexcept {
        return m_running.load();
    }

    CleanLiveProgress Cleaner::GetLiveProgress() const {
        CleanLiveProgress progress;
        progress.processedFiles = m_processedFiles.load();
        progress.totalFiles = m_totalFiles.load();
        progress.deletedFiles = m_deletedFiles.load();
        progress.freedBytes = m_freedBytes.load();
        progress.failedOrLockedFiles = m_failedFiles.load();

        std::scoped_lock lock(m_statusMutex);
        progress.currentFileUtf8 = m_currentFileUtf8;
        return progress;
    }

    std::optional<CleanResult> Cleaner::ConsumeCompletedResult() {
        if (!m_hasCompletedResult.load()) {
            return std::nullopt;
        }

        std::scoped_lock lock(m_resultMutex);
        if (!m_completedResult.has_value()) {
            return std::nullopt;
        }

        std::optional<CleanResult> out = std::move(m_completedResult);
        m_completedResult.reset();
        m_hasCompletedResult.store(false);
        return out;
    }

    void Cleaner::WorkerLoop(
        std::stop_token stopToken,
        std::vector<ScannedFile> filesToClean,
        std::unordered_map<std::string, CleanRule> rulesById,
        std::vector<std::filesystem::path> protectedRuleRoots,
        Safety::PathGuard guard,
        AppConfig config) {

        const auto comScope = wil::CoInitializeEx(COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);

        const auto startTime = std::chrono::steady_clock::now();
        auto& logger = AuditLogger::Instance();
        logger.Log(LogLevel::Info, std::format(
            "Starting cleanup of {} selected files (Mode: {}).",
            filesToClean.size(),
            config.useRecycleBin ? "Move to Recycle Bin" : "Permanent Delete"));

        CleanResult result;
        std::vector<std::filesystem::path> touchedParentDirs;
        constexpr size_t kRecycleBatchSize = 32;
        std::vector<ScannedFile> recycleBatch;
        recycleBatch.reserve(kRecycleBatchSize);

        for (const auto& item : filesToClean) {
            if (stopToken.stop_requested()) {
                result.wasCancelled = true;
                break;
            }

            {
                std::scoped_lock lock(m_statusMutex);
                m_currentFileUtf8 = StringUtils::WideToUtf8(item.fullPath.wstring());
            }

            const auto ruleIt = rulesById.find(item.ruleId);
            if (ruleIt == rulesById.end()) {
                result.summary.failedOrLockedFiles += 1;
                m_failedFiles.fetch_add(1);
                m_processedFiles.fetch_add(1);
                continue;
            }

            const int effectiveCooldownHours = std::max(ruleIt->second.minAgeHours, config.defaultCooldownHours);
            const auto verdict = guard.CanCleanFile(item.fullPath, ruleIt->second, effectiveCooldownHours);
            if (!verdict.has_value()) {
                logger.Log(LogLevel::Skipped, std::format(
                    "Pre-delete guard blocked '{}': {}",
                    StringUtils::WideToUtf8(item.fullPath.wstring()), verdict.error()));
                result.summary.failedOrLockedFiles += 1;
                m_failedFiles.fetch_add(1);
                m_processedFiles.fetch_add(1);
                continue;
            }

            if (config.useRecycleBin) {
                recycleBatch.push_back(item);
                if (recycleBatch.size() >= kRecycleBatchSize) {
                    DeleteBatchToRecycleBin(recycleBatch, result, touchedParentDirs);
                    recycleBatch.clear();
                }
            }
            else {
                DeleteSinglePermanently(item, result, touchedParentDirs);
            }
        }

        if (!recycleBatch.empty() && !stopToken.stop_requested()) {
            DeleteBatchToRecycleBin(recycleBatch, result, touchedParentDirs);
            recycleBatch.clear();
        }

        if (!stopToken.stop_requested() && !touchedParentDirs.empty()) {
            RemoveEmptySubdirectoriesSafely(touchedParentDirs, protectedRuleRoots, guard);
        }

        const auto endTime = std::chrono::steady_clock::now();
        result.summary.elapsedSeconds = std::chrono::duration<double>(endTime - startTime).count();

        if (result.wasCancelled) {
            logger.Log(LogLevel::Warning, std::format(
                "Cleanup cancelled after {:.2f}s. Cleaned {} files ({}), {} skipped/locked.",
                result.summary.elapsedSeconds,
                result.summary.deletedFiles,
                StringUtils::FormatBytes(result.summary.freedBytes),
                result.summary.failedOrLockedFiles));
        }
        else {
            logger.Log(LogLevel::Cleaned, std::format(
                "Cleanup completed in {:.2f}s! Removed {} files, freed {} ({} locked/skipped).",
                result.summary.elapsedSeconds,
                result.summary.deletedFiles,
                StringUtils::FormatBytes(result.summary.freedBytes),
                result.summary.failedOrLockedFiles));
        }

        {
            std::scoped_lock lock(m_resultMutex);
            m_completedResult = std::move(result);
        }
        m_hasCompletedResult.store(true);
        m_running.store(false);
    }

    void Cleaner::DeleteBatchToRecycleBin(
        const std::vector<ScannedFile>& batch,
        CleanResult& result,
        std::vector<std::filesystem::path>& touchedParentDirs) {

        wil::com_ptr<IFileOperation> fileOp;
        const HRESULT hrCreate = CoCreateInstance(
            CLSID_FileOperation, nullptr, CLSCTX_ALL, IID_PPV_ARGS(fileOp.put()));

        if (FAILED(hrCreate) || !fileOp) {
            for (const auto& item : batch) {
                (void)item;
                result.summary.failedOrLockedFiles += 1;
                m_failedFiles.fetch_add(1);
                m_processedFiles.fetch_add(1);
            }
            AuditLogger::Instance().Log(LogLevel::Error, "Failed to create Windows IFileOperation COM instance.");
            return;
        }

        constexpr DWORD kFlags =
            FOF_ALLOWUNDO |
            FOFX_RECYCLEONDELETE |
            FOF_SILENT |
            FOF_NOCONFIRMATION |
            FOF_NOERRORUI;

        fileOp->SetOperationFlags(kFlags);

        std::vector<const ScannedFile*> queued;
        queued.reserve(batch.size());

        for (const auto& item : batch) {
            wil::com_ptr<IShellItem> shellItem;
            if (SUCCEEDED(SHCreateItemFromParsingName(
                item.fullPath.c_str(), nullptr, IID_PPV_ARGS(shellItem.put()))) && shellItem) {
                if (SUCCEEDED(fileOp->DeleteItem(shellItem.get(), nullptr))) {
                    queued.push_back(&item);
                    continue;
                }
            }
            result.summary.failedOrLockedFiles += 1;
            m_failedFiles.fetch_add(1);
            m_processedFiles.fetch_add(1);
        }

        if (!queued.empty()) {
            (void)fileOp->PerformOperations();

            for (const ScannedFile* item : queued) {
                std::error_code ec;
                const bool stillExists = std::filesystem::exists(item->fullPath, ec);
                if (!stillExists && !ec) {
                    result.summary.deletedFiles += 1;
                    result.summary.freedBytes += item->sizeBytes;
                    result.deletedPaths.push_back(item->fullPath);
                    touchedParentDirs.push_back(item->fullPath.parent_path());
                    m_deletedFiles.fetch_add(1);
                    m_freedBytes.fetch_add(item->sizeBytes);
                }
                else {
                    result.summary.failedOrLockedFiles += 1;
                    m_failedFiles.fetch_add(1);
                }
                m_processedFiles.fetch_add(1);
            }
        }
    }

    void Cleaner::DeleteSinglePermanently(
        const ScannedFile& item,
        CleanResult& result,
        std::vector<std::filesystem::path>& touchedParentDirs) {

        const DWORD attrs = GetFileAttributesW(item.fullPath.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0) {
            SetFileAttributesW(item.fullPath.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
        }

        if (DeleteFileW(item.fullPath.c_str()) != FALSE) {
            result.summary.deletedFiles += 1;
            result.summary.freedBytes += item.sizeBytes;
            result.deletedPaths.push_back(item.fullPath);
            touchedParentDirs.push_back(item.fullPath.parent_path());
            m_deletedFiles.fetch_add(1);
            m_freedBytes.fetch_add(item.sizeBytes);
        }
        else {
            result.summary.failedOrLockedFiles += 1;
            m_failedFiles.fetch_add(1);
        }
        m_processedFiles.fetch_add(1);
    }

    void Cleaner::RemoveEmptySubdirectoriesSafely(
        const std::vector<std::filesystem::path>& touchedParentDirs,
        const std::vector<std::filesystem::path>& protectedRuleRoots,
        const Safety::PathGuard& guard) {

        auto normalizeDirKey = [](const std::filesystem::path& p) {
            std::wstring key = StringUtils::ToLower(p.lexically_normal().wstring());
            std::ranges::replace(key, L'/', L'\\');
            while (key.size() > 3 && key.back() == L'\\') {
                key.pop_back();
            }
            return key;
        };

        std::unordered_set<std::wstring> rootSet;
        for (const auto& r : protectedRuleRoots) {
            rootSet.insert(normalizeDirKey(r));
        }

        std::vector<std::filesystem::path> uniqueDirs;
        std::unordered_set<std::wstring> seen;
        for (const auto& d : touchedParentDirs) {
            const std::wstring key = normalizeDirKey(d);
            if (seen.insert(key).second) {
                uniqueDirs.push_back(d);
            }
        }

        std::ranges::sort(uniqueDirs, [](const std::filesystem::path& a, const std::filesystem::path& b) {
            return a.wstring().size() > b.wstring().size();
            });

        for (const auto& dir : uniqueDirs) {
            std::filesystem::path current = dir;
            for (int depth = 0; depth < 6; ++depth) {
                const std::wstring key = normalizeDirKey(current);
                if (rootSet.contains(key)) {
                    break;         
                }
                if (!guard.CanEnterDirectory(current).has_value()) {
                    break;
                }
                if (RemoveDirectoryW(current.c_str()) == FALSE) {
                    break;
                }
                const std::filesystem::path parent = current.parent_path();
                if (parent == current) {
                    break;
                }
                current = parent;
            }
        }
    }

    RecycleBinStats QueryRecycleBinStats() {
        RecycleBinStats stats;
        SHQUERYRBINFO rbInfo{};
        rbInfo.cbSize = sizeof(rbInfo);
        if (SUCCEEDED(SHQueryRecycleBinW(nullptr, &rbInfo))) {
            stats.itemCount = static_cast<std::uint64_t>(rbInfo.i64NumItems);
            stats.totalBytes = static_cast<std::uint64_t>(rbInfo.i64Size);
            stats.valid = true;
        }
        return stats;
    }

    bool EmptyRecycleBinSafely(HWND ownerHwnd) {
        const HRESULT hr = SHEmptyRecycleBinW(
            ownerHwnd,
            nullptr,
            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);
        if (SUCCEEDED(hr)) {
            AuditLogger::Instance().Log(LogLevel::Cleaned, "Windows Recycle Bin emptied successfully.");
            return true;
        }
        AuditLogger::Instance().Log(LogLevel::Warning, "Recycle Bin was already empty or could not be emptied.");
        return false;
    }

    bool MoveSingleFileToRecycleBin(const std::filesystem::path& filePath) {
        const DWORD attrs = GetFileAttributesW(filePath.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return false;
        }

        wil::com_ptr<IFileOperation> fileOp;
        if (FAILED(CoCreateInstance(CLSID_FileOperation, nullptr, CLSCTX_ALL, IID_PPV_ARGS(fileOp.put()))) || !fileOp) {
            return false;
        }

        constexpr DWORD kFlags =
            FOF_ALLOWUNDO |
            FOFX_RECYCLEONDELETE |
            FOF_SILENT |
            FOF_NOCONFIRMATION |
            FOF_NOERRORUI;
        fileOp->SetOperationFlags(kFlags);

        wil::com_ptr<IShellItem> shellItem;
        if (FAILED(SHCreateItemFromParsingName(filePath.c_str(), nullptr, IID_PPV_ARGS(shellItem.put()))) || !shellItem) {
            return false;
        }
        if (FAILED(fileOp->DeleteItem(shellItem.get(), nullptr))) {
            return false;
        }

        (void)fileOp->PerformOperations();
        std::error_code ec;
        return !std::filesystem::exists(filePath, ec) && !ec;
    }

    SystemMaintenanceRunner::~SystemMaintenanceRunner() {
        Cancel();
    }

    void SystemMaintenanceRunner::Cancel() {
        if (m_worker.joinable()) {
            m_worker.request_stop();
            m_worker.join();
        }
        m_running.store(false);
    }

    bool SystemMaintenanceRunner::StartComponentCleanup() {
        if (m_running.load()) {
            return false;
        }
        if (m_worker.joinable()) {
            m_worker.join();
        }

        m_progressPercent.store(0.0f);
        m_hasCompletedResult.store(false);
        {
            std::scoped_lock lock(m_statusMutex);
            m_lastLine = "Starting Windows Component Store cleanup (DISM)...";
        }
        {
            std::scoped_lock lock(m_resultMutex);
            m_completedResult.reset();
        }

        m_running.store(true);
        m_worker = std::jthread([this](std::stop_token st) { WorkerLoop(st); });
        return true;
    }

    std::string SystemMaintenanceRunner::GetLastLine() const {
        std::scoped_lock lock(m_statusMutex);
        return m_lastLine;
    }

    std::optional<DismResult> SystemMaintenanceRunner::ConsumeCompletedResult() {
        if (!m_hasCompletedResult.load()) {
            return std::nullopt;
        }
        std::scoped_lock lock(m_resultMutex);
        if (!m_completedResult.has_value()) {
            return std::nullopt;
        }
        std::optional<DismResult> out = std::move(m_completedResult);
        m_completedResult.reset();
        m_hasCompletedResult.store(false);
        return out;
    }

    void SystemMaintenanceRunner::WorkerLoop(std::stop_token stopToken) {
        const auto startTime = std::chrono::steady_clock::now();
        auto& logger = AuditLogger::Instance();
        logger.Log(LogLevel::Info, "Running official Windows DISM /Online /Cleanup-Image /StartComponentCleanup...");

        DismResult res;

        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;

        HANDLE rawRead = nullptr;
        HANDLE rawWrite = nullptr;
        if (!CreatePipe(&rawRead, &rawWrite, &sa, 0)) {
            logger.Log(LogLevel::Error, "Failed to create output pipe for DISM.");
            {
                std::scoped_lock lock(m_resultMutex);
                m_completedResult = res;
            }
            m_hasCompletedResult.store(true);
            m_running.store(false);
            return;
        }
        wil::unique_handle hRead(rawRead);
        wil::unique_handle hWrite(rawWrite);
        SetHandleInformation(hRead.get(), HANDLE_FLAG_INHERIT, 0);

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
        si.hStdOutput = hWrite.get();
        si.hStdError = hWrite.get();
        si.wShowWindow = SW_HIDE;

        PROCESS_INFORMATION pi{};
        const std::wstring sysDir = Rules::GetKnownFolderPath(FOLDERID_System);
        const std::filesystem::path dismExe = sysDir.empty()
            ? std::filesystem::path(L"dism.exe")
            : (std::filesystem::path(sysDir) / L"dism.exe");
        std::wstring cmdLine = L"\"" + dismExe.wstring() + L"\" /Online /Cleanup-Image /StartComponentCleanup";

        if (!CreateProcessW(
            nullptr,
            cmdLine.data(),
            nullptr,
            nullptr,
            TRUE,
            CREATE_NO_WINDOW,
            nullptr,
            nullptr,
            &si,
            &pi)) {
            logger.Log(LogLevel::Error, "Failed to launch dism.exe (ensure Administrator privileges).");
            {
                std::scoped_lock lock(m_resultMutex);
                m_completedResult = res;
            }
            m_hasCompletedResult.store(true);
            m_running.store(false);
            return;
        }

        wil::unique_handle hProc(pi.hProcess);
        wil::unique_handle hThread(pi.hThread);
        hWrite.reset();            

        std::string pending;
        char buffer[512];
        DWORD bytesRead = 0;
        bool processExited = false;

        bool detachedOnStop = false;

        while (true) {
            if (stopToken.stop_requested()) {
                detachedOnStop = true;
                break;
            }
            DWORD bytesAvail = 0;
            if (!PeekNamedPipe(hRead.get(), nullptr, 0, nullptr, &bytesAvail, nullptr)) {
                break;
            }

            if (bytesAvail > 0) {
                const DWORD toRead = std::min<DWORD>(bytesAvail, static_cast<DWORD>(sizeof(buffer) - 1));
                if (!ReadFile(hRead.get(), buffer, toRead, &bytesRead, nullptr) || bytesRead == 0) {
                    break;
                }
                buffer[bytesRead] = '\0';
                pending.append(buffer, bytesRead);

                size_t pos = 0;
                while ((pos = pending.find_first_of("\r\n")) != std::string::npos) {
                    std::string line = pending.substr(0, pos);
                    pending.erase(0, pos + 1);

                    const size_t pctPos = line.find('%');
                    if (pctPos != std::string::npos && pctPos > 0) {
                        size_t numStart = pctPos;
                        while (numStart > 0 && (std::isdigit(static_cast<unsigned char>(line[numStart - 1])) || line[numStart - 1] == '.')) {
                            --numStart;
                        }
                        if (numStart < pctPos) {
                            try {
                                const float pct = std::clamp(std::stof(line.substr(numStart, pctPos - numStart)), 0.0f, 100.0f);
                                m_progressPercent.store(pct);
                                if (pct >= 100.0f) {
                                    std::scoped_lock lock(m_statusMutex);
                                    m_lastLine = "Finalizing Windows component store (please wait)...";
                                }
                            }
                            catch (...) {
                            }
                        }
                    }
                    else if (!line.empty() && line.find("===") == std::string::npos) {
                        std::string utf8Line = StringUtils::OemToUtf8(line);
                        std::scoped_lock lock(m_statusMutex);
                        m_lastLine = std::move(utf8Line);
                    }
                }
                continue;
            }

            if (processExited) {
                break;
            }
            if (WaitForSingleObject(hProc.get(), 80) == WAIT_OBJECT_0) {
                processExited = true;
            }
        }

        if (detachedOnStop) {
            logger.Log(LogLevel::Warning, "App closing while DISM is running; detached safely (DISM will finish in background).");
            m_running.store(false);
            return;
        }

        WaitForSingleObject(hProc.get(), INFINITE);
        DWORD exitCode = 1;
        GetExitCodeProcess(hProc.get(), &exitCode);

        res.exitCode = exitCode;
        res.succeeded = (exitCode == 0);
        res.elapsedSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - startTime).count();

        if (res.succeeded) {
            m_progressPercent.store(100.0f);
            logger.Log(LogLevel::Cleaned, std::format(
                "Windows Component Store cleanup (DISM) completed successfully in {:.1f}s.",
                res.elapsedSeconds));
        }
        else {
            logger.Log(LogLevel::Error, std::format(
                "Windows DISM cleanup exited with code {} after {:.1f}s.",
                res.exitCode, res.elapsedSeconds));
        }

        {
            std::scoped_lock lock(m_resultMutex);
            m_completedResult = res;
        }
        m_hasCompletedResult.store(true);
        m_running.store(false);
    }

}   