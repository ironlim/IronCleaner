#include "core/AuditLogger.h"
#include "common/StringUtils.h"
#include "rules/PathResolver.h"

#include <ShlObj.h>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/spdlog.h>

namespace IronCleaner::Core {

    AuditLogger& AuditLogger::Instance() {
        static AuditLogger instance;
        return instance;
    }

    AuditLogger::~AuditLogger() {
        Shutdown();
    }

    void AuditLogger::Initialize() {
        std::scoped_lock lock(m_mutex);
        if (m_initialized) {
            return;
        }

        const std::wstring localAppData = Rules::GetKnownFolderPath(FOLDERID_LocalAppData);
        if (!localAppData.empty()) {
            m_logDir = std::filesystem::path(localAppData) / L"IronCleaner" / L"logs";
        }
        else {
            std::error_code tmpEc;
            const auto tmpDir = std::filesystem::temp_directory_path(tmpEc);
            m_logDir = tmpEc ? std::filesystem::path(L"logs") : (tmpDir / L"IronCleaner" / L"logs");
        }

        try {
            std::error_code ec;
            std::filesystem::create_directories(m_logDir, ec);

            std::filesystem::path openDir = m_logDir;
            wchar_t shortBuf[MAX_PATH * 2]{};
            const DWORD shortLen = GetShortPathNameW(
                m_logDir.c_str(), shortBuf, static_cast<DWORD>(std::size(shortBuf)));
            if (shortLen > 0 && shortLen < std::size(shortBuf)) {
                openDir = std::filesystem::path(shortBuf);
            }

            const std::filesystem::path logFile = openDir / L"ironcleaner.log";
            std::string logPathStr;
            try {
                logPathStr = logFile.string();
            }
            catch (...) {
                logPathStr = StringUtils::WideToUtf8(logFile.wstring());
            }

            constexpr size_t maxFileSize = 2 * 1024 * 1024;
            constexpr size_t maxFiles = 3;

            m_fileLogger = spdlog::rotating_logger_mt("ironcleaner_audit", logPathStr, maxFileSize, maxFiles);
            m_fileLogger->set_pattern("[%Y-%m-%d %H:%M:%S] [%l] %v");
            m_fileLogger->flush_on(spdlog::level::info);
        }
        catch (...) {
            m_fileLogger.reset();
        }

        m_initialized = true;
    }

    void AuditLogger::Shutdown() {
        std::scoped_lock lock(m_mutex);
        if (!m_initialized) {
            return;
        }
        if (m_fileLogger) {
            m_fileLogger->flush();
            spdlog::drop("ironcleaner_audit");
            m_fileLogger.reset();
        }
        m_initialized = false;
    }

    void AuditLogger::Log(LogLevel level, std::string_view message) {
        std::scoped_lock lock(m_mutex);

        if (m_uiEntries.size() >= kMaxUiEntries) {
            m_uiEntries.pop_front();
        }
        m_uiEntries.push_back(UiLogEntry{
            level,
            StringUtils::CurrentTimestamp(),
            std::string(message)
            });

        if (!m_fileLogger) {
            return;
        }

        switch (level) {
        case LogLevel::Info:
            m_fileLogger->info("[INFO] {}", message);
            break;
        case LogLevel::Cleaned:
            m_fileLogger->info("[CLEANED] {}", message);
            break;
        case LogLevel::Skipped:
            m_fileLogger->info("[SKIPPED] {}", message);
            break;
        case LogLevel::Warning:
            m_fileLogger->warn("[WARN] {}", message);
            break;
        case LogLevel::Error:
            m_fileLogger->error("[ERROR] {}", message);
            break;
        }
    }

    std::vector<UiLogEntry> AuditLogger::GetUiEntries() const {
        std::scoped_lock lock(m_mutex);
        return { m_uiEntries.begin(), m_uiEntries.end() };
    }

    void AuditLogger::ClearUiEntries() {
        std::scoped_lock lock(m_mutex);
        m_uiEntries.clear();
    }

    std::filesystem::path AuditLogger::GetLogDirectory() const {
        std::scoped_lock lock(m_mutex);
        return m_logDir;
    }

}   