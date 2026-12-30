#pragma once

#include "common/Types.h"

#include <deque>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string_view>
#include <vector>

namespace spdlog {
    class logger;
}

namespace IronCleaner::Core {

    class AuditLogger {
    public:
        static AuditLogger& Instance();

        AuditLogger(const AuditLogger&) = delete;
        AuditLogger& operator=(const AuditLogger&) = delete;

        void Initialize();
        void Shutdown();

        void Log(LogLevel level, std::string_view message);
        std::vector<UiLogEntry> GetUiEntries() const;
        void ClearUiEntries();
        std::filesystem::path GetLogDirectory() const;

    private:
        AuditLogger() = default;
        ~AuditLogger();

        static constexpr size_t kMaxUiEntries = 2000;

        mutable std::mutex m_mutex;
        std::shared_ptr<spdlog::logger> m_fileLogger;
        std::deque<UiLogEntry> m_uiEntries;
        std::filesystem::path m_logDir;
        bool m_initialized = false;
    };

}   