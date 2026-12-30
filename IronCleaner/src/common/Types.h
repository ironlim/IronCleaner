#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace IronCleaner {

    enum class RiskLevel {
        Safe,                    
        Moderate,            
        Advanced              
    };

    enum class RuleCategory {
        WindowsSystem,
        WebBrowsers,
        DeveloperTools,
        Applications,
        MultiDrive
    };

    struct DriveInfo {
        std::wstring rootPath;        
        std::wstring volumeLabel;     
        std::uint64_t totalBytes = 0;
        std::uint64_t freeBytes = 0;
        bool isRemovable = false;
        bool selected = true;
    };

    enum class WorkerState {
        Idle,
        Scanning,
        Cleaning,
        Cancelling
    };

    enum class LogLevel {
        Info,
        Skipped,
        Cleaned,
        Warning,
        Error
    };

    struct CleanRule {
        std::string id;
        std::string name;
        std::string description;
        RuleCategory category = RuleCategory::WindowsSystem;
        RiskLevel risk = RiskLevel::Safe;

        bool smartCleanEligible = false;
        bool requiresAdmin = false;
        bool enabled = false;

        int minAgeHours = 48;         
        std::vector<std::wstring> pathTemplates;
        std::vector<std::wstring> includeExtensions;      
        std::vector<std::wstring> excludePatterns;
        std::vector<std::wstring> targetProcesses;          

        std::uint64_t matchedFiles = 0;
        std::uint64_t matchedBytes = 0;
        bool skippedDueToRunningApp = false;
        bool skippedDueToPrivilege = false;
    };

    struct ScannedFile {
        std::string ruleId;
        std::string ruleName;
        std::filesystem::path fullPath;
        std::uint64_t sizeBytes = 0;
        bool selected = true;
    };

    struct ScanSummary {
        std::uint64_t totalFiles = 0;
        std::uint64_t totalBytes = 0;
        std::uint64_t skippedFiles = 0;
        double elapsedSeconds = 0.0;
    };

    struct CleanSummary {
        std::uint64_t deletedFiles = 0;
        std::uint64_t freedBytes = 0;
        std::uint64_t failedOrLockedFiles = 0;
        double elapsedSeconds = 0.0;
    };

    struct LargeFileItem {
        std::filesystem::path fullPath;
        std::uint64_t sizeBytes = 0;
    };

    struct RecycleBinStats {
        std::uint64_t itemCount = 0;
        std::uint64_t totalBytes = 0;
        bool valid = false;
    };

    struct AppConfig {
        bool useRecycleBin = true;                     
        int defaultCooldownHours = 48;            
        bool skipRunningApps = true;                 
        std::vector<std::wstring> customExclusions;
        std::vector<std::string> enabledRuleIds;
        std::vector<std::string> knownRuleIds;
        std::vector<std::wstring> selectedDrives;

        std::uint64_t lifetimeFreedBytes = 0;
        std::uint64_t lifetimeDeletedFiles = 0;
        std::uint64_t totalCleanRuns = 0;
    };

    struct UiLogEntry {
        LogLevel level = LogLevel::Info;
        std::string timestamp;
        std::string message;
    };

}   