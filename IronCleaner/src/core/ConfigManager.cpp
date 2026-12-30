#include "core/ConfigManager.h"
#include "common/StringUtils.h"
#include "core/AuditLogger.h"
#include "rules/PathResolver.h"

#include <Windows.h>
#include <ShlObj.h>
#include <nlohmann/json.hpp>
#include <algorithm>
#include <format>
#include <fstream>

namespace IronCleaner::Core {

    void ConfigManager::Initialize() {
        const std::wstring localAppData = Rules::GetKnownFolderPath(FOLDERID_LocalAppData);
        if (!localAppData.empty()) {
            m_configDir = std::filesystem::path(localAppData) / L"IronCleaner";
        }
        else {
            m_configDir = std::filesystem::temp_directory_path() / L"IronCleaner";
        }
        m_configFilePath = m_configDir / L"config.json";
    }

    bool ConfigManager::Load(AppConfig& outConfig) const {
        if (m_configFilePath.empty()) {
            return false;
        }

        std::error_code ec;
        if (!std::filesystem::exists(m_configFilePath, ec) || ec) {
            return false;
        }

        try {
            std::ifstream ifs(m_configFilePath, std::ios::binary);
            if (!ifs.is_open()) {
                return false;
            }

            const nlohmann::json j = nlohmann::json::parse(ifs);

            if (j.contains("useRecycleBin") && j["useRecycleBin"].is_boolean()) {
                outConfig.useRecycleBin = j["useRecycleBin"].get<bool>();
            }
            if (j.contains("defaultCooldownHours") && j["defaultCooldownHours"].is_number_integer()) {
                outConfig.defaultCooldownHours = std::clamp(j["defaultCooldownHours"].get<int>(), 0, 168);
            }
            if (j.contains("skipRunningApps") && j["skipRunningApps"].is_boolean()) {
                outConfig.skipRunningApps = j["skipRunningApps"].get<bool>();
            }

            outConfig.customExclusions.clear();
            if (j.contains("customExclusions") && j["customExclusions"].is_array()) {
                for (const auto& item : j["customExclusions"]) {
                    if (item.is_string()) {
                        const std::wstring wide = StringUtils::Utf8ToWide(item.get<std::string>());
                        if (!wide.empty()) {
                            outConfig.customExclusions.push_back(wide);
                        }
                    }
                }
            }

            outConfig.enabledRuleIds.clear();
            if (j.contains("enabledRuleIds") && j["enabledRuleIds"].is_array()) {
                for (const auto& item : j["enabledRuleIds"]) {
                    if (item.is_string()) {
                        outConfig.enabledRuleIds.push_back(item.get<std::string>());
                    }
                }
            }

            outConfig.knownRuleIds.clear();
            if (j.contains("knownRuleIds") && j["knownRuleIds"].is_array()) {
                for (const auto& item : j["knownRuleIds"]) {
                    if (item.is_string()) {
                        outConfig.knownRuleIds.push_back(item.get<std::string>());
                    }
                }
            }

            outConfig.selectedDrives.clear();
            if (j.contains("selectedDrives") && j["selectedDrives"].is_array()) {
                for (const auto& item : j["selectedDrives"]) {
                    if (item.is_string()) {
                        const std::wstring wide = StringUtils::Utf8ToWide(item.get<std::string>());
                        if (!wide.empty()) {
                            outConfig.selectedDrives.push_back(wide);
                        }
                    }
                }
            }

            if (j.contains("lifetimeFreedBytes") && j["lifetimeFreedBytes"].is_number_unsigned()) {
                outConfig.lifetimeFreedBytes = j["lifetimeFreedBytes"].get<std::uint64_t>();
            }
            if (j.contains("lifetimeDeletedFiles") && j["lifetimeDeletedFiles"].is_number_unsigned()) {
                outConfig.lifetimeDeletedFiles = j["lifetimeDeletedFiles"].get<std::uint64_t>();
            }
            if (j.contains("totalCleanRuns") && j["totalCleanRuns"].is_number_unsigned()) {
                outConfig.totalCleanRuns = j["totalCleanRuns"].get<std::uint64_t>();
            }

            return true;
        }
        catch (const std::exception& ex) {
            AuditLogger::Instance().Log(
                LogLevel::Warning,
                std::format("Failed to parse config.json (using defaults): {}", ex.what()));
            return false;
        }
    }

    bool ConfigManager::Save(const AppConfig& config) const {
        if (m_configFilePath.empty()) {
            return false;
        }

        try {
            std::error_code ec;
            std::filesystem::create_directories(m_configDir, ec);

            nlohmann::json j;
            j["schemaVersion"] = 2;
            j["app"] = "IronCleaner";
            j["author"] = "Ironlim";
            j["useRecycleBin"] = config.useRecycleBin;
            j["defaultCooldownHours"] = std::clamp(config.defaultCooldownHours, 0, 168);
            j["skipRunningApps"] = config.skipRunningApps;

            nlohmann::json exclusionsJson = nlohmann::json::array();
            for (const auto& path : config.customExclusions) {
                if (!path.empty()) {
                    exclusionsJson.push_back(StringUtils::WideToUtf8(path));
                }
            }
            j["customExclusions"] = std::move(exclusionsJson);
            j["enabledRuleIds"] = config.enabledRuleIds;
            j["knownRuleIds"] = config.knownRuleIds;

            nlohmann::json drivesJson = nlohmann::json::array();
            for (const auto& drv : config.selectedDrives) {
                if (!drv.empty()) {
                    drivesJson.push_back(StringUtils::WideToUtf8(drv));
                }
            }
            j["selectedDrives"] = std::move(drivesJson);
            j["lifetimeFreedBytes"] = config.lifetimeFreedBytes;
            j["lifetimeDeletedFiles"] = config.lifetimeDeletedFiles;
            j["totalCleanRuns"] = config.totalCleanRuns;

            const std::filesystem::path tmpPath = m_configFilePath.wstring() + L".tmp";
            {
                std::ofstream ofs(tmpPath, std::ios::binary | std::ios::trunc);
                if (!ofs.is_open()) {
                    return false;
                }
                const std::string dumped = j.dump(2);
                ofs.write(dumped.data(), static_cast<std::streamsize>(dumped.size()));
                ofs.flush();
                if (!ofs.good()) {
                    return false;
                }
            }

            if (MoveFileExW(tmpPath.c_str(), m_configFilePath.c_str(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) == FALSE) {
                std::filesystem::remove(tmpPath, ec);
                return false;
            }

            return true;
        }
        catch (const std::exception& ex) {
            AuditLogger::Instance().Log(
                LogLevel::Error,
                std::format("Failed to save config.json: {}", ex.what()));
            return false;
        }
    }

}   