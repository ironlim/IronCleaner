#pragma once

#include "common/Types.h"

#include <filesystem>

namespace IronCleaner::Core {

    class ConfigManager {
    public:
        ConfigManager() = default;

        void Initialize();
        bool Load(AppConfig& outConfig) const;
        bool Save(const AppConfig& config) const;

        std::filesystem::path GetConfigDirectory() const { return m_configDir; }
        std::filesystem::path GetConfigFilePath() const { return m_configFilePath; }

    private:
        std::filesystem::path m_configDir;
        std::filesystem::path m_configFilePath;
    };

}   