#pragma once

#include "common/Types.h"

#include <Windows.h>
#include <ShlObj.h>
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace IronCleaner::Rules {

    std::wstring GetKnownFolderPath(REFKNOWNFOLDERID folderId);
    std::wstring ExpandEnvironmentTokens(std::wstring_view pathTemplate);
    std::vector<DriveInfo> DetectSystemDrives();
    std::vector<std::filesystem::path> ResolveRuleDirectories(const CleanRule& rule);
    std::vector<std::filesystem::path> ResolveRuleDirectories(
        const CleanRule& rule,
        const std::vector<std::wstring>& selectedDrives);

    std::unordered_set<std::wstring> GetRunningProcessesLower();
    bool IsAnyTargetProcessRunning(
        const CleanRule& rule,
        const std::unordered_set<std::wstring>& runningProcesses);

}   