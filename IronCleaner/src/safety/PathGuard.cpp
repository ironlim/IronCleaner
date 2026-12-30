#include "safety/PathGuard.h"
#include "common/StringUtils.h"
#include "rules/PathResolver.h"

#include <Windows.h>
#include <ShlObj.h>
#include <algorithm>
#include <chrono>
#include <format>

namespace IronCleaner::Safety {

    void PathGuard::Initialize() {
        m_recursiveProtectedRoots.clear();
        m_exactProtectedDirs.clear();

        const std::wstring winDir = Rules::GetKnownFolderPath(FOLDERID_Windows);
        const std::wstring userProfile = Rules::GetKnownFolderPath(FOLDERID_Profile);

        AddExactProtected(winDir);
        AddExactProtected(userProfile);
        AddExactProtected(Rules::GetKnownFolderPath(FOLDERID_LocalAppData));
        AddExactProtected(Rules::GetKnownFolderPath(FOLDERID_RoamingAppData));
        AddExactProtected(Rules::GetKnownFolderPath(FOLDERID_ProgramData));
        if (!userProfile.empty()) {
            const std::filesystem::path usersRoot = std::filesystem::path(userProfile).parent_path();
            if (!usersRoot.empty()) {
                AddExactProtected(usersRoot.wstring());
            }
        }
        else {
            AddExactProtected(L"C:\\Users");
        }

        AddRecursiveProtected(Rules::GetKnownFolderPath(FOLDERID_System));
        AddRecursiveProtected(Rules::GetKnownFolderPath(FOLDERID_SystemX86));
        AddRecursiveProtected(Rules::GetKnownFolderPath(FOLDERID_ProgramFiles));
        AddRecursiveProtected(Rules::GetKnownFolderPath(FOLDERID_ProgramFilesX86));

        if (!winDir.empty()) {
            const std::filesystem::path w(winDir);
            AddRecursiveProtected((w / L"WinSxS").wstring());
            AddRecursiveProtected((w / L"Boot").wstring());
            AddRecursiveProtected((w / L"Fonts").wstring());
            AddRecursiveProtected((w / L"Installer").wstring());
            AddRecursiveProtected((w / L"servicing").wstring());
            AddRecursiveProtected((w / L"SystemApps").wstring());
            AddRecursiveProtected((w / L"SystemResources").wstring());
            AddRecursiveProtected((w / L"CSC").wstring());
            AddRecursiveProtected((w / L"Prefetch").wstring());      
        }

        AddRecursiveProtected(Rules::GetKnownFolderPath(FOLDERID_Desktop));
        AddRecursiveProtected(Rules::GetKnownFolderPath(FOLDERID_Documents));
        AddRecursiveProtected(Rules::GetKnownFolderPath(FOLDERID_Downloads));
        AddRecursiveProtected(Rules::GetKnownFolderPath(FOLDERID_Pictures));
        AddRecursiveProtected(Rules::GetKnownFolderPath(FOLDERID_Videos));
        AddRecursiveProtected(Rules::GetKnownFolderPath(FOLDERID_Music));
        AddRecursiveProtected(Rules::GetKnownFolderPath(FOLDERID_SavedGames));

        for (const wchar_t* envName : { L"%OneDrive%", L"%OneDriveConsumer%", L"%OneDriveCommercial%" }) {
            const std::wstring expanded = Rules::ExpandEnvironmentTokens(envName);
            if (!expanded.empty() && expanded.find(L'%') == std::wstring::npos) {
                AddRecursiveProtected(expanded);
            }
        }

        m_protectedExtensions = {
            L".sys", L".drv", L".efi", L".vhdx", L".vhd", L".wim", L".esd"
        };

        m_protectedFileNames = {
            L"desktop.ini", L"ntuser.dat", L"usrclass.dat",
            L"pagefile.sys", L"hiberfil.sys", L"swapfile.sys", L"bootmgr"
        };
    }

    void PathGuard::SetCustomExclusions(const std::vector<std::wstring>& exclusions) {
        m_customExclusionRoots.clear();
        for (const auto& item : exclusions) {
            if (item.empty()) {
                continue;
            }
            const std::wstring expanded = Rules::ExpandEnvironmentTokens(item);
            const std::wstring norm = NormalizeLower(std::filesystem::path(expanded));
            if (!norm.empty()) {
                m_customExclusionRoots.push_back(norm);
            }
        }
    }

    bool PathGuard::IsReparsePoint(const std::filesystem::path& path) const {
        const DWORD attrs = GetFileAttributesW(path.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            return true;     
        }
        return (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }

    bool PathGuard::IsCloudPlaceholder(const std::filesystem::path& path) const {
        const DWORD attrs = GetFileAttributesW(path.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            return false;
        }
        constexpr DWORD kCloudMask =
            FILE_ATTRIBUTE_OFFLINE |
            FILE_ATTRIBUTE_RECALL_ON_OPEN |
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
        return (attrs & kCloudMask) != 0;
    }

    std::expected<void, std::string> PathGuard::CanEnterDirectory(const std::filesystem::path& dirPath) const {
        if (dirPath.empty()) {
            return std::unexpected("Blocked: Empty directory path.");
        }

        const std::wstring norm = NormalizeLower(dirPath);

        if (norm.size() <= 3) {
            return std::unexpected("Blocked: Drive root directory is protected.");
        }

        if (IsReparsePoint(dirPath)) {
            return std::unexpected("Blocked: Symlink or directory junction (Reparse Point).");
        }

        if (IsCloudPlaceholder(dirPath)) {
            return std::unexpected("Blocked: Cloud-synced placeholder directory.");
        }

        for (const auto& exact : m_exactProtectedDirs) {
            if (norm == exact) {
                return std::unexpected("Blocked: Protected top-level OS/User directory.");
            }
        }

        if (ContainsProtectedSegment(norm)) {
            return std::unexpected("Blocked: Protected drive system or repository directory.");
        }

        for (const auto& root : m_recursiveProtectedRoots) {
            if (IsPathInside(norm, root)) {
                return std::unexpected("Blocked: Protected system or personal data directory.");
            }
        }

        for (const auto& custom : m_customExclusionRoots) {
            if (IsPathInside(norm, custom)) {
                return std::unexpected("Skipped: Matched user custom exclusion.");
            }
        }

        return {};
    }

    std::expected<void, std::string> PathGuard::CanCleanFile(
        const std::filesystem::path& filePath,
        const CleanRule& rule,
        int effectiveCooldownHours) const {

        if (filePath.empty()) {
            return std::unexpected("Blocked: Empty file path.");
        }

        const std::wstring norm = NormalizeLower(filePath);
        if (norm.size() <= 3) {
            return std::unexpected("Blocked: Invalid root path.");
        }

        WIN32_FILE_ATTRIBUTE_DATA attrData{};
        if (!GetFileAttributesExW(filePath.c_str(), GetFileExInfoStandard, &attrData)) {
            return std::unexpected("Skipped: File cannot be queried or no longer exists.");
        }

        if ((attrData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            return std::unexpected("Skipped: Path is a directory.");
        }

        if ((attrData.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return std::unexpected("Blocked: File is a symlink / reparse point.");
        }

        constexpr DWORD kCloudMask =
            FILE_ATTRIBUTE_OFFLINE |
            FILE_ATTRIBUTE_RECALL_ON_OPEN |
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
        if ((attrData.dwFileAttributes & kCloudMask) != 0) {
            return std::unexpected("Blocked: Cloud placeholder file.");
        }

        if (ContainsProtectedSegment(norm)) {
            return std::unexpected("Blocked: Inside protected drive system or repository directory.");
        }

        for (const auto& root : m_recursiveProtectedRoots) {
            if (IsPathInside(norm, root)) {
                return std::unexpected("Blocked: Inside protected OS or personal directory.");
            }
        }

        for (const auto& custom : m_customExclusionRoots) {
            if (IsPathInside(norm, custom)) {
                return std::unexpected("Skipped: Inside user custom exclusion.");
            }
        }

        const std::wstring fileNameLower = StringUtils::ToLower(filePath.filename().wstring());
        const std::wstring extLower = StringUtils::ToLower(filePath.extension().wstring());

        for (const auto& protectedName : m_protectedFileNames) {
            if (fileNameLower == protectedName) {
                return std::unexpected("Blocked: Protected system metadata file.");
            }
        }

        for (const auto& protectedExt : m_protectedExtensions) {
            if (extLower == protectedExt) {
                return std::unexpected("Blocked: Protected system file extension.");
            }
        }

        for (const auto& exclPattern : rule.excludePatterns) {
            const std::wstring patLower = StringUtils::ToLower(exclPattern);
            if (MatchesWildcard(fileNameLower, patLower) || MatchesWildcard(norm, patLower)) {
                return std::unexpected("Skipped: Excluded by rule safeguard.");
            }
        }

        if (!rule.includeExtensions.empty()) {
            bool matched = false;
            for (const auto& incPattern : rule.includeExtensions) {
                const std::wstring patLower = StringUtils::ToLower(incPattern);
                if (!patLower.empty() && patLower.front() == L'.') {
                    if (extLower == patLower) {
                        matched = true;
                        break;
                    }
                }
                else if (MatchesWildcard(fileNameLower, patLower)) {
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                return std::unexpected("Skipped: Does not match rule target pattern.");
            }
        }

        if (effectiveCooldownHours > 0) {
            FILETIME nowFt{};
            GetSystemTimeAsFileTime(&nowFt);

            ULARGE_INTEGER nowTicks{};
            nowTicks.LowPart = nowFt.dwLowDateTime;
            nowTicks.HighPart = nowFt.dwHighDateTime;

            ULARGE_INTEGER writeTicks{};
            writeTicks.LowPart = attrData.ftLastWriteTime.dwLowDateTime;
            writeTicks.HighPart = attrData.ftLastWriteTime.dwHighDateTime;

            if (writeTicks.QuadPart > nowTicks.QuadPart) {
                return std::unexpected("Skipped: File timestamp is in the future.");
            }

            constexpr std::uint64_t kTicksPerHour = 3600ULL * 10'000'000ULL;
            const std::uint64_t ageHours = (nowTicks.QuadPart - writeTicks.QuadPart) / kTicksPerHour;
            if (ageHours < static_cast<std::uint64_t>(effectiveCooldownHours)) {
                return std::unexpected(std::format(
                    "Skipped: File age ({}h) is below safety cooldown ({}h).",
                    ageHours, effectiveCooldownHours));
            }
        }

        return {};
    }

    bool PathGuard::MatchesWildcard(std::wstring_view text, std::wstring_view pattern) {
        size_t t = 0;
        size_t p = 0;
        size_t starIdx = std::wstring_view::npos;
        size_t matchIdx = 0;

        while (t < text.size()) {
            if (p < pattern.size() && (pattern[p] == L'?' || pattern[p] == text[t])) {
                ++t;
                ++p;
            }
            else if (p < pattern.size() && pattern[p] == L'*') {
                starIdx = p;
                matchIdx = t;
                ++p;
            }
            else if (starIdx != std::wstring_view::npos) {
                p = starIdx + 1;
                ++matchIdx;
                t = matchIdx;
            }
            else {
                return false;
            }
        }

        while (p < pattern.size() && pattern[p] == L'*') {
            ++p;
        }

        return p == pattern.size();
    }

    std::wstring PathGuard::NormalizeLower(const std::filesystem::path& path) {
        std::wstring norm = StringUtils::ToLower(path.lexically_normal().wstring());
        std::ranges::replace(norm, L'/', L'\\');
        while (norm.size() > 3 && norm.back() == L'\\') {
            norm.pop_back();
        }
        return norm;
    }

    bool PathGuard::ContainsProtectedSegment(std::wstring_view normPath) {
        static constexpr std::wstring_view kProtectedSegments[] = {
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

        size_t start = 0;
        while (start < normPath.size()) {
            size_t end = normPath.find(L'\\', start);
            if (end == std::wstring_view::npos) {
                end = normPath.size();
            }
            const std::wstring_view seg = normPath.substr(start, end - start);
            for (const auto protectedSeg : kProtectedSegments) {
                if (seg == protectedSeg) {
                    return true;
                }
            }
            start = end + 1;
        }
        return false;
    }

    bool PathGuard::IsPathInside(std::wstring_view childNorm, std::wstring_view parentNorm) {
        if (parentNorm.empty() || childNorm.size() < parentNorm.size()) {
            return false;
        }
        if (childNorm == parentNorm) {
            return true;
        }
        if (!childNorm.starts_with(parentNorm)) {
            return false;
        }
        return parentNorm.back() == L'\\' || childNorm[parentNorm.size()] == L'\\';
    }

    void PathGuard::AddRecursiveProtected(const std::wstring& pathStr) {
        if (pathStr.empty()) {
            return;
        }
        const std::wstring norm = NormalizeLower(std::filesystem::path(pathStr));
        if (!norm.empty()) {
            m_recursiveProtectedRoots.push_back(norm);
        }
    }

    void PathGuard::AddExactProtected(const std::wstring& pathStr) {
        if (pathStr.empty()) {
            return;
        }
        const std::wstring norm = NormalizeLower(std::filesystem::path(pathStr));
        if (!norm.empty()) {
            m_exactProtectedDirs.push_back(norm);
        }
    }

}   