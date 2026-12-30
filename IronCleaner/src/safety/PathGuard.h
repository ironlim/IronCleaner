#pragma once

#include "common/Types.h"

#include <expected>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace IronCleaner::Safety {

    class PathGuard {
    public:
        PathGuard() = default;

        void Initialize();
        void SetCustomExclusions(const std::vector<std::wstring>& exclusions);

        bool IsReparsePoint(const std::filesystem::path& path) const;
        bool IsCloudPlaceholder(const std::filesystem::path& path) const;

        std::expected<void, std::string> CanEnterDirectory(const std::filesystem::path& dirPath) const;
        std::expected<void, std::string> CanCleanFile(
            const std::filesystem::path& filePath,
            const CleanRule& rule,
            int effectiveCooldownHours) const;

        static bool MatchesWildcard(std::wstring_view text, std::wstring_view pattern);

    private:
        static std::wstring NormalizeLower(const std::filesystem::path& path);
        static bool IsPathInside(std::wstring_view childNorm, std::wstring_view parentNorm);
        static bool ContainsProtectedSegment(std::wstring_view normPath);

        void AddRecursiveProtected(const std::wstring& pathStr);
        void AddExactProtected(const std::wstring& pathStr);

        std::vector<std::wstring> m_recursiveProtectedRoots;
        std::vector<std::wstring> m_exactProtectedDirs;
        std::vector<std::wstring> m_customExclusionRoots;
        std::vector<std::wstring> m_protectedExtensions;
        std::vector<std::wstring> m_protectedFileNames;
    };

}   