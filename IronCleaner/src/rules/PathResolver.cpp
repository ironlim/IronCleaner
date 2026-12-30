#include "rules/PathResolver.h"
#include "common/StringUtils.h"
#include "safety/PathGuard.h"

#include <TlHelp32.h>
#include <wil/resource.h>
#include <algorithm>
#include <fstream>

namespace IronCleaner::Rules {

    namespace {

        bool IsDirectoryReparsePoint(const std::filesystem::path& p) {
            const DWORD attrs = GetFileAttributesW(p.c_str());
            if (attrs == INVALID_FILE_ATTRIBUTES) {
                return true;
            }
            return (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        }

        std::wstring ExtractDrivePrefixLower(const std::filesystem::path& path) {
            const std::wstring s = StringUtils::ToLower(path.lexically_normal().wstring());
            if (s.size() >= 2 && s[1] == L':') {
                return s.substr(0, 2) + L"\\";
            }
            return {};
        }

        bool IsVirtualOrCloudDrive(
            const std::wstring& rootPath,
            const std::wstring& volumeLabel,
            const std::wstring& fileSystemName) {

            std::wstring dosName = rootPath;
            while (!dosName.empty() && (dosName.back() == L'\\' || dosName.back() == L'/')) {
                dosName.pop_back();
            }

            wchar_t targetBuf[1024]{};
            if (QueryDosDeviceW(dosName.c_str(), targetBuf, static_cast<DWORD>(std::size(targetBuf))) > 0) {
                const std::wstring targetLower = StringUtils::ToLower(targetBuf);

                const bool isRealHarddisk =
                    targetLower.starts_with(L"\\device\\harddisk") ||
                    targetLower.starts_with(L"\\device\\storage") ||
                    targetLower.starts_with(L"\\device\\veracrypt") ||
                    targetLower.starts_with(L"\\device\\truecrypt");
                if (!isRealHarddisk) {
                    return true;
                }
            }

            const std::wstring fsLower = StringUtils::ToLower(fileSystemName);
            if (!fsLower.empty() &&
                fsLower != L"ntfs" &&
                fsLower != L"fat32" &&
                fsLower != L"exfat" &&
                fsLower != L"refs" &&
                fsLower != L"fat") {
                return true;
            }

            const std::wstring labelLower = StringUtils::ToLower(volumeLabel);
            static constexpr std::wstring_view kCloudKeywords[] = {
                L"@", L"google drive", L"onedrive", L"dropbox", L"icloud",
                L"raidrive", L"pcloud", L"rclone", L"megasync", L"baidunetdisk"
            };
            for (const auto kw : kCloudKeywords) {
                if (labelLower.find(kw) != std::wstring::npos) {
                    return true;
                }
            }

            return false;
        }

        std::vector<std::filesystem::path> DiscoverSteamSafeSubdirs() {
            std::vector<std::filesystem::path> roots;

            wchar_t steamPathBuf[MAX_PATH * 2]{};
            DWORD bufBytes = sizeof(steamPathBuf);
            if (RegGetValueW(
                HKEY_CURRENT_USER,
                L"Software\\Valve\\Steam",
                L"SteamPath",
                RRF_RT_REG_SZ,
                nullptr,
                steamPathBuf,
                &bufBytes) == ERROR_SUCCESS) {
                std::filesystem::path mainSteam(steamPathBuf);
                roots.push_back(mainSteam.lexically_normal());

                const std::filesystem::path vdfPath = mainSteam / L"steamapps" / L"libraryfolders.vdf";
                std::ifstream ifs(vdfPath);
                std::string line;
                while (std::getline(ifs, line)) {
                    const size_t keyPos = line.find("\"path\"");
                    if (keyPos == std::string::npos) {
                        continue;
                    }
                    const size_t valStart = line.find('"', keyPos + 6);
                    if (valStart == std::string::npos) {
                        continue;
                    }
                    const size_t valEnd = line.find('"', valStart + 1);
                    if (valEnd == std::string::npos || valEnd <= valStart + 1) {
                        continue;
                    }
                    std::string rawPath = line.substr(valStart + 1, valEnd - valStart - 1);
                    std::string unescaped;
                    unescaped.reserve(rawPath.size());
                    for (size_t i = 0; i < rawPath.size(); ++i) {
                        if (rawPath[i] == '\\' && i + 1 < rawPath.size() && rawPath[i + 1] == '\\') {
                            unescaped.push_back('\\');
                            ++i;
                        }
                        else {
                            unescaped.push_back(rawPath[i]);
                        }
                    }
                    if (!unescaped.empty()) {
                        roots.push_back(std::filesystem::path(StringUtils::Utf8ToWide(unescaped)).lexically_normal());
                    }
                }
            }

            std::vector<std::filesystem::path> safeDirs;
            static constexpr const wchar_t* kSafeRelDirs[] = {
                L"logs",
                L"dumps",
                L"appcache\\httpcache",
                L"steamapps\\temp"
            };

            for (const auto& root : roots) {
                for (const wchar_t* rel : kSafeRelDirs) {
                    const std::filesystem::path candidate = root / rel;
                    std::error_code ec;
                    if (std::filesystem::exists(candidate, ec) &&
                        std::filesystem::is_directory(candidate, ec) &&
                        !IsDirectoryReparsePoint(candidate)) {
                        safeDirs.push_back(candidate.lexically_normal());
                    }
                }
            }
            return safeDirs;
        }

        void DiscoverKnownCacheDirsOnDrive(
            const std::filesystem::path& driveRoot,
            std::vector<std::filesystem::path>& outDirs) {

            static const std::unordered_set<std::wstring> kTargetCacheNames = {
                L"crashreports",
                L"crashdumps",
                L"gpucache",
                L"code cache",
                L"cache_data",
                L"shadercache",
                L"d3dscache"
            };
            static const std::unordered_set<std::wstring> kSkippedDirs = {
                L"windows", L"program files", L"program files (x86)", L"users", L"programdata",
                L"$recycle.bin", L"system volume information", L"recovery", L"windowsapps",
                L"wpsystem", L"msocache", L"config.msi", L"boot", L"efi",
                L".git", L".svn", L".vs", L"node_modules", L"src", L"include"
            };

            struct Frame {
                std::filesystem::path dir;
                int depth;
            };

            std::vector<Frame> stack;
            stack.push_back({ driveRoot, 0 });

            while (!stack.empty()) {
                const auto [curDir, depth] = std::move(stack.back());
                stack.pop_back();
                if (depth >= 4) {
                    continue;
                }

                std::error_code ec;
                auto it = std::filesystem::directory_iterator(
                    curDir, std::filesystem::directory_options::skip_permission_denied, ec);
                const std::filesystem::directory_iterator end;
                for (; !ec && it != end; it.increment(ec)) {
                    const auto& entry = *it;
                    std::error_code entryEc;
                    if (!entry.is_directory(entryEc) || entryEc || IsDirectoryReparsePoint(entry.path())) {
                        continue;
                    }

                    const std::wstring nameLower = StringUtils::ToLower(entry.path().filename().wstring());
                    if (kSkippedDirs.contains(nameLower)) {
                        continue;
                    }

                    if (kTargetCacheNames.contains(nameLower)) {
                        outDirs.push_back(entry.path().lexically_normal());
                        continue;         
                    }

                    stack.push_back({ entry.path(), depth + 1 });
                }
            }
        }

        std::vector<std::filesystem::path> DiscoverVcpkgCacheDirs(const std::vector<std::wstring>& selectedDrives) {
            std::vector<std::filesystem::path> out;
            auto tryPush = [&](const std::filesystem::path& p) {
                std::error_code ec;
                if (std::filesystem::exists(p, ec) &&
                    std::filesystem::is_directory(p, ec) &&
                    !IsDirectoryReparsePoint(p)) {
                    out.push_back(p.lexically_normal());
                }
                };

            const std::wstring localAppData = GetKnownFolderPath(FOLDERID_LocalAppData);
            if (!localAppData.empty()) {
                tryPush(std::filesystem::path(localAppData) / L"vcpkg" / L"archives");
            }

            const std::wstring envRoot = ExpandEnvironmentTokens(L"%VCPKG_ROOT%");
            if (!envRoot.empty() && envRoot.find(L'%') == std::wstring::npos) {
                const std::filesystem::path root(envRoot);
                tryPush(root / L"downloads");
                tryPush(root / L"buildtrees");
            }

            for (const auto& drv : selectedDrives) {
                const std::filesystem::path vcpkgDir = std::filesystem::path(drv) / L"vcpkg";
                tryPush(vcpkgDir / L"downloads");
                tryPush(vcpkgDir / L"buildtrees");
            }

            return out;
        }

        std::vector<std::filesystem::path> DiscoverAdobeMediaCacheDirs() {
            std::vector<std::filesystem::path> out;
            auto tryPush = [&](const std::filesystem::path& p) {
                std::error_code ec;
                if (std::filesystem::exists(p, ec) &&
                    std::filesystem::is_directory(p, ec) &&
                    !IsDirectoryReparsePoint(p)) {
                    out.push_back(p.lexically_normal());
                }
                };

            const std::wstring roaming = GetKnownFolderPath(FOLDERID_RoamingAppData);
            if (!roaming.empty()) {
                const std::filesystem::path common = std::filesystem::path(roaming) / L"Adobe" / L"Common";
                tryPush(common / L"Media Cache Files");
                tryPush(common / L"Media Cache");
                tryPush(common / L"Peak Files");
                tryPush(common / L"Team Projects Cache");

                const std::filesystem::path adobePremiereRoot = std::filesystem::path(roaming) / L"Adobe" / L"Premiere Pro";
                std::error_code ec;
                if (std::filesystem::exists(adobePremiereRoot, ec) && std::filesystem::is_directory(adobePremiereRoot, ec)) {
                    std::error_code iterEc;
                    auto it = std::filesystem::directory_iterator(
                        adobePremiereRoot, std::filesystem::directory_options::skip_permission_denied, iterEc);
                    const std::filesystem::directory_iterator end;
                    for (; !iterEc && it != end; it.increment(iterEc)) {
                        const auto& verEntry = *it;
                        std::error_code entryEc;
                        if (!verEntry.is_directory(entryEc) || entryEc) {
                            continue;
                        }
                        const std::filesystem::path prefFile = verEntry.path() / L"Adobe Premiere Pro Prefs";
                        std::ifstream ifs(prefFile);
                        if (!ifs.is_open()) {
                            continue;
                        }
                        std::string line;
                        while (std::getline(ifs, line)) {
                            if (line.find("MediaCache") == std::string::npos && line.find("PeakFile") == std::string::npos) {
                                continue;
                            }
                            const size_t openTag = line.find('>');
                            const size_t closeTag = (openTag != std::string::npos) ? line.find('<', openTag + 1) : std::string::npos;
                            if (openTag == std::string::npos || closeTag == std::string::npos || closeTag <= openTag + 1) {
                                continue;
                            }
                            const std::string raw = line.substr(openTag + 1, closeTag - openTag - 1);
                            if (raw.size() >= 4 && raw[1] == ':') {
                                const std::filesystem::path customDir(StringUtils::Utf8ToWide(raw));
                                tryPush(customDir / L"Media Cache Files");
                                tryPush(customDir / L"Media Cache");
                                tryPush(customDir / L"Peak Files");
                            }
                        }
                    }
                }
            }

            return out;
        }

        bool IsSystemTopLevelFolder(const std::wstring& folderNameLower) {
            static const std::unordered_set<std::wstring> kSkippedTopDirs = {
                L"windows",
                L"program files",
                L"program files (x86)",
                L"users",
                L"programdata",
                L"$recycle.bin",
                L"system volume information",
                L"recovery",
                L"windowsapps",
                L"wpsystem",
                L"msocache",
                L"config.msi",
                L"boot",
                L"efi",
                L"perflogs",
                L"onedrivetemp"
            };
            return kSkippedTopDirs.contains(folderNameLower);
        }

        void ReplaceAll(std::wstring& str, std::wstring_view from, std::wstring_view to) {
            if (from.empty()) {
                return;
            }
            size_t pos = 0;
            while ((pos = str.find(from, pos)) != std::wstring::npos) {
                str.replace(pos, from.length(), to);
                pos += to.length();
            }
        }

        void ExpandWildcardDirectory(
            const std::wstring& expandedPath,
            std::vector<std::filesystem::path>& outPaths) {

            const size_t starPos = expandedPath.find(L'*');
            if (starPos == std::wstring::npos) {
                std::error_code ec;
                const std::filesystem::path candidate(expandedPath);
                if (std::filesystem::exists(candidate, ec) &&
                    std::filesystem::is_directory(candidate, ec) &&
                    !IsDirectoryReparsePoint(candidate)) {
                    outPaths.push_back(candidate.lexically_normal());
                }
                return;
            }

            const size_t prevSlash = expandedPath.rfind(L'\\', starPos);
            if (prevSlash == std::wstring::npos) {
                return;
            }
            const size_t nextSlash = expandedPath.find(L'\\', starPos);
            const std::filesystem::path parentDir(expandedPath.substr(0, prevSlash));
            const std::wstring wildcardSegment = (nextSlash == std::wstring::npos)
                ? expandedPath.substr(prevSlash + 1)
                : expandedPath.substr(prevSlash + 1, nextSlash - prevSlash - 1);
            const std::wstring wildcardLower = StringUtils::ToLower(wildcardSegment);
            const std::wstring suffix = (nextSlash == std::wstring::npos)
                ? L""
                : expandedPath.substr(nextSlash + 1);

            std::error_code ec;
            if (!std::filesystem::exists(parentDir, ec) ||
                !std::filesystem::is_directory(parentDir, ec) ||
                IsDirectoryReparsePoint(parentDir)) {
                return;
            }

            auto it = std::filesystem::directory_iterator(
                parentDir, std::filesystem::directory_options::skip_permission_denied, ec);
            const std::filesystem::directory_iterator end;
            for (; !ec && it != end; it.increment(ec)) {
                const auto& entry = *it;
                std::error_code entryEc;
                if (!entry.is_directory(entryEc) || entryEc || IsDirectoryReparsePoint(entry.path())) {
                    continue;
                }

                const std::wstring dirNameLower = StringUtils::ToLower(entry.path().filename().wstring());
                if (!Safety::PathGuard::MatchesWildcard(dirNameLower, wildcardLower)) {
                    continue;
                }

                const std::filesystem::path combined = suffix.empty()
                    ? entry.path()
                    : (entry.path() / suffix);

                if (combined.wstring().find(L'*') != std::wstring::npos) {
                    ExpandWildcardDirectory(combined.wstring(), outPaths);
                }
                else if (std::filesystem::exists(combined, entryEc) &&
                    !entryEc &&
                    std::filesystem::is_directory(combined, entryEc) &&
                    !entryEc &&
                    !IsDirectoryReparsePoint(combined)) {
                    outPaths.push_back(combined.lexically_normal());
                }
            }
        }

    }  

    std::wstring GetKnownFolderPath(REFKNOWNFOLDERID folderId) {
        wil::unique_cotaskmem_string pathPtr;
        if (SUCCEEDED(SHGetKnownFolderPath(folderId, KF_FLAG_DEFAULT, nullptr, &pathPtr)) && pathPtr) {
            return std::wstring(pathPtr.get());
        }
        return {};
    }

    std::wstring ExpandEnvironmentTokens(std::wstring_view pathTemplate) {
        std::wstring working(pathTemplate);

        if (working.find(L"{LOCALAPPDATA}") != std::wstring::npos) {
            ReplaceAll(working, L"{LOCALAPPDATA}", GetKnownFolderPath(FOLDERID_LocalAppData));
        }
        if (working.find(L"{ROAMINGAPPDATA}") != std::wstring::npos) {
            ReplaceAll(working, L"{ROAMINGAPPDATA}", GetKnownFolderPath(FOLDERID_RoamingAppData));
        }
        if (working.find(L"{WINDIR}") != std::wstring::npos) {
            ReplaceAll(working, L"{WINDIR}", GetKnownFolderPath(FOLDERID_Windows));
        }
        if (working.find(L"{PROGRAMDATA}") != std::wstring::npos) {
            ReplaceAll(working, L"{PROGRAMDATA}", GetKnownFolderPath(FOLDERID_ProgramData));
        }
        if (working.find(L"{USERPROFILE}") != std::wstring::npos) {
            ReplaceAll(working, L"{USERPROFILE}", GetKnownFolderPath(FOLDERID_Profile));
        }

        const DWORD required = ExpandEnvironmentStringsW(working.c_str(), nullptr, 0);
        if (required == 0) {
            return working;
        }

        std::wstring expanded(required, L'\0');
        const DWORD written = ExpandEnvironmentStringsW(working.c_str(), expanded.data(), required);
        if (written == 0) {
            return working;
        }

        while (!expanded.empty() && expanded.back() == L'\0') {
            expanded.pop_back();
        }
        return expanded;
    }

    std::vector<DriveInfo> DetectSystemDrives() {
        std::vector<DriveInfo> drives;

        DWORD prevErrorMode = 0;
        SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &prevErrorMode);

        const DWORD bufLen = GetLogicalDriveStringsW(0, nullptr);
        if (bufLen > 0) {
            std::wstring buffer(bufLen + 1, L'\0');
            if (GetLogicalDriveStringsW(bufLen, buffer.data()) > 0) {
                const wchar_t* ptr = buffer.c_str();
                while (*ptr != L'\0') {
                    const std::wstring root(ptr);
                    ptr += root.size() + 1;

                    const UINT driveType = GetDriveTypeW(root.c_str());
                    if (driveType != DRIVE_FIXED && driveType != DRIVE_REMOVABLE) {
                        continue;
                    }

                    ULARGE_INTEGER freeBytesAvail{};
                    ULARGE_INTEGER totalBytes{};
                    ULARGE_INTEGER totalFreeBytes{};
                    if (!GetDiskFreeSpaceExW(root.c_str(), &freeBytesAvail, &totalBytes, &totalFreeBytes)) {
                        continue;
                    }
                    if (totalBytes.QuadPart == 0) {
                        continue;
                    }

                    wchar_t volumeName[MAX_PATH + 1]{};
                    wchar_t fsName[MAX_PATH + 1]{};
                    GetVolumeInformationW(
                        root.c_str(),
                        volumeName, MAX_PATH,
                        nullptr, nullptr, nullptr,
                        fsName, MAX_PATH);

                    if (IsVirtualOrCloudDrive(root, volumeName, fsName)) {
                        continue;
                    }

                    DriveInfo info;
                    info.rootPath = root;
                    info.volumeLabel = volumeName;
                    info.totalBytes = totalBytes.QuadPart;
                    info.freeBytes = freeBytesAvail.QuadPart;
                    info.isRemovable = (driveType == DRIVE_REMOVABLE);
                    info.selected = !info.isRemovable;        
                    drives.push_back(std::move(info));
                }
            }
        }

        SetThreadErrorMode(prevErrorMode, nullptr);
        return drives;
    }

    std::vector<std::filesystem::path> ResolveRuleDirectories(const CleanRule& rule) {
        std::vector<std::wstring> allFixedRoots;
        for (const auto& d : DetectSystemDrives()) {
            if (!d.isRemovable) {
                allFixedRoots.push_back(d.rootPath);
            }
        }
        return ResolveRuleDirectories(rule, allFixedRoots);
    }

    std::vector<std::filesystem::path> ResolveRuleDirectories(
        const CleanRule& rule,
        const std::vector<std::wstring>& selectedDrives) {

        std::vector<std::filesystem::path> resolved;
        if (selectedDrives.empty()) {
            return resolved;
        }

        std::unordered_set<std::wstring> allowedDrivesLower;
        for (const auto& drv : selectedDrives) {
            const std::wstring norm = ExtractDrivePrefixLower(std::filesystem::path(drv));
            if (!norm.empty()) {
                allowedDrivesLower.insert(norm);
            }
        }

        std::unordered_set<std::wstring> seenLower;
        auto pushUniqueIfAllowed = [&](std::filesystem::path candidate) {
            const std::wstring drvPrefix = ExtractDrivePrefixLower(candidate);
            if (!drvPrefix.empty() && !allowedDrivesLower.contains(drvPrefix)) {
                return;
            }
            const std::wstring key = StringUtils::ToLower(candidate.wstring());
            if (seenLower.insert(key).second) {
                resolved.push_back(std::move(candidate));
            }
            };

        for (const auto& tmpl : rule.pathTemplates) {
            if (tmpl == L"{STEAM_LIBS}") {
                for (auto& steamDir : DiscoverSteamSafeSubdirs()) {
                    pushUniqueIfAllowed(std::move(steamDir));
                }
                continue;
            }

            if (tmpl == L"{VCPKG_CACHES}") {
                for (auto& vcpkgDir : DiscoverVcpkgCacheDirs(selectedDrives)) {
                    pushUniqueIfAllowed(std::move(vcpkgDir));
                }
                continue;
            }

            if (tmpl == L"{ADOBE_CACHES}") {
                for (auto& adobeDir : DiscoverAdobeMediaCacheDirs()) {
                    pushUniqueIfAllowed(std::move(adobeDir));
                }
                continue;
            }

            if (tmpl == L"{DRIVE_CACHES}") {
                for (const auto& drv : selectedDrives) {
                    std::vector<std::filesystem::path> foundCaches;
                    DiscoverKnownCacheDirsOnDrive(std::filesystem::path(drv), foundCaches);
                    for (auto& cacheDir : foundCaches) {
                        pushUniqueIfAllowed(std::move(cacheDir));
                    }
                }
                continue;
            }

            if (tmpl == L"{DRIVE_SCAN}") {
                for (const auto& drv : selectedDrives) {
                    const std::filesystem::path rootPath(drv);
                    std::error_code ec;
                    auto it = std::filesystem::directory_iterator(
                        rootPath, std::filesystem::directory_options::skip_permission_denied, ec);
                    const std::filesystem::directory_iterator end;
                    for (; !ec && it != end; it.increment(ec)) {
                        const auto& entry = *it;
                        std::error_code entryEc;
                        if (!entry.is_directory(entryEc) || entryEc || IsDirectoryReparsePoint(entry.path())) {
                            continue;
                        }
                        const std::wstring dirNameLower = StringUtils::ToLower(entry.path().filename().wstring());
                        if (IsSystemTopLevelFolder(dirNameLower)) {
                            continue;
                        }
                        pushUniqueIfAllowed(entry.path().lexically_normal());
                    }
                }
                continue;
            }

            if (tmpl.find(L"{DRIVE}") != std::wstring::npos) {
                for (const auto& drv : selectedDrives) {
                    std::wstring driveLetterNoSlash = drv;
                    while (!driveLetterNoSlash.empty() &&
                        (driveLetterNoSlash.back() == L'\\' || driveLetterNoSlash.back() == L'/')) {
                        driveLetterNoSlash.pop_back();
                    }
                    if (driveLetterNoSlash.empty()) {
                        continue;
                    }
                    std::wstring perDriveTmpl = tmpl;
                    ReplaceAll(perDriveTmpl, L"{DRIVE}", driveLetterNoSlash);
                    const std::wstring expanded = ExpandEnvironmentTokens(perDriveTmpl);
                    if (expanded.empty() || expanded.find(L'%') != std::wstring::npos) {
                        continue;
                    }
                    std::vector<std::filesystem::path> candidates;
                    ExpandWildcardDirectory(expanded, candidates);
                    for (auto& path : candidates) {
                        pushUniqueIfAllowed(std::move(path));
                    }
                }
                continue;
            }

            const std::wstring expanded = ExpandEnvironmentTokens(tmpl);
            if (expanded.empty() || expanded.find(L'%') != std::wstring::npos) {
                continue;
            }

            std::vector<std::filesystem::path> candidates;
            ExpandWildcardDirectory(expanded, candidates);
            for (auto& path : candidates) {
                pushUniqueIfAllowed(std::move(path));
            }
        }

        return resolved;
    }

    std::unordered_set<std::wstring> GetRunningProcessesLower() {
        std::unordered_set<std::wstring> processes;

        HANDLE rawSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (rawSnap == INVALID_HANDLE_VALUE) {
            return processes;
        }
        wil::unique_handle snapshot(rawSnap);

        PROCESSENTRY32W entry{};
        entry.dwSize = sizeof(entry);

        if (Process32FirstW(snapshot.get(), &entry)) {
            do {
                processes.insert(StringUtils::ToLower(entry.szExeFile));
            } while (Process32NextW(snapshot.get(), &entry));
        }

        return processes;
    }

    bool IsAnyTargetProcessRunning(
        const CleanRule& rule,
        const std::unordered_set<std::wstring>& runningProcesses) {
        for (const auto& procName : rule.targetProcesses) {
            if (runningProcesses.contains(StringUtils::ToLower(procName))) {
                return true;
            }
        }
        return false;
    }

}   