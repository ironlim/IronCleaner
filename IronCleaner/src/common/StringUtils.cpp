#include "common/StringUtils.h"

#include <Windows.h>
#include <algorithm>
#include <chrono>
#include <cwctype>
#include <format>

namespace IronCleaner::StringUtils {

    std::string WideToUtf8(std::wstring_view wide) {
        if (wide.empty()) {
            return {};
        }
        const int sizeNeeded = WideCharToMultiByte(
            CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
            nullptr, 0, nullptr, nullptr);
        if (sizeNeeded <= 0) {
            return {};
        }
        std::string result(static_cast<size_t>(sizeNeeded), '\0');
        WideCharToMultiByte(
            CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
            result.data(), sizeNeeded, nullptr, nullptr);
        return result;
    }

    std::wstring Utf8ToWide(std::string_view utf8) {
        if (utf8.empty()) {
            return {};
        }
        const int sizeNeeded = MultiByteToWideChar(
            CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()),
            nullptr, 0);
        if (sizeNeeded <= 0) {
            return {};
        }
        std::wstring result(static_cast<size_t>(sizeNeeded), L'\0');
        MultiByteToWideChar(
            CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()),
            result.data(), sizeNeeded);
        return result;
    }

    std::string OemToUtf8(std::string_view oem) {
        if (oem.empty()) {
            return {};
        }
        const int wideLen = MultiByteToWideChar(
            CP_OEMCP, 0, oem.data(), static_cast<int>(oem.size()),
            nullptr, 0);
        if (wideLen <= 0) {
            return std::string(oem);
        }
        std::wstring wide(static_cast<size_t>(wideLen), L'\0');
        MultiByteToWideChar(
            CP_OEMCP, 0, oem.data(), static_cast<int>(oem.size()),
            wide.data(), wideLen);
        return WideToUtf8(wide);
    }

    std::wstring ToLower(std::wstring_view input) {
        std::wstring out(input);
        std::ranges::transform(out, out.begin(), [](wchar_t ch) {
            return static_cast<wchar_t>(std::towlower(ch));
            });
        return out;
    }

    std::string FormatBytes(std::uint64_t bytes) {
        constexpr double kb = 1024.0;
        constexpr double mb = kb * 1024.0;
        constexpr double gb = mb * 1024.0;
        constexpr double tb = gb * 1024.0;

        if (bytes >= static_cast<std::uint64_t>(tb)) {
            return std::format("{:.2f} TB", static_cast<double>(bytes) / tb);
        }
        if (bytes >= static_cast<std::uint64_t>(gb)) {
            return std::format("{:.2f} GB", static_cast<double>(bytes) / gb);
        }
        if (bytes >= static_cast<std::uint64_t>(mb)) {
            return std::format("{:.2f} MB", static_cast<double>(bytes) / mb);
        }
        if (bytes >= static_cast<std::uint64_t>(kb)) {
            return std::format("{:.1f} KB", static_cast<double>(bytes) / kb);
        }
        return std::format("{} B", bytes);
    }

    std::string CurrentTimestamp() {
        const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
        const auto localNow = std::chrono::zoned_time{ std::chrono::current_zone(), now };
        return std::format("{:%H:%M:%S}", localNow);
    }

}   