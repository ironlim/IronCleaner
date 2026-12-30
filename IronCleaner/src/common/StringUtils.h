#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace IronCleaner::StringUtils {

	std::string WideToUtf8(std::wstring_view wide);
	std::wstring Utf8ToWide(std::string_view utf8);
	std::string OemToUtf8(std::string_view oem);
	std::wstring ToLower(std::wstring_view input);
	std::string FormatBytes(std::uint64_t bytes);
	std::string CurrentTimestamp();

}   