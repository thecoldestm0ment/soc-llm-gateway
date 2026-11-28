#pragma once
// Synthetic Sysmon lines for the unit tests (made up here; no data from EVTX-ATTACK-SAMPLES).
// Fields follow sysmon_fields() order, as memory-cliff renders them.

#include <algorithm>
#include <cctype>
#include <string>
#include <string_view>
#include <vector>

#include "iocgw/event.hpp"
#include "iocgw/ioc.hpp"

namespace fx {

inline const std::string SHA256_A = "A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90";
inline const std::string SHA256_B = "0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A69788796A5B4C3D2E1F0";
inline const std::string SHA1_A = "1234567890ABCDEF1234567890ABCDEF12345678";
inline const std::string MD5_A = "ABCDEF0123456789ABCDEF0123456789";
inline const std::string IMPHASH_A = "00112233445566778899AABBCCDDEEFF";
inline const std::string HEX16_IN_CMDLINE = "deadbeefcafebabe";

inline const std::string CMD = R"(C:\Windows\System32\cmd.exe)";
inline const std::string PWSH = R"(C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe)";
inline const std::string CHAN = "Microsoft-Windows-Sysmon/Operational";

// line 0: process creation (EventID 1) of cmd.exe, pid 4242, hashes *_A
inline std::string line_proc_a(const std::string& system_time = "2019-03-12T11:00:00.200Z") {
    return "SystemTime=" + system_time + " Computer=IEWIN7 Channel=" + CHAN +
           " EventID=1 UtcTime=2019-03-12 11:00:00.123"
           " ProcessGuid={11111111-0000-0000-0000-000000000001} ProcessId=4242 Image=" + CMD +
           " CommandLine=cmd.exe /c echo a=b User=IEWIN7\\IEUser"
           " Hashes=SHA1=" + SHA1_A + ",MD5=" + MD5_A + ",SHA256=" + SHA256_A + ",IMPHASH=" + IMPHASH_A +
           " ParentProcessId=1000 ParentImage=C:\\Windows\\explorer.exe";
}

// line 1: image load (EventID 7) in the same process: Hashes are the DLL's (SHA256_B)
inline std::string line_dll_b() {
    return "SystemTime=2019-03-12T11:00:00.300Z Computer=IEWIN7 Channel=" + CHAN +
           " EventID=7 UtcTime=2019-03-12 11:00:00.250"
           " ProcessGuid={11111111-0000-0000-0000-000000000001} ProcessId=4242 Image=" + CMD +
           " Hashes=SHA256=" + SHA256_B + " ImageLoaded=C:\\Windows\\System32\\evil.dll Signed=false";
}

// line 2: process creation of powershell.exe, pid 5000, SHA256_B, a 16-hex value in its CommandLine
inline std::string line_proc_b() {
    return "SystemTime=2019-03-12T11:00:05.100Z Computer=IEWIN7 Channel=" + CHAN +
           " EventID=1 UtcTime=2019-03-12 11:00:05.000"
           " ProcessGuid={11111111-0000-0000-0000-000000000002} ProcessId=5000 Image=" + PWSH +
           " CommandLine=powershell -enc " + HEX16_IN_CMDLINE + " User=IEWIN7\\IEUser"
           " Hashes=SHA256=" + SHA256_B + " ParentProcessId=4242 ParentImage=" + CMD;
}

// line 3: network connection (EventID 3) of powershell.exe
inline std::string line_net() {
    return "SystemTime=2019-03-12T11:00:06.000Z Computer=IEWIN7 Channel=" + CHAN +
           " EventID=3 UtcTime=2019-03-12 11:00:05.900"
           " ProcessGuid={11111111-0000-0000-0000-000000000002} ProcessId=5000 Image=" + PWSH +
           " User=IEWIN7\\IEUser Protocol=tcp Initiated=true SourceIp=10.0.0.5 SourcePort=49712"
           " DestinationIp=192.168.1.1 DestinationPort=443";
}

inline std::vector<std::string> doc_lines() {
    return {line_proc_a(), line_dll_b(), line_proc_b(), line_net()};
}

inline iocgw::Fields target_a_where() {
    return {{"process.executable", CMD}, {"process.start", "2019-03-12 11:00:00.123"}, {"process.pid", "4242"}};
}

inline std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

inline bool has(const iocgw::Fields& f, std::string_view key, std::string_view value) {
    return std::any_of(f.begin(), f.end(), [&](const auto& p) { return p.first == key && p.second == value; });
}

inline bool has_key(const iocgw::Fields& f, std::string_view key) {
    return std::any_of(f.begin(), f.end(), [&](const auto& p) { return p.first == key; });
}

inline bool has_key_prefix(const iocgw::Fields& f, std::string_view prefix) {
    return std::any_of(f.begin(), f.end(), [&](const auto& p) { return p.first.starts_with(prefix); });
}

inline std::vector<std::string> values(const std::vector<iocgw::Ioc>& v) {
    std::vector<std::string> out;
    for (const auto& i : v) out.push_back(i.value);
    return out;
}

}  // namespace fx
