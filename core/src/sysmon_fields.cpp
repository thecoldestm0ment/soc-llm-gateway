#include "iocgw/sysmon_line.hpp"

namespace iocgw {

// memory-cliff memcliff/sysmon.py SYSMON_FIELDS, same order (the order fields appear in a line).
const std::vector<std::string_view>& sysmon_fields() {
    static const std::vector<std::string_view> fields = {
        "SystemTime", "Computer", "Channel", "EventID", "RuleName", "UtcTime", "ProcessGuid",
        "ProcessId", "Image", "FileVersion", "Description", "Product", "Company", "OriginalFileName",
        "CommandLine", "CurrentDirectory", "User", "LogonGuid", "LogonId", "TerminalSessionId",
        "IntegrityLevel", "Hashes", "ParentProcessGuid", "ParentProcessId", "ParentImage",
        "ParentCommandLine", "ImageLoaded", "Signed", "Signature", "SignatureStatus", "Protocol",
        "Initiated", "SourceIp", "SourceHostname", "SourcePort", "DestinationIp",
        "DestinationHostname", "DestinationPort", "TargetFilename", "CreationUtcTime", "EventType",
        "TargetObject", "Details", "SourceProcessGuid", "SourceProcessId", "SourceImage",
        "TargetProcessGuid", "TargetProcessId", "TargetImage", "GrantedAccess", "CallTrace",
        "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "TargetUserSid",
        "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType", "LogonProcessName",
        "AuthenticationPackageName", "WorkstationName", "IpAddress", "IpPort", "ShareName",
        "ShareLocalPath", "RelativeTargetName", "ObjectType", "AccessMask", "AccessList",
        "ServiceName", "ImagePath", "ServiceType", "StartType", "AccountName", "PipeName", "Query",
        "QueryName", "QueryResults",
    };
    return fields;
}

}  // namespace iocgw
