#pragma once
// OpenSSH (sshd) syslog lines -> ECS fields.
//
//   "Dec 10 06:55:46 LabSZ sshd[24200]: Accepted publickey for alice from 192.0.2.7 port 4242 ssh2"
//   "sshd[24200]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2"   (no syslog head)
//
// Fields: @timestamp ("0000-12-10 06:55:46": sortable across months; syslog lines carry no year,
// so the year is written as 0000 rather than guessed), syslog.timestamp ("Dec 10 06:55:46" as
// written), host.name, process.name, process.pid, event.action, user.name, source.ip,
// source.port, message (the text after "prog[pid]: ").
// event.action, first rule that matches the message:
//   Accepted <method> for U from IP port P   -> accepted_<method>   (accepted_publickey, ...)
//   Failed <method> for [invalid user ]U from IP port P -> failed_<method>
//   Invalid user U from IP [port P]          -> invalid_user
//   Received disconnect from IP [port P]...  -> disconnect
//   Connection closed by [... user U] IP [port P] -> connection_closed
//   pam_unix(sshd:auth): authentication failure; ... rhost=IP [user=U] -> auth_failure
//   reverse mapping checking ... [IP] failed ... -> reverse_mapping_failed
//   anything else                            -> other (the first IPv4 of the message, if any, as source.ip)

#include <optional>
#include <string_view>

#include "socgw/event.hpp"

namespace socgw {

// nullopt if the line has neither a syslog head nor a leading "prog[pid]: " (e.g. a line cut
// at the front by a token budget).
std::optional<Fields> parse_ssh_line(std::string_view line);

}  // namespace socgw
