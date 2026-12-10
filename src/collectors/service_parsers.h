#pragma once
#include <optional>
#include <string>
#include <vector>

#include "collectors/log_parsers.h"

namespace agent {

// Pure parsers for the logs of the services a server usually exposes besides the web: mail (dovecot, postfix and the
// SPF/DKIM/DMARC helpers), databases (MySQL/MariaDB, PostgreSQL, Redis, MongoDB) and DNS servers (dnsmasq, unbound,
// BIND). They know nothing about files or windows: one line in, at most one event out.

// ---- mail ----------------------------------------------------------------------------------------------------
struct MailEvent {
  enum class Kind { LoginFail, LoginOk, Reject, AuthCheck };
  Kind kind = Kind::LoginFail;
  std::string proto;   // imap | pop3 | smtp | sieve
  std::string user;    // may be empty (postfix does not log the name of a failed SASL login)
  std::string src_ip;
  // Reject: relay_denied, rbl, bad_client, user_unknown, sender_rejected, too_many_errors, other.
  // AuthCheck: spf_fail, spf_softfail, dkim_fail, dmarc_fail.
  std::string reason;
  std::string domain;  // AuthCheck: the domain the verdict is about (envelope sender / signing / From domain)
};
std::optional<MailEvent> parseMailLine(const SyslogLine& l);

// ---- databases -----------------------------------------------------------------------------------------------
struct DbEvent {
  enum class Kind { AuthFail, Probe, SyntaxError, Statement };
  Kind kind = Kind::AuthFail;
  std::string engine;  // mysql | postgres | redis | mongodb
  std::string user, src_ip;
  // AuthFail: bad_password, unknown_user, host_not_allowed. Probe: host_blocked, cross_protocol.
  std::string reason;
  std::string statement;  // Statement: the SQL after "STATEMENT:", string literals already removed
};
// `engine` comes from the path of the log (the line formats overlap too much to guess).
std::optional<DbEvent> parseDbLine(const std::string& engine, const std::string& line);
// Categories of injection in a SQL statement: sqli_union, sqli_boolean, sqli_time, sqli_comment, sqli_stacked, sqli_meta. Empty when it looks ordinary.
std::vector<std::string> classifySqlStatement(const std::string& statement);
// Replaces quoted literals and long numbers by '?' (a statement may carry personal data and secrets) and clips it.
std::string sqlShape(const std::string& statement, size_t max_len);

// ---- DNS servers ---------------------------------------------------------------------------------------------
struct DnsEvent {
  enum class Kind { Query, Anomaly };
  Kind kind = Kind::Query;
  std::string client, name, qtype;
  // Anomaly: poisoning_hint, rebinding, dnssec_failure, refused
  std::string reason, program, detail;
};
std::optional<DnsEvent> parseDnsLine(const SyslogLine& l);

}  // namespace agent
