#include "collectors/service_parsers.h"

#include <algorithm>
#include <cctype>

#include <nlohmann/json.hpp>

#include "core/util.h"

namespace agent {
namespace {

std::string lower(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}
bool has(const std::string& s, const char* n) { return s.find(n) != std::string::npos; }
bool hasAny(const std::string& s, std::initializer_list<const char*> ns) {
  for (const char* n : ns) if (s.find(n) != std::string::npos) return true;
  return false;
}

// value of "key=" up to a separator
std::string valueAfter(const std::string& s, const std::string& key) {
  const size_t p = s.find(key);
  if (p == std::string::npos) return {};
  const size_t b = p + key.size();
  const size_t e = s.find_first_of(" \t,;", b);
  return s.substr(b, e == std::string::npos ? std::string::npos : e - b);
}

// "host[1.2.3.4]" -> "1.2.3.4" (postfix writes IPv6 as [ipv6:2001:db8::1])
std::string bracketIp(const std::string& s, size_t from) {
  const size_t lb = s.find('[', from);
  if (lb == std::string::npos) return {};
  const size_t rb = s.find(']', lb);
  if (rb == std::string::npos) return {};
  std::string ip = s.substr(lb + 1, rb - lb - 1);
  if (util::startsWith(ip, "ipv6:")) ip = ip.substr(5);
  return looksLikeIp(ip) ? ip : std::string();
}

// text between the first pair of `open`/`close` after `from`
std::string between(const std::string& s, const std::string& open, char close, size_t from = 0) {
  const size_t b = s.find(open, from);
  if (b == std::string::npos) return {};
  const size_t st = b + open.size();
  const size_t e = s.find(close, st);
  return e == std::string::npos ? std::string() : s.substr(st, e - st);
}

std::string stripPort(std::string v) {
  if (const size_t p = v.find('('); p != std::string::npos) v.resize(p);  // postgres %r: 1.2.3.4(5432)
  if (std::count(v.begin(), v.end(), '.') == 3) {
    if (const size_t c = v.rfind(':'); c != std::string::npos) v.resize(c);  // 1.2.3.4:5432
  }
  return v;
}

}  // namespace

// ---- mail --------------------------------------------------------------------------------------------------------
namespace {

std::string dovecotProto(const std::string& m) {
  if (util::startsWith(m, "imap-login:")) return "imap";
  if (util::startsWith(m, "pop3-login:")) return "pop3";
  if (util::startsWith(m, "managesieve-login:")) return "sieve";
  if (util::startsWith(m, "submission-login:")) return "smtp";
  return {};
}

std::string rejectReason(const std::string& m) {
  const std::string l = lower(m);
  if (has(l, "relay access denied")) return "relay_denied";
  if (hasAny(l, {"blocked using", "blocklist", "blacklist", "rbl", "listed at", "spamhaus", "barracuda", "sorbs"})) return "rbl";
  if (hasAny(l, {"helo command rejected", "client host rejected", "cannot find your hostname", "cannot find your reverse hostname", "need fully-qualified"})) return "bad_client";
  if (hasAny(l, {"user unknown", "unknown user", "no such user", "recipient address rejected: access denied", "mailbox unavailable"})) return "user_unknown";
  if (has(l, "sender address rejected")) return "sender_rejected";
  return "other";
}

}  // namespace

std::optional<MailEvent> parseMailLine(const SyslogLine& l) {
  const std::string& m = l.message;
  const std::string& prog = l.program;
  MailEvent e;

  // ---- dovecot (IMAP / POP3 / ManageSieve / submission)
  if (util::startsWith(prog, "dovecot") || prog == "imap-login" || prog == "pop3-login") {
    std::string proto = dovecotProto(m);
    std::string body = m;
    if (proto.empty() && (prog == "imap-login" || prog == "pop3-login")) {
      proto = prog == "imap-login" ? "imap" : "pop3";
      body = prog + ": " + m;
    }
    if (proto.empty()) return std::nullopt;
    e.proto = proto;
    e.src_ip = valueAfter(body, "rip=");
    if (!looksLikeIp(e.src_ip)) return std::nullopt;
    e.user = between(body, "user=<", '>');
    if (has(body, "auth failed") || has(body, "authentication failed")) {
      e.kind = MailEvent::Kind::LoginFail;
      return e;
    }
    if (has(body, ": Login:")) {
      e.kind = MailEvent::Kind::LoginOk;
      return e;
    }
    return std::nullopt;
  }

  // ---- postfix smtpd / submission
  if (has(prog, "smtpd")) {
    if (has(m, "SASL ") && has(m, "authentication failed")) {
      e.kind = MailEvent::Kind::LoginFail;
      e.proto = "smtp";
      e.src_ip = bracketIp(m, m.find("warning:") == std::string::npos ? 0 : m.find("warning:"));
      if (e.src_ip.empty()) return std::nullopt;
      return e;
    }
    if (has(m, "sasl_username=") && has(m, "client=")) {
      e.kind = MailEvent::Kind::LoginOk;
      e.proto = "smtp";
      e.src_ip = bracketIp(m, m.find("client="));
      e.user = valueAfter(m, "sasl_username=");
      if (e.src_ip.empty() || e.user.empty()) return std::nullopt;
      return e;
    }
    if (has(m, "NOQUEUE: reject:")) {
      e.kind = MailEvent::Kind::Reject;
      e.proto = "smtp";
      const size_t from = m.find(" from ");
      e.src_ip = from == std::string::npos ? std::string() : bracketIp(m, from);
      if (e.src_ip.empty()) return std::nullopt;
      e.reason = rejectReason(m);
      return e;
    }
    if (has(m, "too many errors after")) {
      e.kind = MailEvent::Kind::Reject;
      e.proto = "smtp";
      const size_t from = m.find(" from ");
      e.src_ip = from == std::string::npos ? std::string() : bracketIp(m, from);
      if (e.src_ip.empty()) return std::nullopt;
      e.reason = "too_many_errors";
      return e;
    }
    return std::nullopt;
  }

  // ---- SPF / DKIM / DMARC verdicts
  if (has(prog, "policyd-spf") || has(prog, "postfix-policyd-spf")) {
    const size_t p = m.find("Received-SPF: ");
    if (p == std::string::npos) return std::nullopt;
    const size_t vb = p + 14, ve = m.find(' ', vb);
    const std::string verdict = lower(m.substr(vb, ve == std::string::npos ? std::string::npos : ve - vb));
    if (verdict != "fail" && verdict != "softfail") return std::nullopt;
    e.kind = MailEvent::Kind::AuthCheck;
    e.proto = "smtp";
    e.reason = verdict == "fail" ? "spf_fail" : "spf_softfail";
    e.src_ip = valueAfter(m, "client-ip=");
    const std::string env = valueAfter(m, "envelope-from=");
    if (const size_t at = env.rfind('@'); at != std::string::npos) e.domain = lower(env.substr(at + 1));
    if (!looksLikeIp(e.src_ip)) e.src_ip.clear();
    return e;
  }
  if (prog == "opendmarc") {
    const auto t = util::splitWs(m);
    if (t.size() >= 3 && t.back() == "fail") {
      e.kind = MailEvent::Kind::AuthCheck;
      e.proto = "smtp";
      e.reason = "dmarc_fail";
      e.domain = lower(t[t.size() - 2]);
      return e;
    }
    return std::nullopt;
  }
  if (prog == "opendkim" && has(m, "bad signature data")) {
    e.kind = MailEvent::Kind::AuthCheck;
    e.proto = "smtp";
    e.reason = "dkim_fail";
    return e;
  }
  return std::nullopt;
}

// ---- databases -----------------------------------------------------------------------------------------------------
std::string sqlShape(const std::string& st, size_t max_len) {
  std::string o;
  o.reserve(std::min(st.size(), max_len + 8));
  for (size_t i = 0; i < st.size() && o.size() < max_len; ++i) {
    const char c = st[i];
    if (c == '\'' || c == '"') {
      const char q = c;
      size_t j = i + 1;
      while (j < st.size() && st[j] != q) j += (st[j] == '\\' ? 2 : 1);
      o += q;
      o += '?';
      o += q;
      i = j;  // an unterminated literal swallows the rest: exactly what an injection looks like, and it carries nothing worth keeping
    } else if (std::isdigit(static_cast<unsigned char>(c))) {
      size_t j = i;
      while (j < st.size() && std::isdigit(static_cast<unsigned char>(st[j]))) ++j;
      if (j - i >= 4) o += '?';
      else o.append(st, i, j - i);
      i = j - 1;
    } else if (static_cast<unsigned char>(c) < 0x20) {
      o += ' ';
    } else {
      o += c;
    }
  }
  return util::toValidUtf8(o);
}

std::vector<std::string> classifySqlStatement(const std::string& statement) {
  std::vector<std::string> cats;
  auto add = [&](const char* c) { if (std::find(cats.begin(), cats.end(), c) == cats.end()) cats.push_back(c); };
  std::string n;
  for (char c : lower(statement)) {
    if (c == '\t' || c == '\n' || c == '\r') c = ' ';
    if (c == ' ' && !n.empty() && n.back() == ' ') continue;
    n += c;
  }
  if (hasAny(n, {"union select", "union all select", "union distinct select"})) add("sqli_union");
  if (hasAny(n, {" or 1=1", " or '1'='1", "' or '", "\" or \"", " or true", " and 1=1", "' or 1", "or 'a'='a"})) add("sqli_boolean");
  if (hasAny(n, {"sleep(", "benchmark(", "pg_sleep(", "waitfor delay"})) add("sqli_time");
  if (hasAny(n, {"'--", "' --", "'#", "/*!"})) add("sqli_comment");
  if (hasAny(n, {"; drop ", "; insert ", "; update ", "; delete ", "; select ", "xp_cmdshell", "into outfile", "into dumpfile", "load_file("})) add("sqli_stacked");
  if (hasAny(n, {"information_schema", "pg_catalog.pg_", "sqlite_master", "@@version", "version()", "current_user()", "extractvalue(", "updatexml("})) add("sqli_meta");
  return cats;
}

std::optional<DbEvent> parseDbLine(const std::string& engine, const std::string& line) {
  DbEvent e;
  e.engine = engine;
  if (line.size() < 12) return std::nullopt;

  if (engine == "mysql") {
    if (const size_t p = line.find("Access denied for user '"); p != std::string::npos) {
      e.kind = DbEvent::Kind::AuthFail;
      e.user = between(line, "user '", '\'', p);
      const std::string host = between(line, "@'", '\'', p);
      e.src_ip = looksLikeIp(host) ? host : std::string();
      e.reason = "bad_password";
      return e;
    }
    if (has(line, "is blocked because of many connection errors")) {
      e.kind = DbEvent::Kind::Probe;
      e.reason = "host_blocked";
      const std::string host = between(line, "Host '", '\'');
      e.src_ip = looksLikeIp(host) ? host : std::string();
      return e;
    }
    if (has(line, "is not allowed to connect to this")) {
      e.kind = DbEvent::Kind::AuthFail;
      e.reason = "host_not_allowed";
      const std::string host = between(line, "Host '", '\'');
      e.src_ip = looksLikeIp(host) ? host : std::string();
      return e;
    }
    return std::nullopt;
  }

  if (engine == "postgres") {
    auto clientIp = [&]() {
      for (const char* key : {"client=", "remote=", "host="}) {
        const std::string v = stripPort(valueAfter(line, key));
        if (looksLikeIp(v)) return v;
      }
      return std::string();
    };
    if (has(line, "FATAL:") && has(line, "password authentication failed for user \"")) {
      e.kind = DbEvent::Kind::AuthFail;
      e.user = between(line, "failed for user \"", '"');
      e.reason = "bad_password";
      e.src_ip = clientIp();
      return e;
    }
    if (has(line, "FATAL:") && has(line, "no pg_hba.conf entry for host \"")) {
      e.kind = DbEvent::Kind::AuthFail;
      e.reason = "host_not_allowed";
      e.src_ip = between(line, "for host \"", '"');
      if (!looksLikeIp(e.src_ip)) e.src_ip = clientIp();
      e.user = between(line, ", user \"", '"');
      return e;
    }
    if (has(line, "FATAL:") && has(line, "role \"") && has(line, "does not exist")) {
      e.kind = DbEvent::Kind::AuthFail;
      e.reason = "unknown_user";
      e.user = between(line, "role \"", '"');
      e.src_ip = clientIp();
      return e;
    }
    if (hasAny(line, {"ERROR:  syntax error at or near", "ERROR:  unterminated quoted string", "ERROR:  unterminated quoted identifier"})) {
      e.kind = DbEvent::Kind::SyntaxError;
      e.src_ip = clientIp();
      return e;
    }
    if (const size_t p = line.find("STATEMENT:  "); p != std::string::npos) {
      e.kind = DbEvent::Kind::Statement;
      e.statement = line.substr(p + 12, 2000);
      return e;
    }
    return std::nullopt;
  }

  if (engine == "redis") {
    if (has(line, "Possible SECURITY ATTACK detected")) {
      e.kind = DbEvent::Kind::Probe;
      e.reason = "cross_protocol";
      return e;
    }
    return std::nullopt;
  }

  if (engine == "mongodb") {
    if (line[0] != '{' || !has(line, "uthentication failed")) return std::nullopt;
    try {
      const auto j = nlohmann::json::parse(line);
      const auto& a = j.contains("attr") ? j["attr"] : nlohmann::json::object();
      e.kind = DbEvent::Kind::AuthFail;
      e.user = a.value("principalName", std::string());
      std::string remote = a.value("remote", std::string());
      if (const size_t c = remote.rfind(':'); c != std::string::npos) remote.resize(c);
      if (!remote.empty() && remote.front() == '[') remote = remote.substr(1, remote.size() - 2);
      e.src_ip = looksLikeIp(remote) ? remote : std::string();
      e.reason = a.value("error", std::string()).find("UserNotFound") != std::string::npos ? "unknown_user" : "bad_password";
      return e;
    } catch (...) {
      return std::nullopt;
    }
  }
  return std::nullopt;
}

// ---- DNS -----------------------------------------------------------------------------------------------------------
std::optional<DnsEvent> parseDnsLine(const SyslogLine& l) {
  const std::string& p = l.program;
  const bool dnsmasq = util::startsWith(p, "dnsmasq");
  const bool unbound = util::startsWith(p, "unbound");
  const bool named = util::startsWith(p, "named") || util::startsWith(p, "bind");
  if (!dnsmasq && !unbound && !named && !util::startsWith(p, "systemd-resolve") && !util::startsWith(p, "pdns") && !util::startsWith(p, "kresd") && !util::startsWith(p, "knot")) return std::nullopt;
  const std::string& m = l.message;
  DnsEvent e;
  e.program = p;

  // ---- things that should not happen
  const std::string lm = lower(m);
  if (has(lm, "possible dns-rebind attack")) {
    e.kind = DnsEvent::Kind::Anomaly;
    e.reason = "rebinding";
    e.detail = m.substr(0, 160);
    return e;
  }
  if (hasAny(lm, {"unwanted reply", "bad cache", "spoof", "poison", "id mismatch", "mismatched id", "wrong id", "reply from unexpected source"})) {
    e.kind = DnsEvent::Kind::Anomaly;
    e.reason = "poisoning_hint";
    e.detail = m.substr(0, 160);
    return e;
  }
  if (hasAny(lm, {"validation failure", "dnssec validation fail", "no valid signature", "no valid rrsig", "broken trust chain", "bogus", "insecure dnssec"})) {
    e.kind = DnsEvent::Kind::Anomaly;
    e.reason = "dnssec_failure";
    e.detail = m.substr(0, 160);
    return e;
  }
  if (named && has(lm, "query (cache)") && has(lm, "denied")) {
    e.kind = DnsEvent::Kind::Anomaly;
    e.reason = "refused";
    const size_t h = m.find('#');
    if (h != std::string::npos) {
      const size_t b = m.rfind(' ', h);
      e.client = m.substr(b == std::string::npos ? 0 : b + 1, h - (b == std::string::npos ? 0 : b + 1));
      if (const size_t at = e.client.find('@'); at != std::string::npos) e.client.clear();
      if (!looksLikeIp(e.client)) e.client.clear();
    }
    e.detail = m.substr(0, 160);
    return e;
  }

  // ---- queries
  if (dnsmasq && util::startsWith(m, "query[")) {  // "query[A] example.com from 1.2.3.4"
    const size_t rb = m.find(']');
    const size_t fr = m.rfind(" from ");
    if (rb == std::string::npos || fr == std::string::npos || fr < rb) return std::nullopt;
    e.qtype = m.substr(6, rb - 6);
    e.name = m.substr(rb + 2, fr - rb - 2);
    e.client = std::string(util::trim(m.substr(fr + 6)));
    return looksLikeIp(e.client) ? std::optional<DnsEvent>(e) : std::nullopt;
  }
  if (unbound) {  // "[1234:0] info: 1.2.3.4 example.com. A IN"
    const size_t i = m.find("info: ");
    if (i == std::string::npos) return std::nullopt;
    const auto t = util::splitWs(m.substr(i + 6));
    if (t.size() >= 4 && t[3] == "IN" && looksLikeIp(t[0])) {
      e.client = t[0];
      e.name = t[1];
      e.qtype = t[2];
      return e;
    }
    return std::nullopt;
  }
  if (named && has(m, "query: ")) {  // "client @0x7f.. 1.2.3.4#5353 (example.com): query: example.com IN A +E (10.0.0.1)"
    const size_t q = m.find("query: ");
    const auto t = util::splitWs(m.substr(q + 7));
    if (t.size() < 3) return std::nullopt;
    const size_t h = m.find('#');
    if (h == std::string::npos) return std::nullopt;
    const size_t b = m.rfind(' ', h);
    e.client = m.substr(b == std::string::npos ? 0 : b + 1, h - (b == std::string::npos ? 0 : b + 1));
    e.name = t[0];
    e.qtype = t[2];
    return looksLikeIp(e.client) ? std::optional<DnsEvent>(e) : std::nullopt;
  }
  return std::nullopt;
}

}  // namespace agent
