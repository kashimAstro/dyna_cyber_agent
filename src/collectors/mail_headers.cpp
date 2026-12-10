#include "collectors/mail_headers.h"

#include <algorithm>
#include <cctype>

#include "collectors/log_parsers.h"
#include "core/util.h"

namespace agent {
namespace {

std::string lower(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

bool has(const std::vector<std::string>& v, const std::string& s) { return std::find(v.begin(), v.end(), s) != v.end(); }

// the part of "domain.tld" that identifies the organisation (second level; naive about co.uk-style suffixes, which only makes it stricter)
std::string baseLabel(const std::string& domain) {
  const auto p = util::split(domain, '.');
  if (p.size() < 2) return domain;
  return p[p.size() - 2];
}

std::string fold(std::string s) {
  std::string o;
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == 'r' && i + 1 < s.size() && s[i + 1] == 'n') { o += 'm'; ++i; }
    else if (s[i] == 'v' && i + 1 < s.size() && s[i + 1] == 'v') { o += 'w'; ++i; }
    else if (s[i] == '0') o += 'o';
    else if (s[i] == '1' || s[i] == 'i') o += 'l';
    else o += s[i];
  }
  return o;
}

int editDistance(const std::string& a, const std::string& b) {
  std::vector<int> prev(b.size() + 1), cur(b.size() + 1);
  for (size_t j = 0; j <= b.size(); ++j) prev[j] = static_cast<int>(j);
  for (size_t i = 1; i <= a.size(); ++i) {
    cur[0] = static_cast<int>(i);
    for (size_t j = 1; j <= b.size(); ++j) cur[j] = std::min({prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1)});
    std::swap(prev, cur);
  }
  return prev[b.size()];
}

// "spf=pass", "dkim=fail" ... out of an Authentication-Results / Received-SPF value
std::string verdictOf(const std::string& value, const std::string& method) {
  const std::string v = lower(value);
  size_t p = 0;
  while ((p = v.find(method + "=", p)) != std::string::npos) {
    if (p == 0 || v[p - 1] == ' ' || v[p - 1] == ';' || v[p - 1] == '\t') {
      const size_t b = p + method.size() + 1;
      size_t e = v.find_first_of(" ;(\t", b);
      return v.substr(b, e == std::string::npos ? std::string::npos : e - b);
    }
    p += method.size();
  }
  return {};
}

std::string firstIp(const std::string& received) {
  // "from helo (rdns [203.0.113.5])" / "[IPv6:2001:db8::1]"
  for (size_t p = received.find('['); p != std::string::npos; p = received.find('[', p + 1)) {
    const size_t e = received.find(']', p);
    if (e == std::string::npos) break;
    std::string ip = received.substr(p + 1, e - p - 1);
    if (util::startsWith(lower(ip), "ipv6:")) ip = ip.substr(5);
    if (looksLikeIp(ip)) return ip;
  }
  return {};
}

}  // namespace

std::vector<std::pair<std::string, std::string>> parseMailHeaderFields(const std::string& raw) {
  std::vector<std::pair<std::string, std::string>> out;
  size_t i = 0;
  std::string name, value;
  bool open = false;
  auto flush = [&]() {
    if (open) out.emplace_back(lower(name), std::string(util::trim(value)));
    open = false;
  };
  while (i < raw.size()) {
    size_t e = raw.find('\n', i);
    if (e == std::string::npos) e = raw.size();
    std::string line = raw.substr(i, e - i);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    i = e + 1;
    if (line.empty()) break;  // end of the header
    if (line[0] == ' ' || line[0] == '\t') {
      if (open && value.size() < 4096) value += " " + std::string(util::trim(line));
      continue;
    }
    flush();
    const size_t c = line.find(':');
    if (c == std::string::npos || c == 0 || line.find(' ') < c) continue;  // mbox "From " line, junk
    name = line.substr(0, c);
    value = std::string(util::trim(line.substr(c + 1)));
    open = true;
    if (out.size() > 200) break;
  }
  flush();
  return out;
}

std::string mailDomainOf(const std::string& field) {
  const size_t lt = field.rfind('<'), gt = field.rfind('>');
  std::string addr = (lt != std::string::npos && gt != std::string::npos && gt > lt) ? field.substr(lt + 1, gt - lt - 1) : field;
  const size_t at = addr.rfind('@');
  if (at == std::string::npos) return {};
  std::string d = addr.substr(at + 1);
  while (!d.empty() && (std::isspace(static_cast<unsigned char>(d.back())) || d.back() == '>' || d.back() == ';' || d.back() == ',' || d.back() == '"')) d.pop_back();
  return lower(d);
}

bool sameMailDomain(const std::string& a, const std::string& b) {
  if (a.empty() || b.empty()) return true;  // nothing to compare
  return a == b || util::endsWith(a, "." + b) || util::endsWith(b, "." + a);
}

int mailLookalikeDistance(const std::string& a, const std::string& b) { return editDistance(fold(lower(a)), fold(lower(b))); }

MailVerdict analyzeMailHeaders(const std::string& raw, const std::vector<std::string>& own_domains) {
  MailVerdict v;
  const auto fields = parseMailHeaderFields(raw);
  std::string from, received_top;
  std::vector<std::string> auth_results;
  for (const auto& [n, val] : fields) {
    if (n == "from" && from.empty()) from = val;
    else if (n == "return-path" && v.return_domain.empty()) v.return_domain = mailDomainOf(val);
    else if (n == "reply-to" && v.reply_domain.empty()) v.reply_domain = mailDomainOf(val);
    else if (n == "sender" && v.sender_domain.empty()) v.sender_domain = mailDomainOf(val);
    else if (n == "message-id") v.has_message_id = true;
    else if (n == "received") {
      if (received_top.empty()) received_top = val;
      ++v.hops;
    } else if (n == "x-originating-ip") {
      std::string ip(util::trim(val));
      if (!ip.empty() && ip.front() == '[') ip = ip.substr(1);
      if (!ip.empty() && ip.back() == ']') ip.pop_back();
      if (looksLikeIp(ip)) v.x_origin_ip = ip;
    } else if (n == "authentication-results" || n == "received-spf" || n == "arc-authentication-results") {
      if (n != "arc-authentication-results") auth_results.push_back(n == "received-spf" ? "spf=" + lower(val.substr(0, val.find(' '))) : val);
    }
  }
  v.from_address = [&] {
    const size_t lt = from.rfind('<'), gt = from.rfind('>');
    return lower(lt != std::string::npos && gt != std::string::npos && gt > lt ? from.substr(lt + 1, gt - lt - 1) : std::string(util::trim(from)));
  }();
  v.from_domain = mailDomainOf(from);
  v.origin_ip = firstIp(received_top);
  for (const auto& a : auth_results) {
    if (v.spf.empty()) v.spf = verdictOf(a, "spf");
    if (v.dkim.empty()) v.dkim = verdictOf(a, "dkim");
    if (v.dmarc.empty()) v.dmarc = verdictOf(a, "dmarc");
  }

  auto tag = [&](const char* t) { if (!has(v.tags, t)) v.tags.push_back(t); };
  if (v.from_domain.empty()) tag("no_from");
  if (!v.has_message_id) tag("no_message_id");
  if (!sameMailDomain(v.from_domain, v.return_domain)) tag("from_returnpath_mismatch");
  if (!sameMailDomain(v.from_domain, v.reply_domain)) tag("reply_to_mismatch");
  if (!v.sender_domain.empty() && !sameMailDomain(v.from_domain, v.sender_domain)) tag("sender_mismatch");

  // display name that pretends to be an address: "ceo@example.com" <random@evil.ru>
  if (const size_t lt = from.rfind('<'); lt != std::string::npos) {
    const std::string display = lower(from.substr(0, lt));
    if (const size_t at = display.find('@'); at != std::string::npos) {
      auto stop = [](char c) { return c == ' ' || c == '"' || c == '<' || c == ',' || c == '\''; };
      size_t b = at, e = at + 1;
      while (b > 0 && !stop(display[b - 1])) --b;
      while (e < display.size() && !stop(display[e])) ++e;
      const std::string shown = lower(display.substr(at + 1, e - at - 1));
      if (!shown.empty() && !sameMailDomain(shown, v.from_domain)) tag("display_name_spoof");
    }
  }
  if (v.from_domain.find("xn--") != std::string::npos) tag("idn_domain");

  // look-alike of one of our own domains ("examp1e.com", "rnycompany.com")
  bool own = false;
  for (const auto& od : own_domains) {
    const std::string d = lower(od);
    if (sameMailDomain(v.from_domain, d) && !v.from_domain.empty()) own = true;
  }
  if (!own && !v.from_domain.empty()) {
    for (const auto& od : own_domains) {
      const std::string d = lower(od);
      const std::string a = baseLabel(v.from_domain), b = baseLabel(d);
      if (b.size() >= 5 && mailLookalikeDistance(a, b) <= 1) {  // same name with a character changed, or on another TLD
        tag("lookalike_domain");
        break;
      }
    }
  }

  if (v.spf == "fail" || v.spf == "softfail") tag(v.spf == "fail" ? "spf_fail" : "spf_softfail");
  if (v.dkim == "fail") tag("dkim_fail");
  if (v.dmarc == "fail") tag("dmarc_fail");
  if (own && (v.spf == "fail" || v.spf == "softfail" || v.dmarc == "fail" || (v.spf == "none" && v.dkim != "pass"))) tag("spoofs_own_domain");

  if (!v.x_origin_ip.empty() && !v.origin_ip.empty() && v.x_origin_ip != v.origin_ip && !isPrivateIp(v.x_origin_ip)) tag("origin_ip_mismatch");
  if (util::startsWith(received_top.substr(0, std::min<size_t>(received_top.size(), 120)), "from unknown") || received_top.find("(unknown [") != std::string::npos) tag("no_reverse_dns");
  if (v.hops > 20) tag("many_hops");
  return v;
}

}  // namespace agent
