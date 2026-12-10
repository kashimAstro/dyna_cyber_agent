#include "collectors/hardening_collector.h"

#include <algorithm>
#include <chrono>
#include <ctime>

#include "core/util.h"

namespace agent {
namespace {

struct PermRule {
  const char* path;
  uint32_t forbidden;  // permission bits that must NOT be set
  bool root_owned;     // must be owned by root
  const char* why;
};

const PermRule kPerms[] = {
    {"/etc/shadow", 0027, true, "password hashes: readable by everyone they can be cracked offline"},
    {"/etc/gshadow", 0027, true, "group password hashes"},
    {"/etc/sudoers", 0037, true, "sudo rules: whoever can write them is root"},
    {"/etc/passwd", 0022, true, "account list: writable means anyone can add a root user"},
    {"/etc/group", 0022, true, "group list: writable means anyone can join sudo"},
    {"/etc/ssh/sshd_config", 0022, true, "SSH server configuration"},
    {"/etc/crontab", 0022, true, "system cron table: runs as root"},
    {"/root", 0007, true, "root's home directory"},
    {"/root/.ssh", 0077, true, "root's SSH directory"},
    {"/root/.ssh/authorized_keys", 0022, true, "keys that log in as root"},
};

std::string modeText(uint32_t mode) {
  char b[8];
  std::snprintf(b, sizeof(b), "%04o", mode & 07777);
  return b;
}

std::vector<uint8_t> base64Decode(const std::string& in) {
  std::vector<uint8_t> out;
  uint32_t acc = 0;
  int bits = 0;
  for (unsigned char c : in) {
    int v;
    if (c >= 'A' && c <= 'Z') v = c - 'A';
    else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
    else if (c >= '0' && c <= '9') v = c - '0' + 52;
    else if (c == '+') v = 62;
    else if (c == '/') v = 63;
    else continue;  // '=', whitespace
    acc = (acc << 6) | static_cast<uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<uint8_t>((acc >> bits) & 0xff));
    }
  }
  return out;
}

// One DER element at `pos`: fills tag, the content range, and moves `pos` past it.
bool derRead(const std::vector<uint8_t>& d, size_t& pos, uint8_t& tag, size_t& begin, size_t& end) {
  if (pos + 2 > d.size()) return false;
  tag = d[pos++];
  size_t len = d[pos++];
  if (len & 0x80) {
    const size_t n = len & 0x7f;
    if (n == 0 || n > 4 || pos + n > d.size()) return false;
    len = 0;
    for (size_t i = 0; i < n; ++i) len = (len << 8) | d[pos++];
  }
  if (pos + len > d.size()) return false;
  begin = pos;
  end = pos + len;
  pos = end;
  return true;
}

std::optional<int64_t> derTime(uint8_t tag, const std::string& s) {
  // UTCTime YYMMDDHHMMSSZ (tag 0x17), GeneralizedTime YYYYMMDDHHMMSSZ (tag 0x18)
  const size_t digits = tag == 0x17 ? 12 : tag == 0x18 ? 14 : 0;
  if (digits == 0 || s.size() < digits + 1 || s[digits] != 'Z') return std::nullopt;
  for (size_t i = 0; i < digits; ++i) if (!std::isdigit(static_cast<unsigned char>(s[i]))) return std::nullopt;
  const auto num = [&](size_t at, size_t n) { return std::stoi(s.substr(at, n)); };
  std::tm tm{};
  size_t p = 0;
  if (tag == 0x17) {
    const int yy = num(0, 2);
    tm.tm_year = (yy >= 50 ? 1900 + yy : 2000 + yy) - 1900;
    p = 2;
  } else {
    tm.tm_year = num(0, 4) - 1900;
    p = 4;
  }
  tm.tm_mon = num(p, 2) - 1;
  tm.tm_mday = num(p + 2, 2);
  tm.tm_hour = num(p + 4, 2);
  tm.tm_min = num(p + 6, 2);
  tm.tm_sec = num(p + 8, 2);
  if (tm.tm_mon < 0 || tm.tm_mon > 11 || tm.tm_mday < 1 || tm.tm_mday > 31) return std::nullopt;
  return static_cast<int64_t>(timegm(&tm));
}

}  // namespace

std::optional<int64_t> certNotAfter(const std::string& pem) {
  const size_t b = pem.find("-----BEGIN CERTIFICATE-----");
  if (b == std::string::npos) return std::nullopt;
  const size_t from = pem.find('\n', b);
  const size_t e = pem.find("-----END CERTIFICATE-----", b);
  if (from == std::string::npos || e == std::string::npos || e < from) return std::nullopt;
  const auto der = base64Decode(pem.substr(from, e - from));

  size_t pos = 0, begin = 0, end = 0;
  uint8_t tag = 0;
  if (!derRead(der, pos, tag, begin, end) || tag != 0x30) return std::nullopt;  // Certificate
  pos = begin;
  if (!derRead(der, pos, tag, begin, end) || tag != 0x30) return std::nullopt;  // tbsCertificate
  const size_t tbs_end = end;
  pos = begin;
  if (!derRead(der, pos, tag, begin, end)) return std::nullopt;
  if (tag == 0xa0 && !derRead(der, pos, tag, begin, end)) return std::nullopt;  // [0] version, then the serial number
  for (int skip = 0; skip < 2; ++skip) {                                          // signature algorithm, issuer
    if (!derRead(der, pos, tag, begin, end)) return std::nullopt;
  }
  if (!derRead(der, pos, tag, begin, end) || tag != 0x30 || end > tbs_end) return std::nullopt;  // validity
  size_t v = begin, nb_b, nb_e, na_b, na_e;
  uint8_t t1, t2;
  if (!derRead(der, v, t1, nb_b, nb_e) || !derRead(der, v, t2, na_b, na_e)) return std::nullopt;
  return derTime(t2, std::string(der.begin() + static_cast<std::ptrdiff_t>(na_b), der.begin() + static_cast<std::ptrdiff_t>(na_e)));
}

Result<CollectOutput> HardeningCollector::collect(ITransport& t) {
  CollectOutput out;
  const int64_t now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();

  // ---- permissions of sensitive files, plus the SSH host private keys
  std::vector<ReadOp> ops;
  for (const auto& r : kPerms) ops.push_back(ReadOp::stat(r.path));
  const size_t n_fixed = ops.size();
  ops.push_back(ReadOp::list("/etc/ssh"));
  ops.push_back(ReadOp::list("/etc/letsencrypt/live"));
  ops.push_back(ReadOp::list("/etc/nginx/ssl"));
  ops.push_back(ReadOp::list("/etc/apache2/ssl"));
  auto r1 = t.bulk(ops);

  const auto report = [&](const std::string& path, const FileInfo& fi, uint32_t forbidden, bool root_owned, const std::string& why) {
    std::vector<std::string> tags;
    if (fi.mode & forbidden) tags.push_back("perm_too_open");
    if (root_owned && fi.uid != 0) tags.push_back("not_owned_by_root");
    if (tags.empty()) return;
    Observation o;
    o.type = "file.permission";
    o.key = "perm|" + path;
    o.tags = std::move(tags);
    o.data = {{"path", path}, {"mode", modeText(fi.mode)}, {"uid", fi.uid}, {"gid", fi.gid}, {"forbidden_bits", modeText(forbidden)}, {"why", why}};
    out.observations.push_back(std::move(o));
  };
  for (size_t i = 0; i < n_fixed; ++i) if (r1[i].ok) report(kPerms[i].path, r1[i].info, kPerms[i].forbidden, kPerms[i].root_owned, kPerms[i].why);

  std::vector<std::string> keys;
  if (r1[n_fixed].ok) {
    for (const auto& e : r1[n_fixed].entries) {
      if (e.is_dir || !util::startsWith(e.name, "ssh_host_") || !util::endsWith(e.name, "_key")) continue;  // the private halves (.pub are public)
      keys.push_back("/etc/ssh/" + e.name);
    }
  }
  std::sort(keys.begin(), keys.end());

  // ---- certificate files
  std::vector<std::string> certs;
  if (r1[n_fixed + 1].ok) for (const auto& e : r1[n_fixed + 1].entries) if (e.is_dir) certs.push_back("/etc/letsencrypt/live/" + e.name + "/cert.pem");
  for (size_t k = 0; k < 2; ++k) {
    const char* dir = k == 0 ? "/etc/nginx/ssl" : "/etc/apache2/ssl";
    if (!r1[n_fixed + 2 + k].ok) continue;
    for (const auto& e : r1[n_fixed + 2 + k].entries) {
      if (!e.is_dir && (util::endsWith(e.name, ".crt") || util::endsWith(e.name, ".pem")) && e.name.find("key") == std::string::npos) certs.push_back(std::string(dir) + "/" + e.name);
    }
  }
  if (certs.size() > 100) certs.resize(100);

  std::vector<ReadOp> ops2;
  for (const auto& k : keys) ops2.push_back(ReadOp::stat(k));
  for (const auto& c : certs) ops2.push_back(ReadOp::file(c, 64 * 1024));
  const auto r2 = t.bulk(ops2);
  for (size_t i = 0; i < keys.size(); ++i) if (r2[i].ok) report(keys[i], r2[i].info, 0077, true, "SSH host private key: whoever reads it can impersonate this machine");
  for (size_t i = 0; i < certs.size(); ++i) {
    const auto& r = r2[keys.size() + i];
    if (!r.ok) continue;
    const auto na = certNotAfter(r.file.data);
    if (!na) continue;
    const int64_t days = (*na - now) / 86400 - (*na < now && (*na - now) % 86400 != 0 ? 1 : 0);  // floor
    Observation o;
    o.type = "tls.cert";
    o.key = "cert|" + certs[i];
    if (*na < now) o.tags.push_back("cert_expired");
    else if (days <= 30) o.tags.push_back("cert_expiring");
    o.data = {{"path", certs[i]}, {"not_after", *na}, {"days_left", days}};
    out.observations.push_back(std::move(o));
  }
  return out;
}

}  // namespace agent
