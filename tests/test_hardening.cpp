#include <catch2/catch.hpp>

#include <chrono>
#include <set>

#include "analysis/analyzer.h"
#include "collectors/collector.h"
#include "collectors/hardening_collector.h"
#include "fake_transport.h"

using namespace agent;

namespace {

// Self-signed test certificates (CN=test.invalid, no private key kept): one with a UTCTime expiry (2036-11-18 11:27:29 UTC),
// one beyond 2049, which DER writes as GeneralizedTime (2062-06-25 11:27:29 UTC).
const std::string kCertUtc =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBgjCCASmgAwIBAgIUb8GKB3YHtcAU3K+iyk4xMu+LmbswCgYIKoZIzj0EAwIw\n"
    "FzEVMBMGA1UEAwwMdGVzdC5pbnZhbGlkMB4XDTI2MTEyMTExMjcyOVoXDTM2MTEx\n"
    "ODExMjcyOVowFzEVMBMGA1UEAwwMdGVzdC5pbnZhbGlkMFkwEwYHKoZIzj0CAQYI\n"
    "KoZIzj0DAQcDQgAE+3GZuzvpqhUng++5Tc2DjMZrmCxiYcCmMQMdD6JuZUiEqAIA\n"
    "aKS6maRF0CsOb1DpMfjDp2jlTMuqO78twrhtjaNTMFEwHQYDVR0OBBYEFH8+h51i\n"
    "Ir2Sc/OJPuHDZmDEeXqSMB8GA1UdIwQYMBaAFH8+h51iIr2Sc/OJPuHDZmDEeXqS\n"
    "MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgBWrXutxIuUtI9bNl\n"
    "9XvdPnhshPZb+PKswmf6xGut1u8CIBwiY2zLE6mtUbtY/gnLKhHR0hswvez7WMEq\n"
    "Op0iFNeZ\n"
    "-----END CERTIFICATE-----\n";
const std::string kCertGeneralized =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBhDCCASugAwIBAgIUYNtayoF6F71FLPLTyJgr1ZJsYcAwCgYIKoZIzj0EAwIw\n"
    "FzEVMBMGA1UEAwwMdGVzdC5pbnZhbGlkMCAXDTI2MTEyMTExMjcyOVoYDzIwNjIw\n"
    "NjI1MTEyNzI5WjAXMRUwEwYDVQQDDAx0ZXN0LmludmFsaWQwWTATBgcqhkjOPQIB\n"
    "BggqhkjOPQMBBwNCAAQ9mb3nUGPVH9vwFdsN7CxKXAMoqBR9ymGC4jOuFn02j3qF\n"
    "qNGLjABY08zy96pPBxTYnPB79k4Z7aKYhayxP0pIo1MwUTAdBgNVHQ4EFgQUkqBt\n"
    "EFHuvdTnvcKvNLf4zZ8LHMYwHwYDVR0jBBgwFoAUkqBtEFHuvdTnvcKvNLf4zZ8L\n"
    "HMYwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiBwmqK5h1cazxBi\n"
    "lviP55IX6uOWCau7Sv9HUWPr8YGYAgIgMzKDuRqCb+MUa/KFiI0IyXrUmJtiel9u\n"
    "zrjdc+wTE8U=\n"
    "-----END CERTIFICATE-----\n";

int64_t nowTs() { return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }

FileInfo info(uint32_t mode, uint32_t uid = 0) {
  FileInfo f;
  f.mode = mode;
  f.uid = uid;
  return f;
}

const Observation* find(const CollectOutput& o, const std::string& key) {
  for (const auto& x : o.observations) if (x.key == key) return &x;
  return nullptr;
}
bool has(const Observation& o, const std::string& tag) { return std::find(o.tags.begin(), o.tags.end(), tag) != o.tags.end(); }

}  // namespace

TEST_CASE("hardening: the expiry date is read from a PEM certificate, UTCTime and GeneralizedTime") {
  REQUIRE(certNotAfter(kCertUtc) == 2110620449);
  REQUIRE(certNotAfter(kCertGeneralized) == 2918460449);
  REQUIRE_FALSE(certNotAfter("").has_value());
  REQUIRE_FALSE(certNotAfter("-----BEGIN PRIVATE KEY-----\nMIGH\n-----END PRIVATE KEY-----\n").has_value());
  REQUIRE_FALSE(certNotAfter("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").has_value());
  // a truncated certificate must not crash or invent a date
  REQUIRE_FALSE(certNotAfter(kCertUtc.substr(0, kCertUtc.size() / 2) + "\n-----END CERTIFICATE-----\n").has_value());
}

TEST_CASE("hardening: only violations are reported") {
  FakeTransport t;
  t.infos["/etc/shadow"] = info(0100640);                 // normal
  t.files["/etc/shadow"] = "";
  t.infos["/etc/gshadow"] = info(0100644);                // readable by everyone
  t.files["/etc/gshadow"] = "";
  t.infos["/etc/sudoers"] = info(0100440);                // normal
  t.files["/etc/sudoers"] = "";
  t.infos["/etc/passwd"] = info(0100666);                 // world-writable
  t.files["/etc/passwd"] = "";
  t.infos["/etc/crontab"] = info(0100644, 1000);          // owned by an ordinary user
  t.files["/etc/crontab"] = "";
  t.infos["/root"] = info(040700);                        // normal
  t.dirs["/root"] = {};
  t.dirs["/etc/ssh"] = {"ssh_host_ed25519_key", "ssh_host_ed25519_key.pub", "ssh_host_rsa_key", "sshd_config"};
  t.infos["/etc/ssh/ssh_host_ed25519_key"] = info(0100600);
  t.infos["/etc/ssh/ssh_host_rsa_key"] = info(0100640);   // group-readable private key
  t.files["/etc/ssh/ssh_host_ed25519_key"] = t.files["/etc/ssh/ssh_host_rsa_key"] = "";

  HardeningCollector c;
  const auto r = c.collect(t);
  REQUIRE(r.ok());
  const auto& o = r.value();
  REQUIRE_FALSE(find(o, "perm|/etc/shadow"));
  REQUIRE_FALSE(find(o, "perm|/etc/sudoers"));
  REQUIRE_FALSE(find(o, "perm|/root"));
  REQUIRE_FALSE(find(o, "perm|/etc/ssh/ssh_host_ed25519_key"));
  REQUIRE(has(*find(o, "perm|/etc/gshadow"), "perm_too_open"));
  REQUIRE(find(o, "perm|/etc/gshadow")->data["mode"] == "0644");
  REQUIRE(has(*find(o, "perm|/etc/passwd"), "perm_too_open"));
  const auto* cron = find(o, "perm|/etc/crontab");
  REQUIRE(cron);
  REQUIRE(has(*cron, "not_owned_by_root"));
  REQUIRE_FALSE(has(*cron, "perm_too_open"));
  REQUIRE(has(*find(o, "perm|/etc/ssh/ssh_host_rsa_key"), "perm_too_open"));
  REQUIRE(o.observations.size() == 4);
}

TEST_CASE("hardening: certificates are reported with the days left; far-off ones are plain observations") {
  FakeTransport t;
  t.dirs["/etc/letsencrypt/live"] = {"example.org", "README"};
  t.dirs["/etc/letsencrypt/live/example.org"] = {"cert.pem"};  // a directory (a domain), "README" would be a file
  t.files["/etc/letsencrypt/live/example.org/cert.pem"] = kCertUtc;
  t.dirs["/etc/nginx/ssl"] = {"site.crt", "site.key", "notes.txt"};
  t.files["/etc/nginx/ssl/site.crt"] = kCertGeneralized;
  t.files["/etc/nginx/ssl/site.key"] = "-----BEGIN PRIVATE KEY-----";
  HardeningCollector c;
  const auto r = c.collect(t);
  REQUIRE(r.ok());
  const auto* a = find(r.value(), "cert|/etc/letsencrypt/live/example.org/cert.pem");
  const auto* b = find(r.value(), "cert|/etc/nginx/ssl/site.crt");
  REQUIRE((a && b));
  REQUIRE_FALSE(has(*a, "cert_expired"));
  REQUIRE_FALSE(has(*a, "cert_expiring"));
  REQUIRE(a->data["not_after"] == 2110620449);
  REQUIRE(a->data["days_left"].get<int64_t>() == (2110620449 - nowTs()) / 86400);
  REQUIRE(r.value().observations.size() == 2);  // the key and the text file are not certificates
}

#ifdef DEFAULT_RULES_DIR
TEST_CASE("hardening: rules - weights by days left, permission findings close when fixed") {
  auto store = std::move(Store::open(":memory:").value());
  Analyzer analyzer(*store, std::move(loadRulesDir(DEFAULT_RULES_DIR).value()), std::chrono::seconds(0));
  REQUIRE(store->lockBaseline("lab", 1).ok());
  const auto obs = [](const std::string& key, std::vector<std::string> tags, int64_t days) {
    Observation o;
    o.type = "tls.cert";
    o.key = key;
    o.tags = std::move(tags);
    o.data = {{"path", key}, {"days_left", days}};
    return o;
  };
  Snapshot s;
  s.target = "lab";
  s.collector = "hardening";
  s.ts = 5000;
  s.observations = {obs("cert|a", {"cert_expired"}, -3), obs("cert|b", {"cert_expiring"}, 5), obs("cert|c", {"cert_expiring"}, 25), obs("cert|d", {}, 200)};
  Observation p;
  p.type = "file.permission";
  p.key = "perm|/etc/shadow";
  p.tags = {"perm_too_open"};
  p.data = {{"path", "/etc/shadow"}, {"mode", "0644"}};
  s.observations.push_back(p);
  auto r = analyzer.analyze(s);
  REQUIRE(r.ok());
  std::map<std::string, std::string> by_rule;
  for (const auto& f : r.value().fresh) by_rule[f.rule_id] += f.stable_key + ";";
  REQUIRE(by_rule.size() == 4);
  REQUIRE(by_rule["HARD-010"].find("cert|a") != std::string::npos);
  REQUIRE(by_rule["HARD-011"].find("cert|b") != std::string::npos);
  REQUIRE(by_rule["HARD-012"].find("cert|c") != std::string::npos);
  REQUIRE(by_rule.count("HARD-001"));

  Snapshot fixed = s;  // permissions fixed, certificates renewed
  fixed.ts = 6000;
  fixed.observations = {obs("cert|a", {}, 80)};
  auto r2 = analyzer.analyze(fixed);
  REQUIRE(r2.ok());
  REQUIRE(r2.value().resolved == 4);
}
#endif
