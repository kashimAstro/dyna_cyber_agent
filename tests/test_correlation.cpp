#include <catch2/catch.hpp>

#include <chrono>

#include "analysis/analyzer.h"
#include "collectors/correlation_collector.h"
#include "fake_transport.h"
#include "store/store.h"

using namespace agent;
using nlohmann::json;

#ifndef DEFAULT_RULES_DIR
#error "DEFAULT_RULES_DIR must be defined by the build"
#endif

namespace {

int64_t nowTs() { return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }

Observation vulnMatch(const std::string& cve, const std::string& pkg, std::vector<std::string> tags, const std::string& exposure, std::vector<std::string> ports = {"tcp/80"}) {
  Observation o;
  o.type = "vuln.match";
  o.key = "vuln|" + cve + "|" + pkg;
  o.tags = std::move(tags);
  o.data = {{"cve", cve}, {"package", pkg}, {"exposure", exposure}, {"ports", ports}};
  return o;
}

struct Lab {
  std::unique_ptr<Store> store = std::move(Store::open(":memory:").value());
  FakeTransport transport;
  CorrelationCollector collector;
  Lab() {
    CollectorOptions o;
    o.store = store.get();
    o.target = "web01";
    collector.configure(o);
  }
  void vulns(std::vector<Observation> obs) {
    Snapshot s;
    s.target = "web01";
    s.collector = "vulns";
    s.ts = nowTs();
    s.observations = std::move(obs);
    REQUIRE(store->save(s).ok());
  }
  int64_t attack(const std::string& ip, const std::string& category, int64_t count, int64_t success, int64_t last_seen_ago = 60, const std::string& target = "web01") {
    Finding f;
    f.fingerprint = "LOG-040|" + target + "|" + ip + "|" + category;
    f.rule_id = "LOG-040";
    f.title = "web attack";
    f.severity = Severity::Medium;
    f.target = target;
    f.collector = "logs";
    f.obs_type = "log.web.attack";
    f.stable_key = ip + "|" + category;
    f.first_seen = f.last_seen = nowTs() - last_seen_ago;
    f.evidence = {{"src_ip", ip}, {"category", category}, {"count", count}, {"success_responses", success}};
    return store->upsertFinding(f).value().id;
  }
  CollectOutput run() {
    auto r = collector.collect(transport);
    REQUIRE(r.ok());
    return std::move(r.value());
  }
};

}  // namespace

TEST_CASE("correlation: an exposed, exploited web component plus attacks on the web server is one finding") {
  Lab lab;
  lab.vulns({vulnMatch("CVE-2026-1001", "php8.5", {"kev"}, "listening"), vulnMatch("CVE-2026-1002", "php8.5", {"kev", "epss_high"}, "listening", {"tcp/80", "tcp/443"}),
             vulnMatch("CVE-2026-2001", "bash", {"kev"}, "listening"),                    // not a web component
             vulnMatch("CVE-2026-3001", "nginx", {"kev"}, "listening_local"),             // not reachable from the network
             vulnMatch("CVE-2026-4001", "apache2", {"established"}, "listening")});       // neither exploited nor likely
  lab.attack("198.51.100.7", "rce", 3, 0);
  lab.attack("203.0.113.9", "sqli", 2, 0);
  lab.attack("192.0.2.1", "scanner_ua", 50, 50);  // a scanner's user agent is not an attempt to exploit anything
  const auto out = lab.run();
  REQUIRE(out.observations.size() == 1);
  const auto& o = out.observations[0];
  REQUIRE(o.type == "corr.web_exposure");
  REQUIRE(o.data["package"] == "php8.5");
  REQUIRE(o.data["kev"] == true);
  REQUIRE(o.data["cves"] == json::array({"CVE-2026-1001", "CVE-2026-1002"}));
  REQUIRE(o.data["ports"] == json::array({"tcp/80", "tcp/443"}));
  REQUIRE(o.data["attack_requests"] == 5);
  REQUIRE(o.data["attack_categories"] == json::array({"rce", "sqli"}));
  REQUIRE(o.data["attack_sources"] == json::array({"198.51.100.7", "203.0.113.9"}));
  REQUIRE(o.data["answered_with_success"] == false);
  REQUIRE(std::find(o.tags.begin(), o.tags.end(), "kev") != o.tags.end());
}

TEST_CASE("correlation: both halves are needed, and only recent, unaccepted attacks count") {
  {
    Lab lab;  // attacks but nothing vulnerable and exposed
    lab.vulns({vulnMatch("CVE-1", "php8.5", {"established"}, "listening")});
    lab.attack("198.51.100.7", "rce", 3, 0);
    REQUIRE(lab.run().observations.empty());
  }
  {
    Lab lab;  // vulnerable and exposed but nobody attacked
    lab.vulns({vulnMatch("CVE-1", "php8.5", {"kev"}, "listening")});
    REQUIRE(lab.run().observations.empty());
  }
  {
    Lab lab;  // the attack is older than 24 hours
    lab.vulns({vulnMatch("CVE-1", "php8.5", {"kev"}, "listening")});
    lab.attack("198.51.100.7", "rce", 3, 0, 30 * 3600);
    REQUIRE(lab.run().observations.empty());
  }
  {
    Lab lab;  // the attack was on another machine
    lab.vulns({vulnMatch("CVE-1", "php8.5", {"kev"}, "listening")});
    lab.attack("198.51.100.7", "rce", 3, 0, 60, "db01");
    REQUIRE(lab.run().observations.empty());
  }
  {
    Lab lab;  // the administrator accepted that source as normal
    lab.vulns({vulnMatch("CVE-1", "php8.5", {"kev"}, "listening")});
    const int64_t id = lab.attack("198.51.100.7", "rce", 3, 0);
    REQUIRE(lab.store->acceptFinding(id, nowTs(), "pentest").ok());
    REQUIRE(lab.run().observations.empty());
  }
  {
    Lab lab;  // no vulnerability snapshot yet
    lab.attack("198.51.100.7", "rce", 3, 0);
    REQUIRE(lab.run().observations.empty());
  }
}

TEST_CASE("correlation: an answer with a success status raises it, and the rules weigh the cases") {
  Lab lab;
  lab.vulns({vulnMatch("CVE-1", "php8.5", {"kev"}, "listening"), vulnMatch("CVE-2", "nginx", {"epss_high"}, "listening")});
  lab.attack("198.51.100.7", "lfi_rfi", 4, 1);
  const auto out = lab.run();
  REQUIRE(out.observations.size() == 2);

  auto store = std::move(Store::open(":memory:").value());
  Analyzer analyzer(*store, std::move(loadRulesDir(DEFAULT_RULES_DIR).value()), std::chrono::seconds(0));
  REQUIRE(store->lockBaseline("web01", 1).ok());
  Snapshot s;
  s.target = "web01";
  s.collector = "correlation";
  s.ts = 5000;
  s.observations = out.observations;
  auto r = analyzer.analyze(s);
  REQUIRE(r.ok());
  std::map<std::string, Severity> got;
  for (const auto& f : r.value().fresh) got[f.title] = f.severity;
  REQUIRE(got.size() == 2);
  REQUIRE(got["Web attacks answered with success against a vulnerable, exploited web component"] == Severity::Critical);  // CORR-002
  REQUIRE(got["Web attacks against a web component likely to be exploited"] == Severity::Medium);                       // CORR-003

  // no success response: CORR-001, high
  Lab quiet;
  quiet.vulns({vulnMatch("CVE-1", "php8.5", {"kev"}, "listening")});
  quiet.attack("198.51.100.7", "rce", 4, 0);
  Snapshot s2 = s;
  s2.ts = 6000;
  s2.observations = quiet.run().observations;
  auto r2 = analyzer.analyze(s2);
  REQUIRE(r2.ok());
  bool high = false;
  for (const auto& f : r2.value().fresh) high |= f.rule_id == "CORR-001" && f.severity == Severity::High;
  REQUIRE(high);
  REQUIRE(r2.value().resolved == 2);  // the two findings of the previous snapshot are gone: the situation ended / changed

  // and it is a state: when the attacks stop being recent the finding closes by itself
  Snapshot s3 = s;
  s3.ts = 7000;
  s3.observations = {};
  auto r3 = analyzer.analyze(s3);
  REQUIRE(r3.ok());
  REQUIRE(r3.value().resolved == 1);
}

TEST_CASE("correlation: which packages count as web components, and which requests as attempts") {
  for (const char* p : {"apache2", "nginx", "nginx-core", "php8.5", "php7.4", "libapache2-mod-php8.1", "tomcat9", "roundcube", "wordpress", "phpmyadmin", "nextcloud-server"}) {
    INFO(p);
    REQUIRE(CorrelationCollector::isWebComponent(p));
  }
  for (const char* p : {"bash", "openssl", "linux", "php-defaults-extra-tools", "libc6", "openssh"}) {
    INFO(p);
    REQUIRE_FALSE(CorrelationCollector::isWebComponent(p));
  }
  for (const char* c : {"rce", "lfi_rfi", "webshell", "log4shell", "shellshock", "sqli", "path_traversal"}) REQUIRE(CorrelationCollector::isExploitAttempt(c));
  for (const char* c : {"scanner_ua", "sensitive_probe", ""}) REQUIRE_FALSE(CorrelationCollector::isExploitAttempt(c));
}
