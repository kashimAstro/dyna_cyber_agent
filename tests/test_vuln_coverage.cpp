#include <catch2/catch.hpp>

#include <nlohmann/json.hpp>

#include "analysis/analyzer.h"
#include "scripted_http.h"
#include "vuln/matcher.h"

using namespace agent;
using nlohmann::json;

#ifndef DEFAULT_RULES_DIR
#error "DEFAULT_RULES_DIR must be defined by the build"
#endif

namespace {

constexpr int64_t kT0 = 1792000000;

Inventory machine(const std::string& os_id, const std::string& version) {
  Inventory inv;
  inv.os.id = os_id;
  inv.os.version_id = version;
  InstalledPackage p;
  p.name = p.source = "bash";
  p.version = p.source_version = "5.1-6";
  p.manager = "dpkg";
  inv.packages.push_back(p);
  return inv;
}

struct Lab {
  std::unique_ptr<VulnDb> db = std::move(VulnDb::open(":memory:").value());
  ScriptedHttp http;
  VulnConfig cfg;
  int64_t now = kT0;
  Lab() {
    cfg.osv_url = "https://osv.test";
    http.ok("v1/querybatch", json({{"results", {json::object()}}}).dump());  // OSV answers: nothing affected
  }
  CollectOutput run(const Inventory& inv) {
    VulnMatcher m(*db, &http, cfg, nullptr, [this] { return now; });
    auto r = m.match(inv);
    REQUIRE(r.ok());
    return std::move(r.value());
  }
  void synced(const char* key, int64_t ts) { REQUIRE(db->setMeta(key, std::to_string(ts)).ok()); }
};

std::vector<std::string> coverageTags(const CollectOutput& o) {
  std::vector<std::string> t;
  for (const auto& ob : o.observations) if (ob.type == "vuln.coverage") t.insert(t.end(), ob.tags.begin(), ob.tags.end());
  return t;
}
bool has(const std::vector<std::string>& v, const std::string& x) { return std::find(v.begin(), v.end(), x) != v.end(); }
const Observation* coverage(const CollectOutput& o, const std::string& tag) {
  for (const auto& ob : o.observations) if (ob.type == "vuln.coverage" && has(ob.tags, tag)) return &ob;
  return nullptr;
}

}  // namespace

TEST_CASE("coverage: a young database is given time for the cold start") {
  Lab lab;  // no feed has ever completed
  auto out = lab.run(machine("ubuntu", "22.04"));
  REQUIRE(coverageTags(out).empty());  // first run: not stale yet
  lab.now = kT0 + 3 * 3600;
  REQUIRE(coverageTags(lab.run(machine("ubuntu", "22.04"))).empty());  // still inside the 6 h grace
  lab.now = kT0 + 7 * 3600;
  const auto late = lab.run(machine("ubuntu", "22.04"));
  const auto* c = coverage(late, "feed_stale");
  REQUIRE(c);
  const std::string issue = c->data["issue"];
  REQUIRE(issue.find("CISA KEV (never completed)") != std::string::npos);
  REQUIRE(issue.find("NVD (never completed)") != std::string::npos);
  REQUIRE(issue.find("EPSS (never completed)") != std::string::npos);
}

TEST_CASE("coverage: a feed that stopped updating is reported with its age") {
  Lab lab;
  lab.now = kT0 + 100 * 3600;
  lab.synced("kev_last_sync", lab.now - 3600);            // fresh
  lab.synced("epss_last_sync", lab.now - 3 * 3600);       // fresh
  lab.synced("nvd_last_sync", lab.now - 40 * 3600);       // 40 h: older than the 24 h minimum
  REQUIRE(lab.db->setMeta("first_match", std::to_string(kT0)).ok());
  const auto out = lab.run(machine("ubuntu", "22.04"));
  const auto* c = coverage(out, "feed_stale");
  REQUIRE(c);
  const std::string issue = c->data["issue"];
  REQUIRE(issue.find("NVD (40 h ago)") != std::string::npos);
  REQUIRE(issue.find("KEV") == std::string::npos);
  REQUIRE(issue.find("EPSS") == std::string::npos);

  lab.synced("nvd_last_sync", lab.now - 3600);
  REQUIRE_FALSE(coverage(lab.run(machine("ubuntu", "22.04")), "feed_stale"));
}

TEST_CASE("coverage: a feed switched off in the configuration is never 'stale'") {
  Lab lab;
  lab.cfg.nvd = false;
  lab.cfg.epss = false;
  lab.cfg.kev = false;
  REQUIRE(lab.db->setMeta("first_match", std::to_string(kT0 - 100 * 3600)).ok());
  REQUIRE_FALSE(coverage(lab.run(machine("ubuntu", "22.04")), "feed_stale"));
}

TEST_CASE("coverage: an operating system OSV does not know is called out") {
  Lab lab;
  lab.synced("kev_last_sync", kT0); lab.synced("nvd_last_sync", kT0); lab.synced("epss_last_sync", kT0);
  const auto out = lab.run(machine("arch", ""));
  const auto* c = coverage(out, "os_uncovered");
  REQUIRE(c);
  REQUIRE(std::string(c->data["issue"]).find("falls back to NVD") != std::string::npos);
  REQUIRE_FALSE(coverage(out, "no_matching"));  // cpe_match=auto still matches something

  lab.cfg.cpe_match = "never";
  const auto none = lab.run(machine("arch", ""));
  REQUIRE(coverage(none, "no_matching"));
  REQUIRE(std::string(coverage(none, "os_uncovered")->data["issue"]).find("NOT performed") != std::string::npos);

  lab.cfg.osv = false;  // the administrator turned OSV off on purpose: not a coverage gap of the OS
  REQUIRE_FALSE(coverage(lab.run(machine("ubuntu", "22.04")), "os_uncovered"));
}

TEST_CASE("coverage: a covered system with a healthy database reports nothing") {
  Lab lab;
  lab.synced("kev_last_sync", kT0); lab.synced("nvd_last_sync", kT0); lab.synced("epss_last_sync", kT0);
  REQUIRE(coverageTags(lab.run(machine("ubuntu", "26.04"))).empty());
  REQUIRE(coverageTags(lab.run(machine("debian", "12"))).empty());
}

TEST_CASE("coverage: a failing OSV query is reported") {
  Lab lab;
  lab.synced("kev_last_sync", kT0); lab.synced("nvd_last_sync", kT0); lab.synced("epss_last_sync", kT0);
  lab.http.routes.clear();
  lab.http.status("v1/querybatch", 503);
  REQUIRE(coverage(lab.run(machine("ubuntu", "22.04")), "osv_failed"));
}

TEST_CASE("coverage rules: each blind spot becomes one finding of the right weight") {
  auto store = std::move(Store::open(":memory:").value());
  Analyzer analyzer(*store, std::move(loadRulesDir(DEFAULT_RULES_DIR).value()), std::chrono::seconds(0));
  REQUIRE(store->lockBaseline("t", 1).ok());
  auto obs = [](const std::string& tag) {
    Observation o;
    o.type = "vuln.coverage";
    o.key = "coverage|" + tag;
    o.tags = {tag};
    o.data = {{"issue", "x"}};
    return o;
  };
  Snapshot s;
  s.target = "t";
  s.collector = "vulns";
  s.ts = 5000;
  s.observations = {obs("feed_stale"), obs("osv_failed"), obs("os_uncovered"), obs("no_matching")};
  auto r = analyzer.analyze(s);
  REQUIRE(r.ok());
  std::map<std::string, Severity> got;
  for (const auto& f : r.value().fresh) got[f.rule_id] = f.severity;
  REQUIRE(got.size() == 4);
  REQUIRE(got["VULN-020"] == Severity::Medium);
  REQUIRE(got["VULN-021"] == Severity::Low);
  REQUIRE(got["VULN-022"] == Severity::Low);
  REQUIRE(got["VULN-023"] == Severity::Medium);

  // the machine got healthy again: the findings resolve by themselves (state collector)
  Snapshot ok = s;
  ok.ts = 6000;
  ok.observations = {};
  auto r2 = analyzer.analyze(ok);
  REQUIRE(r2.ok());
  REQUIRE(r2.value().resolved == 4);
}

#include "report/report.h"

TEST_CASE("coverage findings are ordinary findings, not CVE rows") {
  Finding cov;
  cov.collector = "vulns";
  cov.obs_type = "vuln.coverage";
  Finding match = cov;
  match.obs_type = "vuln.match";
  REQUIRE_FALSE(isVulnFinding(cov));
  REQUIRE(isVulnFinding(match));
}
