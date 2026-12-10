#include <catch2/catch.hpp>

#include <nlohmann/json.hpp>
#include <set>

#include "analysis/analyzer.h"
#include "scripted_http.h"
#include "vuln/matcher.h"

using namespace agent;
using nlohmann::json;

#ifndef DEFAULT_RULES_DIR
#error "DEFAULT_RULES_DIR must be defined by the build"
#endif

namespace {

constexpr int64_t kNow = 1792000000;
constexpr int64_t kDay = 86400;

InstalledPackage pkg(const std::string& source, const std::string& version) {
  InstalledPackage p;
  p.name = p.source = source;
  p.version = p.source_version = version;
  p.manager = "dpkg";
  return p;
}

Inventory machine(const std::string& os, const std::string& ver, std::vector<InstalledPackage> pk) {
  Inventory inv;
  inv.os.id = os;
  inv.os.version_id = ver;
  inv.packages = std::move(pk);
  return inv;
}

KevEntry kev(const std::string& cve, const std::string& vendor, const std::string& product, int64_t age_days) {
  KevEntry k;
  k.cve = cve;
  k.vendor = vendor;
  k.product = product;
  k.name = product + " flaw";
  k.description = "exploited";
  k.added = kNow - age_days * kDay;
  k.due = k.added + 21 * kDay;
  return k;
}

struct Lab {
  std::unique_ptr<VulnDb> db = std::move(VulnDb::open(":memory:").value());
  ScriptedHttp http;
  VulnConfig cfg;
  Lab() {
    cfg.osv_url = "https://osv.test";
    http.ok("v1/querybatch", json({{"results", {json::object(), json::object(), json::object()}}}).dump());  // OSV: nothing open
  }
  CollectOutput run(const Inventory& inv) {
    VulnMatcher m(*db, &http, cfg, nullptr, [] { return kNow; });
    auto r = m.match(inv);
    REQUIRE(r.ok());
    return std::move(r.value());
  }
};

std::vector<const Observation*> kevMatches(const CollectOutput& o) {
  std::vector<const Observation*> v;
  for (const auto& ob : o.observations) if (ob.type == "vuln.match" && std::find(ob.tags.begin(), ob.tags.end(), "kev_product_match") != ob.tags.end()) v.push_back(&ob);
  return v;
}

}  // namespace

TEST_CASE("kev product: an exploited CVE is matched to the installed package by product name when nothing else can say") {
  Lab lab;  // OS not covered by OSV: the fallback has the whole kev_product_days window
  REQUIRE(lab.db->applyKev({kev("CVE-2026-1", "PHP", "PHP", 30)}).ok());
  const auto out = lab.run(machine("arch", "", {pkg("php8.5", "8.5.4-1"), pkg("bash", "5.2")}));
  const auto hits = kevMatches(out);
  REQUIRE(hits.size() == 1);
  const auto& d = hits[0]->data;
  REQUIRE(d["cve"] == "CVE-2026-1");
  REQUIRE(d["package"] == "php8.5");
  REQUIRE(d["source"] == "kev-product");
  REQUIRE(d["confidence"] == "low");
  REQUIRE(std::string(d["version_check"]).find("none") == 0);
  REQUIRE(std::find(hits[0]->tags.begin(), hits[0]->tags.end(), "kev") != hits[0]->tags.end());
}

TEST_CASE("kev product: with distribution advisories only the first two weeks count") {
  Lab lab;
  REQUIRE(lab.db->applyKev({kev("CVE-2026-1001", "PHP", "PHP", 30), kev("CVE-2026-1002", "PHP", "PHP", 5)}).ok());
  const auto out = lab.run(machine("ubuntu", "22.04", {pkg("php8.1", "8.1.2-1ubuntu2.29"), pkg("bash", "5.1"), pkg("curl", "7.81")}));
  const auto hits = kevMatches(out);
  REQUIRE(hits.size() == 1);  // OSV answered and knows nothing: after two weeks "not affected" is the likely reading
  REQUIRE(hits[0]->data["cve"] == "CVE-2026-1002");
}

TEST_CASE("kev product: entries older than kev_product_days, and the feature switched off, give nothing") {
  Lab lab;
  REQUIRE(lab.db->applyKev({kev("CVE-2026-1", "PHP", "PHP", 60)}).ok());
  REQUIRE(kevMatches(lab.run(machine("arch", "", {pkg("php8.5", "8.5.4")}))).empty());  // 60 d > 45 d
  REQUIRE(lab.db->applyKev({kev("CVE-2026-2", "PHP", "PHP", 3)}).ok());
  REQUIRE(kevMatches(lab.run(machine("arch", "", {pkg("php8.5", "8.5.4")}))).size() == 1);
  lab.cfg.kev_product_days = 0;
  REQUIRE(kevMatches(lab.run(machine("arch", "", {pkg("php8.5", "8.5.4")}))).empty());
}

TEST_CASE("kev product: NVD version ranges settle the question when they exist") {
  Lab lab;
  lab.cfg.cpe_match = "never";  // so the range check of this fallback is what is under test
  REQUIRE(lab.db->applyKev({kev("CVE-2026-1", "PHP", "PHP", 5)}).ok());
  CveRecord c;
  c.id = "CVE-2026-1";
  c.published = c.modified = kNow - 5 * kDay;
  c.status = "Analyzed";
  c.cvss = 9.8;
  c.cpes = {{"php", "php", "*", "", "", "", "8.5.3"}};  // fixed in 8.5.3
  REQUIRE(lab.db->upsertCves({c}).ok());
  REQUIRE(kevMatches(lab.run(machine("arch", "", {pkg("php8.5", "8.5.4-1")}))).empty());  // 8.5.4 is outside the range: verified not affected
  const auto old_out = lab.run(machine("arch", "", {pkg("php8.5", "8.5.1-1")}));
  const auto old = kevMatches(old_out);
  REQUIRE(old.size() == 1);
  REQUIRE(std::string(old[0]->data["version_check"]).find("inside the affected range") != std::string::npos);
}

TEST_CASE("kev product: names must really match; kernels and short names are left alone") {
  Lab lab;
  REQUIRE(lab.db->applyKev({kev("CVE-2026-2001", "Roundcube", "Roundcube Webmail", 5), kev("CVE-2026-2002", "Linux", "Linux Kernel", 5), kev("CVE-2026-2003", "Go", "Go", 5),
                            kev("CVE-2026-2004", "Apache", "HTTP Server", 5), kev("CVE-2026-2005", "Microsoft", "Windows", 5)}).ok());
  const auto out = lab.run(machine("arch", "", {pkg("roundcube", "1.6"), pkg("linux", "6.8.0"), pkg("go", "1.22"), pkg("apache2", "2.4.58"), pkg("windowsish", "1")}));
  std::set<std::string> cves;
  for (const auto* o : kevMatches(out)) cves.insert(o->data["cve"]);
  REQUIRE(cves == std::set<std::string>{"CVE-2026-2001", "CVE-2026-2004"});  // vendor+product for Roundcube, alias http_server for apache2; the kernel and "go" are skipped
}

TEST_CASE("kev product: a better answer for the same CVE and package wins") {
  Lab lab;
  lab.cfg.cpe_match = "always";
  REQUIRE(lab.db->applyKev({kev("CVE-2026-1", "PHP", "PHP", 5)}).ok());
  CveRecord c;
  c.id = "CVE-2026-1";
  c.published = c.modified = kNow - 5 * kDay;
  c.status = "Analyzed";
  c.cvss = 9.8;
  c.cpes = {{"php", "php", "*", "", "", "", "8.6"}};
  REQUIRE(lab.db->upsertCves({c}).ok());
  const auto out = lab.run(machine("arch", "", {pkg("php8.5", "8.5.4-1")}));
  size_t n = 0;
  for (const auto& o : out.observations) n += o.type == "vuln.match" && o.data["cve"] == "CVE-2026-1";
  REQUIRE(n == 1);
  REQUIRE(kevMatches(out).empty());  // the NVD range match (origin cpe) was kept, not duplicated
}

TEST_CASE("kev product rule: VULN-012 fires and VULN-010 does not") {
  auto store = std::move(Store::open(":memory:").value());
  Analyzer analyzer(*store, std::move(loadRulesDir(DEFAULT_RULES_DIR).value()), std::chrono::seconds(0));
  REQUIRE(store->lockBaseline("t", 1).ok());
  Lab lab;
  REQUIRE(lab.db->applyKev({kev("CVE-2026-1", "PHP", "PHP", 5)}).ok());
  const auto out = lab.run(machine("arch", "", {pkg("php8.5", "8.5.4")}));
  Snapshot s;
  s.target = "t";
  s.collector = "vulns";
  s.ts = 5000;
  s.observations = out.observations;
  auto r = analyzer.analyze(s);
  REQUIRE(r.ok());
  std::set<std::string> rules;
  for (const auto& f : r.value().fresh) rules.insert(f.rule_id);
  REQUIRE(rules.count("VULN-012") == 1);
  REQUIRE(rules.count("VULN-010") == 0);
  REQUIRE(rules.count("VULN-001") == 0);  // a guess is not "critical"
}

TEST_CASE("listing cap: vuln.max_listed bounds the findings per run and the rest is counted") {
  Lab lab;
  lab.cfg.max_listed = 2;
  for (int i = 0; i < 5; ++i) REQUIRE(lab.db->applyKev({kev("CVE-2026-300" + std::to_string(i), "PHP", "PHP", 3)}).ok());
  const auto out = lab.run(machine("arch", "", {pkg("php8.5", "8.5.4")}));
  REQUIRE(kevMatches(out).size() == 2);
  const Observation* sum = nullptr;
  for (const auto& o : out.observations) if (o.type == "vuln.summary") sum = &o;
  REQUIRE(sum);
  REQUIRE(sum->data["matches"] == 5);
  REQUIRE(sum->data["listed"] == 2);
  REQUIRE(sum->data["dropped_by_cap"] == 3);
  bool warned = false;
  for (const auto& w : out.warnings) warned |= w.find("raise vuln.max_listed") != std::string::npos;
  REQUIRE(warned);
}
