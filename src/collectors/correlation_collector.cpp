#include "collectors/correlation_collector.h"

#include <algorithm>
#include <chrono>
#include <map>
#include <regex>
#include <set>

#include "store/store.h"

namespace agent {
namespace {

constexpr int64_t kWindow = 24 * 3600;
constexpr size_t kMaxListed = 5;

bool hasTag(const std::vector<std::string>& tags, const char* t) { return std::find(tags.begin(), tags.end(), t) != tags.end(); }

}  // namespace

bool CorrelationCollector::isWebComponent(const std::string& package) {
  static const std::regex re(
      "^(apache2|nginx(-.*)?|lighttpd|caddy|haproxy|squid|php[0-9.]*|libapache2-mod-php[0-9.]*|tomcat[0-9]*|jetty[0-9.]*|roundcube.*|wordpress.*|drupal.*|joomla.*|"
      "nextcloud.*|owncloud.*|phpmyadmin|mediawiki.*|gitlab.*|jenkins|grafana|zabbix.*|nodejs|openresty)$",
      std::regex::icase | std::regex::optimize);
  return std::regex_match(package, re);
}

bool CorrelationCollector::isExploitAttempt(const std::string& category) {
  static const std::set<std::string> c = {"rce", "lfi_rfi", "webshell", "log4shell", "shellshock", "sqli", "path_traversal"};
  return c.count(category) > 0;
}

Result<CollectOutput> CorrelationCollector::collect(ITransport&) {
  if (!opts_.store) return err("correlation needs the agent database");
  CollectOutput out;
  const int64_t now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();

  // 1. exposed web components with an exploited / likely-to-be-exploited vulnerability, from the latest matching
  struct Component {
    std::vector<std::string> cves, ports;
    bool kev = false;
  };
  std::map<std::string, Component> exposed;  // package -> what is wrong with it
  auto vulns = opts_.store->latest(opts_.target, "vulns");
  if (!vulns) return err(vulns.error());
  if (!vulns.value()) return out;  // nothing matched yet: nothing to correlate
  for (const auto& o : vulns.value()->observations) {
    if (o.type != "vuln.match") continue;
    const bool kev = hasTag(o.tags, "kev"), likely = hasTag(o.tags, "epss_high");
    if (!kev && !likely) continue;
    if (o.data.value("exposure", std::string()) != "listening") continue;
    const std::string pkg = o.data.value("package", std::string());
    if (!isWebComponent(pkg)) continue;
    auto& c = exposed[pkg];
    c.kev |= kev;
    const std::string cve = o.data.value("cve", std::string());
    if (!cve.empty() && c.cves.size() < kMaxListed && std::find(c.cves.begin(), c.cves.end(), cve) == c.cves.end()) c.cves.push_back(cve);
    if (o.data.contains("ports") && o.data["ports"].is_array()) {
      for (const auto& p : o.data["ports"]) {
        const std::string ps = p.is_string() ? p.get<std::string>() : p.dump();
        if (c.ports.size() < 6 && std::find(c.ports.begin(), c.ports.end(), ps) == c.ports.end()) c.ports.push_back(ps);
      }
    }
  }
  if (exposed.empty()) return out;

  // 2. attempts to exploit the web server in the last 24 hours (findings the agent already raised, not accepted as normal)
  auto active = opts_.store->findingsActive(now - kWindow, now, opts_.target, 5000);
  if (!active) return err(active.error());
  std::set<std::string> categories, sources;
  int64_t attempts = 0, answered = 0;
  for (const auto& f : active.value()) {
    if (f.obs_type != "log.web.attack" || f.status == "accepted") continue;
    const std::string cat = f.evidence.value("category", std::string());
    if (!isExploitAttempt(cat)) continue;
    categories.insert(cat);
    if (sources.size() < kMaxListed) sources.insert(f.evidence.value("src_ip", std::string()));
    attempts += f.evidence.value("count", int64_t(0));
    answered += f.evidence.value("success_responses", int64_t(0));
  }
  if (attempts == 0) return out;

  for (const auto& [pkg, c] : exposed) {
    Observation o;
    o.type = "corr.web_exposure";
    o.key = "corr|web|" + pkg;
    o.tags.push_back(c.kev ? "kev" : "epss_high");
    if (answered > 0) o.tags.push_back("attack_answered");
    o.data = {{"package", pkg},
              {"cves", c.cves},
              {"kev", c.kev},
              {"ports", c.ports},
              {"attack_categories", std::vector<std::string>(categories.begin(), categories.end())},
              {"attack_sources", std::vector<std::string>(sources.begin(), sources.end())},
              {"attack_requests", attempts},
              {"answered_with_success", answered > 0},
              {"window_hours", kWindow / 3600}};
    out.observations.push_back(std::move(o));
  }
  return out;
}

}  // namespace agent
