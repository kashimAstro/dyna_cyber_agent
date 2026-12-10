#include "analysis/incident.h"
#include "web/api.h"

#include <spdlog/spdlog.h>

#include <algorithm>
#include <chrono>
#include <numeric>
#include <set>

#include "app/ask.h"
#include "app/synthesis.h"
#include "llm/context.h"
#include "report/mitre_names.h"
#include "report/text_util.h"

namespace agent {
namespace {

using nlohmann::json;

constexpr size_t kMaxAnalysisFindings = 24;
constexpr int kMaxRunningJobs = 3;

HttpReply jsonReply(const json& j, int status = 200) { return {status, "application/json; charset=utf-8", j.dump(-1, ' ', false, json::error_handler_t::replace)}; }
HttpReply error(int status, const std::string& msg) { return jsonReply({{"error", msg}}, status); }

bool sameToken(const std::string& a, const std::string& b) {
  if (a.size() != b.size()) return false;
  unsigned char diff = 0;
  for (size_t i = 0; i < a.size(); ++i) diff |= static_cast<unsigned char>(a[i] ^ b[i]);
  return diff == 0;
}

std::string lower(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

int toInt(const std::map<std::string, std::string>& q, const char* key, int def, int lo, int hi) {
  const auto it = q.find(key);
  if (it == q.end()) return def;
  try { return std::max(lo, std::min(hi, std::stoi(it->second))); } catch (...) { return def; }
}

std::string qget(const std::map<std::string, std::string>& q, const char* key) {
  const auto it = q.find(key);
  return it == q.end() ? std::string() : it->second;
}

json assessmentJson(const Assessment& a) {
  return {{"verdict", a.verdict}, {"risk", toString(a.risk)}, {"confidence", a.confidence}, {"explanation", a.explanation},
          {"recommended_actions", a.recommended_actions}, {"additional_checks", a.additional_checks}, {"flags", a.flags}, {"created_at", a.created_at}};
}

json correlationJson(const Correlation& c) {
  return {{"title", c.title}, {"narrative", c.narrative}, {"risk", toString(c.risk)}, {"finding_ids", c.finding_ids}, {"mitre", c.mitre}};
}

// An incident is shown to a user only when EVERY machine it touches is in the user's scope: its shared addresses and
// accounts could otherwise tell about machines the user does not see.
bool incidentVisible(const auth::Principal& me, const Store::IncidentRow& i) {
  if (me.admin || me.all_machines) return true;
  if (i.targets.empty()) return false;
  for (const auto& t : i.targets) if (!t.is_string() || !me.sees(t.get<std::string>())) return false;
  return true;
}

json bySeverity(const std::array<size_t, 5>& a) {
  return {{"critical", a[4]}, {"high", a[3]}, {"medium", a[2]}, {"low", a[1]}, {"info", a[0]}};
}

}  // namespace

WebApi::WebApi(Deps d) : d_(std::move(d)) {
  if (!d_.clock) {
    d_.clock = [] { return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count(); };
  }
}

WebApi::~WebApi() {
  std::vector<std::thread> threads;
  {
    std::lock_guard<std::mutex> lock(mu_);
    threads.swap(threads_);
  }
  for (auto& t : threads) if (t.joinable()) t.join();
}

int64_t WebApi::now() const { return d_.clock(); }

bool WebApi::findingInScope(const Principal& me, int64_t id) {
  if (me.admin || me.all_machines) return true;
  auto f = d_.store->getFinding(id);
  return f && f.value() && me.sees(f.value()->target);
}

json WebApi::findingSummary(const Finding& f, const std::optional<Assessment>& a) const {
  json j = {{"id", f.id}, {"rule_id", f.rule_id}, {"title", f.title}, {"severity", toString(f.severity)},
            {"effective", toString(effectiveSeverity(f, a))}, {"target", f.target}, {"collector", f.collector},
            {"subject", f.stable_key}, {"status", f.status}, {"first_seen", f.first_seen}, {"last_seen", f.last_seen},
            {"occurrences", f.occurrences}, {"tags", f.tags}, {"mitre", f.mitre}, {"cwe", f.cwe}, {"assessed", a.has_value()}};
  if (a) {
    j["verdict"] = a->verdict;
    j["ai_risk"] = toString(a->risk);
  }
  return j;
}

HttpReply WebApi::handle(const HttpRequest& req) {
  if (req.path == "/" || req.path == "/index.html" || req.path == "/admin") {
    if (req.method != "GET") return error(405, "method not allowed");
    std::string page = req.path == "/admin" ? kAdminHtml : kConsoleHtml;  // the pages are Italian; lang="en" switches their string table
    const auto at = page.find("@LANG@");
    if (at != std::string::npos) page.replace(at, 6, d_.cfg.language == "en" ? "en" : "it");
    return {200, "text/html; charset=utf-8", std::move(page)};
  }
  if (req.path.rfind("/api/", 0) != 0) return error(404, "not found");

  if (req.path == "/api/login") {
    if (req.method != "POST") return error(405, "method not allowed");
    const json body = req.body.empty() ? json::object() : json::parse(req.body, nullptr, false);
    if (body.is_discarded() || !body.is_object()) return error(400, "body must be a JSON object");
    return login(body);
  }

  const auto me = authenticate(req);
  if (!me) return error(401, "token missing or wrong, or the session expired");

  const std::string& p = req.path;
  // What only the administrator (the web.token) may touch: settings, users and the mail history. Report previews are for
  // every account that may act (they are limited to its machines).
  const bool admin_only = p.rfind("/api/settings", 0) == 0 || p.rfind("/api/admin/", 0) == 0 || p == "/api/notifications";
  if (admin_only && !me->admin) return error(403, "only the administrator (web.token) can do this");

  if (req.method == "GET") {
    if (p == "/api/me") return whoAmI(*me);
    if (p == "/api/overview") return overview(*me);
    if (p == "/api/findings") return findings(*me, req);
    if (p.rfind("/api/findings/", 0) == 0) {
      try { return findingDetail(*me, std::stoll(p.substr(14))); } catch (...) { return error(400, "bad id"); }
    }
    if (p == "/api/vulns") return vulns(*me, req);
    if (p == "/api/notifications") return notifications();
    if (p == "/api/incidents") return incidents(*me);
    if (p.rfind("/api/incidents/", 0) == 0) {
      try { return incidentDetail(*me, std::stoll(p.substr(15))); } catch (...) { return error(400, "bad id"); }
    }
    if (p == "/api/sources") return sources(*me, req);
    if (p == "/api/services") return services(*me, req);
    if (p == "/api/address") return address(*me, req);
    if (p == "/api/graph") return graph(*me, req);
    if (p == "/api/settings") return settings();
    if (p == "/api/admin/users") return listUsers();
    if (p.rfind("/api/jobs/", 0) == 0) return jobStatus(*me, p.substr(10));
    return error(404, "not found");
  }
  if (req.method == "POST") {
    const json body = req.body.empty() ? json::object() : json::parse(req.body, nullptr, false);
    if (body.is_discarded() || !body.is_object()) return error(400, "body must be a JSON object");
    if (p == "/api/logout") return logout(req);
    if (p == "/api/settings/exclusions") return addExclusion(body);
    if (p == "/api/settings/exclusions/import") return importExclusions(body);
    if (p == "/api/settings/exclusions/delete") return deleteExclusion(body);
    if (p == "/api/settings/pause") return setPause(body);
    if (p == "/api/settings/reset") return resetAll(body);
    if (p == "/api/admin/users") return createUser(body);
    if (p == "/api/admin/users/update") return updateUser(body);
    if (p == "/api/admin/users/delete") return deleteUser(body);
    // A read-only account may look but not act (accepting a finding changes the agent's behaviour; the model costs time).
    const bool acts = p == "/api/findings/accept" || p == "/api/findings/reopen" || p == "/api/analyze" || p == "/api/ask" || p == "/api/report";
    if (acts && !me->canAct()) return error(403, "this account is read-only");
    if (p == "/api/findings/accept") return acceptFindings(*me, body);
    if (p == "/api/findings/reopen") return reopenFindings(*me, body);
    if (p == "/api/analyze") return startAnalysis(*me, body);
    if (p == "/api/report") return startReport(*me, body);
    if (p == "/api/ask") return startAsk(*me, body);
    return error(404, "not found");
  }
  return error(405, "method not allowed");
}

// ---- logins, sessions and the administrator's user list ---------------------------------------------------------

namespace {
constexpr int kLoginFailuresBeforeLock = 5;
constexpr size_t kMaxSessions = 1000;

json principalJson(const auth::Principal& me) {
  return {{"admin", me.admin}, {"name", me.name}, {"role", me.role}, {"all_machines", me.all_machines},
          {"machines", std::vector<std::string>(me.machines.begin(), me.machines.end())}};
}

json userJson(const Store::WebUser& u) {
  return {{"name", u.name}, {"role", u.role}, {"all_machines", u.all_machines}, {"machines", u.machines}, {"disabled", u.disabled},
          {"created_at", u.created_at}, {"last_login", u.last_login}};
}
}  // namespace

std::optional<auth::Principal> WebApi::authenticate(const HttpRequest& req) {
  const auto h = req.headers.find("authorization");
  if (h == req.headers.end() || h->second.rfind("Bearer ", 0) != 0) return std::nullopt;
  const std::string tok = h->second.substr(7);
  if (sameToken(tok, d_.token)) {
    auth::Principal p;
    p.admin = true;
    return p;
  }
  std::string user;
  {
    std::lock_guard<std::mutex> lock(auth_mu_);
    const auto it = sessions_.find(tok);
    if (it == sessions_.end()) return std::nullopt;
    if (it->second.expires <= now()) { sessions_.erase(it); return std::nullopt; }
    user = it->second.user;
  }
  // The account is read again at every request: a disabled or deleted user, or a changed scope, takes effect at once.
  auto u = d_.store->getWebUser(user);
  if (!u || !u.value() || u.value()->disabled) {
    std::lock_guard<std::mutex> lock(auth_mu_);
    sessions_.erase(tok);
    return std::nullopt;
  }
  auth::Principal p;
  p.name = u.value()->name;
  p.role = u.value()->role == "operator" ? "operator" : "viewer";
  p.all_machines = u.value()->all_machines;
  p.machines.insert(u.value()->machines.begin(), u.value()->machines.end());
  return p;
}

HttpReply WebApi::login(const json& body) {
  std::string name = body.value("user", std::string()), password = body.value("password", std::string());
  for (auto& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  if (name.size() > 64 || password.size() > 200) return error(401, "wrong user or password");
  const int64_t t = now();
  {
    std::lock_guard<std::mutex> lock(auth_mu_);
    while (!recent_failures_.empty() && recent_failures_.front() < t - 60) recent_failures_.pop_front();
    if (recent_failures_.size() >= 30) return error(429, "too many failed logins: wait a minute");
    const auto it = throttle_.find(name);
    if (it != throttle_.end() && it->second.until > t) return error(429, "too many failed logins for this user: try again in " + std::to_string(it->second.until - t) + " s");
  }
  auto u = d_.store->getWebUser(name);
  // The password is always checked, even for an unknown user, so that the time does not tell which names exist.
  static const std::string dummy = auth::hashPassword("not-a-real-password", d_.login_iterations > 0 ? d_.login_iterations : auth::kDefaultIterations);
  const bool known = u && u.value() && !u.value()->disabled;
  const bool ok = auth::verifyPassword(password, known ? u.value()->password_hash : dummy) && known;
  if (!ok) {
    std::lock_guard<std::mutex> lock(auth_mu_);
    recent_failures_.push_back(t);
    auto& th = throttle_[name];
    if (++th.fails >= kLoginFailuresBeforeLock) th.until = t + std::min<int64_t>(900, 30LL << std::min(th.fails - kLoginFailuresBeforeLock, 5));
    if (throttle_.size() > 1000) {
      for (auto it = throttle_.begin(); it != throttle_.end();) it = (it->second.until < t && it->second.fails < kLoginFailuresBeforeLock) ? throttle_.erase(it) : std::next(it);
    }
    spdlog::warn("console login failed for user '{}'", name.substr(0, 32));
    return error(401, "wrong user or password");
  }
  const std::string token = auth::randomHex(32);
  const int64_t expires = t + static_cast<int64_t>(d_.session_hours) * 3600;
  {
    std::lock_guard<std::mutex> lock(auth_mu_);
    throttle_.erase(name);
    for (auto it = sessions_.begin(); it != sessions_.end();) it = it->second.expires <= t ? sessions_.erase(it) : std::next(it);
    if (sessions_.size() >= kMaxSessions) sessions_.erase(sessions_.begin());
    sessions_[token] = {name, expires};
  }
  d_.store->touchWebUserLogin(name, t);
  spdlog::info("console login: user '{}' ({})", name, u.value()->role);
  json o = userJson(*u.value());
  o["token"] = token;
  o["expires_at"] = expires;
  return jsonReply(o);
}

HttpReply WebApi::logout(const HttpRequest& req) {
  const auto h = req.headers.find("authorization");
  if (h != req.headers.end() && h->second.rfind("Bearer ", 0) == 0) {
    std::lock_guard<std::mutex> lock(auth_mu_);
    sessions_.erase(h->second.substr(7));
  }
  return jsonReply({{"ok", true}});
}

HttpReply WebApi::whoAmI(const auth::Principal& me) { return jsonReply(principalJson(me)); }

void WebApi::dropSessions(const std::string& user) {
  std::lock_guard<std::mutex> lock(auth_mu_);
  for (auto it = sessions_.begin(); it != sessions_.end();) it = it->second.user == user ? sessions_.erase(it) : std::next(it);
}

namespace {
// Reads "machines" / "all_machines" from an admin request; returns the error text or "".
std::string readScope(const json& b, const std::vector<TargetConfig>& targets, bool& all, std::vector<std::string>& machines) {
  if (b.contains("all_machines")) {
    if (!b["all_machines"].is_boolean()) return "all_machines must be true or false";
    all = b["all_machines"].get<bool>();
  }
  if (b.contains("machines")) {
    if (!b["machines"].is_array()) return "machines must be a list of names";
    machines.clear();
    for (const auto& m : b["machines"]) {
      if (!m.is_string()) return "machines must be a list of names";
      const std::string n = m.get<std::string>();
      if (std::none_of(targets.begin(), targets.end(), [&](const TargetConfig& t) { return t.name == n; })) return "unknown machine: " + n;
      if (std::find(machines.begin(), machines.end(), n) == machines.end()) machines.push_back(n);
    }
  }
  if (!all && machines.empty()) return "choose at least one machine, or all machines";
  return "";
}
}  // namespace

HttpReply WebApi::listUsers() {
  auto l = d_.store->listWebUsers();
  if (!l) return error(500, l.error());
  json items = json::array();
  for (const auto& u : l.value()) items.push_back(userJson(u));
  json targets = json::array();
  for (const auto& t : d_.cfg.targets) targets.push_back(t.name);
  return jsonReply({{"items", items}, {"machines", targets}, {"session_hours", d_.session_hours}});
}

HttpReply WebApi::createUser(const json& body) {
  Store::WebUser u;
  u.name = body.value("name", std::string());
  if (const std::string e = auth::checkUserName(u.name); !e.empty()) return error(400, e);
  const std::string password = body.value("password", std::string());
  if (const std::string e = auth::checkPassword(password, u.name); !e.empty()) return error(400, e);
  u.role = body.value("role", std::string("viewer"));
  if (u.role != "viewer" && u.role != "operator") return error(400, "role must be viewer or operator");
  u.all_machines = body.value("all_machines", true);
  if (const std::string e = readScope(body, d_.cfg.targets, u.all_machines, u.machines); !e.empty()) return error(400, e);
  if (u.all_machines) u.machines.clear();
  u.created_at = now();
  u.password_hash = auth::hashPassword(password, d_.login_iterations > 0 ? d_.login_iterations : auth::kDefaultIterations);
  auto r = d_.store->createWebUser(u);
  if (!r) return error(500, r.error());
  if (!r.value()) return error(409, "a user with this name already exists");
  spdlog::info("console user '{}' created from the console ({}, {})", u.name, u.role, u.all_machines ? "all machines" : std::to_string(u.machines.size()) + " machine(s)");
  return jsonReply({{"name", u.name}}, 201);
}

HttpReply WebApi::updateUser(const json& body) {
  const std::string name = body.value("name", std::string());
  auto cur = d_.store->getWebUser(name);
  if (!cur) return error(500, cur.error());
  if (!cur.value()) return error(404, "no such user");
  Store::WebUserPatch patch;
  bool password_changed = false;
  if (body.contains("role")) {
    const std::string role = body.value("role", std::string());
    if (role != "viewer" && role != "operator") return error(400, "role must be viewer or operator");
    patch.role = role;
  }
  if (body.contains("all_machines") || body.contains("machines")) {
    bool all = cur.value()->all_machines;
    std::vector<std::string> machines = cur.value()->machines;
    if (const std::string e = readScope(body, d_.cfg.targets, all, machines); !e.empty()) return error(400, e);
    if (all) machines.clear();
    patch.all_machines = all;
    patch.machines = machines;
  }
  if (body.contains("disabled")) {
    if (!body["disabled"].is_boolean()) return error(400, "disabled must be true or false");
    patch.disabled = body["disabled"].get<bool>();
  }
  if (body.contains("password")) {
    const std::string pw = body.value("password", std::string());
    if (const std::string e = auth::checkPassword(pw, name); !e.empty()) return error(400, e);
    patch.password_hash = auth::hashPassword(pw, d_.login_iterations > 0 ? d_.login_iterations : auth::kDefaultIterations);
    password_changed = true;
  }
  auto r = d_.store->updateWebUser(name, patch);
  if (!r) return error(500, r.error());
  if (!r.value()) return error(404, "no such user");
  if (password_changed || (patch.disabled && *patch.disabled)) dropSessions(name);  // the new password / the block applies to open sessions too
  spdlog::info("console user '{}' updated from the console{}{}", name, password_changed ? " (new password)" : "", patch.disabled ? (*patch.disabled ? " (disabled)" : " (enabled)") : "");
  return jsonReply({{"name", name}});
}

HttpReply WebApi::deleteUser(const json& body) {
  const std::string name = body.value("name", std::string());
  auto r = d_.store->deleteWebUser(name);
  if (!r) return error(500, r.error());
  if (!r.value()) return error(404, "no such user");
  dropSessions(name);
  spdlog::info("console user '{}' deleted from the console", name);
  return jsonReply({{"deleted", name}});
}

HttpReply WebApi::overview(const Principal& me) {
  Store& st = *d_.store;
  const int64_t t = now();
  json o = {{"generated_at", t}, {"version", d_.version}, {"host", d_.report_ctx.host_label},
            {"llm", {{"enabled", d_.cfg.llm.enabled}, {"usable", d_.llm != nullptr}}}};

  std::array<size_t, 5> sev{};
  std::array<size_t, 5> vband{};
  size_t security_open = 0, vuln_total = 0, kev = 0, with_fix = 0, new_24h = 0;
  std::set<std::string> packages;
  json top = json::array();
  if (auto open = st.listFindings("open", 100000)) {
    std::vector<std::pair<Severity, Finding>> sec;
    for (auto& f : open.value()) {
      if (!me.sees(f.target)) continue;
      auto a = st.latestAssessment(f.id);
      const std::optional<Assessment> as = a && a.value() ? a.value() : std::nullopt;
      const Severity eff = effectiveSeverity(f, as);
      ++sev[static_cast<size_t>(eff)];
      if (f.first_seen >= t - 86400) ++new_24h;
      if (isVulnFinding(f)) {
        ++vuln_total;
        const double cvss = f.evidence.contains("cvss") && f.evidence["cvss"].is_number() ? f.evidence["cvss"].get<double>() : -1;
        const bool k = hasTag(f, "kev");
        ++vband[k || cvss >= 9.0 ? 4 : cvss >= 7.0 ? 3 : cvss >= 4.0 ? 2 : 1];
        kev += k;
        with_fix += hasTag(f, "fix_available");
        packages.insert(f.target + "|" + f.evidence.value("package", std::string()));
      } else {
        ++security_open;
        sec.emplace_back(eff, std::move(f));
      }
    }
    std::stable_sort(sec.begin(), sec.end(), [](const auto& a, const auto& b) {
      return a.first != b.first ? a.first > b.first : a.second.last_seen > b.second.last_seen;
    });
    for (size_t i = 0; i < sec.size() && i < 8; ++i) {
      auto a = st.latestAssessment(sec[i].second.id);
      top.push_back(findingSummary(sec[i].second, a && a.value() ? a.value() : std::nullopt));
    }
  }
  o["open"] = {{"total", std::accumulate(sev.begin(), sev.end(), size_t(0))}, {"by_severity", bySeverity(sev)}, {"security", security_open}};
  o["vulns"] = {{"total", vuln_total}, {"kev", kev}, {"with_fix", with_fix}, {"packages", packages.size()}, {"by_band", bySeverity(vband)}};
  o["new_24h"] = new_24h;
  if (auto incs = st.listIncidents("open", 500)) {
    size_t serious = 0;
    size_t visible = 0;
    for (const auto& i : incs.value()) {
      if (!incidentVisible(me, i)) continue;
      ++visible;
      serious += i.severity >= Severity::High;
    }
    o["incidents"] = {{"open", visible}, {"high_or_critical", serious}};
  }
  if (me.admin || me.all_machines) {  // the count is not kept per machine
    if (auto n = st.countResolvedSince(t - 86400)) o["resolved_24h"] = n.value();
  }
  o["top"] = top;
  o["scoped"] = !(me.admin || me.all_machines);

  json targets = json::array();
  for (const auto& tc : d_.cfg.targets) {
    if (!me.sees(tc.name)) continue;
    json x = {{"name", tc.name}, {"transport", tc.transport}};
    if (auto m = st.baselineMeta(tc.name, t)) {
      const int64_t ends = m.value().started_at + d_.cfg.baseline_learning.count();
      const bool learning = !m.value().locked && t < ends;
      x["baseline"] = {{"state", learning ? "learning" : "enforcing"}, {"locked", m.value().locked}, {"started_at", m.value().started_at}, {"ends_at", ends}};
      if (auto n = st.baselineSize(tc.name)) x["baseline"]["identities"] = n.value();
    }
    targets.push_back(std::move(x));
  }
  o["targets"] = targets;

  json health = json::array();
  if (auto h = st.collectorHealth(t - 86400)) {
    for (const auto& r : h.value()) {
      if (!me.sees(r.target)) continue;
      const auto it = d_.report_ctx.intervals.find(r.target + "|" + r.collector);
      const bool stale = it != d_.report_ctx.intervals.end() && (r.last_ok == 0 || t - r.last_ok > it->second * 3 + 120);
      health.push_back({{"target", r.target}, {"collector", r.collector}, {"last_ok", r.last_ok}, {"last_error_ts", r.last_error_ts},
                        {"last_error", r.last_error}, {"ok", r.ok_count}, {"errors", r.error_count}, {"stale", stale}});
    }
  }
  o["health"] = health;
  return jsonReply(o);
}

HttpReply WebApi::findings(const Principal& me, const HttpRequest& req) {
  Store& st = *d_.store;
  const std::string status = qget(req.query, "status").empty() ? "open" : qget(req.query, "status");
  const auto all = st.listFindings(status == "all" ? "" : status, 100000);
  if (!all) return error(500, all.error());
  const Severity min = parseSeverity(qget(req.query, "severity")).value_or(Severity::Info);
  const std::string collector = qget(req.query, "collector"), target = qget(req.query, "target"), q = lower(qget(req.query, "q"));
  const bool hide_vulns = qget(req.query, "vulns") == "no";
  const int limit = toInt(req.query, "limit", 200, 1, 1000), offset = toInt(req.query, "offset", 0, 0, 1000000);

  std::vector<std::pair<Severity, json>> rows;
  size_t total = 0;
  for (const auto& f : all.value()) {
    if (!me.sees(f.target)) continue;
    if (!collector.empty() && f.collector != collector) continue;
    if (!target.empty() && f.target != target) continue;
    if (hide_vulns && isVulnFinding(f)) continue;
    auto a = st.latestAssessment(f.id);
    const std::optional<Assessment> as = a && a.value() ? a.value() : std::nullopt;
    const Severity eff = effectiveSeverity(f, as);
    if (eff < min) continue;
    if (!q.empty()) {
      std::string hay = lower(f.rule_id + " " + f.title + " " + f.target + " " + f.stable_key + " " + f.collector);
      for (const auto& t : f.tags) hay += " " + lower(t);
      for (const auto& m : f.mitre) hay += " " + lower(m);
      if (hay.find(q) == std::string::npos) continue;
    }
    ++total;
    rows.emplace_back(eff, findingSummary(f, as));
  }
  std::stable_sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) {
    if (a.first != b.first) return a.first > b.first;
    return a.second["last_seen"].template get<int64_t>() > b.second["last_seen"].template get<int64_t>();
  });
  json items = json::array();
  for (size_t i = static_cast<size_t>(offset); i < rows.size() && items.size() < static_cast<size_t>(limit); ++i) items.push_back(rows[i].second);
  return jsonReply({{"total", total}, {"offset", offset}, {"items", items}});
}

HttpReply WebApi::findingDetail(const Principal& me, int64_t id) {
  Store& st = *d_.store;
  auto f = st.getFinding(id);
  if (!f) return error(500, f.error());
  if (!f.value() || !me.sees(f.value()->target)) return error(404, "no such finding");
  auto a = st.latestAssessment(id);
  const std::optional<Assessment> as = a && a.value() ? a.value() : std::nullopt;
  json j = findingSummary(*f.value(), as);
  j["description"] = f.value()->description;
  j["remediation"] = f.value()->remediation;
  j["evidence"] = f.value()->evidence;
  json drift = json::array();
  for (const auto& d : f.value()->drift) drift.push_back({{"facet", d.facet}, {"key", d.key}});
  j["drift"] = drift;
  json mitre = json::array();
  for (const auto& m : f.value()->mitre) mitre.push_back({{"id", m}, {"name", mitreName(m)}});
  j["mitre_names"] = mitre;
  if (as) j["assessment"] = assessmentJson(*as);
  if (auto inc = st.incidentOfFinding(id); inc && inc.value()) {
    auto row = st.getIncident(*inc.value());
    if (row && row.value() && incidentVisible(me, *row.value())) j["incident_id"] = *inc.value();
  }
  if (f.value()->status == "accepted") {
    if (auto acc = st.acceptanceOf(id); acc && acc.value()) {
      j["acceptance"] = {{"accepted_at", acc.value()->accepted_at}, {"expires_at", acc.value()->expires_at}, {"note", acc.value()->note}};
    }
  }
  return jsonReply(j);
}

// ---- the administrator's decisions --------------------------------------------------------------------------

namespace {
std::vector<int64_t> idsOf(const json& body, size_t max) {
  std::vector<int64_t> ids;
  if (!body.contains("ids") || !body["ids"].is_array()) return ids;
  for (const auto& i : body["ids"]) {
    if (i.is_number_integer() && i.get<int64_t>() > 0 && ids.size() < max && std::find(ids.begin(), ids.end(), i.get<int64_t>()) == ids.end()) ids.push_back(i.get<int64_t>());
  }
  return ids;
}
}  // namespace

HttpReply WebApi::acceptFindings(const Principal& me, const json& body) {
  const auto ids = idsOf(body, 200);
  if (ids.empty()) return error(400, "send \"ids\": [...] (up to 200)");
  std::string note = body.value("note", std::string());
  if (note.size() > 500) note.resize(500);
  const int days = body.contains("days") && body["days"].is_number_integer() ? body["days"].get<int>() : 0;
  if (days < 0 || days > 3650) return error(400, "days must be between 0 (for good) and 3650");
  const int64_t t = now();
  json done = json::array(), failed = json::array();
  for (int64_t id : ids) {
    if (!findingInScope(me, id)) { failed.push_back({{"id", id}, {"error", "no such finding"}}); continue; }
    auto r = d_.store->acceptFinding(id, t, note, days > 0 ? t + days * 86400LL : 0);
    if (r) {
      done.push_back(id);
      spdlog::info("finding #{} accepted as normal from the console{}{}{}", id, me.admin ? std::string() : " by " + me.name, days > 0 ? " for " + std::to_string(days) + " day(s)" : "", note.empty() ? "" : ": " + note);
    } else {
      failed.push_back({{"id", id}, {"error", r.error()}});
    }
  }
  return jsonReply({{"accepted", done}, {"failed", failed}, {"expires_at", days > 0 ? t + days * 86400LL : 0}});
}

HttpReply WebApi::reopenFindings(const Principal& me, const json& body) {
  const auto ids = idsOf(body, 200);
  if (ids.empty()) return error(400, "send \"ids\": [...] (up to 200)");
  const int64_t t = now();
  json done = json::array(), failed = json::array();
  for (int64_t id : ids) {
    if (!findingInScope(me, id)) { failed.push_back({{"id", id}, {"error", "no such finding"}}); continue; }
    auto r = d_.store->reopenFinding(id, t);
    if (r && r.value()) {
      done.push_back(id);
      spdlog::info("finding #{} reopened from the console", id);
    } else {
      failed.push_back({{"id", id}, {"error", r ? "it was not accepted" : r.error()}});
    }
  }
  return jsonReply({{"reopened", done}, {"failed", failed}});
}

HttpReply WebApi::vulns(const Principal& me, const HttpRequest& req) {
  Store& st = *d_.store;
  const auto all = st.listFindings("open", 100000);
  if (!all) return error(500, all.error());
  const std::string q = lower(qget(req.query, "q")), target = qget(req.query, "target"), only = qget(req.query, "only");
  const std::string band = qget(req.query, "band"), package = lower(qget(req.query, "package"));  // band: kev | critical | high | medium | low | unscored
  const int limit = toInt(req.query, "limit", 500, 1, 5000);
  json rows = json::array();
  size_t total = 0;
  std::vector<json> list;
  for (const auto& f : all.value()) {
    if (!isVulnFinding(f)) continue;
    if (!me.sees(f.target)) continue;
    if (!target.empty() && f.target != target) continue;
    const bool kev = hasTag(f, "kev"), recent = hasTag(f, "recent");
    if (only == "kev" && !kev) continue;
    if (only == "recent" && !recent) continue;
    if (only == "fix" && !hasTag(f, "fix_available")) continue;
    if (only == "exposed" && f.evidence.value("exposure", std::string()) != "listening") continue;
    const auto& e = f.evidence;
    if (!band.empty()) {
      const double cv = e.contains("cvss") && e["cvss"].is_number() ? e["cvss"].get<double>() : -1;
      const std::string mine = cv < 0 ? "unscored" : cv >= 9.0 ? "critical" : cv >= 7.0 ? "high" : cv >= 4.0 ? "medium" : "low";  // by score only; "kev" is its own filter
      if (band == "kev" ? !kev : band != mine) continue;
    }
    if (!package.empty() && lower(e.value("package", std::string())).find(package) == std::string::npos) continue;
    const std::string cve = e.value("cve", std::string()), pkg = e.value("package", std::string());
    if (!q.empty() && lower(cve + " " + pkg + " " + e.value("summary", std::string())).find(q) == std::string::npos) continue;
    ++total;
    json cwes = json::array();
    if (e.contains("cwes") && e["cwes"].is_array()) cwes = e["cwes"];
    list.push_back({{"id", f.id}, {"cve", cve}, {"package", pkg}, {"target", f.target}, {"installed", e.value("installed_version", std::string())},
                    {"fixed", e.value("fixed_version", std::string())}, {"cvss", e.value("cvss", json())}, {"kev", kev}, {"recent", recent},
                    {"low_confidence", hasTag(f, "upstream_version_match")}, {"published", e.value("published", std::string())},
                    {"summary", e.value("summary", std::string())}, {"cwes", cwes}, {"rule_id", f.rule_id}, {"severity", toString(f.severity)},
                    {"epss", e.value("epss", json())}, {"priority", e.value("priority", json())}, {"exposure", e.value("exposure", std::string("unknown"))},
                    {"ports", e.value("ports", json::array())}, {"reboot_pending", hasTag(f, "reboot_pending")}});
  }
  std::stable_sort(list.begin(), list.end(), [](const json& a, const json& b) {
    const int pa = a["priority"].is_number() ? a["priority"].get<int>() : -1, pb = b["priority"].is_number() ? b["priority"].get<int>() : -1;
    if (pa != pb) return pa > pb;
    if (a["kev"] != b["kev"]) return a["kev"].get<bool>();
    const double ca = a["cvss"].is_number() ? a["cvss"].get<double>() : -1, cb = b["cvss"].is_number() ? b["cvss"].get<double>() : -1;
    return ca > cb;
  });
  for (size_t i = 0; i < list.size() && i < static_cast<size_t>(limit); ++i) rows.push_back(std::move(list[i]));
  // what each machine's latest matching found in all, against what is listed: the rest is below min_cvss or above max_listed
  json coverage = json::array();
  for (const auto& t : d_.cfg.targets) {
    if (!me.sees(t.name) || (!target.empty() && t.name != target)) continue;
    auto snap = st.latest(t.name, "vulns");
    if (!snap || !snap.value()) continue;
    for (const auto& o : snap.value()->observations) {
      if (o.type != "vuln.summary") continue;
      coverage.push_back({{"target", t.name}, {"matches", o.data.value("matches", 0)}, {"listed", o.data.value("listed", 0)}, {"dropped_by_cap", o.data.value("dropped_by_cap", 0)},
                          {"min_cvss", o.data.value("min_cvss", 0.0)}, {"max_listed", d_.cfg.vuln.max_listed}, {"time", snap.value()->ts}});
    }
  }
  return jsonReply({{"total", total}, {"items", rows}, {"coverage", coverage}});
}

namespace {
json incidentJson(const Store::IncidentRow& i, const std::string& lang) {
  return {{"id", i.id}, {"severity", toString(i.severity)}, {"status", i.status}, {"title", incidentTitle(i.stages, i.targets, lang)}, {"first_ts", i.first_ts},
          {"last_ts", i.last_ts}, {"created_at", i.created_at}, {"targets", i.targets}, {"entities", i.entities}, {"stages", i.stages},
          {"stage_names", [&] {
             json n = json::array();
             for (const auto& s : i.stages) n.push_back(tacticName(s.get<std::string>(), lang));
             return n;
           }()},
          {"finding_ids", i.finding_ids}};
}
}  // namespace

HttpReply WebApi::incidents(const Principal& me) {
  auto list = d_.store->listIncidents("", 100);
  if (!list) return error(500, list.error());
  json items = json::array();
  for (const auto& i : list.value()) if (incidentVisible(me, i)) items.push_back(incidentJson(i, d_.cfg.language));
  return jsonReply({{"items", items}, {"enabled", d_.cfg.analysis.incidents}});
}

HttpReply WebApi::incidentDetail(const Principal& me, int64_t id) {
  auto i = d_.store->getIncident(id);
  if (!i) return error(500, i.error());
  if (!i.value() || !incidentVisible(me, *i.value())) return error(404, "no such incident");
  json j = incidentJson(*i.value(), d_.cfg.language);
  json tl = json::array();
  for (int64_t fid : i.value()->finding_ids) {
    auto f = d_.store->getFinding(fid);
    if (!f || !f.value()) continue;
    auto a = d_.store->latestAssessment(fid);
    tl.push_back(findingSummary(*f.value(), a && a.value() ? a.value() : std::nullopt));
  }
  std::stable_sort(tl.begin(), tl.end(), [](const json& a, const json& b) { return a["first_seen"].get<int64_t>() < b["first_seen"].get<int64_t>(); });
  j["timeline"] = tl;
  return jsonReply(j);
}

HttpReply WebApi::notifications() {
  auto ns = d_.store->listNotifications(60);
  if (!ns) return error(500, ns.error());
  json items = json::array();
  for (const auto& n : ns.value()) {
    items.push_back({{"id", n.id}, {"kind", n.kind}, {"created_at", n.created_at}, {"subject", n.subject}, {"recipients", n.recipients},
                     {"status", n.status}, {"error", n.error}, {"findings", n.finding_ids.size()}, {"summary", n.summary}});
  }
  return jsonReply({{"items", items}});
}

HttpReply WebApi::services(const Principal& me, const HttpRequest& req) {
  const int days = toInt(req.query, "days", 7, 1, 400);
  const std::string target = qget(req.query, "target");
  const int64_t since = now() - days * 86400LL;
  // Totals are kept per machine: a user restricted to some machines gets only the sum of those.
  std::vector<std::string> scope;
  const bool everything = me.admin || me.all_machines;
  if (!everything) {
    for (const auto& tc : d_.cfg.targets) if (me.sees(tc.name) && (target.empty() || target == tc.name)) scope.push_back(tc.name);
  } else {
    scope.push_back(target);  // empty = all targets
  }
  std::map<std::pair<std::string, std::string>, Store::ServiceRow> rows;  // (service, ip)
  std::map<std::pair<std::string, std::string>, Store::ServiceDay> timeline;  // (day, service)
  for (const auto& t : scope) {
    auto part = d_.store->listServices(since, t, 2000);
    if (!part) return error(500, part.error());
    for (auto& r : part.value()) {
      auto [it, fresh] = rows.try_emplace({r.service, r.ip}, r);
      if (fresh) continue;
      auto& m = it->second;
      m.first_ts = std::min(m.first_ts, r.first_ts);
      m.last_ts = std::max(m.last_ts, r.last_ts);
      m.fail += r.fail; m.ok += r.ok; m.odd += r.odd;
      for (auto& x : r.targets) if (std::find(m.targets.begin(), m.targets.end(), x) == m.targets.end()) m.targets.push_back(x);
      for (auto& x : r.users) if (m.users.size() < 12 && std::find(m.users.begin(), m.users.end(), x) == m.users.end()) m.users.push_back(x);
    }
    auto tl = d_.store->serviceTimeline(since, t);
    if (!tl) return error(500, tl.error());
    for (auto& d : tl.value()) {
      auto [it, fresh] = timeline.try_emplace({d.day, d.service}, d);
      if (fresh) continue;
      it->second.fail += d.fail; it->second.ok += d.ok; it->second.odd += d.odd; it->second.addresses += d.addresses;
    }
  }
  std::vector<Store::ServiceRow> list;
  for (auto& kv : rows) list.push_back(std::move(kv.second));
  std::stable_sort(list.begin(), list.end(), [](const auto& a, const auto& b) {
    const int64_t x = a.fail + a.odd + a.ok, y = b.fail + b.odd + b.ok;
    return x != y ? x > y : a.last_ts > b.last_ts;
  });

  json summary = json::object();
  json items = json::array();
  std::map<std::string, size_t> shown;
  for (const auto& r : list) {
    auto& sm = summary[r.service];
    if (sm.is_null()) sm = {{"fail", 0}, {"ok", 0}, {"odd", 0}, {"addresses", 0}, {"external", 0}};
    sm["fail"] = sm["fail"].get<int64_t>() + r.fail;
    sm["ok"] = sm["ok"].get<int64_t>() + r.ok;
    sm["odd"] = sm["odd"].get<int64_t>() + r.odd;
    sm["addresses"] = sm["addresses"].get<int64_t>() + 1;
    const bool is_local = GeoDb::isLocalAddress(r.ip);
    if (!is_local) sm["external"] = sm["external"].get<int64_t>() + 1;
    if (++shown[r.service] > 100) continue;  // the busiest hundred of each service are plenty to read
    // mail/db: a success after failures is the dangerous pattern; the rest is a matter of volume
    const char* risk = (r.ok > 0 && r.fail >= 3 && r.service != "weblogin") ? "critical" : r.fail >= 20 ? "high" : (r.fail > 0 || r.odd > 0) ? "medium" : "low";
    json x = {{"ip", r.ip}, {"service", r.service}, {"local", is_local}, {"fail", r.fail}, {"ok", r.ok}, {"odd", r.odd}, {"first_seen", r.first_ts}, {"last_seen", r.last_ts},
              {"targets", r.targets}, {"users", r.users}, {"risk", risk}};
    if (!is_local && d_.geo) {
      if (const auto g = d_.geo->lookup(r.ip)) {
        x["cc"] = g->cc;
        x["city"] = g->city;
      }
    }
    if (!is_local && d_.asn) {
      if (const auto n = d_.asn->lookup(r.ip)) {
        x["asn"] = n->asn;
        x["org"] = n->org;
        x["hosting"] = n->hosting;
      }
    }
    items.push_back(std::move(x));
  }
  json tl = json::array();
  for (const auto& [k, d] : timeline) tl.push_back({{"day", d.day}, {"service", d.service}, {"fail", d.fail}, {"ok", d.ok}, {"odd", d.odd}, {"addresses", d.addresses}});
  return jsonReply({{"days", days}, {"summary", summary}, {"timeline", tl}, {"items", items}, {"geo", d_.geo && !d_.geo->empty()}});
}

namespace {

bool plausibleAddress(const std::string& ip) {
  if (ip.empty() || ip.size() > 45) return false;
  for (unsigned char c : ip) if (!(std::isxdigit(c) || c == '.' || c == ':')) return false;
  return true;
}

// The service a finding belongs to, from the observation type it came from.
std::string serviceOfObservation(const std::string& t) {
  if (t.rfind("log.auth", 0) == 0) return "ssh";
  if (t.rfind("log.web", 0) == 0) return "web";
  if (t.rfind("log.mail", 0) == 0 || t == "mail.header") return "mail";
  if (t.rfind("log.db", 0) == 0) return "db";
  if (t.rfind("log.dns", 0) == 0) return "dns";
  if (t == "socket.inet") return "outbound";
  return "";
}

bool findingMentions(const Finding& f, const std::string& ip) {
  if (!f.evidence.is_object()) return f.stable_key.find(ip) != std::string::npos;
  for (const char* k : {"src_ip", "remote_addr", "origin_ip"}) {
    if (f.evidence.contains(k) && f.evidence[k].is_string() && f.evidence[k].get<std::string>() == ip) return true;
  }
  return f.stable_key.find(ip) != std::string::npos;
}

}  // namespace

// Everything the agent knows about ONE address, in the scope of the account: who it is, what the threat lists say, what
// it did on which machine and service (by day), the findings and incidents that name it, and a time-ordered list of events.
HttpReply WebApi::address(const Principal& me, const HttpRequest& req) {
  const std::string ip = qget(req.query, "ip");
  if (!plausibleAddress(ip)) return error(400, "ip must be an address");
  const int days = toInt(req.query, "days", 30, 1, 400);
  const int64_t t = now();
  const int64_t since = t - days * 86400LL;
  auto rows = d_.store->activity(since, ip, true, 5000);
  if (!rows) return error(500, rows.error());

  json j = {{"ip", ip}, {"days", days}};
  const bool is_local = GeoDb::isLocalAddress(ip);
  j["local"] = is_local;
  if (!is_local && d_.geo) {
    if (const auto g = d_.geo->lookup(ip)) j["geo"] = {{"cc", g->cc}, {"region", g->region}, {"city", g->city}, {"lat", g->lat}, {"lon", g->lon}};
  }
  if (!is_local && d_.asn) {
    if (const auto n = d_.asn->lookup(ip)) j["network"] = {{"asn", n->asn}, {"org", n->org}, {"hosting", n->hosting}};
  }
  if (!is_local && d_.intel) {
    if (const auto hit = d_.intel->lookup(ip)) j["threat"] = {{"list", hit->list}, {"category", hit->category}};
  }

  std::map<std::string, std::array<int64_t, 3>> per_service, per_target;
  std::map<std::pair<std::string, std::string>, std::array<int64_t, 5>> contact;  // (target, service) -> fail, ok, other, first, last
  std::map<std::pair<std::string, std::string>, std::array<int64_t, 3>> per_day;  // (day, service)
  int64_t first = 0, last = 0, fails = 0, oks = 0;
  for (const auto& r : rows.value()) {
    if (!me.sees(r.target)) continue;
    auto add = [&](std::array<int64_t, 3>& a) { a[0] += r.fail; a[1] += r.ok; a[2] += r.other; };
    add(per_service[r.service]);
    add(per_target[r.target]);
    add(per_day[{r.day, r.service}]);
    auto& c = contact[{r.target, r.service}];
    if (c[3] == 0 || r.first_ts < c[3]) c[3] = r.first_ts;
    c[4] = std::max(c[4], r.last_ts);
    c[0] += r.fail; c[1] += r.ok; c[2] += r.other;
    first = first == 0 ? r.first_ts : std::min(first, r.first_ts);
    last = std::max(last, r.last_ts);
    fails += r.fail;
    oks += r.ok;
  }
  j["first_seen"] = first;
  j["last_seen"] = last;
  j["services"] = json::object();
  for (const auto& [s, a] : per_service) j["services"][s] = {{"fail", a[0]}, {"ok", a[1]}, {"other", a[2]}};
  j["machines"] = json::object();
  for (const auto& [m, a] : per_target) j["machines"][m] = {{"fail", a[0]}, {"ok", a[1]}, {"other", a[2]}};
  j["daily"] = json::array();
  for (const auto& [k, a] : per_day) j["daily"].push_back({{"day", k.first}, {"service", k.second}, {"fail", a[0]}, {"ok", a[1]}, {"other", a[2]}});

  // what it tried: accounts and web requests (kept per machine of the scope)
  std::set<std::string> users;
  json web = json::array();
  for (const auto& tc : d_.cfg.targets) {
    if (!me.sees(tc.name) || !per_target.count(tc.name)) continue;
    if (auto s = d_.store->listSources(since, tc.name, 3000)) {
      for (const auto& r : s.value()) {
        if (r.ip != ip) continue;
        for (const auto& u : r.users) if (users.size() < 20) users.insert(u);
        for (const auto& w : r.web) if (web.size() < 12) web.push_back({{"target", tc.name}, {"status", w.status}, {"method", w.method}, {"path", w.path}, {"categories", w.categories}, {"count", w.count}});
      }
    }
    if (auto s = d_.store->listServices(since, tc.name, 2000)) {
      for (const auto& r : s.value()) if (r.ip == ip) for (const auto& u : r.users) if (users.size() < 20) users.insert(u);
    }
  }
  j["users"] = users;
  j["web"] = web;

  // findings and incidents that name the address
  json findings = json::array();
  std::set<int64_t> ids;
  json events = json::array();
  if (auto all = d_.store->listFindings("", 20000)) {
    for (const auto& f : all.value()) {
      if (!me.sees(f.target) || !findingMentions(f, ip)) continue;
      ids.insert(f.id);
      auto a = d_.store->latestAssessment(f.id);
      if (findings.size() < 40) findings.push_back(findingSummary(f, a && a.value() ? a.value() : std::nullopt));
      events.push_back({{"ts", f.first_seen}, {"kind", "finding"}, {"target", f.target}, {"service", serviceOfObservation(f.obs_type)}, {"title", f.title},
                        {"rule", f.rule_id}, {"severity", toString(effectiveSeverity(f, a && a.value() ? a.value() : std::nullopt))}, {"finding_id", f.id}});
    }
  }
  j["findings"] = findings;
  json incs = json::array();
  if (auto all = d_.store->listIncidents("", 500)) {
    for (const auto& i : all.value()) {
      if (!incidentVisible(me, i)) continue;
      bool hit = std::any_of(i.finding_ids.begin(), i.finding_ids.end(), [&](int64_t id) { return ids.count(id) > 0; });
      for (const auto& e : i.entities) if (e.is_object() && e.value("value", std::string()) == ip) hit = true;
      if (!hit || incs.size() >= 10) continue;
      incs.push_back({{"id", i.id}, {"title", i.title}, {"severity", toString(i.severity)}, {"status", i.status}, {"first_ts", i.first_ts}, {"last_ts", i.last_ts}, {"targets", i.targets}});
      events.push_back({{"ts", i.first_ts}, {"kind", "incident"}, {"target", i.targets.empty() ? json("") : i.targets[0]}, {"service", ""}, {"title", i.title}, {"severity", toString(i.severity)}, {"incident_id", i.id}});
    }
  }
  j["incidents"] = incs;
  for (const auto& [k, c] : contact) {
    events.push_back({{"ts", c[3]}, {"kind", "first_contact"}, {"target", k.first}, {"service", k.second}, {"fail", c[0]}, {"ok", c[1]}, {"other", c[2]}});
    if (c[4] > c[3] + 3600) events.push_back({{"ts", c[4]}, {"kind", "last_contact"}, {"target", k.first}, {"service", k.second}});
  }
  std::stable_sort(events.begin(), events.end(), [](const json& a, const json& b) { return a.value("ts", int64_t(0)) < b.value("ts", int64_t(0)); });
  j["events"] = events;

  // verdict in words the console can show: the pattern, not a score
  std::string risk = "low", why = "";
  if (oks > 0 && fails >= 3) { risk = "critical"; why = "success_after_failures"; }
  else if (j.contains("threat") && oks > 0) { risk = "critical"; why = "listed_success"; }
  else if (j.contains("threat")) { risk = "high"; why = "listed"; }
  else if (fails >= 20) { risk = "high"; why = "persistent"; }
  else if (fails > 0 || !findings.empty()) { risk = "medium"; why = "probing"; }
  j["risk"] = risk;
  j["why"] = why;
  return jsonReply(j);
}

// Addresses -> services -> machines: who is working against what, in the scope of the account.
HttpReply WebApi::graph(const Principal& me, const HttpRequest& req) {
  const int days = toInt(req.query, "days", 7, 1, 90);
  const std::string target = qget(req.query, "target");
  const int64_t t = now();
  auto rows = d_.store->activity(t - days * 86400LL, "", false, 20000);
  if (!rows) return error(500, rows.error());
  struct Node { int64_t fail = 0, ok = 0, other = 0, last = 0; std::set<std::string> machines, services; };
  std::map<std::string, Node> ips;
  for (const auto& r : rows.value()) {
    if (!me.sees(r.target) || (!target.empty() && r.target != target) || GeoDb::isLocalAddress(r.ip)) continue;
    auto& n = ips[r.ip];
    n.fail += r.fail; n.ok += r.ok; n.other += r.other;
    n.last = std::max(n.last, r.last_ts);
    n.machines.insert(r.target);
    n.services.insert(r.service);
  }
  // which addresses matter most: a success after failures, a threat-list hit, then volume
  auto score = [&](const std::string& ip, const Node& n) {
    double s = static_cast<double>(n.fail + n.ok * 3 + n.other / 4);
    if (n.ok > 0 && n.fail >= 3) s += 1e6;
    if (d_.intel && d_.intel->lookup(ip)) s += 1e5;
    s += static_cast<double>(n.services.size() + n.machines.size()) * 50;
    return s;
  };
  std::vector<std::pair<double, std::string>> order;
  for (const auto& [ip, n] : ips) order.emplace_back(score(ip, n), ip);
  std::sort(order.begin(), order.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
  const size_t kMax = 24;
  std::set<std::string> keep;
  json nodes = json::array();
  for (size_t i = 0; i < order.size() && i < kMax; ++i) {
    const std::string& ip = order[i].second;
    const Node& n = ips[ip];
    keep.insert(ip);
    json x = {{"ip", ip}, {"fail", n.fail}, {"ok", n.ok}, {"other", n.other}, {"last_seen", n.last}, {"machines", n.machines.size()}, {"services", n.services.size()}};
    if (d_.geo) if (const auto g = d_.geo->lookup(ip)) x["cc"] = g->cc;
    if (d_.asn) if (const auto a = d_.asn->lookup(ip)) { x["org"] = a->org; x["hosting"] = a->hosting; }
    if (d_.intel) if (const auto hit = d_.intel->lookup(ip)) x["threat"] = {{"list", hit->list}, {"category", hit->category}};
    x["risk"] = (n.ok > 0 && n.fail >= 3) || x.contains("threat") ? (n.ok > 0 ? "critical" : "high") : n.fail >= 20 ? "high" : n.fail > 0 ? "medium" : "low";
    nodes.push_back(std::move(x));
  }
  json edges = json::array();
  std::set<std::string> services, machines;
  for (const auto& r : rows.value()) {
    if (!keep.count(r.ip) || !me.sees(r.target) || (!target.empty() && r.target != target)) continue;
    edges.push_back({{"ip", r.ip}, {"service", r.service}, {"target", r.target}, {"fail", r.fail}, {"ok", r.ok}, {"other", r.other}});
    services.insert(r.service);
    machines.insert(r.target);
  }
  json ms = json::array();
  std::map<std::string, size_t> open_by_target;
  if (auto open = d_.store->listFindings("open", 100000)) for (const auto& f : open.value()) ++open_by_target[f.target];
  for (const auto& m : machines) ms.push_back({{"name", m}, {"open", open_by_target[m]}});
  json incs = json::array();
  if (auto all = d_.store->listIncidents("open", 200)) {
    for (const auto& i : all.value()) {
      if (!incidentVisible(me, i)) continue;
      for (const auto& e : i.entities) {
        const std::string v = e.is_object() ? e.value("value", std::string()) : std::string();
        if (keep.count(v)) incs.push_back({{"id", i.id}, {"ip", v}, {"title", i.title}, {"severity", toString(i.severity)}});
      }
    }
  }
  return jsonReply({{"days", days}, {"addresses", nodes}, {"edges", edges}, {"services", services}, {"machines", ms}, {"incidents", incs}, {"total_addresses", ips.size()}});
}

HttpReply WebApi::sources(const Principal& me, const HttpRequest& req) {
  const int days = toInt(req.query, "days", 7, 0, 3650);  // 0 = everything
  const std::string target = qget(req.query, "target");
  const int64_t t = now();
  const int64_t since = days == 0 ? 0 : t - days * 86400LL;
  Result<std::vector<Store::SourceRow>> rows = std::vector<Store::SourceRow>{};
  if (me.admin || me.all_machines) {
    rows = d_.store->listSources(since, target, 3000);
  } else {
    // Totals are kept per machine: ask for each machine of the scope and add them up, so a user never sees the counts of the others.
    std::map<std::string, Store::SourceRow> merged;
    for (const auto& tc : d_.cfg.targets) {
      if (!me.sees(tc.name) || (!target.empty() && target != tc.name)) continue;
      auto part = d_.store->listSources(since, tc.name, 3000);
      if (!part) return error(500, part.error());
      for (auto& r : part.value()) {
        auto [it, fresh] = merged.try_emplace(r.ip, r);
        if (fresh) continue;
        auto& m = it->second;
        m.first_ts = std::min(m.first_ts, r.first_ts);
        m.last_ts = std::max(m.last_ts, r.last_ts);
        m.ssh_fail += r.ssh_fail; m.ssh_ok += r.ssh_ok; m.scans += r.scans; m.web_hits += r.web_hits; m.web_4xx += r.web_4xx;
        for (auto& x : r.targets) if (std::find(m.targets.begin(), m.targets.end(), x) == m.targets.end()) m.targets.push_back(x);
        for (auto& x : r.users) if (m.users.size() < 12 && std::find(m.users.begin(), m.users.end(), x) == m.users.end()) m.users.push_back(x);
        for (auto& w : r.web) {  // same request on several machines: one row, counts added
          auto same = std::find_if(m.web.begin(), m.web.end(), [&](const Store::WebSample& s) { return s.status == w.status && s.method == w.method && s.path == w.path; });
          if (same != m.web.end()) same->count += w.count; else m.web.push_back(w);
        }
        std::stable_sort(m.web.begin(), m.web.end(), [](const auto& a, const auto& b) { return a.count > b.count; });
        if (m.web.size() > Store::kSourceWebSamples) m.web.resize(Store::kSourceWebSamples);
      }
    }
    std::vector<Store::SourceRow> list;
    for (auto& kv : merged) list.push_back(std::move(kv.second));
    const auto total = [](const Store::SourceRow& r) { return r.ssh_fail + r.ssh_ok + r.scans + r.web_hits + r.web_4xx; };
    std::stable_sort(list.begin(), list.end(), [&](const auto& a, const auto& b) { return total(a) != total(b) ? total(a) > total(b) : a.last_ts > b.last_ts; });
    if (list.size() > 3000) list.resize(3000);
    rows = std::move(list);
  }
  if (!rows) return error(500, rows.error());

  json items = json::array();
  std::map<std::string, std::pair<size_t, int64_t>> countries;  // cc -> (addresses, attempts)
  size_t located = 0, local = 0;
  int64_t attempts_total = 0;
  for (const auto& r : rows.value()) {
    const int64_t attempts = r.ssh_fail + r.ssh_ok + r.scans + r.web_hits + r.web_4xx;
    attempts_total += attempts;
    const bool is_local = GeoDb::isLocalAddress(r.ip);
    std::optional<GeoPoint> g;
    if (!is_local && d_.geo) g = d_.geo->lookup(r.ip);
    // Success after repeated failures is the dangerous pattern; the others are noise of different loudness.
    const char* risk = (r.ssh_ok > 0 && r.ssh_fail >= 3) ? "critical" : r.ssh_fail >= 8 ? "high" : (r.ssh_fail > 0 || r.scans > 0 || r.web_hits > 0) ? "medium" : "low";
    json x = {{"ip", r.ip}, {"local", is_local}, {"ssh_fail", r.ssh_fail}, {"ssh_ok", r.ssh_ok}, {"scans", r.scans}, {"web_hits", r.web_hits}, {"web_4xx", r.web_4xx},
              {"attempts", attempts}, {"first_seen", r.first_ts}, {"last_seen", r.last_ts}, {"targets", r.targets}, {"users", r.users}, {"risk", risk}};
    x["web"] = json::array();
    for (const auto& w : r.web) x["web"].push_back({{"status", w.status}, {"method", w.method}, {"path", w.path}, {"ua", w.ua}, {"categories", w.categories}, {"count", w.count}});
    if (g) {
      x["cc"] = g->cc;
      x["region"] = g->region;
      x["city"] = g->city;
      x["lat"] = g->lat;
      x["lon"] = g->lon;
      ++located;
      auto& c = countries[g->cc];
      ++c.first;
      c.second += attempts;
    }
    if (!is_local && d_.asn) {
      if (const auto n = d_.asn->lookup(r.ip)) {
        x["asn"] = n->asn;
        x["org"] = n->org;
        x["hosting"] = n->hosting;
      }
    }
    if (is_local) ++local;
    items.push_back(std::move(x));
  }
  json by_country = json::array();
  std::vector<std::pair<std::string, std::pair<size_t, int64_t>>> cs(countries.begin(), countries.end());
  std::sort(cs.begin(), cs.end(), [](const auto& a, const auto& b) { return a.second.second > b.second.second; });
  for (size_t i = 0; i < cs.size() && i < 15; ++i) by_country.push_back({{"cc", cs[i].first}, {"addresses", cs[i].second.first}, {"attempts", cs[i].second.second}});

  json geo = {{"available", d_.geo && !d_.geo->empty()}, {"asn_available", d_.asn && !d_.asn->empty()}};
  if (d_.geo && !d_.geo->empty()) {
    if (const auto b = d_.geo->meta("built_at")) geo["built_at"] = std::stoll(*b);
    geo["source"] = d_.geo->meta("source").value_or("");
  }
  return jsonReply({{"days", days}, {"geo", geo}, {"addresses", items.size()}, {"located", located}, {"local", local}, {"attempts", attempts_total},
                    {"by_country", by_country}, {"items", items}});
}

// ---- jobs -----------------------------------------------------------------------------------

std::string WebApi::newJob(const std::string& kind, const std::string& owner) {
  std::lock_guard<std::mutex> lock(mu_);
  Job j;
  j.id = std::to_string(now()) + "-" + std::to_string(++counter_);
  j.kind = kind;
  j.owner = owner;
  j.started = now();
  job_order_.push_back(j.id);
  jobs_[j.id] = j;
  while (job_order_.size() > 30) {
    jobs_.erase(job_order_.front());
    job_order_.pop_front();
  }
  ++running_;
  return j.id;
}

void WebApi::finishJob(const std::string& id, json result, const std::string& error_text) {
  std::lock_guard<std::mutex> lock(mu_);
  --running_;
  const auto it = jobs_.find(id);
  if (it == jobs_.end()) return;
  it->second.finished = now();
  it->second.state = error_text.empty() ? "done" : "error";
  it->second.result = std::move(result);
  it->second.error = error_text;
}

HttpReply WebApi::jobStatus(const Principal& me, const std::string& id) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = jobs_.find(id);
  if (it == jobs_.end() || (!me.admin && it->second.owner != me.name)) return error(404, "no such job");
  const Job& j = it->second;
  json o = {{"id", j.id}, {"kind", j.kind}, {"state", j.state}, {"started", j.started}, {"finished", j.finished}};
  if (j.state == "done") o["result"] = j.result;
  if (j.state == "error") o["error"] = j.error;
  return jsonReply(o);
}

HttpReply WebApi::startAnalysis(const Principal& me, const json& body) {
  if (!d_.llm) return error(503, "the language model is not configured (llm.enabled: false)");
  Store& st = *d_.store;
  std::vector<Finding> fs;
  std::set<int64_t> seen;
  if (body.contains("ids") && body["ids"].is_array()) {
    for (const auto& id : body["ids"]) {
      if (!id.is_number_integer() || fs.size() >= kMaxAnalysisFindings || !seen.insert(id.get<int64_t>()).second) continue;
      auto f = st.getFinding(id.get<int64_t>());
      if (f && f.value() && me.sees(f.value()->target)) fs.push_back(*f.value());
    }
  } else if (body.contains("filter") && body["filter"].is_object()) {
    const json& fl = body["filter"];
    const Severity min = parseSeverity(fl.value("min_severity", std::string("low"))).value_or(Severity::Low);
    auto all = st.listFindings("open", 100000);
    if (!all) return error(500, all.error());
    std::vector<Finding> pick;
    for (auto& f : all.value()) {
      if (!me.sees(f.target)) continue;
      if (fl.contains("target") && fl["target"].is_string() && !fl["target"].get<std::string>().empty() && f.target != fl["target"].get<std::string>()) continue;
      if (fl.contains("collector") && fl["collector"].is_string() && !fl["collector"].get<std::string>().empty() && f.collector != fl["collector"].get<std::string>()) continue;
      if (f.severity < min) continue;
      pick.push_back(std::move(f));
    }
    std::stable_sort(pick.begin(), pick.end(), [](const Finding& a, const Finding& b) { return a.severity != b.severity ? a.severity > b.severity : a.last_seen > b.last_seen; });
    for (auto& f : pick) if (fs.size() < kMaxAnalysisFindings) fs.push_back(std::move(f));
  }
  if (fs.empty()) return error(400, "no finding selected (send \"ids\": [...] or a \"filter\")");
  std::string question = body.value("question", std::string());
  if (question.size() > 1500) question.resize(1500);

  {
    std::lock_guard<std::mutex> lock(mu_);
    if (running_ >= kMaxRunningJobs) return error(429, "too many analyses running: wait for one to finish");
  }
  const std::string id = newJob("analysis", me.name);
  std::lock_guard<std::mutex> lock(mu_);
  threads_.emplace_back([this, id, fs = std::move(fs), question = std::move(question)]() mutable { runAnalysis(id, std::move(fs), std::move(question)); });
  return jsonReply({{"job", id}}, 202);
}

void WebApi::runAnalysis(const std::string& id, std::vector<Finding> findings, std::string question) {
  std::lock_guard<std::mutex> llm_lock(llm_mu_);
  ReasonerOptions opts = d_.llm_options;
  if (!question.empty()) {
    if (!opts.admin_focus.empty()) opts.admin_focus += "\n";
    opts.admin_focus += "The administrator asks a specific question about these findings. Answer it in the summary field, based only on the "
                        "evidence, and keep assessing every finding as usual. Question: " + question;
  }
  Reasoner reasoner(*d_.llm, opts);
  std::map<std::string, std::vector<Finding>> by_target;
  for (auto& f : findings) by_target[f.target].push_back(std::move(f));

  json out = json::array();
  std::string last_error;
  for (auto& [target, fs] : by_target) {
    auto r = reasoner.analyze(target, std::move(fs), buildHostContext(*d_.store, target));
    if (!r) { last_error = r.error(); continue; }
    for (auto& a : r.value()) {
      d_.store->saveAnalysis(a);
      json assessments = json::array();
      for (const auto& as : a.assessments) {
        json x = assessmentJson(as);
        x["finding_id"] = as.finding_id;
        assessments.push_back(std::move(x));
      }
      json corr = json::array();
      for (const auto& c : a.correlations) corr.push_back(correlationJson(c));
      out.push_back({{"target", a.target}, {"summary", a.summary}, {"overall_risk", toString(a.overall_risk)}, {"model", a.model},
                     {"assessments", assessments}, {"correlations", corr}});
    }
  }
  if (out.empty()) finishJob(id, {}, last_error.empty() ? "no analysis produced" : last_error);
  else finishJob(id, {{"analyses", out}}, "");
}

HttpReply WebApi::startReport(const Principal& me, const json& body) {
  const std::string kind = body.value("kind", std::string("digest"));
  if (kind != "digest" && kind != "alert") return error(400, "kind must be digest or alert");
  const int hours = std::max(1, std::min(24 * 30, body.value("hours", 24)));
  const bool synth = body.value("synthesize", false);
  if (synth && !d_.llm) return error(503, "the language model is not configured (llm.enabled: false)");
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (running_ >= kMaxRunningJobs) return error(429, "too many jobs running: wait for one to finish");
  }
  const std::string id = newJob("report", me.name);
  std::lock_guard<std::mutex> lock(mu_);
  threads_.emplace_back([this, id, kind, hours, synth, me] { runReport(id, kind, hours, synth, me); });
  return jsonReply({{"job", id}}, 202);
}

void WebApi::runReport(const std::string& id, std::string kind, int hours, bool synthesize, Principal me) {
  Store& st = *d_.store;
  const int64_t t = now();
  ReportContext ctx = d_.report_ctx;
  if (!(me.admin || me.all_machines)) ctx.visible = [me](const std::string& target) { return me.sees(target); };
  Result<Report> rep = err("unreachable");
  if (kind == "digest") {
    rep = buildDigestReport(st, t - hours * 3600LL, t, *parseSeverity(d_.cfg.alerting.digest_min_severity), ctx);
  } else {
    const Severity thr = *parseSeverity(d_.cfg.alerting.min_severity);
    auto open = st.listFindings("open", 100000);
    if (!open) { finishJob(id, {}, open.error()); return; }
    std::vector<Finding> pick;
    for (auto& f : open.value()) {
      if (ctx.visible && !ctx.visible(f.target)) continue;
      auto a = st.latestAssessment(f.id);
      if (isVulnFinding(f) && hasTag(f, "established")) continue;
      if (effectiveSeverity(f, a && a.value() ? a.value() : std::nullopt) >= thr) pick.push_back(std::move(f));
    }
    rep = buildAlertReport(st, pick, ctx, t);
  }
  if (!rep) { finishJob(id, {}, rep.error()); return; }
  Report r = std::move(rep.value());
  if (synthesize && (!r.items.empty() || !r.vuln_items.empty() || !r.carry_over.empty())) {
    std::lock_guard<std::mutex> llm_lock(llm_mu_);
    Reasoner reasoner(*d_.llm, d_.llm_options);
    r.synthesis = makeSynthesizer(reasoner, st)(r);
    if (!r.synthesis) {
      finishJob(id, {}, "the model did not produce the AI report (unreachable or unusable reply); see the agent log");
      return;
    }
  }
  finishJob(id, {{"subject", reportSubject(r)}, {"html", renderHtml(r)}, {"text", renderText(r)}, {"with_ai", r.synthesis.has_value()},
                 {"items", r.items.size()}, {"vulns", r.vuln_items.size() + r.omitted_vulns}}, "");
}

// ---- settings: exclusion filters, pauses, information, reset -----------------------------------------------

namespace {
json exclusionJson(const Exclusion& x, int64_t now) {
  return {{"id", x.id}, {"kind", x.kind}, {"pattern", x.pattern}, {"target", x.target}, {"note", x.note}, {"created_at", x.created_at},
          {"expires_at", x.expires_at}, {"active", x.expires_at == 0 || x.expires_at > now}};
}
}  // namespace

HttpReply WebApi::settings() {
  Store& st = *d_.store;
  const int64_t t = now();
  json o = json::object();
  json ex = json::array();
  if (auto l = st.listExclusions(false, t)) for (const auto& x : l.value()) ex.push_back(exclusionJson(x, t));
  o["exclusions"] = ex;
  o["kinds"] = exclusionKinds();
  json targets = json::array();
  for (const auto& tc : d_.cfg.targets) targets.push_back({{"name", tc.name}, {"transport", tc.transport}, {"group", tc.group}});
  o["targets"] = targets;
  int64_t mail_until = 0;
  if (auto p = st.getMeta("mail_pause_until"); p && p.value()) mail_until = std::atoll(p.value()->c_str());
  bool llm_paused = false;
  if (auto p = st.getMeta("llm_paused"); p && p.value()) llm_paused = *p.value() == "1";
  o["pause"] = {{"mail_until", mail_until > t ? mail_until : 0}, {"llm_paused", llm_paused}};
  const auto& a = d_.cfg.alerting;
  json rows = json::array();
  if (auto c = st.tableCounts()) for (const auto& [name, n] : c.value()) rows.push_back({{"table", name}, {"rows", n}});
  o["info"] = {{"version", d_.version},
               {"host", d_.report_ctx.host_label},
               {"language", d_.cfg.language},
               {"state_dir", d_.cfg.state_dir},
               {"retention_days", d_.cfg.retention_days},
               {"alerting", {{"min_severity", a.min_severity}, {"digest_enabled", a.digest_enabled}, {"digest_min_severity", a.digest_min_severity},
                             {"digest_at", a.digest_at}, {"digest_every_s", a.digest_every.count()}, {"max_per_hour", a.max_per_hour}, {"recipients", a.recipients}}},
               {"llm", {{"enabled", d_.cfg.llm.enabled}, {"usable", d_.llm != nullptr}, {"url", d_.cfg.llm.url}, {"model", d_.cfg.llm.model}}},
               {"vuln_enabled", d_.cfg.vuln.enabled},
               {"db", {{"path", st.path()}, {"size_bytes", st.fileSize()}, {"tables", rows}}}};
  return jsonReply(o);
}

namespace {
// Validates one filter and fills `out`; returns the error text, or "" when fine.
std::string buildExclusion(const json& b, const std::vector<TargetConfig>& targets, int64_t now, Exclusion& out) {
  if (!b.is_object()) return "not an object";
  out.kind = b.value("kind", std::string());
  auto pat = normalizeExclusionPattern(out.kind, b.value("pattern", std::string()));
  if (!pat) return pat.error();
  out.pattern = pat.value();
  out.target = b.contains("target") && b["target"].is_string() ? b["target"].get<std::string>() : "";
  if (!out.target.empty() && std::none_of(targets.begin(), targets.end(), [&](const TargetConfig& t) { return t.name == out.target; })) return "unknown machine: " + out.target;
  out.note = b.value("note", std::string());
  if (out.note.size() > 300) out.note.resize(300);
  const int days = b.contains("days") && b["days"].is_number_integer() ? b["days"].get<int>() : 0;
  if (days < 0 || days > 3650) return "days must be between 0 (never expires) and 3650";
  out.created_at = now;
  out.expires_at = days > 0 ? now + days * 86400LL : 0;
  return "";
}
}  // namespace

HttpReply WebApi::addExclusion(const json& body) {
  Exclusion x;
  if (const std::string e = buildExclusion(body, d_.cfg.targets, now(), x); !e.empty()) return error(400, e);
  auto id = d_.store->addExclusion(x);
  if (!id) return error(500, id.error());
  x.id = id.value();
  // What is open and now excluded is closed at once; if the filter is removed later it comes back at the next collection.
  size_t closed = 0;
  if (auto r = d_.store->resolveExcluded(ExclusionSet({x}), now())) closed = r.value();
  spdlog::info("exclusion #{} added from the console: {} '{}'{}{}: {} open finding(s) closed", x.id, x.kind, x.pattern, x.target.empty() ? "" : " on " + x.target,
               x.note.empty() ? "" : " (" + x.note + ")", closed);
  return jsonReply({{"id", x.id}, {"pattern", x.pattern}, {"closed", closed}});
}

HttpReply WebApi::importExclusions(const json& body) {
  if (!body.contains("items") || !body["items"].is_array()) return error(400, "send \"items\": [...]");
  if (body["items"].size() > 200) return error(400, "at most 200 filters at a time");
  json rejected = json::array();
  size_t added = 0, closed = 0, index = 0;
  for (const auto& it : body["items"]) {
    Exclusion x;
    json copy = it;
    if (copy.is_object() && !copy.contains("days") && copy.contains("expires_at") && copy["expires_at"].is_number_integer() && copy["expires_at"].get<int64_t>() > now())
      copy["days"] = static_cast<int>((copy["expires_at"].get<int64_t>() - now() + 86399) / 86400);  // an exported filter keeps its remaining time
    if (copy.is_object() && copy.contains("expires_at") && copy["expires_at"].is_number_integer() && copy["expires_at"].get<int64_t>() > 0 && copy["expires_at"].get<int64_t>() <= now()) {
      rejected.push_back({{"index", index++}, {"error", "already expired"}});
      continue;
    }
    if (const std::string e = buildExclusion(copy, d_.cfg.targets, now(), x); !e.empty()) {
      rejected.push_back({{"index", index++}, {"error", e}});
      continue;
    }
    ++index;
    auto id = d_.store->addExclusion(x);
    if (!id) { rejected.push_back({{"index", index - 1}, {"error", id.error()}}); continue; }
    x.id = id.value();
    ++added;
    if (auto r = d_.store->resolveExcluded(ExclusionSet({x}), now())) closed += r.value();
  }
  spdlog::info("{} exclusion(s) imported from the console, {} rejected, {} open finding(s) closed", added, rejected.size(), closed);
  return jsonReply({{"added", added}, {"rejected", rejected}, {"closed", closed}});
}

HttpReply WebApi::deleteExclusion(const json& body) {
  if (!body.contains("id") || !body["id"].is_number_integer()) return error(400, "send \"id\"");
  auto r = d_.store->deleteExclusion(body["id"].get<int64_t>());
  if (!r) return error(500, r.error());
  if (!r.value()) return error(404, "no such filter");
  spdlog::info("exclusion #{} removed from the console", body["id"].get<int64_t>());
  return jsonReply({{"deleted", body["id"]}});
}

HttpReply WebApi::setPause(const json& body) {
  Store& st = *d_.store;
  json out = json::object();
  if (body.contains("mail_hours")) {
    if (!body["mail_hours"].is_number_integer() || body["mail_hours"].get<int>() < 0 || body["mail_hours"].get<int>() > 24 * 30) return error(400, "mail_hours must be between 0 (resume) and 720");
    const int h = body["mail_hours"].get<int>();
    const int64_t until = h > 0 ? now() + h * 3600LL : 0;
    if (auto r = st.setMeta("mail_pause_until", std::to_string(until)); !r) return error(500, r.error());
    if (h > 0) spdlog::info("mails paused from the console for {} hour(s)", h);
    else spdlog::info("mails resumed from the console");
    out["mail_until"] = until;
  }
  if (body.contains("llm_paused")) {
    if (!body["llm_paused"].is_boolean()) return error(400, "llm_paused must be true or false");
    if (auto r = st.setMeta("llm_paused", body["llm_paused"].get<bool>() ? "1" : "0"); !r) return error(500, r.error());
    spdlog::info("AI assessment of new findings {} from the console", body["llm_paused"].get<bool>() ? "paused" : "resumed");
    out["llm_paused"] = body["llm_paused"];
  }
  if (out.empty()) return error(400, "send mail_hours and/or llm_paused");
  return jsonReply(out);
}

HttpReply WebApi::resetAll(const json& body) {
  if (body.value("confirm", std::string()) != "RESET") return error(400, "the reset needs the confirmation word RESET");
  const bool keep = body.value("keep_exclusions", false);
  spdlog::warn("TOTAL RESET requested from the console{}", keep ? " (filters kept)" : "");
  auto r = d_.store->resetAll(keep, now());
  if (!r) {
    spdlog::error("reset failed: {}", r.error());
    return error(500, r.error());
  }
  spdlog::warn("TOTAL RESET done: {} row(s) deleted, copy saved to '{}'", r.value().rows_deleted, r.value().backup_path);
  return jsonReply({{"rows_deleted", r.value().rows_deleted}, {"backup_path", r.value().backup_path}, {"kept_exclusions", keep}});
}

// ---- "ask the agent" --------------------------------------------------------------------------------------

HttpReply WebApi::startAsk(const Principal& me, const json& body) {
  if (!d_.llm) return error(503, "the language model is not configured (llm.enabled: false)");
  std::string question = body.value("question", std::string());
  while (!question.empty() && std::isspace(static_cast<unsigned char>(question.back()))) question.pop_back();
  if (question.empty()) return error(400, "write a question");
  if (question.size() > 600) return error(400, "the question is too long (600 characters at most)");
  std::string target = body.contains("target") && body["target"].is_string() ? body["target"].get<std::string>() : "";
  if (!target.empty()) {
    const bool known = std::any_of(d_.cfg.targets.begin(), d_.cfg.targets.end(), [&](const TargetConfig& t) { return t.name == target; });
    if (!known) return error(400, "unknown target");
    if (!me.sees(target)) return error(403, "this machine is outside your scope");
  }
  const bool scoped = !(me.admin || me.all_machines);
  std::vector<std::string> scope;
  if (scoped) for (const auto& tc : d_.cfg.targets) if (me.sees(tc.name)) scope.push_back(tc.name);
  const int hours = body.contains("hours") && body["hours"].is_number_integer() ? std::max(0, std::min(90 * 24, body["hours"].get<int>())) : 0;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (running_ >= kMaxRunningJobs) return error(429, "too many jobs running: wait for one to finish");
  }
  const std::string id = newJob("ask", me.name);
  std::lock_guard<std::mutex> lock(mu_);
  threads_.emplace_back([this, id, question = std::move(question), target = std::move(target), hours, scoped, scope = std::move(scope)]() mutable { runAsk(id, std::move(question), std::move(target), hours, scoped, std::move(scope)); });
  return jsonReply({{"job", id}}, 202);
}

void WebApi::runAsk(const std::string& id, std::string question, std::string target, int hours, bool scoped, std::vector<std::string> scope) {
  std::lock_guard<std::mutex> llm_lock(llm_mu_);
  const int64_t t = now();
  const std::string lang = askLanguage(question, d_.cfg.language);
  std::vector<std::string> configured;
  if (scoped) configured = scope;
  else for (const auto& tc : d_.cfg.targets) configured.push_back(tc.name);
  const std::vector<std::string> targets = !target.empty() ? std::vector<std::string>{target} : askTargets(question, configured);
  AskWindow window = parseAskWindow(question, t, lang);
  if (hours > 0) {
    window.from = t - hours * 3600LL;
    window.to = t;
    window.detected = true;
    window.label = lang == "en" ? "the last " + std::to_string(hours) + " hours (chosen in the console)" : "le ultime " + std::to_string(hours) + " ore (scelte nella console)";
  }
  spdlog::info("console question ({} chars) about {}: {}", question.size(), targets.empty() ? std::string("all machines") : targets.front() + (targets.size() > 1 ? ",..." : ""), window.label);
  const AskContext ctx = gatherAskContext(*d_.store, targets, configured, window, scoped, d_.asn);

  Reasoner reasoner(*d_.llm, d_.llm_options);
  auto ans = reasoner.ask({question, ctx.facts, ctx.finding_ids}, lang == "en" ? "english" : "italiano");
  if (!ans) { finishJob(id, {}, ans.error()); return; }
  json cited = json::array();
  for (int64_t fid : ans.value().finding_ids) {
    auto f = d_.store->getFinding(fid);
    if (f && f.value()) cited.push_back({{"id", fid}, {"title", f.value()->title}, {"severity", toString(f.value()->severity)}, {"target", f.value()->target}, {"status", f.value()->status}});
  }
  finishJob(id, {{"answer", ans.value().answer}, {"data_gaps", ans.value().data_gaps}, {"findings", cited}, {"model", ans.value().model},
                 {"period", {{"from", ctx.window.from}, {"to", ctx.window.to}, {"label", ctx.window.label}, {"detected", ctx.window.detected}}},
                 {"machines", ctx.targets}, {"counts", ctx.facts["counts"]}, {"findings_shown", ctx.findings_shown}, {"findings_total", ctx.findings_total}}, "");
}

}  // namespace agent
