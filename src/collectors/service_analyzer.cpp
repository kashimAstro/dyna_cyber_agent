#include "collectors/service_analyzer.h"

#include <algorithm>
#include <ctime>

#include "core/util.h"

namespace agent {
namespace {

constexpr size_t kMapCap = 5000;  // distinct keys per map: a log gone wild must not eat the memory

std::string dayOf(int64_t ts) {
  const std::time_t t = static_cast<std::time_t>(ts);
  std::tm tm{};
  gmtime_r(&t, &tm);
  char b[16];
  std::strftime(b, sizeof(b), "%Y-%m-%d", &tm);
  return b;
}

std::string clip(const std::string& s, size_t n) { return s.size() > n ? util::toValidUtf8(s.substr(0, n)) + "..." : util::toValidUtf8(s); }

std::string orUnknown(const std::string& ip) { return ip.empty() ? "unknown" : ip; }

bool longName(const std::string& name) {
  if (name.size() >= 100) return true;
  size_t label = 0;
  for (char c : name) {
    if (c == '.') label = 0;
    else if (++label >= 40) return true;
  }
  return false;
}

}  // namespace

void ServiceAnalyzer::noteSource(const std::string& ip, const std::string& service, int64_t fail, int64_t ok, int64_t odd, const std::string& user) {
  if (ip.empty()) return;
  if (sources_.size() >= kMapCap && !sources_.count(ip)) return;
  auto& a = sources_[ip][service];
  a.fail += fail;
  a.ok += ok;
  a.odd += odd;
  if (!user.empty() && a.users.size() < 10) a.users.insert(clip(user, 40));
}

void ServiceAnalyzer::prune(int64_t now) {
  auto purge = [&](auto& m) {
    for (auto it = m.begin(); it != m.end();) {
      auto& q = it->second;
      while (!q.empty() && q.front().ts < now - o_.window_seconds) q.pop_front();
      it = q.empty() ? m.erase(it) : std::next(it);
    }
  };
  purge(mail_fail_);
  purge(db_fail_);
  for (auto* m : {&db_syntax_, &dns_odd_}) {
    for (auto it = m->begin(); it != m->end();) {
      auto& q = it->second;
      while (!q.empty() && q.front() < now - o_.window_seconds) q.pop_front();
      it = q.empty() ? m->erase(it) : std::next(it);
    }
  }
}

// ---- mail --------------------------------------------------------------------------------------------------------------
void ServiceAnalyzer::feedMail(const std::vector<std::string>& lines, int64_t now) {
  for (const auto& line : lines) {
    const auto sl = parseSyslogLine(line);
    if (!sl) continue;
    const auto ev = parseMailLine(*sl);
    if (!ev) continue;
    const bool external = !isPrivateIp(ev->src_ip);
    switch (ev->kind) {
      case MailEvent::Kind::LoginFail: {
        const std::string key = ev->proto + "|" + ev->src_ip;
        if (mail_fail_.size() < kMapCap || mail_fail_.count(key)) {
          mail_fail_[key].push_back({now, ev->user});
          new_mail_fail_.insert(key);
        }
        noteSource(ev->src_ip, "mail", 1, 0, 0, ev->user);
        break;
      }
      case MailEvent::Kind::LoginOk: {
        noteSource(ev->src_ip, "mail", 0, 1, 0, ev->user);
        const auto f = mail_fail_.find(ev->proto + "|" + ev->src_ip);
        if (f != mail_fail_.end() && f->second.size() >= 3) mail_success_after_[ev->proto + "|" + ev->src_ip] = ev->user;
        if (!external) break;  // only logins from outside are worth a line each
        const std::string key = ev->user + "|" + ev->src_ip + "|" + ev->proto;
        if (mail_login_.size() < kMapCap || mail_login_.count(key)) {
          auto& l = mail_login_[key];
          l.user = ev->user;
          l.ip = ev->src_ip;
          l.proto = ev->proto;
          ++l.count;
        }
        break;
      }
      case MailEvent::Kind::Reject:
        if (mail_reject_.size() < kMapCap || mail_reject_.count(ev->src_ip)) ++mail_reject_[ev->src_ip][ev->reason];
        noteSource(ev->src_ip, "mail", 0, 0, 1);
        break;
      case MailEvent::Kind::AuthCheck: {
        const std::string key = ev->reason + "|" + ev->src_ip + "|" + ev->domain;
        if (mail_check_.size() < kMapCap || mail_check_.count(key)) {
          auto& c = mail_check_[key];
          c.reason = ev->reason;
          c.ip = ev->src_ip;
          c.domain = ev->domain;
          ++c.count;
        }
        if (!ev->src_ip.empty()) noteSource(ev->src_ip, "mail", 0, 0, 1);
        break;
      }
    }
  }
  prune(now);
}

// ---- databases ---------------------------------------------------------------------------------------------------------
void ServiceAnalyzer::feedDb(const std::string& engine, const std::vector<std::string>& lines, int64_t now) {
  for (const auto& line : lines) {
    const auto ev = parseDbLine(engine, line);
    if (!ev) continue;
    const std::string ip = ev->src_ip;
    switch (ev->kind) {
      case DbEvent::Kind::AuthFail: {
        const std::string key = engine + "|" + orUnknown(ip);
        if (db_fail_.size() < kMapCap || db_fail_.count(key)) {
          db_fail_[key].push_back({now, ev->user});
          new_db_fail_.insert(key);
        }
        noteSource(ip, "db", 1, 0, 0, ev->user);
        break;
      }
      case DbEvent::Kind::Probe: {
        const std::string key = engine + "|" + orUnknown(ip) + "|" + ev->reason;
        if (db_probe_.size() < kMapCap || db_probe_.count(key)) ++db_probe_[key];
        noteSource(ip, "db", 0, 0, 1);
        break;
      }
      case DbEvent::Kind::SyntaxError: {
        const std::string key = engine + "|" + orUnknown(ip);
        last_syntax_[engine] = ip;
        if (db_syntax_.size() < kMapCap || db_syntax_.count(key)) {
          db_syntax_[key].push_back(now);
          new_db_syntax_.insert(key);
        }
        break;
      }
      case DbEvent::Kind::Statement: {
        const auto cats = classifySqlStatement(ev->statement);
        if (cats.empty()) break;
        const std::string sip = last_syntax_.count(engine) ? last_syntax_[engine] : std::string();
        const std::string key = engine + "|" + orUnknown(sip);
        if (db_inject_.size() >= kMapCap && !db_inject_.count(key)) break;
        auto& i = db_inject_[key];
        i.engine = engine;
        i.ip = sip;
        if (i.sample.empty()) i.sample = sqlShape(ev->statement, 160);
        for (const auto& c : cats) ++i.cats[c];
        ++i.count;
        noteSource(sip, "db", 0, 0, 1);
        break;
      }
    }
  }
  prune(now);
}

// ---- DNS ---------------------------------------------------------------------------------------------------------------
void ServiceAnalyzer::feedDns(const std::vector<std::string>& lines, int64_t now) {
  for (const auto& line : lines) {
    const auto sl = parseSyslogLine(line);
    if (!sl) continue;
    const auto ev = parseDnsLine(*sl);
    if (!ev) continue;
    if (ev->kind == DnsEvent::Kind::Anomaly) {
      const std::string key = ev->reason + "|" + ev->program;
      if (dns_anomaly_.size() >= 200 && !dns_anomaly_.count(key)) continue;
      auto& a = dns_anomaly_[key];
      a.reason = ev->reason;
      a.program = ev->program;
      if (a.sample.empty()) a.sample = clip(ev->detail, 160);
      if (!ev->client.empty() && a.clients.size() < 10) a.clients.insert(ev->client);
      ++a.count;
      if (!ev->client.empty()) noteSource(ev->client, "dns", 0, 0, 1);
      continue;
    }
    if (dns_client_.size() >= kMapCap && !dns_client_.count(ev->client)) continue;
    auto& c = dns_client_[ev->client];
    ++c.queries;
    const bool any = ev->qtype == "ANY";
    if (any) ++c.any;
    if (longName(ev->name) || ev->qtype == "NULL") {
      dns_odd_[ev->client].push_back(now);
      new_dns_odd_.insert(ev->client);
      if (c.sample.empty()) c.sample = clip(ev->name, 100);
    }
  }
  prune(now);
}

// ---- results -----------------------------------------------------------------------------------------------------------
std::vector<Observation> ServiceAnalyzer::drain(int64_t now, std::vector<std::string>* warnings) {
  std::vector<Observation> out;
  const std::string day = dayOf(now);

  // mail brute force (and the "it worked after all those failures" case)
  for (const auto& key : new_mail_fail_) {
    const auto it = mail_fail_.find(key);
    if (it == mail_fail_.end()) continue;
    const auto& q = it->second;
    const bool success = mail_success_after_.count(key) > 0;
    if (q.size() < static_cast<size_t>(o_.bruteforce_threshold) && !success) continue;
    const size_t bar = key.find('|');
    const std::string proto = key.substr(0, bar), ip = key.substr(bar + 1);
    std::set<std::string> users;
    for (const auto& f : q) if (!f.user.empty()) users.insert(f.user);
    Observation o;
    o.type = "log.mail.bruteforce";
    o.key = "mailbf|" + key + "|" + day;
    if (!isPrivateIp(ip)) o.tags.push_back("external_ip");
    if (users.size() >= 5) o.tags.push_back("many_users");
    if (success) o.tags.push_back("success_after_failures");
    nlohmann::json ul = nlohmann::json::array();
    for (const auto& u : users) if (ul.size() < 10) ul.push_back(u);
    o.data = {{"src_ip", ip}, {"protocol", proto}, {"failures", q.size()}, {"distinct_users", users.size()}, {"users", ul}, {"window_s", o_.window_seconds}, {"day", day}};
    if (success) o.data["success_user"] = mail_success_after_[key];
    out.push_back(std::move(o));
  }

  for (const auto& [key, l] : mail_login_) {
    Observation o;
    o.type = "log.mail.login";
    o.key = "maillogin|" + key;
    o.tags.push_back("external_ip");
    o.data = {{"user", l.user}, {"src_ip", l.ip}, {"protocol", l.proto}, {"count", l.count}};
    out.push_back(std::move(o));
  }

  for (const auto& [ip, reasons] : mail_reject_) {
    int64_t total = 0;
    for (const auto& [r, n] : reasons) total += n;
    if (total < o_.reject_threshold) continue;
    Observation o;
    o.type = "log.mail.abuse";
    o.key = "mailabuse|" + ip + "|" + day;
    if (!isPrivateIp(ip)) o.tags.push_back("external_ip");
    nlohmann::json rj = nlohmann::json::object();
    for (const auto& [r, n] : reasons) {
      rj[r] = n;
      if (r == "relay_denied") o.tags.push_back("relay_attempt");
      if (r == "user_unknown") o.tags.push_back("address_harvesting");
      if (r == "rbl") o.tags.push_back("listed_sender");
    }
    o.data = {{"src_ip", ip}, {"rejected", total}, {"reasons", rj}, {"day", day}};
    out.push_back(std::move(o));
  }

  for (const auto& [key, c] : mail_check_) {
    Observation o;
    o.type = "log.mail.authcheck";
    o.key = "mailauth|" + key + "|" + day;
    o.tags.push_back(c.reason);
    if (!c.ip.empty() && !isPrivateIp(c.ip)) o.tags.push_back("external_ip");
    o.data = {{"check", c.reason}, {"src_ip", c.ip}, {"domain", c.domain}, {"count", c.count}, {"day", day}};
    out.push_back(std::move(o));
  }

  // databases
  for (const auto& key : new_db_fail_) {
    const auto it = db_fail_.find(key);
    if (it == db_fail_.end() || it->second.size() < static_cast<size_t>(o_.bruteforce_threshold)) continue;
    const size_t bar = key.find('|');
    const std::string engine = key.substr(0, bar), ip = key.substr(bar + 1);
    std::set<std::string> users;
    for (const auto& f : it->second) if (!f.user.empty()) users.insert(f.user);
    Observation o;
    o.type = "log.db.bruteforce";
    o.key = "dbbf|" + key + "|" + day;
    if (ip != "unknown" && !isPrivateIp(ip)) o.tags.push_back("external_ip");
    if (users.count("root") || users.count("postgres") || users.count("admin") || users.count("sa")) o.tags.push_back("admin_targeted");
    if (users.size() >= 5) o.tags.push_back("many_users");
    nlohmann::json ul = nlohmann::json::array();
    for (const auto& u : users) if (ul.size() < 10) ul.push_back(u);
    o.data = {{"engine", engine}, {"src_ip", ip == "unknown" ? std::string() : ip}, {"failures", it->second.size()}, {"distinct_users", users.size()}, {"users", ul},
              {"window_s", o_.window_seconds}, {"day", day}};
    out.push_back(std::move(o));
  }
  for (const auto& [key, n] : db_probe_) {
    const auto p = util::split(key, '|');
    if (p.size() != 3) continue;
    Observation o;
    o.type = "log.db.probe";
    o.key = "dbprobe|" + key + "|" + day;
    if (p[1] != "unknown" && !isPrivateIp(p[1])) o.tags.push_back("external_ip");
    o.tags.push_back(p[2]);
    o.data = {{"engine", p[0]}, {"src_ip", p[1] == "unknown" ? std::string() : p[1]}, {"reason", p[2]}, {"count", n}, {"day", day}};
    out.push_back(std::move(o));
  }
  std::set<std::string> reported_inject;
  for (const auto& [key, i] : db_inject_) {
    Observation o;
    o.type = "log.db.injection";
    o.key = "dbinj|" + key + "|" + day;
    if (!i.ip.empty() && !isPrivateIp(i.ip)) o.tags.push_back("external_ip");
    nlohmann::json cj = nlohmann::json::object();
    for (const auto& [c, n] : i.cats) {
      cj[c] = n;
      o.tags.push_back(c);
    }
    o.data = {{"engine", i.engine}, {"src_ip", i.ip}, {"statements", i.count}, {"categories", cj}, {"sample", i.sample}, {"day", day}};
    out.push_back(std::move(o));
    reported_inject.insert(key);
  }
  for (const auto& key : new_db_syntax_) {
    const auto it = db_syntax_.find(key);
    if (it == db_syntax_.end() || it->second.size() < static_cast<size_t>(o_.syntax_error_threshold) || reported_inject.count(key)) continue;
    const size_t bar = key.find('|');
    const std::string ip = key.substr(bar + 1);
    Observation o;
    o.type = "log.db.injection";
    o.key = "dbinj|" + key + "|" + day;
    o.tags.push_back("many_syntax_errors");
    if (ip != "unknown" && !isPrivateIp(ip)) o.tags.push_back("external_ip");
    o.data = {{"engine", key.substr(0, bar)}, {"src_ip", ip == "unknown" ? std::string() : ip}, {"statements", it->second.size()}, {"categories", nlohmann::json::object()},
              {"sample", ""}, {"day", day}};
    out.push_back(std::move(o));
  }

  // DNS
  for (const auto& [key, a] : dns_anomaly_) {
    Observation o;
    o.type = "log.dns.anomaly";
    o.key = "dnsanom|" + key + "|" + day;
    o.tags.push_back(a.reason);
    nlohmann::json cl = nlohmann::json::array();
    for (const auto& c : a.clients) cl.push_back(c);
    o.data = {{"reason", a.reason}, {"program", a.program}, {"count", a.count}, {"sample", a.sample}, {"clients", cl}, {"day", day}};
    out.push_back(std::move(o));
  }
  for (const auto& client : new_dns_odd_) {
    const auto it = dns_odd_.find(client);
    if (it == dns_odd_.end() || it->second.size() < static_cast<size_t>(o_.dns_tunnel_threshold)) continue;
    Observation o;
    o.type = "log.dns.anomaly";
    o.key = "dnstunnel|" + client + "|" + day;
    o.tags.push_back("tunnel_hint");
    const auto& c = dns_client_[client];
    o.data = {{"reason", "tunnel_hint"}, {"program", ""}, {"count", it->second.size()}, {"sample", c.sample}, {"clients", nlohmann::json::array({client})}, {"day", day}};
    noteSource(client, "dns", 0, 0, static_cast<int64_t>(it->second.size()));
    out.push_back(std::move(o));
  }
  for (const auto& [client, c] : dns_client_) {
    if (c.any < 50) continue;  // thousands of ANY queries from one client: used to amplify attacks
    Observation o;
    o.type = "log.dns.anomaly";
    o.key = "dnsany|" + client + "|" + day;
    o.tags.push_back("amplification_hint");
    o.data = {{"reason", "amplification_hint"}, {"program", ""}, {"count", c.any}, {"sample", ""}, {"clients", nlohmann::json::array({client})}, {"day", day}};
    out.push_back(std::move(o));
  }

  new_mail_fail_.clear();
  mail_success_after_.clear();
  mail_login_.clear();
  mail_reject_.clear();
  mail_check_.clear();
  new_db_fail_.clear();
  db_probe_.clear();
  db_inject_.clear();
  new_db_syntax_.clear();
  last_syntax_.clear();
  dns_anomaly_.clear();
  new_dns_odd_.clear();
  dns_client_.clear();

  if (out.size() > o_.max_observations) {
    if (warnings) warnings->push_back(std::to_string(out.size() - o_.max_observations) + " service log event(s) dropped: more than " + std::to_string(o_.max_observations) + " in one cycle");
    out.resize(o_.max_observations);
  }

  // per address and service: counters since the previous drain (the busiest first)
  std::vector<std::pair<std::string, std::string>> order;
  for (const auto& [ip, m] : sources_) for (const auto& [svc, a] : m) order.emplace_back(ip, svc);
  std::sort(order.begin(), order.end(), [&](const auto& x, const auto& y) {
    const auto n = [&](const auto& k) { const auto& a = sources_.at(k.first).at(k.second); return a.fail + a.ok + a.odd; };
    return n(x) > n(y);
  });
  if (order.size() > o_.max_sources) {
    if (warnings) warnings->push_back(std::to_string(order.size() - o_.max_sources) + " service source(s) not tracked: more than " + std::to_string(o_.max_sources) + " in one cycle");
    order.resize(o_.max_sources);
  }
  for (const auto& [ip, svc] : order) {
    const auto& a = sources_.at(ip).at(svc);
    Observation o;
    o.type = "log.svc_source";
    o.key = "svcsource|" + svc + "|" + ip;
    nlohmann::json ul = nlohmann::json::array();
    for (const auto& u : a.users) ul.push_back(u);
    o.data = {{"src_ip", ip}, {"service", svc}, {"fail", a.fail}, {"ok", a.ok}, {"odd", a.odd}, {"users", ul}, {"day", day}};
    out.push_back(std::move(o));
  }
  sources_.clear();
  prune(now);
  return out;
}

}  // namespace agent
