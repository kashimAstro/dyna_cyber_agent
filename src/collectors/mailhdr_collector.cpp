#include "collectors/mailhdr_collector.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <map>
#include <set>

#include "collectors/log_parsers.h"
#include "collectors/mail_headers.h"
#include "core/util.h"

namespace agent {
namespace {

bool wild(const std::string& p, const std::string& s) {
  size_t pi = 0, si = 0, star = std::string::npos, mark = 0;
  while (si < s.size()) {
    if (pi < p.size() && (p[pi] == '?' || p[pi] == s[si])) { ++pi; ++si; }
    else if (pi < p.size() && p[pi] == '*') { star = pi++; mark = si; }
    else if (star != std::string::npos) { pi = star + 1; si = ++mark; }
    else return false;
  }
  while (pi < p.size() && p[pi] == '*') ++pi;
  return pi == p.size();
}

std::string dayOf(int64_t ts) {
  const std::time_t t = static_cast<std::time_t>(ts);
  std::tm tm{};
  gmtime_r(&t, &tm);
  char b[16];
  std::strftime(b, sizeof(b), "%Y-%m-%d", &tm);
  return b;
}

// Maildir file names start with the delivery time in seconds: "1700000000.M1P2.host,S=1000:2,S"
std::optional<int64_t> deliveryTime(const std::string& name) {
  const size_t dot = name.find('.');
  if (dot == std::string::npos || dot == 0 || dot > 12) return std::nullopt;
  const auto n = util::parseUint(name.substr(0, dot));
  if (!n) return std::nullopt;
  return static_cast<int64_t>(*n);
}

bool strongTag(const std::string& t) {
  return t == "spoofs_own_domain" || t == "lookalike_domain" || t == "display_name_spoof" || t == "origin_ip_mismatch" || t == "idn_domain";
}

}  // namespace

// Expands a pattern such as /var/vmail/*/*/Maildir/new component by component (wildcards allowed anywhere), listing only directories.
std::vector<std::string> MailHeaderCollector::expandDirs(ITransport& t) {
  std::vector<std::string> out;
  for (const auto& pattern : opts_.mail_dirs) {
    std::vector<std::string> cur = {""};
    for (const auto& comp : util::split(pattern, '/')) {
      if (comp.empty()) continue;
      std::vector<std::string> next;
      for (const auto& base : cur) {
        if (comp.find_first_of("*?") == std::string::npos) {
          next.push_back(base + "/" + comp);
          continue;
        }
        if (const auto d = t.listDir(base.empty() ? "/" : base)) {
          for (const auto& e : d.value()) if (e.is_dir && wild(comp, e.name)) next.push_back(base + "/" + e.name);
        }
        if (next.size() > kMaxDirs * 4) break;
      }
      cur = std::move(next);
      if (cur.size() > kMaxDirs * 4) cur.resize(kMaxDirs * 4);
    }
    for (auto& d : cur) out.push_back(std::move(d));
  }
  std::sort(out.begin(), out.end());
  out.erase(std::unique(out.begin(), out.end()), out.end());
  if (out.size() > kMaxDirs) out.resize(kMaxDirs);
  return out;
}

Result<CollectOutput> MailHeaderCollector::collect(ITransport& t) {
  CollectOutput out;
  if (opts_.mail_dirs.empty()) return out;
  const int64_t now = clock_ ? clock_() : std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
  auto load = [&](const std::string& k) -> std::optional<std::string> {
    if (opts_.state) return opts_.state->get(k);
    const auto it = mem_state_.find(k);
    return it == mem_state_.end() ? std::nullopt : std::optional<std::string>(it->second);
  };
  auto save = [&](const std::string& k, const std::string& v) {
    if (opts_.state) opts_.state->set(k, v);
    else mem_state_[k] = v;
  };

  const auto dirs = expandDirs(t);
  if (dirs.empty()) {
    out.warnings.push_back("mail_dirs matched no directory");
    return out;
  }
  std::vector<ReadOp> stats;
  for (const auto& d : dirs) stats.push_back(ReadOp::stat(d));
  const auto sres = t.bulk(stats);

  // 1. directories whose content changed since the last run (state: "mtime;cursor", cursor = delivery time of the last message seen)
  struct Todo { std::string dir; int64_t cursor = 0; int64_t mtime = 0; };
  std::vector<Todo> todo;
  for (size_t i = 0; i < dirs.size(); ++i) {
    if (!sres[i].ok) {
      out.warnings.push_back("mail directory not readable: " + dirs[i] + " (" + sres[i].error.substr(0, 60) + ")");
      continue;
    }
    const std::string key = "mailhdr|" + opts_.target + "|" + dirs[i];
    const auto st = load(key);
    const int64_t mtime = sres[i].info.mtime;
    if (!st) {  // first sight: start from now, never replay a mailbox
      save(key, std::to_string(mtime) + ";" + std::to_string(now));
      continue;
    }
    const auto f = util::split(*st, ';');
    const int64_t last_mtime = f.size() == 2 ? static_cast<int64_t>(util::parseUint(f[0]).value_or(0)) : 0;
    const int64_t cursor = f.size() == 2 ? static_cast<int64_t>(util::parseUint(f[1]).value_or(0)) : now;
    if (mtime == last_mtime) continue;
    todo.push_back({dirs[i], cursor, mtime});
  }

  // 2. list them, pick the new messages (oldest first, so the cursor only moves forward and nothing is skipped)
  struct Msg { std::string path, dir; int64_t ts = 0; };
  std::vector<Msg> msgs;
  std::map<std::string, int64_t> new_cursor;
  if (!todo.empty()) {
    std::vector<ReadOp> lists;
    for (const auto& d : todo) lists.push_back(ReadOp::list(d.dir));
    const auto lres = t.bulk(lists);
    for (size_t i = 0; i < todo.size(); ++i) {
      new_cursor[todo[i].dir] = todo[i].cursor;
      if (!lres[i].ok) continue;
      std::vector<Msg> mine;
      for (const auto& e : lres[i].entries) {
        if (e.is_dir) continue;
        const auto ts = deliveryTime(e.name);
        if (ts && *ts > todo[i].cursor) mine.push_back({todo[i].dir + "/" + e.name, todo[i].dir, *ts});
      }
      std::sort(mine.begin(), mine.end(), [](const Msg& a, const Msg& b) { return a.ts < b.ts; });
      if (mine.size() > 400) {  // a flood: only the freshest are worth reading
        out.warnings.push_back("mail: " + std::to_string(mine.size() - 400) + " message(s) skipped in " + todo[i].dir + " (more than 400 since the last run)");
        new_cursor[todo[i].dir] = mine[mine.size() - 401].ts;
        mine.erase(mine.begin(), mine.end() - 400);
      }
      for (auto& m : mine) msgs.push_back(std::move(m));
    }
  }
  std::stable_sort(msgs.begin(), msgs.end(), [](const Msg& a, const Msg& b) { return a.ts < b.ts; });
  size_t inspected = 0;
  if (msgs.size() > kMaxPerRun) msgs.resize(kMaxPerRun);  // the rest waits: the cursor stops at the last message read

  // 3. read the first bytes of each and judge the headers
  struct Agg { Observation obs; int64_t count = 0; };
  std::map<std::string, Agg> agg;
  int64_t flagged = 0;
  if (!msgs.empty()) {
    std::vector<ReadOp> reads;
    for (const auto& m : msgs) reads.push_back(ReadOp::tail(m.path, 0, kHeaderBytes));
    const auto rres = t.bulk(reads);
    const std::string day = dayOf(now);
    for (size_t i = 0; i < msgs.size(); ++i) {
      if (!rres[i].ok) continue;  // moved by the mail client in the meantime: it was seen by someone, but is no longer ours to read
      new_cursor[msgs[i].dir] = std::max(new_cursor[msgs[i].dir], msgs[i].ts);
      ++inspected;
      const MailVerdict v = analyzeMailHeaders(rres[i].tail.data, opts_.mail_domains);
      bool interesting = false;
      for (const auto& tg : v.tags) interesting |= strongTag(tg);
      const bool bec = std::find(v.tags.begin(), v.tags.end(), "reply_to_mismatch") != v.tags.end() &&
                       (std::find(v.tags.begin(), v.tags.end(), "from_returnpath_mismatch") != v.tags.end() || v.spf == "fail" || v.dmarc == "fail" || v.dkim == "fail");
      if (!interesting && !bec) continue;
      ++flagged;
      std::vector<std::string> sorted = v.tags;
      std::sort(sorted.begin(), sorted.end());
      std::string tagkey;
      for (const auto& tg : sorted) tagkey += tg + ",";
      const std::string mailbox = msgs[i].dir.size() > 4 && util::endsWith(msgs[i].dir, "/new") ? msgs[i].dir.substr(0, msgs[i].dir.size() - 4) : msgs[i].dir;
      const std::string key = "mailhdr|" + v.from_domain + "|" + v.origin_ip + "|" + mailbox + "|" + tagkey + "|" + day;
      auto it = agg.find(key);
      if (it == agg.end()) {
        Agg a;
        a.obs.type = "mail.header";
        a.obs.key = key;
        a.obs.tags = v.tags;
        if (bec) a.obs.tags.push_back("reply_chain_mismatch");
        if (!v.origin_ip.empty() && !isPrivateIp(v.origin_ip)) a.obs.tags.push_back("external_ip");
        a.obs.data = {{"mailbox", mailbox}, {"from_address", v.from_address}, {"from_domain", v.from_domain}, {"return_path_domain", v.return_domain}, {"reply_to_domain", v.reply_domain},
                      {"origin_ip", v.origin_ip}, {"x_originating_ip", v.x_origin_ip}, {"spf", v.spf}, {"dkim", v.dkim}, {"dmarc", v.dmarc}, {"hops", v.hops}, {"day", day}};
        it = agg.emplace(key, std::move(a)).first;
      }
      ++it->second.count;
    }
  }
  for (auto& [k, a] : agg) {
    a.obs.data["count"] = a.count;
    out.observations.push_back(std::move(a.obs));
  }
  Observation sum;
  sum.type = "mail.summary";
  sum.key = "summary";
  sum.data = {{"mailboxes", dirs.size()}, {"inspected", inspected}, {"flagged", flagged}};
  out.observations.push_back(std::move(sum));

  // 4. remember how far we got (the directory's mtime only when everything it had was read)
  for (const auto& d : todo) {
    const bool backlog = msgs.size() >= kMaxPerRun;  // more may be waiting: look at the directory again next time
    save("mailhdr|" + opts_.target + "|" + d.dir, std::to_string(backlog ? 0 : d.mtime) + ";" + std::to_string(new_cursor.count(d.dir) ? new_cursor[d.dir] : d.cursor));
  }
  return out;
}

}  // namespace agent
