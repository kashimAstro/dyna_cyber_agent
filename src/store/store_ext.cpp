// Store methods added with the correlation features (package events, incidents, logins, connections).
// Kept apart from store.cpp so that file stays about snapshots, baselines and findings.
#include <sqlite3.h>

#include <algorithm>
#include <filesystem>
#include <set>

#include "store/store.h"

namespace agent {
namespace {

struct Stmt {
  sqlite3_stmt* s = nullptr;
  Stmt(sqlite3* db, const char* sql) { sqlite3_prepare_v2(db, sql, -1, &s, nullptr); }
  ~Stmt() { sqlite3_finalize(s); }
  Stmt(const Stmt&) = delete;
  Stmt& operator=(const Stmt&) = delete;
  void text(int i, const std::string& v) { sqlite3_bind_text(s, i, v.data(), static_cast<int>(v.size()), SQLITE_TRANSIENT); }
};

const char* col(sqlite3_stmt* s, int i) {
  const auto* t = sqlite3_column_text(s, i);
  return t ? reinterpret_cast<const char*>(t) : "";
}

constexpr size_t kMaxPathsPerPackage = 600;

}  // namespace

const char* storeExtSchema() {
  return R"(
CREATE TABLE IF NOT EXISTS pkg_events (
  id INTEGER PRIMARY KEY,
  target TEXT NOT NULL,
  ts INTEGER NOT NULL,
  package TEXT NOT NULL,
  kind TEXT NOT NULL,
  old_version TEXT NOT NULL DEFAULT '',
  new_version TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_pkg_events ON pkg_events(target, ts);
CREATE TABLE IF NOT EXISTS pkg_files (
  target TEXT NOT NULL,
  path TEXT NOT NULL,
  package TEXT NOT NULL,
  changed_at INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (target, path)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_pkg_files_pkg ON pkg_files(target, package);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  first_ts INTEGER NOT NULL,
  last_ts INTEGER NOT NULL,
  severity INTEGER NOT NULL,
  title TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  targets TEXT NOT NULL DEFAULT '[]',
  entities TEXT NOT NULL DEFAULT '[]',
  stages TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS incident_findings (
  finding_id INTEGER PRIMARY KEY,
  incident_id INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incident_findings ON incident_findings(incident_id);
CREATE TABLE IF NOT EXISTS login_history (
  id INTEGER PRIMARY KEY,
  target TEXT NOT NULL,
  user TEXT NOT NULL,
  ts INTEGER NOT NULL,
  ip TEXT NOT NULL,
  cc TEXT NOT NULL DEFAULT '',
  lat REAL NOT NULL DEFAULT 0,
  lon REAL NOT NULL DEFAULT 0,
  located INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_login_history ON login_history(user, ts);
CREATE TABLE IF NOT EXISTS conn_events (
  target TEXT NOT NULL,
  dest TEXT NOT NULL,
  port INTEGER NOT NULL,
  comm TEXT NOT NULL DEFAULT '',
  ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_conn_events ON conn_events(target, dest, port, ts);
CREATE TABLE IF NOT EXISTS web_users (
  name TEXT PRIMARY KEY,
  role TEXT NOT NULL,
  all_machines INTEGER NOT NULL DEFAULT 1,
  machines TEXT NOT NULL DEFAULT '[]',
  password_hash TEXT NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_login INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS exclusions (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL,
  pattern TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL DEFAULT 0,
  UNIQUE (kind, pattern, target)
);
CREATE TABLE IF NOT EXISTS acceptances (
  finding_id INTEGER PRIMARY KEY,
  accepted_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT '',
  added TEXT NOT NULL DEFAULT '[]'
);
)";
}

Result<std::optional<int64_t>> Store::firstSeenOf(const std::string& fingerprint) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt q(db_, "SELECT first_seen FROM findings WHERE fingerprint=?");
  q.text(1, fingerprint);
  const int rc = sqlite3_step(q.s);
  if (rc == SQLITE_DONE) return std::optional<int64_t>{};
  if (rc != SQLITE_ROW) return err(std::string("first_seen: ") + dbError(db_));
  return std::optional<int64_t>(sqlite3_column_int64(q.s, 0));
}

Result<bool> Store::integrityFlagged(const std::string& target, const std::string& path) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt q(db_, "SELECT 1 FROM findings WHERE target=? AND collector='integrity' AND status='open' AND instr(details, ?) > 0 LIMIT 1");
  q.text(1, target);
  q.text(2, nlohmann::json(path).dump());  // the path as it appears inside the stored JSON, quotes included
  const int rc = sqlite3_step(q.s);
  if (rc == SQLITE_ROW) return true;
  if (rc == SQLITE_DONE) return false;
  return err(std::string("integrity lookup: ") + dbError(db_));
}

// ---- packages ---------------------------------------------------------------------------------------------------

Result<bool> Store::recordPackageData(const std::string& target, const std::vector<PackageEvent>& events, const std::vector<PackageFiles>& files) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  if (events.empty() && files.empty()) return true;
  if (auto r = exec("BEGIN IMMEDIATE"); !r) return err(r.error());
  auto fail = [this](const std::string& m) {
    const std::string e = dbError(db_);
    exec("ROLLBACK");
    return err(m + ": " + e);
  };
  Stmt ev(db_, "INSERT INTO pkg_events(target,ts,package,kind,old_version,new_version) VALUES(?,?,?,?,?,?)");
  for (const auto& e : events) {
    sqlite3_reset(ev.s);
    ev.text(1, target);
    sqlite3_bind_int64(ev.s, 2, e.ts);
    ev.text(3, e.package);
    ev.text(4, e.kind);
    ev.text(5, e.old_version);
    ev.text(6, e.new_version);
    if (sqlite3_step(ev.s) != SQLITE_DONE) return fail("insert package event");
  }
  Stmt del(db_, "DELETE FROM pkg_files WHERE target=? AND package=?");
  Stmt ins(db_, "INSERT OR REPLACE INTO pkg_files(target,path,package,changed_at) VALUES(?,?,?,?)");
  for (const auto& f : files) {
    sqlite3_reset(del.s);
    del.text(1, target);
    del.text(2, f.package);
    if (sqlite3_step(del.s) != SQLITE_DONE) return fail("clear package files");
    size_t n = 0;
    for (const auto& p : f.paths) {
      if (++n > kMaxPathsPerPackage) break;
      sqlite3_reset(ins.s);
      ins.text(1, target);
      ins.text(2, p);
      ins.text(3, f.package);
      sqlite3_bind_int64(ins.s, 4, f.ts);
      if (sqlite3_step(ins.s) != SQLITE_DONE) return fail("insert package file");
    }
  }
  return exec("COMMIT");
}

Result<std::optional<Store::PackageOwner>> Store::packageOwning(const std::string& target, const std::string& path) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt q(db_, "SELECT package, changed_at FROM pkg_files WHERE target=? AND path=?");
  q.text(1, target);
  q.text(2, path);
  const int rc = sqlite3_step(q.s);
  if (rc == SQLITE_DONE) return std::optional<PackageOwner>{};
  if (rc != SQLITE_ROW) return err(std::string("package owner: ") + dbError(db_));
  return std::optional<PackageOwner>(PackageOwner{col(q.s, 0), sqlite3_column_int64(q.s, 1)});
}

Result<std::optional<Store::PackageEvent>> Store::lastPackageEvent(const std::string& target, const std::string& package) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt q(db_, "SELECT ts,package,kind,old_version,new_version FROM pkg_events WHERE target=? AND package=? ORDER BY ts DESC, id DESC LIMIT 1");
  q.text(1, target);
  q.text(2, package);
  const int rc = sqlite3_step(q.s);
  if (rc == SQLITE_DONE) return std::optional<PackageEvent>{};
  if (rc != SQLITE_ROW) return err(std::string("last package event: ") + dbError(db_));
  return std::optional<PackageEvent>(PackageEvent{sqlite3_column_int64(q.s, 0), col(q.s, 1), col(q.s, 2), col(q.s, 3), col(q.s, 4)});
}

Result<std::vector<Store::PackageEvent>> Store::packageEvents(const std::string& target, int64_t since, size_t limit) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt q(db_, "SELECT ts,package,kind,old_version,new_version FROM pkg_events WHERE (?1='' OR target=?1) AND ts>=?2 ORDER BY ts DESC, id DESC LIMIT ?3");
  q.text(1, target);
  sqlite3_bind_int64(q.s, 2, since);
  sqlite3_bind_int64(q.s, 3, static_cast<int64_t>(limit));
  std::vector<PackageEvent> out;
  while (sqlite3_step(q.s) == SQLITE_ROW) out.push_back({sqlite3_column_int64(q.s, 0), col(q.s, 1), col(q.s, 2), col(q.s, 3), col(q.s, 4)});
  return out;
}

Result<size_t> Store::packageFileCount(const std::string& target) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt q(db_, "SELECT COUNT(*) FROM pkg_files WHERE target=?");
  q.text(1, target);
  if (sqlite3_step(q.s) != SQLITE_ROW) return err(std::string("package files: ") + dbError(db_));
  return static_cast<size_t>(sqlite3_column_int64(q.s, 0));
}

Result<std::optional<int64_t>> Store::facetFirstSeen(const std::string& target, const std::string& facet) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt q(db_, "SELECT MIN(first_seen) FROM baseline WHERE target=? AND facet=?");
  q.text(1, target);
  q.text(2, facet);
  if (sqlite3_step(q.s) != SQLITE_ROW) return err(std::string("facet first seen: ") + dbError(db_));
  if (sqlite3_column_type(q.s, 0) == SQLITE_NULL) return std::optional<int64_t>{};
  return std::optional<int64_t>(sqlite3_column_int64(q.s, 0));
}

// ---- baseline contents ------------------------------------------------------------------------------------------

Result<std::vector<Identity>> Store::baselineOf(const std::string& target, const std::vector<std::string>& facets) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  std::vector<Identity> out;
  Stmt q(db_, "SELECT key FROM baseline WHERE target=? AND facet=?");
  for (const auto& f : facets) {
    sqlite3_reset(q.s);
    q.text(1, target);
    q.text(2, f);
    while (sqlite3_step(q.s) == SQLITE_ROW) out.push_back({f, col(q.s, 0)});
  }
  return out;
}

// ---- incidents --------------------------------------------------------------------------------------------------

Result<int64_t> Store::saveIncident(const IncidentRow& row) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  if (auto r = exec("BEGIN IMMEDIATE"); !r) return err(r.error());
  auto fail = [this](const std::string& m) {
    const std::string e = dbError(db_);
    exec("ROLLBACK");
    return err(m + ": " + e);
  };
  int64_t id = row.id;
  if (id == 0) {
    Stmt ins(db_, "INSERT INTO incidents(created_at,updated_at,first_ts,last_ts,severity,title,status,targets,entities,stages) VALUES(?,?,?,?,?,?,?,?,?,?)");
    sqlite3_bind_int64(ins.s, 1, row.created_at);
    sqlite3_bind_int64(ins.s, 2, row.updated_at);
    sqlite3_bind_int64(ins.s, 3, row.first_ts);
    sqlite3_bind_int64(ins.s, 4, row.last_ts);
    sqlite3_bind_int(ins.s, 5, static_cast<int>(row.severity));
    ins.text(6, row.title);
    ins.text(7, row.status);
    ins.text(8, row.targets.dump());
    ins.text(9, row.entities.dump());
    ins.text(10, row.stages.dump());
    if (sqlite3_step(ins.s) != SQLITE_DONE) return fail("insert incident");
    id = sqlite3_last_insert_rowid(db_);
  } else {
    Stmt up(db_, "UPDATE incidents SET updated_at=?,first_ts=?,last_ts=?,severity=?,title=?,status=?,targets=?,entities=?,stages=? WHERE id=?");
    sqlite3_bind_int64(up.s, 1, row.updated_at);
    sqlite3_bind_int64(up.s, 2, row.first_ts);
    sqlite3_bind_int64(up.s, 3, row.last_ts);
    sqlite3_bind_int(up.s, 4, static_cast<int>(row.severity));
    up.text(5, row.title);
    up.text(6, row.status);
    up.text(7, row.targets.dump());
    up.text(8, row.entities.dump());
    up.text(9, row.stages.dump());
    sqlite3_bind_int64(up.s, 10, id);
    if (sqlite3_step(up.s) != SQLITE_DONE) return fail("update incident");
  }
  Stmt clear(db_, "DELETE FROM incident_findings WHERE incident_id=?");
  sqlite3_bind_int64(clear.s, 1, id);
  if (sqlite3_step(clear.s) != SQLITE_DONE) return fail("clear incident members");
  Stmt link(db_, "INSERT OR REPLACE INTO incident_findings(finding_id,incident_id) VALUES(?,?)");
  for (int64_t f : row.finding_ids) {
    sqlite3_reset(link.s);
    sqlite3_bind_int64(link.s, 1, f);
    sqlite3_bind_int64(link.s, 2, id);
    if (sqlite3_step(link.s) != SQLITE_DONE) return fail("link incident member");
  }
  if (auto r = exec("COMMIT"); !r) return err(r.error());
  return id;
}

namespace {
Store::IncidentRow incidentFromRow(sqlite3_stmt* s) {
  Store::IncidentRow r;
  r.id = sqlite3_column_int64(s, 0);
  r.created_at = sqlite3_column_int64(s, 1);
  r.updated_at = sqlite3_column_int64(s, 2);
  r.first_ts = sqlite3_column_int64(s, 3);
  r.last_ts = sqlite3_column_int64(s, 4);
  r.severity = static_cast<Severity>(sqlite3_column_int(s, 5));
  r.title = col(s, 6);
  r.status = col(s, 7);
  auto arr = [&](int i) {
    auto j = nlohmann::json::parse(col(s, i), nullptr, false);
    return j.is_array() ? j : nlohmann::json::array();
  };
  r.targets = arr(8);
  r.entities = arr(9);
  r.stages = arr(10);
  return r;
}
constexpr const char* kIncidentCols = "id,created_at,updated_at,first_ts,last_ts,severity,title,status,targets,entities,stages";
}  // namespace

Result<std::optional<Store::IncidentRow>> Store::getIncident(int64_t id) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt q(db_, (std::string("SELECT ") + kIncidentCols + " FROM incidents WHERE id=?").c_str());
  sqlite3_bind_int64(q.s, 1, id);
  const int rc = sqlite3_step(q.s);
  if (rc == SQLITE_DONE) return std::optional<IncidentRow>{};
  if (rc != SQLITE_ROW) return err(std::string("get incident: ") + dbError(db_));
  IncidentRow r = incidentFromRow(q.s);
  Stmt m(db_, "SELECT finding_id FROM incident_findings WHERE incident_id=? ORDER BY finding_id");
  sqlite3_bind_int64(m.s, 1, id);
  while (sqlite3_step(m.s) == SQLITE_ROW) r.finding_ids.push_back(sqlite3_column_int64(m.s, 0));
  return std::optional<IncidentRow>(std::move(r));
}

Result<std::vector<Store::IncidentRow>> Store::listIncidents(const std::string& status, size_t limit) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt q(db_, (std::string("SELECT ") + kIncidentCols + " FROM incidents WHERE (?1='' OR status=?1) ORDER BY last_ts DESC, id DESC LIMIT ?2").c_str());
  q.text(1, status);
  sqlite3_bind_int64(q.s, 2, static_cast<int64_t>(limit));
  std::vector<IncidentRow> out;
  while (sqlite3_step(q.s) == SQLITE_ROW) out.push_back(incidentFromRow(q.s));
  Stmt m(db_, "SELECT finding_id FROM incident_findings WHERE incident_id=? ORDER BY finding_id");
  for (auto& r : out) {
    sqlite3_reset(m.s);
    sqlite3_bind_int64(m.s, 1, r.id);
    while (sqlite3_step(m.s) == SQLITE_ROW) r.finding_ids.push_back(sqlite3_column_int64(m.s, 0));
  }
  return out;
}

Result<std::optional<int64_t>> Store::incidentOfFinding(int64_t finding_id) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt q(db_, "SELECT incident_id FROM incident_findings WHERE finding_id=?");
  sqlite3_bind_int64(q.s, 1, finding_id);
  const int rc = sqlite3_step(q.s);
  if (rc == SQLITE_DONE) return std::optional<int64_t>{};
  if (rc != SQLITE_ROW) return err(std::string("incident of finding: ") + dbError(db_));
  return std::optional<int64_t>(sqlite3_column_int64(q.s, 0));
}

Result<bool> Store::deleteIncident(int64_t id) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  for (const char* sql : {"DELETE FROM incident_findings WHERE incident_id=?", "DELETE FROM incidents WHERE id=?"}) {
    Stmt d(db_, sql);
    sqlite3_bind_int64(d.s, 1, id);
    if (sqlite3_step(d.s) != SQLITE_DONE) return err(std::string("delete incident: ") + dbError(db_));
  }
  return true;
}

// ---- logins -----------------------------------------------------------------------------------------------------

Result<bool> Store::recordLogin(const LoginRecord& r) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt ins(db_, "INSERT INTO login_history(target,user,ts,ip,cc,lat,lon,located) VALUES(?,?,?,?,?,?,?,?)");
  ins.text(1, r.target);
  ins.text(2, r.user);
  sqlite3_bind_int64(ins.s, 3, r.ts);
  ins.text(4, r.ip);
  ins.text(5, r.cc);
  sqlite3_bind_double(ins.s, 6, r.lat);
  sqlite3_bind_double(ins.s, 7, r.lon);
  sqlite3_bind_int(ins.s, 8, r.located ? 1 : 0);
  if (sqlite3_step(ins.s) != SQLITE_DONE) return err(std::string("record login: ") + dbError(db_));
  return true;
}

Result<std::optional<Store::LoginRecord>> Store::lastLocatedLogin(const std::string& user, int64_t before_ts) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt q(db_, "SELECT ts,target,user,ip,cc,lat,lon FROM login_history WHERE user=? AND located=1 AND ts<? ORDER BY ts DESC, id DESC LIMIT 1");
  q.text(1, user);
  sqlite3_bind_int64(q.s, 2, before_ts);
  const int rc = sqlite3_step(q.s);
  if (rc == SQLITE_DONE) return std::optional<LoginRecord>{};
  if (rc != SQLITE_ROW) return err(std::string("last login: ") + dbError(db_));
  LoginRecord r;
  r.ts = sqlite3_column_int64(q.s, 0);
  r.target = col(q.s, 1);
  r.user = col(q.s, 2);
  r.ip = col(q.s, 3);
  r.cc = col(q.s, 4);
  r.lat = sqlite3_column_double(q.s, 5);
  r.lon = sqlite3_column_double(q.s, 6);
  r.located = true;
  return std::optional<LoginRecord>(std::move(r));
}

// ---- outbound connections ---------------------------------------------------------------------------------------

Result<bool> Store::recordConnections(const std::string& target, const std::vector<ConnEvent>& events) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  if (events.empty()) return true;
  if (auto r = exec("BEGIN IMMEDIATE"); !r) return err(r.error());
  Stmt ins(db_, "INSERT INTO conn_events(target,dest,port,comm,ts) VALUES(?,?,?,?,?)");
  for (const auto& e : events) {
    sqlite3_reset(ins.s);
    ins.text(1, target);
    ins.text(2, e.dest);
    sqlite3_bind_int(ins.s, 3, e.port);
    ins.text(4, e.comm);
    sqlite3_bind_int64(ins.s, 5, e.ts);
    if (sqlite3_step(ins.s) != SQLITE_DONE) {
      const std::string m = dbError(db_);
      exec("ROLLBACK");
      return err("record connection: " + m);
    }
  }
  return exec("COMMIT");
}

Result<std::vector<Store::ConnSeries>> Store::connectionSeries(const std::string& target, int64_t since, size_t min_events) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt q(db_, "SELECT dest,port,comm,ts FROM conn_events WHERE target=? AND ts>=? ORDER BY dest, port, ts");
  q.text(1, target);
  sqlite3_bind_int64(q.s, 2, since);
  std::vector<ConnSeries> out;
  while (sqlite3_step(q.s) == SQLITE_ROW) {
    const std::string dest = col(q.s, 0);
    const int port = sqlite3_column_int(q.s, 1);
    if (out.empty() || out.back().dest != dest || out.back().port != port) {
      out.push_back({});
      out.back().dest = dest;
      out.back().port = port;
    }
    out.back().comm = col(q.s, 2);
    out.back().times.push_back(sqlite3_column_int64(q.s, 3));
  }
  out.erase(std::remove_if(out.begin(), out.end(), [&](const ConnSeries& s) { return s.times.size() < min_events; }), out.end());
  return out;
}

// ---- acceptances ------------------------------------------------------------------------------------------------

Result<bool> Store::acceptFinding(int64_t id, int64_t now, const std::string& note, int64_t expires_at) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  auto f = getFinding(id);
  if (!f) return err(f.error());
  if (!f.value()) return err("no such finding: " + std::to_string(id));
  auto before = acceptanceOf(id);
  if (!before) return err(before.error());
  // Only what is not in the baseline yet is ours to take out again later.
  std::vector<Identity> added = before.value() ? before.value()->added : std::vector<Identity>{};
  for (const auto& d : f.value()->drift) {
    auto in = inBaseline(f.value()->target, d);
    if (!in) return err(in.error());
    if (!in.value() && std::find(added.begin(), added.end(), d) == added.end()) added.push_back(d);
  }
  if (auto r = addToBaseline(f.value()->target, f.value()->drift, now); !r) return err(r.error());
  nlohmann::json aj = nlohmann::json::array();
  for (const auto& a : added) aj.push_back({{"facet", a.facet}, {"key", a.key}});
  Stmt u(db_, "UPDATE findings SET status='accepted' WHERE id=?");
  sqlite3_bind_int64(u.s, 1, id);
  if (sqlite3_step(u.s) != SQLITE_DONE) return err(std::string("accept finding: ") + dbError(db_));
  Stmt a(db_, "INSERT OR REPLACE INTO acceptances(finding_id,accepted_at,expires_at,note,added) VALUES(?,?,?,?,?)");
  sqlite3_bind_int64(a.s, 1, id);
  sqlite3_bind_int64(a.s, 2, now);
  sqlite3_bind_int64(a.s, 3, expires_at);
  a.text(4, note.substr(0, 500));
  a.text(5, aj.dump());
  if (sqlite3_step(a.s) != SQLITE_DONE) return err(std::string("record acceptance: ") + dbError(db_));
  return true;
}

Result<std::optional<Store::Acceptance>> Store::acceptanceOf(int64_t id) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt q(db_, "SELECT finding_id,accepted_at,expires_at,note,added FROM acceptances WHERE finding_id=?");
  sqlite3_bind_int64(q.s, 1, id);
  const int rc = sqlite3_step(q.s);
  if (rc == SQLITE_DONE) return std::optional<Acceptance>{};
  if (rc != SQLITE_ROW) return err(std::string("acceptance: ") + dbError(db_));
  Acceptance a;
  a.finding_id = sqlite3_column_int64(q.s, 0);
  a.accepted_at = sqlite3_column_int64(q.s, 1);
  a.expires_at = sqlite3_column_int64(q.s, 2);
  a.note = col(q.s, 3);
  const auto j = nlohmann::json::parse(col(q.s, 4), nullptr, false);
  if (j.is_array()) {
    for (const auto& i : j) if (i.is_object()) a.added.push_back({i.value("facet", ""), i.value("key", "")});
  }
  return std::optional<Acceptance>(std::move(a));
}

Result<size_t> Store::removeFromBaseline(const std::string& target, const std::vector<Identity>& ids) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  size_t n = 0;
  Stmt d(db_, "DELETE FROM baseline WHERE target=? AND facet=? AND key=?");
  for (const auto& i : ids) {
    sqlite3_reset(d.s);
    d.text(1, target);
    d.text(2, i.facet);
    d.text(3, i.key);
    if (sqlite3_step(d.s) != SQLITE_DONE) return err(std::string("baseline delete: ") + dbError(db_));
    n += static_cast<size_t>(sqlite3_changes(db_));
  }
  return n;
}

Result<bool> Store::reopenFinding(int64_t id, int64_t now) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  (void)now;
  auto f = getFinding(id);
  if (!f) return err(f.error());
  if (!f.value()) return err("no such finding: " + std::to_string(id));
  if (f.value()->status != "accepted") return false;
  auto a = acceptanceOf(id);
  if (!a) return err(a.error());
  if (a.value()) {
    if (auto r = removeFromBaseline(f.value()->target, a.value()->added); !r) return err(r.error());
  }
  Stmt u(db_, "UPDATE findings SET status='open', resolved_at=0 WHERE id=?");
  sqlite3_bind_int64(u.s, 1, id);
  if (sqlite3_step(u.s) != SQLITE_DONE) return err(std::string("reopen finding: ") + dbError(db_));
  Stmt d(db_, "DELETE FROM acceptances WHERE finding_id=?");
  sqlite3_bind_int64(d.s, 1, id);
  sqlite3_step(d.s);
  Stmt al(db_, "DELETE FROM alerts WHERE finding_id=?");  // it may be reported again: the decision no longer holds
  sqlite3_bind_int64(al.s, 1, id);
  sqlite3_step(al.s);
  return true;
}

Result<std::vector<int64_t>> Store::reopenExpired(int64_t now) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  std::vector<int64_t> due;
  {
    Stmt q(db_, "SELECT finding_id FROM acceptances WHERE expires_at>0 AND expires_at<=?");
    sqlite3_bind_int64(q.s, 1, now);
    while (sqlite3_step(q.s) == SQLITE_ROW) due.push_back(sqlite3_column_int64(q.s, 0));
  }
  std::vector<int64_t> done;
  for (int64_t id : due) {
    auto r = reopenFinding(id, now);
    if (!r) return err(r.error());
    done.push_back(id);
  }
  return done;
}

// ---- exclusion filters ------------------------------------------------------------------------------------------

Result<int64_t> Store::addExclusion(const Exclusion& x) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt u(db_,
         "INSERT INTO exclusions(kind,pattern,target,note,created_at,expires_at) VALUES(?,?,?,?,?,?) "
         "ON CONFLICT(kind,pattern,target) DO UPDATE SET note=excluded.note, expires_at=excluded.expires_at");
  u.text(1, x.kind);
  u.text(2, x.pattern);
  u.text(3, x.target);
  u.text(4, x.note.substr(0, 300));
  sqlite3_bind_int64(u.s, 5, x.created_at);
  sqlite3_bind_int64(u.s, 6, x.expires_at);
  if (sqlite3_step(u.s) != SQLITE_DONE) return err(std::string("add exclusion: ") + dbError(db_));
  Stmt q(db_, "SELECT id FROM exclusions WHERE kind=? AND pattern=? AND target=?");
  q.text(1, x.kind);
  q.text(2, x.pattern);
  q.text(3, x.target);
  if (sqlite3_step(q.s) != SQLITE_ROW) return err("add exclusion: not stored");
  return static_cast<int64_t>(sqlite3_column_int64(q.s, 0));
}

Result<bool> Store::deleteExclusion(int64_t id) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt d(db_, "DELETE FROM exclusions WHERE id=?");
  sqlite3_bind_int64(d.s, 1, id);
  if (sqlite3_step(d.s) != SQLITE_DONE) return err(std::string("delete exclusion: ") + dbError(db_));
  return sqlite3_changes(db_) > 0;
}

Result<std::vector<Exclusion>> Store::listExclusions(bool active_only, int64_t now) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt q(db_, "SELECT id,kind,pattern,target,note,created_at,expires_at FROM exclusions WHERE (?1=0 OR expires_at=0 OR expires_at>?2) ORDER BY kind, pattern, target");
  sqlite3_bind_int(q.s, 1, active_only ? 1 : 0);
  sqlite3_bind_int64(q.s, 2, now);
  std::vector<Exclusion> out;
  while (sqlite3_step(q.s) == SQLITE_ROW) {
    Exclusion x;
    x.id = sqlite3_column_int64(q.s, 0);
    x.kind = col(q.s, 1);
    x.pattern = col(q.s, 2);
    x.target = col(q.s, 3);
    x.note = col(q.s, 4);
    x.created_at = sqlite3_column_int64(q.s, 5);
    x.expires_at = sqlite3_column_int64(q.s, 6);
    out.push_back(std::move(x));
  }
  return out;
}

Result<size_t> Store::resolveExcluded(const ExclusionSet& set, int64_t now) {
  if (set.empty()) return static_cast<size_t>(0);
  auto open = listFindings("open", 200000);
  if (!open) return err(open.error());
  std::vector<int64_t> ids;
  for (const auto& f : open.value()) {
    if (set.find(f.target, f.rule_id, f.obs_type, f.evidence)) ids.push_back(f.id);
  }
  return resolveFindings(ids, now);
}

// ---- console users ----------------------------------------------------------------------------------------------

namespace {
Store::WebUser webUserRow(sqlite3_stmt* s) {
  Store::WebUser u;
  u.name = col(s, 0);
  u.role = col(s, 1);
  u.all_machines = sqlite3_column_int(s, 2) != 0;
  const auto j = nlohmann::json::parse(col(s, 3), nullptr, false);
  if (j.is_array()) for (const auto& m : j) if (m.is_string()) u.machines.push_back(m.get<std::string>());
  u.password_hash = col(s, 4);
  u.disabled = sqlite3_column_int(s, 5) != 0;
  u.created_at = sqlite3_column_int64(s, 6);
  u.last_login = sqlite3_column_int64(s, 7);
  return u;
}
constexpr const char* kWebUserCols = "name,role,all_machines,machines,password_hash,disabled,created_at,last_login";
}  // namespace

Result<bool> Store::createWebUser(const WebUser& u) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt s(db_, "INSERT OR IGNORE INTO web_users(name,role,all_machines,machines,password_hash,disabled,created_at,last_login) VALUES(?,?,?,?,?,?,?,0)");
  s.text(1, u.name);
  s.text(2, u.role);
  sqlite3_bind_int(s.s, 3, u.all_machines ? 1 : 0);
  s.text(4, nlohmann::json(u.machines).dump());
  s.text(5, u.password_hash);
  sqlite3_bind_int(s.s, 6, u.disabled ? 1 : 0);
  sqlite3_bind_int64(s.s, 7, u.created_at);
  if (sqlite3_step(s.s) != SQLITE_DONE) return err(std::string("create user: ") + dbError(db_));
  return sqlite3_changes(db_) > 0;
}

Result<std::optional<Store::WebUser>> Store::getWebUser(const std::string& name) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt q(db_, (std::string("SELECT ") + kWebUserCols + " FROM web_users WHERE name=?").c_str());
  q.text(1, name);
  if (sqlite3_step(q.s) != SQLITE_ROW) return std::optional<WebUser>();
  return std::optional<WebUser>(webUserRow(q.s));
}

Result<std::vector<Store::WebUser>> Store::listWebUsers() {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt q(db_, (std::string("SELECT ") + kWebUserCols + " FROM web_users ORDER BY name").c_str());
  std::vector<WebUser> out;
  while (sqlite3_step(q.s) == SQLITE_ROW) out.push_back(webUserRow(q.s));
  return out;
}

Result<bool> Store::updateWebUser(const std::string& name, const WebUserPatch& p) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  auto cur = getWebUser(name);
  if (!cur) return err(cur.error());
  if (!cur.value()) return false;
  WebUser u = *cur.value();
  if (p.role) u.role = *p.role;
  if (p.all_machines) u.all_machines = *p.all_machines;
  if (p.machines) u.machines = *p.machines;
  if (p.disabled) u.disabled = *p.disabled;
  if (p.password_hash) u.password_hash = *p.password_hash;
  Stmt s(db_, "UPDATE web_users SET role=?,all_machines=?,machines=?,password_hash=?,disabled=? WHERE name=?");
  s.text(1, u.role);
  sqlite3_bind_int(s.s, 2, u.all_machines ? 1 : 0);
  s.text(3, nlohmann::json(u.machines).dump());
  s.text(4, u.password_hash);
  sqlite3_bind_int(s.s, 5, u.disabled ? 1 : 0);
  s.text(6, name);
  if (sqlite3_step(s.s) != SQLITE_DONE) return err(std::string("update user: ") + dbError(db_));
  return true;
}

Result<bool> Store::deleteWebUser(const std::string& name) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt d(db_, "DELETE FROM web_users WHERE name=?");
  d.text(1, name);
  if (sqlite3_step(d.s) != SQLITE_DONE) return err(std::string("delete user: ") + dbError(db_));
  return sqlite3_changes(db_) > 0;
}

Result<bool> Store::touchWebUserLogin(const std::string& name, int64_t ts) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  Stmt s(db_, "UPDATE web_users SET last_login=? WHERE name=?");
  sqlite3_bind_int64(s.s, 1, ts);
  s.text(2, name);
  if (sqlite3_step(s.s) != SQLITE_DONE) return err(std::string("touch user: ") + dbError(db_));
  return sqlite3_changes(db_) > 0;
}

// ---- maintenance ------------------------------------------------------------------------------------------------

Result<std::vector<std::pair<std::string, int64_t>>> Store::tableCounts() {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  std::vector<std::string> names;
  {
    Stmt q(db_, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name");
    while (sqlite3_step(q.s) == SQLITE_ROW) names.push_back(col(q.s, 0));
  }
  std::vector<std::pair<std::string, int64_t>> out;
  for (const auto& n : names) {
    Stmt c(db_, ("SELECT COUNT(*) FROM \"" + n + "\"").c_str());
    if (sqlite3_step(c.s) == SQLITE_ROW) out.emplace_back(n, sqlite3_column_int64(c.s, 0));
  }
  return out;
}

int64_t Store::fileSize() const {
  std::error_code ec;
  if (path_.empty() || path_ == ":memory:") return 0;
  const auto sz = std::filesystem::file_size(path_, ec);
  return ec ? 0 : static_cast<int64_t>(sz);
}

Result<Store::ResetResult> Store::resetAll(bool keep_exclusions, int64_t now) {
  std::lock_guard<std::recursive_mutex> lock(mu_);
  ResetResult res;
  if (!path_.empty() && path_ != ":memory:") {
    std::string dest = path_ + ".before-reset-" + std::to_string(now);
    std::string quoted;
    for (char c : dest) quoted += c == '\'' ? std::string("''") : std::string(1, c);
    if (auto r = exec(("VACUUM INTO '" + quoted + "'").c_str()); !r) return err("cannot save a copy of the database before the reset (nothing was deleted): " + r.error());
    res.backup_path = dest;
  }
  std::vector<std::string> names;
  {
    Stmt q(db_, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'");
    while (sqlite3_step(q.s) == SQLITE_ROW) names.push_back(col(q.s, 0));
  }
  if (auto r = exec("BEGIN IMMEDIATE"); !r) return err(r.error());
  for (const auto& n : names) {
    if ((keep_exclusions && n == "exclusions") || n == "web_users") continue;  // the console accounts are configuration, not learned data
    Stmt d(db_, ("DELETE FROM \"" + n + "\"").c_str());
    if (sqlite3_step(d.s) != SQLITE_DONE) {
      const std::string m = dbError(db_);
      exec("ROLLBACK");
      return err("reset failed on table " + n + " (nothing was deleted): " + m);
    }
    res.rows_deleted += sqlite3_changes(db_);
  }
  if (auto r = exec("COMMIT"); !r) return err(r.error());
  exec("PRAGMA wal_checkpoint(TRUNCATE)");
  exec("VACUUM");  // gives the disk space back; a failure here only means the file stays larger
  return res;
}

}  // namespace agent
