#include <catch2/catch.hpp>

#include <algorithm>
#include <fstream>

#include "app/format.h"
#include "collectors/collector.h"
#include "fake_transport.h"
#include "store/store.h"

using namespace agent;

TEST_CASE("store round-trips snapshots") {
  auto st = Store::open(":memory:");
  REQUIRE(st.ok());
  auto& store = *st.value();

  Snapshot s;
  s.target = "t1";
  s.collector = "processes";
  s.ts = 1000;
  s.warnings = {"w1"};
  s.observations.push_back({"process", "1:5", {{"pid", 1}, {"comm", "init"}}, {"a", "b"}});
  s.observations.push_back({"process", "2:6", {{"pid", 2}}, {}});
  REQUIRE(store.save(s).ok());

  auto got = store.latest("t1", "processes");
  REQUIRE(got.ok());
  REQUIRE(got.value().has_value());
  const auto& g = *got.value();
  REQUIRE(g.ts == 1000);
  REQUIRE(g.warnings == std::vector<std::string>{"w1"});
  REQUIRE(g.observations.size() == 2);
  REQUIRE(g.observations[0].tags == std::vector<std::string>{"a", "b"});
  REQUIRE(g.observations[0].data["comm"] == "init");
  REQUIRE(g.observations[1].tags.empty());

  REQUIRE_FALSE(store.latest("t1", "network").value().has_value());
  REQUIRE_FALSE(store.latest("other", "processes").value().has_value());
}

TEST_CASE("latest ignores failed snapshots; prune cascades") {
  auto st = Store::open(":memory:");
  auto& store = *st.value();
  Snapshot ok;
  ok.target = "t";
  ok.collector = "c";
  ok.ts = 100;
  ok.observations.push_back({"x", "k", {}, {}});
  Snapshot bad;
  bad.target = "t";
  bad.collector = "c";
  bad.ts = 200;
  bad.error = "boom";
  store.save(ok);
  store.save(bad);
  REQUIRE(store.latest("t", "c").value()->ts == 100);

  REQUIRE(store.prune(150).value() == 1);
  REQUIRE_FALSE(store.latest("t", "c").value().has_value());
}

TEST_CASE("runCollector captures failures and format renders them") {
  FakeTransport empty;
  auto c = makeCollector("users");
  REQUIRE(c);
  Snapshot s = runCollector(*c, empty, "tgt");
  REQUIRE_FALSE(s.error.empty());
  REQUIRE(formatSnapshot(s).find("ERROR") != std::string::npos);
  REQUIRE_FALSE(makeCollector("nope"));
}

TEST_CASE("attack sources accumulate per address and day, and respect the period") {
  auto st = Store::open(":memory:");
  Store& s = *st.value();
  const int64_t day = 86400LL * 20000;
  Store::SourceDelta d;
  d.ip = "198.51.100.5";
  d.ssh_fail = 3;
  d.users_json = "[\"root\"]";
  REQUIRE(s.recordSources("web01", {d}, day + 100).ok());
  d.ssh_fail = 4;
  d.ssh_ok = 1;
  d.users_json = "[\"admin\"]";
  REQUIRE(s.recordSources("web01", {d}, day + 200).ok());
  Store::SourceDelta other;
  other.ip = "203.0.113.9";
  other.scans = 2;
  REQUIRE(s.recordSources("db01", {other}, day - 5 * 86400).ok());

  auto all = s.listSources(0, "", 10);
  REQUIRE(all.ok());
  REQUIRE(all.value().size() == 2);
  REQUIRE(all.value()[0].ip == "198.51.100.5");  // busiest first
  REQUIRE(all.value()[0].ssh_fail == 7);
  REQUIRE(all.value()[0].ssh_ok == 1);
  REQUIRE(all.value()[0].first_ts == day + 100);
  REQUIRE(all.value()[0].last_ts == day + 200);
  REQUIRE(all.value()[0].users.size() == 2);
  REQUIRE(s.listSources(day, "", 10).value().size() == 1);          // the older address is outside the period
  REQUIRE(s.listSources(0, "db01", 10).value().size() == 1);        // filter by target
  REQUIRE(s.listSources(0, "nothere", 10).value().empty());
}

TEST_CASE("attack sources are recovered once from earlier findings") {
  auto st = Store::open(":memory:");
  Store& s = *st.value();
  Finding f;
  f.fingerprint = "LOG-001|web01|bf";
  f.rule_id = "LOG-001";
  f.title = "Brute force";
  f.severity = Severity::Medium;
  f.target = "web01";
  f.collector = "logs";
  f.obs_type = "log.auth.bruteforce";
  f.stable_key = "bruteforce|198.51.100.5|2026-10-22";
  f.first_seen = f.last_seen = 1700000000;
  f.evidence = {{"src_ip", "198.51.100.5"}, {"failures", 11}, {"users", {"root", "admin"}}};
  REQUIRE(s.upsertFinding(f).ok());
  REQUIRE(s.backfillSources().value() == 1);
  REQUIRE(s.backfillSources().value() == 0);  // idempotent
  const auto rows = s.listSources(0, "", 10).value();
  REQUIRE(rows.size() == 1);
  REQUIRE(rows[0].ssh_fail == 11);
}

TEST_CASE("sources keep the requests, merged by status + method + path, across cycles, days and machines") {
  auto st = std::move(Store::open(":memory:").value());
  auto delta = [](const std::string& web) {
    Store::SourceDelta d;
    d.ip = "203.0.113.7";
    d.web_4xx = 1;
    d.web_json = web;
    return d;
  };
  constexpr int64_t kDay1 = 1700000000, kDay2 = kDay1 + 86400;
  REQUIRE(st->recordSources("web01", {delta(R"([{"status":404,"method":"GET","path":"/a","ua":"u1","categories":"","count":2}])")}, kDay1).ok());
  REQUIRE(st->recordSources("web01", {delta(R"([{"status":404,"method":"GET","path":"/a","ua":"u2","categories":"","count":3},{"status":403,"method":"GET","path":"/.env","ua":"u","categories":"sensitive_probe","count":1}])")}, kDay1 + 60).ok());  // same day
  REQUIRE(st->recordSources("web01", {delta(R"([{"status":404,"method":"GET","path":"/a","ua":"u3","categories":"","count":1}])")}, kDay2).ok());                       // next day
  REQUIRE(st->recordSources("db01", {delta(R"([{"status":500,"method":"POST","path":"/api","ua":"u","categories":"","count":9}])")}, kDay2).ok());
  auto rows = st->listSources(0, "web01", 10);
  REQUIRE(rows.ok());
  REQUIRE(rows.value().size() == 1);
  const auto& w = rows.value()[0].web;
  REQUIRE(w.size() == 2);
  REQUIRE(w[0].path == "/a");
  REQUIRE(w[0].count == 6);  // 2 + 3 + 1
  REQUIRE(w[1].path == "/.env");
  REQUIRE(w[1].categories == "sensitive_probe");

  // old rows (no web column content) and malformed content are harmless
  Store::SourceDelta junk;
  junk.ip = "198.51.100.1";
  junk.web_json = "not json";
  REQUIRE(st->recordSources("web01", {junk}, kDay2).ok());
  auto again = st->listSources(0, "web01", 10);
  REQUIRE(again.ok());
  for (const auto& r : again.value()) if (r.ip == "198.51.100.1") REQUIRE(r.web.empty());
}

#include <sqlite3.h>
#include <cstdio>
#include <unistd.h>

TEST_CASE("sources: a database from before the request samples is upgraded in place") {
  char path[] = "/tmp/agent_store_migrate_XXXXXX";
  const int fd = mkstemp(path);
  REQUIRE(fd >= 0);
  close(fd);
  {  // the table as the previous version created it: no `web` column
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(path, &db) == SQLITE_OK);
    REQUIRE(sqlite3_exec(db,
                         "CREATE TABLE source_days (ip TEXT NOT NULL, target TEXT NOT NULL, day TEXT NOT NULL, first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL,"
                         " ssh_fail INTEGER NOT NULL DEFAULT 0, ssh_ok INTEGER NOT NULL DEFAULT 0, scans INTEGER NOT NULL DEFAULT 0, web_hits INTEGER NOT NULL DEFAULT 0,"
                         " web_4xx INTEGER NOT NULL DEFAULT 0, users TEXT NOT NULL DEFAULT '[]', PRIMARY KEY (ip, target, day));"
                         "INSERT INTO source_days(ip,target,day,first_ts,last_ts,web_4xx) VALUES('203.0.113.1','web01','2023-11-14',1700000000,1700000000,4);",
                         nullptr, nullptr, nullptr) == SQLITE_OK);
    sqlite3_close(db);
  }
  {
    auto st = Store::open(path);
    REQUIRE(st.ok());
    auto before = st.value()->listSources(0, "", 10);  // the old row is read without a `web` value
    REQUIRE(before.ok());
    REQUIRE(before.value().size() == 1);
    REQUIRE(before.value()[0].web_4xx == 4);
    REQUIRE(before.value()[0].web.empty());
    Store::SourceDelta d;
    d.ip = "203.0.113.1";
    d.web_4xx = 1;
    d.web_json = R"([{"status":404,"method":"GET","path":"/a","ua":"u","categories":"","count":1}])";
    REQUIRE(st.value()->recordSources("web01", {d}, 1700000100).ok());  // same day: merges into the old row
    auto after = st.value()->listSources(0, "", 10);
    REQUIRE(after.ok());
    REQUIRE(after.value()[0].web_4xx == 5);
    REQUIRE(after.value()[0].web.size() == 1);
  }
  std::remove(path);
  std::remove((std::string(path) + "-wal").c_str());
  std::remove((std::string(path) + "-shm").c_str());
}

namespace {

int64_t rowsOf(Store& st, const std::string& table) {
  for (const auto& [n, c] : st.tableCounts().value()) if (n == table) return c;
  return -1;
}

Snapshot snapOf(int64_t ts, int n, const std::string& tag = "") {
  Snapshot s;
  s.target = "t";
  s.collector = "processes";
  s.ts = ts;
  for (int i = 0; i < n; ++i) s.observations.push_back({"proc", "k" + std::to_string(i), {{"pid", i}, {"tag", tag}}, {}});
  return s;
}

}  // namespace

TEST_CASE("store: a run that saw the same state stores nothing, a different one replaces the old copy, nothing grows") {
  auto st = Store::open(":memory:");
  auto& store = *st.value();
  for (int i = 0; i < 50; ++i) REQUIRE(store.save(snapOf(100 + i, 200)).ok());
  REQUIRE(rowsOf(store, "observations") == 200);  // fifty identical runs, one copy
  REQUIRE(rowsOf(store, "snapshots") == 50);       // every run is still recorded for the health counters
  auto l = store.latest("t", "processes");
  REQUIRE(l.value().has_value());
  REQUIRE(l.value()->ts == 149);
  REQUIRE(l.value()->observations.size() == 200);

  // an order change is not a change
  auto shuffled = snapOf(200, 200);
  std::reverse(shuffled.observations.begin(), shuffled.observations.end());
  REQUIRE(store.save(shuffled).ok());
  REQUIRE(rowsOf(store, "observations") == 200);

  // a different state replaces the old copy: still one copy
  REQUIRE(store.save(snapOf(300, 210, "new")).ok());
  REQUIRE(rowsOf(store, "observations") == 210);
  l = store.latest("t", "processes");
  REQUIRE(l.value()->observations.size() == 210);
  REQUIRE(l.value()->observations[0].data["tag"] == "new");

  // a failed run neither adds nor removes anything, and the last good state survives it
  Snapshot bad;
  bad.target = "t";
  bad.collector = "processes";
  bad.ts = 400;
  bad.error = "boom";
  bad.observations.push_back({"junk", "x", nlohmann::json::object(), {}});
  REQUIRE(store.save(bad).ok());
  REQUIRE(rowsOf(store, "observations") == 210);
  REQUIRE(store.latest("t", "processes").value()->observations.size() == 210);
  // and the same state after the failure is still recognised
  REQUIRE(store.save(snapOf(500, 210, "new")).ok());
  REQUIRE(rowsOf(store, "observations") == 210);

  // other collectors and targets keep their own copy
  Snapshot other = snapOf(600, 7);
  other.collector = "network";
  REQUIRE(store.save(other).ok());
  REQUIRE(rowsOf(store, "observations") == 217);
}

TEST_CASE("store: pruning keeps the state a later run still points to, and thins good runs after a week") {
  auto st = Store::open(":memory:");
  auto& store = *st.value();
  const int64_t day = 86400;
  for (int i = 0; i < 20; ++i) REQUIRE(store.save(snapOf(i * day, 30)).ok());  // twenty days of an unchanged machine
  REQUIRE(store.save(snapOf(20 * day, 31)).ok());                                // then a change
  for (int i = 21; i < 41; ++i) REQUIRE(store.save(snapOf(i * day, 31)).ok());
  // retention 14 days at day 40: the first holder (day 0) is older than the cutoff but no longer needed; the second is needed
  REQUIRE(store.prune(26 * day, 33 * day).ok());
  REQUIRE(store.latest("t", "processes").value()->observations.size() == 31);
  REQUIRE(rowsOf(store, "observations") == 31);
  const int64_t kept = rowsOf(store, "snapshots");
  REQUIRE(kept <= 16);  // the last two weeks, thinned: the run of day 20 stays because later runs point to it
  // an unchanged machine for longer than the retention: the state is still there
  auto st2 = Store::open(":memory:");
  auto& s2 = *st2.value();
  for (int i = 0; i < 40; ++i) REQUIRE(s2.save(snapOf(i * day, 12)).ok());
  REQUIRE(s2.prune(26 * day, 33 * day).ok());
  REQUIRE(s2.latest("t", "processes").value()->observations.size() == 12);
  REQUIRE(rowsOf(s2, "observations") == 12);
}

TEST_CASE("store: a database written by an older version is compacted once, keeping the newest state and every finding") {
  const std::string path = "/tmp/agent_store_migrate_test.db";
  for (const char* sfx : {"", "-wal", "-shm", ".pre-compact", ".new"}) std::remove((path + sfx).c_str());
  {
    auto st = Store::open(path);
    auto& store = *st.value();
    for (int i = 0; i < 30; ++i) REQUIRE(store.save(snapOf(1000 + i, 400, "run" + std::to_string(i))).ok());
    REQUIRE(store.setMeta("keep", "me").ok());
  }
  {
    // make it look like the old layout: every run holds its own copy and no layout marker exists
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(path.c_str(), &db) == SQLITE_OK);
    REQUIRE(sqlite3_exec(db, "DELETE FROM meta WHERE key='store_layout'", nullptr, nullptr, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_exec(db, "INSERT INTO observations(snapshot_id,type,key,tags,data) SELECT s.id,'proc','k'||o.id,'','{\"pid\":1,\"pad\":\"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"}' "
                                  "FROM snapshots s, (SELECT id FROM observations LIMIT 300) o WHERE s.id NOT IN (SELECT snapshot_id FROM observations)",
                         nullptr, nullptr, nullptr) == SQLITE_OK);
    sqlite3_close(db);
  }
  auto st = Store::open(path);
  REQUIRE(st.ok());
  auto& store = *st.value();
  REQUIRE(rowsOf(store, "observations") == 400);  // the newest run only
  auto l = store.latest("t", "processes");
  REQUIRE(l.value().has_value());
  REQUIRE(l.value()->ts == 1029);
  REQUIRE(l.value()->observations.size() == 400);
  REQUIRE(l.value()->observations[0].data["tag"] == "run29");
  REQUIRE(store.getMeta("keep").value().value() == "me");
  REQUIRE(store.getMeta("store_layout").value().value() == "2");
  // and the next run is deduplicated against it
  REQUIRE(store.save(snapOf(2000, 400, "run29")).ok());
  REQUIRE(store.save(snapOf(2001, 400, "run29")).ok());
  REQUIRE(rowsOf(store, "observations") == 400);
  // the old file is only set aside, never read through nor deleted, and a second start does nothing more
  REQUIRE(std::ifstream(path + ".pre-compact").good());
  REQUIRE_FALSE(std::ifstream(path + ".new").good());
  for (const char* sfx : {"", "-wal", "-shm", ".pre-compact", ".new"}) std::remove((path + sfx).c_str());
}
