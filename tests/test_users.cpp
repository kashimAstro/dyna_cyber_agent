#include <catch2/catch.hpp>

#include <chrono>
#include <thread>

#include <set>

#include "web/api.h"
#include "web/auth.h"

using namespace agent;
using nlohmann::json;

// ---- passwords --------------------------------------------------------------------------------------------------

TEST_CASE("auth: PBKDF2-HMAC-SHA256 matches the published test vectors") {
  // RFC 7914 section 11 (first two vectors, 32 bytes of output)
  REQUIRE(auth::pbkdf2Hex("passwd", "salt", 1) == "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc");
  REQUIRE(auth::pbkdf2Hex("Password", "NaCl", 80000) == "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56");
}

TEST_CASE("auth: hashes are salted, verified in constant time, and malformed records never match") {
  const std::string a = auth::hashPassword("correct horse battery", 1000), b = auth::hashPassword("correct horse battery", 1000);
  REQUIRE(a != b);  // a new salt every time
  REQUIRE(a.rfind("pbkdf2-sha256$1000$", 0) == 0);
  REQUIRE(a.find("correct") == std::string::npos);
  REQUIRE(auth::verifyPassword("correct horse battery", a));
  REQUIRE(auth::verifyPassword("correct horse battery", b));
  REQUIRE_FALSE(auth::verifyPassword("correct horse batterY", a));
  REQUIRE_FALSE(auth::verifyPassword("", a));
  for (const char* bad : {"", "plain", "pbkdf2-sha256$1000$salt$hash", "md5$1$00000000000000000000000000000000$0000000000000000000000000000000000000000000000000000000000000000",
                          "pbkdf2-sha256$0$00000000000000000000000000000000$0000000000000000000000000000000000000000000000000000000000000000",
                          "pbkdf2-sha256$99999999$00000000000000000000000000000000$0000000000000000000000000000000000000000000000000000000000000000"}) {
    REQUIRE_FALSE(auth::verifyPassword("x", bad));
  }
  REQUIRE(auth::randomHex(16).size() == 32);
  REQUIRE(auth::randomHex(16) != auth::randomHex(16));
}

TEST_CASE("auth: names and passwords are checked") {
  REQUIRE(auth::checkUserName("mario.rossi").empty());
  for (const char* bad : {"", "a", "Mario", "mario rossi", "-mario", "mario;drop", "../x", "averyveryveryverylongusernamethatgoeson"}) REQUIRE_FALSE(auth::checkUserName(bad).empty());
  REQUIRE(auth::checkPassword("a-long-enough-pass", "mario").empty());
  REQUIRE_FALSE(auth::checkPassword("short", "mario").empty());
  REQUIRE_FALSE(auth::checkPassword("xxxxxxxxxxxx", "mario").empty());
  REQUIRE_FALSE(auth::checkPassword("my-MARIO-password", "mario").empty());
  REQUIRE_FALSE(auth::checkPassword(std::string(201, 'a') + "b", "mario").empty());
}

// ---- store ------------------------------------------------------------------------------------------------------

TEST_CASE("store: console users are created once, patched, and survive a total reset") {
  auto st = Store::open(":memory:");
  Store& s = *st.value();
  Store::WebUser u;
  u.name = "mario";
  u.role = "operator";
  u.all_machines = false;
  u.machines = {"web01", "web02"};
  u.password_hash = "pbkdf2-sha256$1$aa$bb";
  u.created_at = 100;
  REQUIRE(s.createWebUser(u).value());
  REQUIRE_FALSE(s.createWebUser(u).value());  // the same name again
  auto got = s.getWebUser("mario").value();
  REQUIRE(got);
  REQUIRE(got->role == "operator");
  REQUIRE_FALSE(got->all_machines);
  REQUIRE(got->machines == std::vector<std::string>{"web01", "web02"});
  REQUIRE_FALSE(s.getWebUser("nobody").value());

  Store::WebUserPatch p;
  p.disabled = true;
  p.machines = std::vector<std::string>{"db01"};
  REQUIRE(s.updateWebUser("mario", p).value());
  got = s.getWebUser("mario").value();
  REQUIRE(got->disabled);
  REQUIRE(got->machines == std::vector<std::string>{"db01"});
  REQUIRE(got->role == "operator");  // untouched
  REQUIRE_FALSE(s.updateWebUser("nobody", p).value());
  REQUIRE(s.touchWebUserLogin("mario", 555).value());
  REQUIRE(s.getWebUser("mario").value()->last_login == 555);

  REQUIRE(s.resetAll(false, 1000).value().rows_deleted >= 0);
  REQUIRE(s.getWebUser("mario").value());  // the accounts are configuration, not learned data
  REQUIRE(s.deleteWebUser("mario").value());
  REQUIRE_FALSE(s.deleteWebUser("mario").value());
  REQUIRE(s.listWebUsers().value().empty());
}

// ---- the API ----------------------------------------------------------------------------------------------------

namespace {

Finding fnd(const std::string& target, const std::string& rule, Severity sev, const std::string& key) {
  Finding f;
  f.fingerprint = rule + "|" + target + "|" + key;
  f.rule_id = rule;
  f.title = "Titolo " + rule + " su " + target;
  f.severity = sev;
  f.description = "d";
  f.remediation = "r";
  f.target = target;
  f.collector = "processes";
  f.obs_type = "process";
  f.stable_key = key;
  f.first_seen = f.last_seen = 1000;
  return f;
}

struct Fleet {
  std::unique_ptr<Store> store = std::move(Store::open(":memory:").value());
  std::unique_ptr<WebApi> api;
  int64_t web_id = 0, db_id = 0, other_id = 0, shared_incident = 0, web_incident = 0;
  int64_t clock = 2000;
  const std::string admin = "0123456789abcdef-secret";

  Fleet() {
    web_id = store->upsertFinding(fnd("web01", "PROC-005", Severity::High, "a")).value().id;
    db_id = store->upsertFinding(fnd("db01", "PROC-001", Severity::Critical, "b")).value().id;
    other_id = store->upsertFinding(fnd("web02", "PROC-002", Severity::Medium, "c")).value().id;
    Store::IncidentRow solo;
    solo.severity = Severity::High; solo.status = "open"; solo.first_ts = 900; solo.last_ts = 1000; solo.created_at = 1000;
    solo.targets = json::array({"web01"}); solo.finding_ids = {web_id}; solo.stages = json::array({"execution"});
    web_incident = store->saveIncident(solo).value();
    Store::IncidentRow wide = solo;
    wide.targets = json::array({"web01", "db01"}); wide.finding_ids = {web_id, db_id};
    shared_incident = store->saveIncident(wide).value();
    store->recordSources("web01", {{"203.0.113.7", "[]", 5, 0, 0, 0, 0, R"([{"status":404,"method":"GET","path":"/x","ua":"u","categories":"","count":2}])"}}, 1000);
    store->recordSources("db01", {{"203.0.113.7", "[]", 7, 0, 0, 0, 0, R"([{"status":404,"method":"GET","path":"/x","ua":"u","categories":"","count":3}])"}, {"198.51.100.9", "[]", 1, 0, 0, 0, 0}}, 1000);
    WebApi::Deps d;
    d.store = store.get();
    d.token = admin;
    d.version = "test";
    d.login_iterations = 1000;  // the real default would make every test wait
    d.cfg.language = "en";
    for (const char* n : {"web01", "web02", "db01"}) {
      TargetConfig t;
      t.name = n;
      t.transport = "local";
      d.cfg.targets.push_back(t);
    }
    d.clock = [this] { return clock; };
    api = std::make_unique<WebApi>(std::move(d));
  }

  HttpReply call(const std::string& tok, const std::string& method, const std::string& path, const std::string& body = "") {
    HttpRequest r;
    r.method = method;
    const size_t q = path.find('?');
    r.path = path.substr(0, q);
    if (q != std::string::npos) {  // "a=b&c=d"
      std::string rest = path.substr(q + 1);
      size_t i = 0;
      while (i < rest.size()) {
        size_t j = rest.find('&', i);
        if (j == std::string::npos) j = rest.size();
        const std::string kv = rest.substr(i, j - i);
        const size_t e = kv.find('=');
        if (e != std::string::npos) r.query[kv.substr(0, e)] = kv.substr(e + 1);
        i = j + 1;
      }
    }
    if (!tok.empty()) r.headers["authorization"] = "Bearer " + tok;
    r.body = body;
    return api->handle(r);
  }
  json admin_json(const std::string& method, const std::string& path, const std::string& body = "") { return json::parse(call(admin, method, path, body).body); }

  void addUser(const std::string& name, const std::string& role, const std::vector<std::string>& machines, const std::string& pw = "a-long-enough-pass") {
    json b = {{"name", name}, {"password", pw}, {"role", role}, {"all_machines", machines.empty()}, {"machines", machines}};
    const auto r = call(admin, "POST", "/api/admin/users", b.dump());
    REQUIRE(r.status == 201);
  }
  std::string login(const std::string& name, const std::string& pw = "a-long-enough-pass") {
    const auto r = call("", "POST", "/api/login", json({{"user", name}, {"password", pw}}).dump());
    REQUIRE(r.status == 200);
    return json::parse(r.body)["token"].get<std::string>();
  }
};

std::set<int64_t> idsOfFindings(const json& list) {
  std::set<int64_t> ids;
  for (const auto& i : list["items"]) ids.insert(i["id"].get<int64_t>());
  return ids;
}

}  // namespace

TEST_CASE("users: only the administrator manages accounts, with validation and no duplicates") {
  Fleet f;
  REQUIRE(f.call("", "GET", "/api/admin/users").status == 401);
  REQUIRE(f.call("wrong", "GET", "/api/admin/users").status == 401);
  REQUIRE(f.admin_json("GET", "/api/admin/users")["items"].empty());
  REQUIRE(f.admin_json("GET", "/api/admin/users")["machines"].size() == 3);

  const auto bad = [&](const json& b) { return f.call(f.admin, "POST", "/api/admin/users", b.dump()).status; };
  REQUIRE(bad({{"name", "Mario"}, {"password", "a-long-enough-pass"}}) == 400);                       // upper case
  REQUIRE(bad({{"name", "mario"}, {"password", "short"}}) == 400);
  REQUIRE(bad({{"name", "mario"}, {"password", "a-long-enough-pass"}, {"role", "admin"}}) == 400);     // no way to make another administrator
  REQUIRE(bad({{"name", "mario"}, {"password", "a-long-enough-pass"}, {"all_machines", false}}) == 400);                        // no machine chosen
  REQUIRE(bad({{"name", "mario"}, {"password", "a-long-enough-pass"}, {"all_machines", false}, {"machines", {"nope"}}}) == 400);  // unknown machine
  f.addUser("mario", "viewer", {"web01"});
  REQUIRE(bad({{"name", "mario"}, {"password", "another-long-pass"}}) == 409);

  const json l = f.admin_json("GET", "/api/admin/users");
  REQUIRE(l["items"].size() == 1);
  REQUIRE(l["items"][0].dump().find("pbkdf2") == std::string::npos);  // a hash never leaves the server
  REQUIRE(l["items"][0].dump().find("password") == std::string::npos);
  REQUIRE(f.store->getWebUser("mario").value()->password_hash.rfind("pbkdf2-sha256$", 0) == 0);
}

TEST_CASE("users: login, sessions, throttling and logout") {
  Fleet f;
  f.addUser("mario", "viewer", {"web01"});
  const auto login = [&](const std::string& u, const std::string& p) { return f.call("", "POST", "/api/login", json({{"user", u}, {"password", p}}).dump()); };

  REQUIRE(login("mario", "wrong-password").status == 401);
  REQUIRE(login("nobody", "a-long-enough-pass").status == 401);
  REQUIRE(json::parse(login("nobody", "x").body)["error"] == json::parse(login("mario", "x").body)["error"]);  // the message does not tell which names exist
  REQUIRE(f.call("", "GET", "/api/login").status == 405);

  const auto ok = login("MARIO", "a-long-enough-pass");  // the name is not case sensitive
  REQUIRE(ok.status == 200);
  const json o = json::parse(ok.body);
  REQUIRE(o["token"].get<std::string>().size() == 64);
  REQUIRE(o["expires_at"] == 2000 + 12 * 3600);
  REQUIRE(o.dump().find("pbkdf2") == std::string::npos);
  const std::string tok = o["token"];
  REQUIRE(f.call(tok, "GET", "/api/overview").status == 200);
  REQUIRE(f.admin_json("GET", "/api/admin/users")["items"][0]["last_login"] == 2000);

  const json me = json::parse(f.call(tok, "GET", "/api/me").body);
  REQUIRE_FALSE(me["admin"].get<bool>());
  REQUIRE(me["role"] == "viewer");
  REQUIRE(me["machines"] == json::array({"web01"}));
  REQUIRE(json::parse(f.call(f.admin, "GET", "/api/me").body)["admin"].get<bool>());

  // a session expires
  f.clock = 2000 + 12 * 3600 + 1;
  REQUIRE(f.call(tok, "GET", "/api/overview").status == 401);
  f.clock = 2000;

  // logout ends it
  const std::string t2 = f.login("mario");
  REQUIRE(f.call(t2, "POST", "/api/logout", "{}").status == 200);
  REQUIRE(f.call(t2, "GET", "/api/overview").status == 401);

  // five failures lock the name for a while, even for the right password; the administrator is not affected
  for (int i = 0; i < 5; ++i) REQUIRE(login("mario", "nope-nope-nope").status == 401);
  const auto locked = login("mario", "a-long-enough-pass");
  REQUIRE(locked.status == 429);
  REQUIRE(f.call(f.admin, "GET", "/api/overview").status == 200);
  f.clock += 31;  // the first lock lasts 30 s
  REQUIRE(login("mario", "a-long-enough-pass").status == 200);
}

TEST_CASE("users: a disabled or deleted user, a new password or a new scope take effect at once") {
  Fleet f;
  f.addUser("mario", "operator", {"web01"});
  const std::string tok = f.login("mario");
  REQUIRE(f.call(tok, "GET", "/api/findings/" + std::to_string(f.db_id)).status == 404);

  // scope widened: the open session sees the new machine without logging in again
  REQUIRE(f.call(f.admin, "POST", "/api/admin/users/update", json({{"name", "mario"}, {"machines", {"web01", "db01"}}}).dump()).status == 200);
  REQUIRE(f.call(tok, "GET", "/api/findings/" + std::to_string(f.db_id)).status == 200);
  REQUIRE(f.call(f.admin, "POST", "/api/admin/users/update", json({{"name", "mario"}, {"all_machines", false}, {"machines", json::array()}}).dump()).status == 400);

  // read only: acting is refused at once
  REQUIRE(f.call(f.admin, "POST", "/api/admin/users/update", json({{"name", "mario"}, {"role", "viewer"}}).dump()).status == 200);
  REQUIRE(f.call(tok, "POST", "/api/findings/accept", json({{"ids", {f.web_id}}}).dump()).status == 403);
  REQUIRE(f.call(f.admin, "POST", "/api/admin/users/update", json({{"name", "mario"}, {"role", "operator"}}).dump()).status == 200);

  // a new password ends the open sessions and the old password stops working
  REQUIRE(f.call(f.admin, "POST", "/api/admin/users/update", json({{"name", "mario"}, {"password", "short"}}).dump()).status == 400);
  REQUIRE(f.call(f.admin, "POST", "/api/admin/users/update", json({{"name", "mario"}, {"password", "brand-new-password"}}).dump()).status == 200);
  REQUIRE(f.call(tok, "GET", "/api/overview").status == 401);
  REQUIRE(f.call("", "POST", "/api/login", json({{"user", "mario"}, {"password", "a-long-enough-pass"}}).dump()).status == 401);
  const std::string t2 = f.login("mario", "brand-new-password");

  // disabling blocks the open session and new logins; enabling brings it back
  REQUIRE(f.call(f.admin, "POST", "/api/admin/users/update", json({{"name", "mario"}, {"disabled", true}}).dump()).status == 200);
  REQUIRE(f.call(t2, "GET", "/api/overview").status == 401);
  REQUIRE(f.call("", "POST", "/api/login", json({{"user", "mario"}, {"password", "brand-new-password"}}).dump()).status == 401);
  REQUIRE(f.call(f.admin, "POST", "/api/admin/users/update", json({{"name", "mario"}, {"disabled", false}}).dump()).status == 200);
  const std::string t3 = f.login("mario", "brand-new-password");

  REQUIRE(f.call(f.admin, "POST", "/api/admin/users/delete", json({{"name", "mario"}}).dump()).status == 200);
  REQUIRE(f.call(t3, "GET", "/api/overview").status == 401);
  REQUIRE(f.call(f.admin, "POST", "/api/admin/users/delete", json({{"name", "mario"}}).dump()).status == 404);
  REQUIRE(f.call(f.admin, "POST", "/api/admin/users/update", json({{"name", "mario"}, {"disabled", true}}).dump()).status == 404);
}

TEST_CASE("users: what a limited account must never see") {
  Fleet f;
  f.addUser("mario", "operator", {"web01"});
  f.addUser("anna", "viewer", {});  // all machines, read only
  const std::string tok = f.login("mario"), anna = f.login("anna");

  // the administrator's areas
  for (const char* path : {"/api/settings", "/api/notifications", "/api/admin/users"}) {
    REQUIRE(f.call(tok, "GET", path).status == 403);
    REQUIRE(f.call(anna, "GET", path).status == 403);
  }
  REQUIRE(f.call(tok, "POST", "/api/settings/reset", R"({"confirm":"RESET"})").status == 403);
  REQUIRE(f.call(tok, "POST", "/api/settings/exclusions", R"({"kind":"port","pattern":"22"})").status == 403);
  REQUIRE(f.call(tok, "POST", "/api/settings/pause", R"({"mail_hours":1})").status == 403);
  REQUIRE(f.call(anna, "POST", "/api/report", R"({"kind":"digest"})").status == 403);  // read-only: no report previews
  // an operator may build a report preview, limited to its machines
  {
    const auto rep = f.call(tok, "POST", "/api/report", R"({"kind":"digest","hours":72})");
    REQUIRE(rep.status == 202);
    const std::string job = json::parse(rep.body)["job"];
    json res;
    for (int i = 0; i < 200; ++i) {
      res = json::parse(f.call(tok, "GET", "/api/jobs/" + job).body);
      if (res["state"] != "running") break;
      std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    REQUIRE(res["state"] == "done");
    const std::string text = res["result"]["text"];
    REQUIRE(text.find("web01") != std::string::npos);
    REQUIRE(text.find("db01") == std::string::npos);
    REQUIRE(text.find("web02") == std::string::npos);
    REQUIRE(f.call(f.admin, "GET", "/api/jobs/" + job).status == 200);
  }

  REQUIRE(f.call(tok, "POST", "/api/admin/users", R"({"name":"evil","password":"a-long-enough-pass"})").status == 403);
  REQUIRE(f.call(tok, "POST", "/api/admin/users/update", R"({"name":"mario","all_machines":true})").status == 403);
  REQUIRE(f.store->getWebUser("evil").value() == std::nullopt);
  REQUIRE_FALSE(f.store->getWebUser("mario").value()->all_machines);
  // nothing was reset
  REQUIRE(f.store->listFindings("open", 100).value().size() == 3);

  // findings: only web01
  REQUIRE(idsOfFindings(json::parse(f.call(tok, "GET", "/api/findings").body)) == std::set<int64_t>{f.web_id});
  REQUIRE(idsOfFindings(json::parse(f.call(tok, "GET", "/api/findings?target=db01").body)).empty());   // asking for another machine by name gives nothing
  REQUIRE(idsOfFindings(json::parse(f.call(tok, "GET", "/api/findings?q=db01").body)).empty());
  REQUIRE(idsOfFindings(json::parse(f.call(anna, "GET", "/api/findings").body)).size() == 3);
  REQUIRE(f.call(tok, "GET", "/api/findings/" + std::to_string(f.web_id)).status == 200);
  REQUIRE(f.call(tok, "GET", "/api/findings/" + std::to_string(f.db_id)).status == 404);
  REQUIRE(f.call(tok, "GET", "/api/findings/" + std::to_string(f.other_id)).status == 404);
  REQUIRE(f.call(tok, "GET", "/api/findings/" + std::to_string(f.db_id)).body == f.call(tok, "GET", "/api/findings/99999").body);  // same answer as for a finding that does not exist

  // overview counts only its own findings, machines and health
  const json ov = json::parse(f.call(tok, "GET", "/api/overview").body);
  REQUIRE(ov["open"]["total"] == 1);
  REQUIRE(ov["targets"].size() == 1);
  REQUIRE(ov["targets"][0]["name"] == "web01");
  REQUIRE(ov["scoped"].get<bool>());
  REQUIRE(ov["incidents"]["open"] == 1);            // the incident that touches db01 as well is not counted
  REQUIRE_FALSE(ov.contains("resolved_24h"));
  const json ova = json::parse(f.call(anna, "GET", "/api/overview").body);
  REQUIRE(ova["open"]["total"] == 3);
  REQUIRE(ova["incidents"]["open"] == 2);
  REQUIRE(ova["targets"].size() == 3);

  // incidents: only the ones entirely inside the scope; the detail of the others does not exist for it
  const json inc = json::parse(f.call(tok, "GET", "/api/incidents").body);
  REQUIRE(inc["items"].size() == 1);
  REQUIRE(inc["items"][0]["id"] == f.web_incident);
  REQUIRE(f.call(tok, "GET", "/api/incidents/" + std::to_string(f.web_incident)).status == 200);
  REQUIRE(f.call(tok, "GET", "/api/incidents/" + std::to_string(f.shared_incident)).status == 404);
  REQUIRE(json::parse(f.call(anna, "GET", "/api/incidents").body)["items"].size() == 2);
  // the finding of the shared incident does not point at it for the limited user
  REQUIRE_FALSE(json::parse(f.call(tok, "GET", "/api/findings/" + std::to_string(f.web_id)).body).contains("incident_id"));
  REQUIRE(json::parse(f.call(anna, "GET", "/api/findings/" + std::to_string(f.web_id)).body).contains("incident_id"));

  // the attack map: the address is seen only with the counts of web01 (5), not the 12 of both machines
  const json src = json::parse(f.call(tok, "GET", "/api/sources?days=0").body);
  REQUIRE(src["addresses"] == 1);
  REQUIRE(src["items"][0]["ip"] == "203.0.113.7");
  REQUIRE(src["items"][0]["ssh_fail"] == 5);
  REQUIRE(src["items"][0]["targets"] == json::array({"web01"}));
  REQUIRE(src["items"][0]["web"][0]["count"] == 2);  // the requests too: only those made to web01
  REQUIRE(json::parse(f.call(tok, "GET", "/api/sources?days=0&target=db01").body)["addresses"] == 0);
  const json all = json::parse(f.call(anna, "GET", "/api/sources?days=0").body);
  REQUIRE(all["addresses"] == 2);
  REQUIRE(all["items"][0]["ssh_fail"] == 12);
  REQUIRE(all["items"][0]["web"].size() == 1);       // the same request on both machines: one row...
  REQUIRE(all["items"][0]["web"][0]["count"] == 5);  // ...with the counts added (2 + 3)

  // services (mail, databases, DNS, web logins): the same rule, the counts of the user's machines only
  REQUIRE(f.store->recordServices("web01", {{"203.0.113.9", "mail", "[\"bob\"]", 10, 1, 2}}, 1000).ok());
  REQUIRE(f.store->recordServices("db01", {{"203.0.113.9", "mail", "[\"eve\"]", 100, 0, 0}, {"203.0.113.4", "db", "[]", 50, 0, 0}}, 1000).ok());
  const json sv = json::parse(f.call(tok, "GET", "/api/services?days=90").body);
  REQUIRE(sv["summary"]["mail"]["fail"] == 10);
  REQUIRE_FALSE(sv["summary"].contains("db"));
  REQUIRE(sv["items"].size() == 1);
  REQUIRE(sv["items"][0]["users"] == json::array({"bob"}));  // the names tried on the other machine stay private
  REQUIRE(json::parse(f.call(tok, "GET", "/api/services?days=90&target=db01").body)["items"].size() == 0);
  const json svall = json::parse(f.call(anna, "GET", "/api/services?days=90").body);
  REQUIRE(svall["summary"]["mail"]["fail"] == 110);
  REQUIRE(svall["summary"]["db"]["fail"] == 50);
  REQUIRE(svall["timeline"].size() >= 2);
  REQUIRE(f.call("", "GET", "/api/services?days=90").status == 401);

  // acting outside the scope: accept/reopen/analysis/ask
  const auto acc = json::parse(f.call(tok, "POST", "/api/findings/accept", json({{"ids", {f.web_id, f.db_id}}}).dump()).body);
  REQUIRE(acc["accepted"] == json::array({f.web_id}));
  REQUIRE(acc["failed"].size() == 1);
  REQUIRE(acc["failed"][0]["error"] == "no such finding");
  REQUIRE(f.store->getFinding(f.db_id).value()->status == "open");
  const auto reo = json::parse(f.call(tok, "POST", "/api/findings/reopen", json({{"ids", {f.db_id}}}).dump()).body);
  REQUIRE(reo["reopened"].empty());
  REQUIRE(f.call(tok, "POST", "/api/ask", R"({"question":"cosa e successo?","target":"db01"})").status == 503);  // no model configured here...
  REQUIRE(f.call(anna, "POST", "/api/findings/accept", json({{"ids", {f.web_id}}}).dump()).status == 403);          // ...and a read-only account is refused first
  REQUIRE(f.call(anna, "POST", "/api/ask", R"({"question":"x"})").status == 403);
  REQUIRE(f.call(anna, "POST", "/api/analyze", R"({"ids":[1]})").status == 403);

  // one address: the account sees only what happened on its machines
  REQUIRE(f.store->recordServices("web01", {{"203.0.113.7", "mail", "[\"bob\"]", 4, 1, 0}}, 1000).ok());
  const json ad = json::parse(f.call(tok, "GET", "/api/address?ip=203.0.113.7&days=90").body);
  REQUIRE(ad["services"]["ssh"]["fail"] == 5);
  REQUIRE(ad["services"]["mail"]["fail"] == 4);
  REQUIRE(ad["machines"].size() == 1);
  REQUIRE(ad["machines"].contains("web01"));
  REQUIRE(ad["risk"] == "critical");  // a mail login after failures
  REQUIRE(ad["why"] == "success_after_failures");
  REQUIRE(ad["events"].size() >= 2);
  REQUIRE(json::parse(f.call(anna, "GET", "/api/address?ip=203.0.113.7&days=90").body)["services"]["ssh"]["fail"] == 12);
  REQUIRE(f.call(tok, "GET", "/api/address?ip=not%20an%20ip").status == 400);
  REQUIRE(f.call("", "GET", "/api/address?ip=203.0.113.7").status == 401);
  // the relation graph: same scope rule
  const json gr = json::parse(f.call(tok, "GET", "/api/graph?days=90").body);
  REQUIRE(gr["addresses"].size() == 2);  // .7 and .9 on web01; the ones of db01 stay hidden
  REQUIRE(gr["machines"].size() == 1);
  REQUIRE(gr["machines"][0]["name"] == "web01");
  const json grall = json::parse(f.call(anna, "GET", "/api/graph?days=90").body);
  REQUIRE(grall["addresses"].size() == 4);
  REQUIRE(grall["machines"].size() == 2);
}

TEST_CASE("users: jobs belong to whoever started them; a limited account cannot ask about another machine") {
  Fleet f;
  f.addUser("mario", "operator", {"web01"});
  f.addUser("luca", "operator", {"db01"});
  const std::string mario = f.login("mario"), luca = f.login("luca");
  // without a model the actions answer 503 for everybody: the scope check must come from the account, not from the model
  REQUIRE(f.call(mario, "POST", "/api/analyze", json({{"ids", {f.web_id}}}).dump()).status == 503);
  // a report preview job started by the administrator is not readable by users; unknown ids are 404 for everybody
  REQUIRE(f.call(mario, "GET", "/api/jobs/nope").status == 404);
  const auto rep = f.call(f.admin, "POST", "/api/report", R"({"kind":"digest","hours":24})");
  REQUIRE(rep.status == 202);
  const std::string job = json::parse(rep.body)["job"];
  REQUIRE(f.call(mario, "GET", "/api/jobs/" + job).status == 404);
  REQUIRE(f.call(luca, "GET", "/api/jobs/" + job).status == 404);
  REQUIRE(f.call(f.admin, "GET", "/api/jobs/" + job).status == 200);
}

TEST_CASE("users: the pages are served without a token, and the users page is its own page") {
  Fleet f;
  const auto a = f.call("", "GET", "/admin");
  REQUIRE(a.status == 200);
  REQUIRE(a.body.find("<html lang=\"en\">") != std::string::npos);
  REQUIRE(a.body.find("/api/admin/users") != std::string::npos);
  REQUIRE(a.body.find("@LANG@") == std::string::npos);
  REQUIRE(f.call("", "POST", "/admin").status == 405);
}
