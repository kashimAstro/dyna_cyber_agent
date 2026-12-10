#include <catch2/catch.hpp>

#include "analysis/analyzer.h"
#include "collectors/collector.h"
#include "collectors/container_collector.h"
#include <set>

#include "fake_transport.h"

using namespace agent;
using nlohmann::json;

namespace {

const std::string kId1(64, 'a'), kId2(64, 'b');

void addContainer(FakeTransport& t, const std::string& id, const json& cfg, const json& host) {
  t.dirs["/var/lib/docker/containers"].push_back(id);
  t.dirs["/var/lib/docker/containers/" + id] = {"config.v2.json", "hostconfig.json"};
  t.files["/var/lib/docker/containers/" + id + "/config.v2.json"] = cfg.dump();
  t.files["/var/lib/docker/containers/" + id + "/hostconfig.json"] = host.dump();
}

bool has(const Observation& o, const std::string& tag) { return std::find(o.tags.begin(), o.tags.end(), tag) != o.tags.end(); }

}  // namespace

TEST_CASE("containers: no Docker, nothing reported") {
  FakeTransport t;
  ContainerCollector c;
  const auto r = c.collect(t);
  REQUIRE(r.ok());
  REQUIRE(r.value().observations.empty());
  REQUIRE(r.value().warnings.empty());
}

TEST_CASE("containers: risky settings become tags, a quiet container has none of them") {
  FakeTransport t;
  t.dirs["/var/lib/docker/containers"] = {};
  addContainer(t, kId1, {{"Name", "/web"}, {"State", {{"Running", true}}}, {"Config", {{"Image", "nginx:1.27"}, {"User", "101"}}}},
               {{"Privileged", false}, {"PortBindings", {{"80/tcp", json::array({{{"HostIp", "127.0.0.1"}, {"HostPort", "8080"}}})}}}});
  addContainer(t, kId2,
               {{"Name", "/agent"}, {"State", {{"Running", true}}}, {"Config", {{"Image", "tools:latest"}}}},
               {{"Privileged", true}, {"NetworkMode", "host"}, {"PidMode", "host"}, {"CapAdd", json::array({"CAP_SYS_ADMIN", "chown"})},
                {"Binds", json::array({"/var/run/docker.sock:/var/run/docker.sock", "/etc:/host-etc:ro", "/home:/h"})},
                {"PortBindings", {{"9000/tcp", json::array({{{"HostIp", ""}, {"HostPort", "9000"}}})}}}});
  FileInfo sock;
  sock.mode = 0140666;
  t.infos["/var/run/docker.sock"] = sock;
  t.files["/var/run/docker.sock"] = "";

  ContainerCollector c;
  const auto r = c.collect(t);
  REQUIRE(r.ok());
  const Observation *web = nullptr, *agent = nullptr, *socket = nullptr;
  for (const auto& o : r.value().observations) {
    if (o.type == "docker.socket") socket = &o;
    else if (o.data["name"] == "web") web = &o;
    else if (o.data["name"] == "agent") agent = &o;
  }
  REQUIRE((web && agent && socket));
  REQUIRE(has(*socket, "socket_world_accessible"));
  REQUIRE(socket->data["mode"] == "0666");

  REQUIRE(has(*web, "running"));
  for (const char* bad : {"privileged", "host_network", "host_pid", "docker_socket_mounted", "dangerous_capability", "published_on_all_interfaces", "sensitive_host_mount"})
    REQUIRE_FALSE(has(*web, bad));
  REQUIRE_FALSE(has(*web, "runs_as_root"));  // user 101

  for (const char* bad : {"privileged", "host_network", "host_pid", "docker_socket_mounted", "dangerous_capability", "published_on_all_interfaces", "sensitive_host_mount", "runs_as_root"})
    REQUIRE(has(*agent, bad));
  REQUIRE_FALSE(has(*agent, "host_ipc"));
  REQUIRE(agent->data["capabilities_added"] == json::array({"SYS_ADMIN", "CHOWN"}));
  REQUIRE(agent->data["published_ports"] == json::array({"9000->9000/tcp"}));
  // "/etc:...:ro" is read-only, so only the socket and the read-write /home count as sensitive mounts
  REQUIRE(agent->data["sensitive_mounts"].size() == 2);
}

TEST_CASE("containers: unreadable or broken state files are counted, not fatal") {
  FakeTransport t;
  t.dirs["/var/lib/docker/containers"] = {};
  addContainer(t, kId1, {{"Name", "/ok"}, {"State", {{"Running", false}}}}, json::object());
  t.dirs["/var/lib/docker/containers"].push_back(kId2);  // listed but its files cannot be read
  t.dirs["/var/lib/docker/containers/" + kId2] = {};
  ContainerCollector c;
  const auto r = c.collect(t);
  REQUIRE(r.ok());
  REQUIRE(r.value().observations.size() == 1);
  REQUIRE_FALSE(has(r.value().observations[0], "running"));
  REQUIRE(r.value().warnings.size() == 1);
}

#ifdef DEFAULT_RULES_DIR
TEST_CASE("containers: rules - a risky container is reported while it runs, a new one after the baseline") {
  auto store = std::move(Store::open(":memory:").value());
  Analyzer analyzer(*store, std::move(loadRulesDir(DEFAULT_RULES_DIR).value()), std::chrono::seconds(100));
  const auto snap = [&](FakeTransport& t, int64_t ts) {
    ContainerCollector c;
    Snapshot s = runCollector(c, t, "lab");
    REQUIRE(s.error.empty());
    s.ts = ts;
    return s;
  };
  FakeTransport base;
  base.dirs["/var/lib/docker/containers"] = {};
  addContainer(base, kId1, {{"Name", "/web"}, {"State", {{"Running", true}}}, {"Config", {{"Image", "nginx"}, {"User", "101"}}}}, json::object());
  REQUIRE(analyzer.analyze(snap(base, 1000)).ok());
  REQUIRE(store->lockBaseline("lab", 1001).ok());

  FakeTransport now = base;
  addContainer(now, kId2, {{"Name", "/miner"}, {"State", {{"Running", true}}}, {"Config", {{"Image", "xmrig"}}}}, {{"Privileged", true}});
  auto r = analyzer.analyze(snap(now, 5000));
  REQUIRE(r.ok());
  std::set<std::string> ids;
  for (const auto& f : r.value().fresh) ids.insert(f.rule_id);
  REQUIRE(ids.count("CNT-003"));  // privileged
  REQUIRE(ids.count("CNT-007"));  // not in the baseline
  REQUIRE_FALSE(ids.count("CNT-002"));
  REQUIRE(ids.size() == 2);

  // the same container stopped: the state findings close, nothing new appears
  FakeTransport stopped = base;
  addContainer(stopped, kId2, {{"Name", "/miner"}, {"State", {{"Running", false}}}, {"Config", {{"Image", "xmrig"}}}}, {{"Privileged", true}});
  auto r2 = analyzer.analyze(snap(stopped, 6000));
  REQUIRE(r2.ok());
  for (const auto& f : r2.value().fresh) REQUIRE(f.rule_id != "CNT-003");
}
#endif
