#include "collectors/container_collector.h"

#include <algorithm>
#include <set>

#include <nlohmann/json.hpp>

#include "core/util.h"

namespace agent {
namespace {

constexpr const char* kRoot = "/var/lib/docker/containers";
constexpr size_t kMaxContainers = 300;
constexpr size_t kMaxFile = 512 * 1024;

bool isHex(const std::string& s) { return s.size() >= 12 && std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isxdigit(c) != 0; }); }

std::string lowerStr(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

}  // namespace

Result<CollectOutput> ContainerCollector::collect(ITransport& t) {
  CollectOutput out;
  auto dir = t.listDir(kRoot);
  if (!dir) return out;  // no Docker (or not readable by this account): nothing to report, and that is normal on most machines

  // the engine's socket: anyone who can write to it is root on the machine
  if (auto st = t.stat("/var/run/docker.sock")) {
    Observation o;
    o.type = "docker.socket";
    o.key = "docker.sock";
    const bool world = (st.value().mode & 0006) != 0;
    if (world) o.tags.push_back("socket_world_accessible");
    char mode[8];
    std::snprintf(mode, sizeof(mode), "%04o", st.value().mode & 07777);
    o.data = {{"path", "/var/run/docker.sock"}, {"mode", mode}, {"uid", st.value().uid}, {"gid", st.value().gid}};
    out.observations.push_back(std::move(o));
  }

  std::vector<std::string> ids;
  for (const auto& e : dir.value()) if (e.is_dir && isHex(e.name)) ids.push_back(e.name);
  std::sort(ids.begin(), ids.end());
  if (ids.size() > kMaxContainers) {
    out.warnings.push_back(std::to_string(ids.size() - kMaxContainers) + " container(s) not examined: more than " + std::to_string(kMaxContainers));
    ids.resize(kMaxContainers);
  }

  std::vector<ReadOp> ops;
  for (const auto& id : ids) {
    ops.push_back(ReadOp::file(std::string(kRoot) + "/" + id + "/config.v2.json", kMaxFile));
    ops.push_back(ReadOp::file(std::string(kRoot) + "/" + id + "/hostconfig.json", kMaxFile));
  }
  const auto res = t.bulk(ops);
  size_t unreadable = 0;
  for (size_t i = 0; i < ids.size(); ++i) {
    const auto& cfg = res[2 * i];
    const auto& host = res[2 * i + 1];
    if (!cfg.ok || !host.ok) { ++unreadable; continue; }
    const auto c = nlohmann::json::parse(cfg.file.data, nullptr, false);
    const auto h = nlohmann::json::parse(host.file.data, nullptr, false);
    if (!c.is_object() || !h.is_object()) { ++unreadable; continue; }

    Observation o;
    o.type = "container.state";
    const std::string id12 = ids[i].substr(0, 12);
    o.key = "container|" + id12;
    std::string name = c.value("Name", std::string());
    if (!name.empty() && name[0] == '/') name.erase(0, 1);
    const auto& conf = c.contains("Config") && c["Config"].is_object() ? c["Config"] : nlohmann::json::object();
    const std::string image = conf.value("Image", std::string());
    const bool running = c.contains("State") && c["State"].is_object() && c["State"].value("Running", false);
    const std::string user = conf.value("User", std::string());

    std::vector<std::string> tags;
    auto flag = [&](bool cond, const char* tag) { if (cond) tags.push_back(tag); };
    const bool privileged = h.value("Privileged", false);
    flag(privileged, "privileged");
    flag(lowerStr(h.value("NetworkMode", std::string())) == "host", "host_network");
    flag(lowerStr(h.value("PidMode", std::string())) == "host", "host_pid");
    flag(lowerStr(h.value("IpcMode", std::string())) == "host", "host_ipc");
    flag(lowerStr(h.value("UsernsMode", std::string())) == "host", "host_userns");
    flag(user.empty() || user == "0" || user == "root", "runs_as_root");
    flag(running, "running");

    std::vector<std::string> caps, dangerous_caps;
    static const std::set<std::string> kDangerous = {"SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "DAC_READ_SEARCH", "NET_ADMIN", "SYS_BOOT", "BPF", "SYS_CHROOT"};
    if (h.contains("CapAdd") && h["CapAdd"].is_array()) {
      for (const auto& cap : h["CapAdd"]) {
        std::string s = cap.is_string() ? cap.get<std::string>() : "";
        if (s.rfind("CAP_", 0) == 0) s.erase(0, 4);
        for (auto& ch : s) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
        if (s.empty()) continue;
        caps.push_back(s);
        if (kDangerous.count(s) || s == "ALL") dangerous_caps.push_back(s);
      }
    }
    flag(!dangerous_caps.empty(), "dangerous_capability");

    std::vector<std::string> sensitive_mounts;
    bool sock = false, hostroot = false, sensitive = false;
    if (h.contains("Binds") && h["Binds"].is_array()) {
      for (const auto& b : h["Binds"]) {
        const std::string bind = b.is_string() ? b.get<std::string>() : "";
        const std::string src = bind.substr(0, bind.find(':'));
        const bool rw = bind.find(":ro") == std::string::npos;
        if (src == "/var/run/docker.sock" || src == "/run/docker.sock") { sock = true; sensitive_mounts.push_back(bind); }
        else if (src == "/") { hostroot = true; sensitive_mounts.push_back(bind); }
        else if (rw && (src == "/etc" || src == "/root" || src == "/proc" || src == "/sys" || src == "/boot" || src == "/dev" || src == "/var/run" || src == "/run" || src == "/home")) {
          sensitive = true;
          sensitive_mounts.push_back(bind);
        }
      }
    }
    flag(sock, "docker_socket_mounted");
    flag(hostroot, "host_root_mounted");
    flag(sensitive, "sensitive_host_mount");

    std::vector<std::string> published;
    bool wide = false;
    if (h.contains("PortBindings") && h["PortBindings"].is_object()) {
      for (auto it = h["PortBindings"].begin(); it != h["PortBindings"].end(); ++it) {
        if (!it.value().is_array()) continue;
        for (const auto& b : it.value()) {
          const std::string ip = b.value("HostIp", std::string());
          const std::string hp = b.value("HostPort", std::string());
          const bool all = ip.empty() || ip == "0.0.0.0" || ip == "::";
          if (all && published.size() < 12) published.push_back(hp + "->" + it.key());
          wide |= all;
        }
      }
    }
    flag(wide && running, "published_on_all_interfaces");

    o.tags = std::move(tags);
    o.data = {{"id", id12}, {"name", name}, {"image", image}, {"running", running}, {"user", user.empty() ? "root" : user}, {"privileged", privileged},
              {"capabilities_added", caps}, {"sensitive_mounts", sensitive_mounts}, {"published_ports", published}};
    out.observations.push_back(std::move(o));
  }
  if (unreadable > 0) out.warnings.push_back(std::to_string(unreadable) + " container(s) could not be read (their state files are readable by root only: use the installed gate with sudo)");
  return out;
}

}  // namespace agent
