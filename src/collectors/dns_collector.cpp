#include "collectors/dns_collector.h"

#include <algorithm>
#include <cctype>
#include <map>
#include <set>

#include "collectors/log_parsers.h"
#include "core/util.h"

namespace agent {
namespace {

std::string lower(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

const std::vector<std::string>& sensitiveDomains() {
  static const std::vector<std::string> d = {
      "debian.org", "ubuntu.com", "canonical.com", "launchpad.net", "redhat.com", "fedoraproject.org", "centos.org", "rockylinux.org", "almalinux.org", "opensuse.org", "suse.com", "archlinux.org", "alpinelinux.org",
      "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "pypi.org", "pythonhosted.org", "npmjs.org", "npmjs.com", "rubygems.org", "crates.io", "golang.org", "docker.com", "docker.io",
      "letsencrypt.org", "google.com", "googleapis.com", "gstatic.com", "microsoft.com", "windowsupdate.com", "office.com", "live.com", "apple.com", "icloud.com", "amazon.com", "amazonaws.com",
      "cloudflare.com", "paypal.com", "stripe.com", "mozilla.org", "oracle.com", "nvidia.com", "vmware.com", "ntp.org", "pool.ntp.org"};
  return d;
}

bool isLoopbackIp(const std::string& ip) { return ip == "::1" || util::startsWith(ip, "127."); }

}  // namespace

bool DnsCollector::isSensitiveDomain(const std::string& name) {
  const std::string n = lower(name);
  for (const auto& d : sensitiveDomains()) {
    if (n == d || (n.size() > d.size() && util::endsWith(n, "." + d))) return true;
  }
  return false;
}

std::string DnsCollector::knownResolver(const std::string& ip) {
  static const std::map<std::string, std::string> k = {
      {"1.1.1.1", "Cloudflare"}, {"1.0.0.1", "Cloudflare"}, {"2606:4700:4700::1111", "Cloudflare"}, {"2606:4700:4700::1001", "Cloudflare"},
      {"8.8.8.8", "Google"}, {"8.8.4.4", "Google"}, {"2001:4860:4860::8888", "Google"}, {"2001:4860:4860::8844", "Google"},
      {"9.9.9.9", "Quad9"}, {"149.112.112.112", "Quad9"}, {"2620:fe::fe", "Quad9"}, {"2620:fe::9", "Quad9"},
      {"208.67.222.222", "OpenDNS"}, {"208.67.220.220", "OpenDNS"}, {"94.140.14.14", "AdGuard"}, {"94.140.15.15", "AdGuard"}, {"185.228.168.9", "CleanBrowsing"}, {"185.228.169.9", "CleanBrowsing"}};
  const auto it = k.find(lower(ip));
  return it == k.end() ? std::string() : it->second;
}

Result<CollectOutput> DnsCollector::collect(ITransport& t) {
  CollectOutput out;
  std::vector<ReadOp> ops = {ReadOp::file("/etc/resolv.conf", 64 * 1024), ReadOp::file("/etc/hosts", 256 * 1024), ReadOp::file("/etc/nsswitch.conf", 64 * 1024),
                             ReadOp::file("/etc/dnsmasq.conf", 256 * 1024), ReadOp::list("/etc/dnsmasq.d")};
  const auto r = t.bulk(ops);
  const OpResult &resolv = r[0], &hosts = r[1], &nss = r[2], &dnsmasq = r[3], &dnsmasq_d = r[4];

  if (!resolv.ok) out.warnings.push_back("cannot read /etc/resolv.conf: " + resolv.error.substr(0, 80));
  std::set<std::string> seen_ns;
  if (resolv.ok) {
    for (const auto& line : util::split(resolv.file.data, '\n')) {
      const auto f = util::splitWs(line);
      if (f.size() < 2 || f[0] != "nameserver") continue;
      std::string ip = f[1];
      if (const size_t pct = ip.find('%'); pct != std::string::npos) ip.resize(pct);  // fe80::1%eth0
      if (!seen_ns.insert(ip).second) continue;
      Observation o;
      o.type = "dns.resolver";
      o.key = "ns|" + ip;
      std::string kind, name;
      if (isLoopbackIp(ip)) {
        kind = "loopback";
      } else if (isPrivateIp(ip)) {
        kind = "private";
      } else {
        kind = "public";
        name = DnsCollector::knownResolver(ip);
        if (name.empty()) o.tags.push_back("public_resolver_unknown");
      }
      o.tags.push_back(kind + "_resolver");
      o.data = {{"nameserver", ip}, {"kind", kind}, {"provider", name}};
      out.observations.push_back(std::move(o));
    }
  }

  auto override_obs = [&](const std::string& source, const std::string& host, const std::string& ip, const std::string& directive) {
    if (!DnsCollector::isSensitiveDomain(host)) return;
    Observation o;
    o.type = "dns.override";
    o.key = source + "|" + lower(host) + "|" + ip;
    o.tags.push_back("sensitive_domain");
    o.tags.push_back(source + "_override");
    if (!isPrivateIp(ip) && !isLoopbackIp(ip) && looksLikeIp(ip)) o.tags.push_back("public_target");
    o.data = {{"source", source}, {"name", lower(host)}, {"target", ip}, {"directive", directive.substr(0, 160)}};
    out.observations.push_back(std::move(o));
  };

  if (hosts.ok) {
    for (const auto& line : util::split(hosts.file.data, '\n')) {
      std::string l(util::trim(line));
      if (const size_t h = l.find('#'); h != std::string::npos) l = std::string(util::trim(l.substr(0, h)));
      const auto f = util::splitWs(l);
      if (f.size() < 2 || !looksLikeIp(f[0])) continue;
      for (size_t i = 1; i < f.size(); ++i) override_obs("hosts", f[i], f[0], l);
    }
  }

  auto readDnsmasq = [&](const std::string& data) {
    for (const auto& line : util::split(data, '\n')) {
      const std::string l(util::trim(line));
      if (l.empty() || l[0] == '#') continue;
      if (util::startsWith(l, "address=/") || util::startsWith(l, "server=/")) {  // address=/name1/name2/ip
        const auto parts = util::split(l.substr(l.find('=') + 1), '/');
        if (parts.size() < 3) continue;
        const std::string ip = parts.back();
        for (size_t i = 1; i + 1 < parts.size(); ++i) if (!parts[i].empty()) override_obs("dnsmasq", parts[i], ip, l);
      } else if (util::startsWith(l, "host-record=")) {  // host-record=name,ip
        const auto parts = util::split(l.substr(12), ',');
        if (parts.size() >= 2) override_obs("dnsmasq", parts[0], parts[1], l);
      }
    }
  };
  if (dnsmasq.ok) readDnsmasq(dnsmasq.file.data);
  if (dnsmasq_d.ok) {
    std::vector<std::string> files;
    for (const auto& e : dnsmasq_d.entries) if (!e.is_dir && util::endsWith(e.name, ".conf")) files.push_back("/etc/dnsmasq.d/" + e.name);
    std::sort(files.begin(), files.end());
    if (files.size() > 20) files.resize(20);
    std::vector<ReadOp> fo;
    for (const auto& f : files) fo.push_back(ReadOp::file(f, 128 * 1024));
    if (!fo.empty()) for (const auto& fr : t.bulk(fo)) if (fr.ok) readDnsmasq(fr.file.data);
  }

  if (nss.ok) {
    static const std::set<std::string> usual = {"files", "dns", "mdns4_minimal", "mdns4", "mdns6", "mdns", "mdns_minimal", "myhostname", "resolve", "mymachines", "libvirt", "libvirt_guest", "nis", "wins", "compat", "systemd"};
    for (const auto& line : util::split(nss.file.data, '\n')) {
      const std::string l(util::trim(line));
      if (!util::startsWith(l, "hosts:")) continue;
      std::vector<std::string> mods, unusual;
      bool in_action = false;
      for (const auto& w : util::splitWs(l.substr(6))) {
        if (w[0] == '[') in_action = true;  // actions such as [NOTFOUND=return UNAVAIL=return]
        const bool skip = in_action;
        if (w.back() == ']') in_action = false;
        if (skip) continue;
        mods.push_back(w);
        if (!usual.count(w)) unusual.push_back(w);
      }
      Observation o;
      o.type = "dns.nss";
      o.key = "hosts";
      if (!unusual.empty()) o.tags.push_back("unusual_module");
      o.data = {{"modules", mods}, {"unusual", unusual}};
      out.observations.push_back(std::move(o));
      break;
    }
  }
  return out;
}

}  // namespace agent
