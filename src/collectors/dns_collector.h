#pragma once
#include "collectors/collector.h"

namespace agent {

// Local DNS configuration that decides where names resolve to, read-only and only a few small files:
//  * the resolvers in /etc/resolv.conf (loopback / private / well-known public / unknown public),
//  * names pinned in /etc/hosts and in dnsmasq's address=/host-record= directives that belong to well-known services
//    (distribution mirrors, code hosts, big vendors): the classic way to redirect updates or logins to a fake server,
//  * the module order of the "hosts" line in /etc/nsswitch.conf.
// It sends no DNS query and generates no network traffic: poisoning that happens on the wire is the job of the DNS
// server logs (see the logs collector), and local tampering is the job of this one.
class DnsCollector final : public ICollector {
 public:
  std::string name() const override { return "dns"; }
  std::chrono::seconds defaultInterval() const override { return std::chrono::minutes(10); }
  Result<CollectOutput> collect(ITransport& t) override;

  // True when `name` is (a subdomain of) one of the well-known domains whose redirection would be an attack.
  static bool isSensitiveDomain(const std::string& name);
  // Name of a well-known public resolver ("Cloudflare", "Google", ...), empty when unknown.
  static std::string knownResolver(const std::string& ip);
};

}  // namespace agent
