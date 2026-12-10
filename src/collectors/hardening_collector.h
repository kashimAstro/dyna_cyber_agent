#pragma once
#include <optional>

#include "collectors/collector.h"

namespace agent {

// Weak configuration that no other collector looks at, read-only:
//  * permissions and owner of the files whose exposure is a vulnerability by itself (/etc/shadow readable by everyone,
//    SSH host private keys, sudoers, /root...). Only violations are reported, so a clean machine produces nothing.
//  * expiry of the TLS certificates found in the usual places (Let's Encrypt live directories, web server ssl directories):
//    an expired certificate is an outage and a habit of ignoring browser warnings.
class HardeningCollector final : public ICollector {
 public:
  std::string name() const override { return "hardening"; }
  std::chrono::seconds defaultInterval() const override { return std::chrono::hours(1); }
  Result<CollectOutput> collect(ITransport& t) override;
};

// "notAfter" (unix seconds) of the first certificate in a PEM text; nullopt when it is not a readable X.509 certificate.
// A small DER reader: it needs no crypto library because nothing is verified, only the validity period is read.
std::optional<int64_t> certNotAfter(const std::string& pem);

}  // namespace agent
