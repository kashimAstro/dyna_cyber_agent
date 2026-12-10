#pragma once
#include "collectors/collector.h"

namespace agent {

// Containers on the machine, read from the container engine's own state files (Docker: /var/lib/docker/containers/<id>/config.v2.json and
// hostconfig.json), never through the engine's socket: the socket is a root-level control channel and this agent does not write.
// Reports what makes a container a way out of its isolation (privileged, host network or PID namespace, the engine socket or the host root
// mounted inside, dangerous capabilities, ports published on every interface) and the engine socket's own permissions.
// Those files are readable by root only: without access the collector says so in its warnings and reports nothing.
class ContainerCollector final : public ICollector {
 public:
  std::string name() const override { return "containers"; }
  std::chrono::seconds defaultInterval() const override { return std::chrono::minutes(5); }
  Result<CollectOutput> collect(ITransport& t) override;
};

}  // namespace agent
