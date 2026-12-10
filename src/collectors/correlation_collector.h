#pragma once
#include "collectors/collector.h"

namespace agent {

// Joins two things the other collectors record separately: a web component that is exposed to the network AND has an
// actively exploited (or very likely to be exploited) vulnerability, and attacks against the web server of the same
// machine in the last 24 hours. Either one is a finding on its own; together they are the situation that gets machines
// compromised, so it is reported as one finding that says so.
//
// It reads what the agent has already recorded (the latest `vulns` snapshot and the web-attack findings); it never
// touches any machine. Like every state collector, its findings close by themselves when the situation ends.
class CorrelationCollector final : public ICollector {
 public:
  std::string name() const override { return "correlation"; }
  std::chrono::seconds defaultInterval() const override { return std::chrono::minutes(10); }
  void configure(const CollectorOptions& o) override { opts_ = o; }
  Result<CollectOutput> collect(ITransport& t) override;

  // Is this source package a web server, application server or web application (the things a web attack is aimed at)?
  static bool isWebComponent(const std::string& package);
  // Web attack classes that are an attempt to exploit something (a plain scanner user-agent or a probe for a file is not).
  static bool isExploitAttempt(const std::string& category);

 private:
  CollectorOptions opts_;
};

}  // namespace agent
