#pragma once
#include <functional>

#include "collectors/collector.h"

namespace agent {

// Looks at the headers of the messages that reached the mailboxes (never the subject, never the body) to find mail that
// lies about where it comes from: sender domain pretending to be yours (SPF/DMARC fail), look-alike domains, a display
// name carrying someone else's address, an origin address hidden behind a relay, a reply address on another domain.
//
// It is opt-in (target option `mail_dirs`, Maildir format) because it reads mail files. It is also the cheapest
// collector there is: one stat() per directory per run; a directory is listed only when its modification time moved,
// at most `kMaxPerRun` new messages are read, and only the first `kHeaderBytes` of each.
class MailHeaderCollector final : public ICollector {
 public:
  std::string name() const override { return "mailhdr"; }
  std::chrono::seconds defaultInterval() const override { return std::chrono::minutes(5); }
  void configure(const CollectorOptions& o) override { opts_ = o; }
  Result<CollectOutput> collect(ITransport& t) override;
  void setClock(std::function<int64_t()> c) { clock_ = std::move(c); }

  static constexpr size_t kMaxPerRun = 40;
  static constexpr uint64_t kHeaderBytes = 16 * 1024;
  static constexpr size_t kMaxDirs = 100;

 private:
  std::vector<std::string> expandDirs(ITransport& t);

  CollectorOptions opts_;
  std::function<int64_t()> clock_;
  std::map<std::string, std::string> mem_state_;
};

}  // namespace agent
