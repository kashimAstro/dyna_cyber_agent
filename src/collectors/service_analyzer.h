#pragma once
#include <deque>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "collectors/collector.h"
#include "collectors/service_parsers.h"

namespace agent {

struct ServiceAnalyzerOptions {
  int bruteforce_threshold = 8;     // failed logins from one address inside the window (mail, databases)
  int64_t window_seconds = 600;
  int reject_threshold = 15;        // mail rejects from one address in one cycle before it is reported as abuse
  int syntax_error_threshold = 10;  // database syntax errors inside the window before they are reported without a telltale statement
  int dns_tunnel_threshold = 20;    // oversized / NULL-type DNS queries from one client inside the window
  size_t max_observations = 200;    // per drain
  size_t max_sources = 500;         // per drain: distinct (address, service) pairs
};

// Turns mail, database and DNS-server log lines into observations. Like LogAnalyzer it owns the sliding windows and
// knows nothing about files. Memory is bounded: every map has a cap, and only counters (never message bodies, queries
// or SQL literals) are kept.
class ServiceAnalyzer {
 public:
  explicit ServiceAnalyzer(ServiceAnalyzerOptions o = {}) : o_(o) {}

  void feedMail(const std::vector<std::string>& lines, int64_t now);
  void feedDb(const std::string& engine, const std::vector<std::string>& lines, int64_t now);
  void feedDns(const std::vector<std::string>& lines, int64_t now);
  // A POST to a login URL seen by the web log analyzer; counted here so the per-address view has one place for everything.
  void noteSource(const std::string& ip, const std::string& service, int64_t fail, int64_t ok, int64_t odd, const std::string& user = {});

  std::vector<Observation> drain(int64_t now, std::vector<std::string>* warnings = nullptr);

 private:
  struct Fail { int64_t ts; std::string user; };
  struct SvcAgg {
    int64_t fail = 0, ok = 0, odd = 0;
    std::set<std::string> users;
  };
  struct Login { std::string user, ip, proto; int64_t count = 0; };
  struct Check { std::string reason, ip, domain; int64_t count = 0; };
  struct Inject { std::string engine, ip; std::map<std::string, int64_t> cats; std::string sample; int64_t count = 0; };
  struct Anomaly { std::string reason, program, sample; int64_t count = 0; std::set<std::string> clients; };
  struct DnsClient { int64_t queries = 0, any = 0; std::string sample; };

  void prune(int64_t now);

  ServiceAnalyzerOptions o_;
  // mail
  std::map<std::string, std::deque<Fail>> mail_fail_;  // "proto|ip"
  std::set<std::string> new_mail_fail_;
  std::map<std::string, std::string> mail_success_after_;
  std::map<std::string, Login> mail_login_;
  std::map<std::string, std::map<std::string, int64_t>> mail_reject_;  // ip -> reason -> count
  std::map<std::string, Check> mail_check_;
  // databases
  std::map<std::string, std::deque<Fail>> db_fail_;  // "engine|ip"
  std::set<std::string> new_db_fail_;
  std::map<std::string, int64_t> db_probe_;           // "engine|ip|reason"
  std::map<std::string, Inject> db_inject_;           // "engine|ip"
  std::map<std::string, std::deque<int64_t>> db_syntax_;  // "engine|ip"
  std::set<std::string> new_db_syntax_;
  std::map<std::string, std::string> last_syntax_;    // engine -> address of the last syntax error (the STATEMENT line follows it)
  // DNS
  std::map<std::string, Anomaly> dns_anomaly_;
  std::map<std::string, std::deque<int64_t>> dns_odd_;  // client -> oversized / NULL query timestamps
  std::map<std::string, DnsClient> dns_client_;
  std::set<std::string> new_dns_odd_;
  // per address
  std::map<std::string, std::map<std::string, SvcAgg>> sources_;  // ip -> service -> counters
};

}  // namespace agent
