#pragma once
#include <condition_variable>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "core/config.h"
#include "geo/geo_db.h"
#include "intel/threat_intel.h"
#include "llm/llm_client.h"
#include "llm/reasoner.h"
#include "report/report.h"
#include "store/store.h"
#include "web/auth.h"
#include "web/http_server.h"

namespace agent {

// JSON API and page of the local console. Everything it shows comes from the agent's own database; the only
// actions are asking the model about findings and rendering report previews, and accepting a finding as normal (or taking
// that back); nothing is sent or changed on targets.
class WebApi {
 public:
  struct Deps {
    Store* store = nullptr;
    Config cfg;
    ReportContext report_ctx;
    GeoDb* geo = nullptr;            // optional: without it the map lists addresses but cannot place them
    AsnDb* asn = nullptr;            // optional: network owner (AS number and organisation) of an address
    ThreatIntel* intel = nullptr;    // optional: the public threat lists (an address is marked when one names it)
    LlmClient* llm = nullptr;        // optional: without it the analysis and AI report actions answer 503
    ReasonerOptions llm_options;
    std::string token;               // the administrator's token (web.token); console users log in with a password
    int session_hours = 12;
    int login_iterations = 0;        // PBKDF2 rounds for new passwords; 0 = the default (tests use a small number)
    std::string version;
    std::function<int64_t()> clock;  // tests
  };

  explicit WebApi(Deps d);
  ~WebApi();

  HttpReply handle(const HttpRequest& req);

 private:
  struct Job {
    std::string id, kind, state = "running";  // running | done | error
    int64_t started = 0, finished = 0;
    nlohmann::json result;
    std::string error;
    std::string owner;                        // console user that started it ("" = the administrator)
  };
  struct Session {
    std::string user;
    int64_t expires = 0;
  };
  struct Throttle {
    int fails = 0;
    int64_t until = 0;
  };
  using Principal = auth::Principal;

  HttpReply login(const nlohmann::json& body);
  HttpReply logout(const HttpRequest& req);
  HttpReply whoAmI(const Principal& me);
  std::optional<Principal> authenticate(const HttpRequest& req);
  HttpReply listUsers();
  HttpReply createUser(const nlohmann::json& body);
  HttpReply updateUser(const nlohmann::json& body);
  HttpReply deleteUser(const nlohmann::json& body);
  void dropSessions(const std::string& user);
  bool findingInScope(const Principal& me, int64_t id);

  HttpReply overview(const Principal& me);
  HttpReply findings(const Principal& me, const HttpRequest& req);
  HttpReply findingDetail(const Principal& me, int64_t id);
  HttpReply vulns(const Principal& me, const HttpRequest& req);
  HttpReply notifications();
  HttpReply incidents(const Principal& me);
  HttpReply incidentDetail(const Principal& me, int64_t id);
  HttpReply sources(const Principal& me, const HttpRequest& req);
  HttpReply services(const Principal& me, const HttpRequest& req);
  HttpReply address(const Principal& me, const HttpRequest& req);
  HttpReply graph(const Principal& me, const HttpRequest& req);
  HttpReply settings();
  HttpReply addExclusion(const nlohmann::json& body);
  HttpReply importExclusions(const nlohmann::json& body);
  HttpReply deleteExclusion(const nlohmann::json& body);
  HttpReply setPause(const nlohmann::json& body);
  HttpReply resetAll(const nlohmann::json& body);
  HttpReply acceptFindings(const Principal& me, const nlohmann::json& body);
  HttpReply reopenFindings(const Principal& me, const nlohmann::json& body);
  HttpReply startAnalysis(const Principal& me, const nlohmann::json& body);
  HttpReply startReport(const auth::Principal& me, const nlohmann::json& body);
  HttpReply startAsk(const Principal& me, const nlohmann::json& body);
  HttpReply jobStatus(const Principal& me, const std::string& id);

  std::string newJob(const std::string& kind, const std::string& owner);
  void finishJob(const std::string& id, nlohmann::json result, const std::string& error);
  void runAnalysis(const std::string& id, std::vector<Finding> findings, std::string question);
  void runReport(const std::string& id, std::string kind, int hours, bool synthesize, auth::Principal me);
  void runAsk(const std::string& id, std::string question, std::string target, int hours, bool scoped, std::vector<std::string> scope);

  int64_t now() const;
  nlohmann::json findingSummary(const Finding& f, const std::optional<Assessment>& a) const;

  Deps d_;
  std::mutex mu_;                    // jobs_ and threads_
  std::map<std::string, Job> jobs_;
  std::deque<std::string> job_order_;
  std::vector<std::thread> threads_;
  std::mutex auth_mu_;               // sessions_ and throttle_
  std::map<std::string, Session> sessions_;
  std::map<std::string, Throttle> throttle_;  // failed logins per user name, and "*" for all
  std::deque<int64_t> recent_failures_;
  std::mutex llm_mu_;                // one model request at a time
  int running_ = 0;
  uint64_t counter_ = 0;
};

extern const char* const kConsoleHtml;  // generated from web/index.html at build time
extern const char* const kAdminHtml;    // generated from web/admin.html at build time (users page)

}  // namespace agent
