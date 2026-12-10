#pragma once
#include <set>
#include <string>

#include "core/result.h"

namespace agent::auth {

// Who is calling the console API. The administrator (the web.token) can do everything; a console user is a
// "viewer" (read only) or an "operator" (can also accept findings and ask the model), and sees only the machines
// in its scope.
struct Principal {
  bool admin = false;
  std::string name;                 // "" for the administrator
  std::string role = "admin";       // admin | operator | viewer
  bool all_machines = true;
  std::set<std::string> machines;   // used when !all_machines

  bool sees(const std::string& target) const { return admin || all_machines || machines.count(target) > 0; }
  bool canAct() const { return admin || role == "operator"; }
};

constexpr int kDefaultIterations = 100000;

std::string randomHex(size_t bytes);                                   // from /dev/urandom
std::string pbkdf2Hex(const std::string& password, const std::string& salt, int iterations);  // PBKDF2-HMAC-SHA256, 32 bytes
std::string hashPassword(const std::string& password, int iterations = kDefaultIterations);  // "pbkdf2-sha256$iters$salt$hash"
bool verifyPassword(const std::string& password, const std::string& stored);                 // constant time; false on a malformed record
bool constantTimeEquals(const std::string& a, const std::string& b);

// Empty string when fine, otherwise the reason (shown to the administrator).
std::string checkUserName(const std::string& name);
std::string checkPassword(const std::string& password, const std::string& name);

}  // namespace agent::auth
