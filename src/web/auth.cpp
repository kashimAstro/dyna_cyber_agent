#include "web/auth.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cctype>
#include <fstream>
#include <stdexcept>

#include "core/sha256.h"

namespace agent::auth {
namespace {

std::string fromHex(const std::string& h) {
  std::string out;
  out.reserve(h.size() / 2);
  for (size_t i = 0; i + 1 < h.size(); i += 2) out += static_cast<char>(std::stoi(h.substr(i, 2), nullptr, 16));
  return out;
}

std::string toHex(const std::string& raw) {
  static const char* d = "0123456789abcdef";
  std::string out;
  for (unsigned char c : raw) { out += d[c >> 4]; out += d[c & 15]; }
  return out;
}

// HMAC-SHA256 with the two key blocks absorbed once (PBKDF2 runs it hundreds of thousands of times).
struct Hmac {
  Sha256 inner, outer;
  explicit Hmac(const std::string& key) {
    std::string k = key.size() > 64 ? fromHex(Sha256::hex(key)) : key;
    k.resize(64, '\0');
    std::string ip(64, '\0'), op(64, '\0');
    for (size_t i = 0; i < 64; ++i) {
      ip[i] = static_cast<char>(k[i] ^ 0x36);
      op[i] = static_cast<char>(k[i] ^ 0x5c);
    }
    inner.update(ip.data(), 64);
    outer.update(op.data(), 64);
  }
  std::string mac(const std::string& msg) const {
    Sha256 i = inner;
    i.update(msg.data(), msg.size());
    const std::string ih = fromHex(i.hexDigest());
    Sha256 o = outer;
    o.update(ih.data(), ih.size());
    return fromHex(o.hexDigest());
  }
};

}  // namespace

std::string randomHex(size_t bytes) {
  std::string raw(bytes, '\0');
  std::ifstream f("/dev/urandom", std::ios::binary);
  f.read(raw.data(), static_cast<std::streamsize>(bytes));
  if (!f || static_cast<size_t>(f.gcount()) != bytes) throw std::runtime_error("cannot read /dev/urandom");
  return toHex(raw);
}

std::string pbkdf2Hex(const std::string& password, const std::string& salt, int iterations) {
  const Hmac h(password);
  std::string u = h.mac(salt + std::string("\x00\x00\x00\x01", 4));  // one 32-byte block is all we need
  std::string t = u;
  for (int i = 1; i < iterations; ++i) {
    u = h.mac(u);
    for (size_t j = 0; j < t.size(); ++j) t[j] = static_cast<char>(t[j] ^ u[j]);
  }
  return toHex(t);
}

bool constantTimeEquals(const std::string& a, const std::string& b) {
  if (a.size() != b.size()) return false;
  unsigned char diff = 0;
  for (size_t i = 0; i < a.size(); ++i) diff |= static_cast<unsigned char>(a[i] ^ b[i]);
  return diff == 0;
}

std::string hashPassword(const std::string& password, int iterations) {
  const std::string salt = randomHex(16);
  return "pbkdf2-sha256$" + std::to_string(iterations) + "$" + salt + "$" + pbkdf2Hex(password, salt, iterations);
}

bool verifyPassword(const std::string& password, const std::string& stored) {
  // pbkdf2-sha256$<iterations>$<salt hex>$<hash hex>
  std::array<std::string, 4> p;
  size_t from = 0;
  for (size_t i = 0; i < 4; ++i) {
    const size_t to = i < 3 ? stored.find('$', from) : stored.size();
    if (to == std::string::npos) return false;
    p[i] = stored.substr(from, to - from);
    from = to + 1;
  }
  if (p[0] != "pbkdf2-sha256" || p[1].empty() || p[1].size() > 7 || p[2].size() < 16 || p[3].size() != 64) return false;
  int iterations = 0;
  try { iterations = std::stoi(p[1]); } catch (...) { return false; }
  if (iterations < 1 || iterations > 2000000) return false;
  return constantTimeEquals(pbkdf2Hex(password, p[2], iterations), p[3]);
}

std::string checkUserName(const std::string& name) {
  if (name.size() < 2 || name.size() > 32) return "the user name must be 2 to 32 characters";
  const auto ok = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'; };
  if (!std::all_of(name.begin(), name.end(), ok) || !((name[0] >= 'a' && name[0] <= 'z') || (name[0] >= '0' && name[0] <= '9')))
    return "the user name may contain lowercase letters, digits, . _ - and must start with a letter or digit";
  return "";
}

std::string checkPassword(const std::string& password, const std::string& name) {
  if (password.size() < 10) return "the password must be at least 10 characters";
  if (password.size() > 200) return "the password is too long (200 characters at most)";
  std::string lp = password;
  for (auto& c : lp) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  if (!name.empty() && lp.find(name) != std::string::npos) return "the password must not contain the user name";
  if (std::all_of(password.begin(), password.end(), [&](char c) { return c == password[0]; })) return "the password is too simple";
  return "";
}

}  // namespace agent::auth
