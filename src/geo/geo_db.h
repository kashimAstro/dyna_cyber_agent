#pragma once
#include <chrono>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

#include "core/result.h"

struct sqlite3;

namespace agent {

struct GeoPoint {
  std::string cc, region, city;  // ISO country code, state/province, city
  double lat = 0, lon = 0;
};

// Offline IP -> location database (DB-IP "IP to City Lite", CC BY 4.0), kept in its own SQLite file.
// Nothing is ever sent anywhere to locate an address: the lookup is a local, indexed query.
class GeoDb {
 public:
  static Result<std::unique_ptr<GeoDb>> open(const std::string& path);  // missing file = empty database
  ~GeoDb();
  GeoDb(const GeoDb&) = delete;
  GeoDb& operator=(const GeoDb&) = delete;

  bool empty();
  std::optional<GeoPoint> lookup(const std::string& ip);
  std::optional<std::string> meta(const std::string& key);

  // Builds a new database from the CSV (plain or .gz) in `<path>.new` and swaps it in atomically.
  // A running reader picks the new file up by itself.
  static Result<size_t> importCsv(const std::string& db_path, const std::string& csv_path, const std::string& source_label,
                                  std::chrono::seconds now_ts);

  // Private, loopback, link-local, CGNAT and other addresses that no database can place on a map.
  static bool isLocalAddress(const std::string& ip);

 private:
  explicit GeoDb(std::string path) : path_(std::move(path)) {}
  Result<bool> reopen();
  void reopenIfChanged();

  std::string path_;
  sqlite3* db_ = nullptr;
  long long inode_ = 0, mtime_ = 0;
  std::chrono::steady_clock::time_point last_check_{};
  std::mutex mu_;
};

struct AsnInfo {
  int64_t asn = 0;
  std::string org;       // "AMAZON-02", "OVH SAS"...
  bool hosting = false;  // probable data-centre / cloud / VPS provider (a heuristic on the organisation name, not a fact)
};

// True when the organisation name looks like a hosting, cloud or VPS provider. Deliberately a short list of unmistakable
// words and big providers: a scanner's address is far more often in such a network than a visitor's, which is what makes
// the hint useful, and being wrong only costs an extra word in a detail view.
bool looksLikeHosting(const std::string& org);

// Offline IP -> autonomous system (number and organisation), DB-IP "IP to ASN Lite" (CC BY 4.0), in its own SQLite file.
// Same rules as GeoDb: local lookups only, a missing file means "unknown", a new file is picked up by itself.
class AsnDb {
 public:
  static Result<std::unique_ptr<AsnDb>> open(const std::string& path);
  ~AsnDb();
  AsnDb(const AsnDb&) = delete;
  AsnDb& operator=(const AsnDb&) = delete;

  bool empty();
  std::optional<AsnInfo> lookup(const std::string& ip);
  std::optional<std::string> meta(const std::string& key);

  // Columns, in this order: first address, last address, AS number, organisation. A header line, blank lines and
  // malformed rows are skipped (counted); IPv4 and IPv6 are both accepted.
  static Result<size_t> importCsv(const std::string& db_path, const std::string& csv_path, const std::string& source_label, std::chrono::seconds now_ts);

 private:
  explicit AsnDb(std::string path) : path_(std::move(path)) {}
  Result<bool> reopen();
  void reopenIfChanged();

  std::string path_;
  sqlite3* db_ = nullptr;
  long long inode_ = 0, mtime_ = 0;
  std::chrono::steady_clock::time_point last_check_{};
  std::mutex mu_;
};

// Streams `url` into `dest` (HTTPS only, no redirects). `status` receives the HTTP status.
Result<bool> downloadFile(const std::string& url, const std::string& dest, std::chrono::seconds timeout, long* status);

// DB-IP publishes a new file every month.
std::string dbipCityUrl(int year, int month);
std::string dbipAsnUrl(int year, int month);

}  // namespace agent
