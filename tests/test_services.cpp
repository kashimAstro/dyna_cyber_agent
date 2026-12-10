#include <catch2/catch.hpp>

#include <algorithm>
#include <set>

#include "collectors/log_analyzer.h"
#include "collectors/log_collector.h"
#include "collectors/service_analyzer.h"
#include "collectors/service_parsers.h"
#include "fake_transport.h"

using namespace agent;

namespace {

SyslogLine sl(const std::string& line) {
  const auto s = parseSyslogLine(line);
  REQUIRE(s.has_value());
  return *s;
}

bool has(const std::vector<std::string>& v, const std::string& s) { return std::find(v.begin(), v.end(), s) != v.end(); }

const Observation* find(const std::vector<Observation>& v, const std::string& type, const std::string& key_part = "") {
  for (const auto& o : v) if (o.type == type && o.key.find(key_part) != std::string::npos) return &o;
  return nullptr;
}

std::string mailLine(const std::string& prog, const std::string& msg) { return "Nov 21 10:00:01 mx1 " + prog + ": " + msg; }

std::string dovecotFail(const std::string& ip, const std::string& user) {
  return mailLine("dovecot", "imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<" + user + ">, method=PLAIN, rip=" + ip + ", lip=10.0.0.5, TLS, session=<abc>");
}
std::string dovecotOk(const std::string& ip, const std::string& user) {
  return mailLine("dovecot", "imap-login: Login: user=<" + user + ">, method=PLAIN, rip=" + ip + ", lip=10.0.0.5, mpid=123, TLS, session=<abc>");
}

}  // namespace

TEST_CASE("mail parsers: dovecot") {
  auto f = parseMailLine(sl(dovecotFail("203.0.113.9", "bob@example.com")));
  REQUIRE(f);
  REQUIRE(f->kind == MailEvent::Kind::LoginFail);
  REQUIRE(f->proto == "imap");
  REQUIRE(f->src_ip == "203.0.113.9");
  REQUIRE(f->user == "bob@example.com");
  auto ok = parseMailLine(sl(dovecotOk("198.51.100.7", "alice")));
  REQUIRE(ok);
  REQUIRE(ok->kind == MailEvent::Kind::LoginOk);
  auto p = parseMailLine(sl(mailLine("dovecot", "pop3-login: Disconnected (auth failed, 3 attempts in 4 secs): user=<x>, method=PLAIN, rip=203.0.113.1, lip=10.0.0.5")));
  REQUIRE(p);
  REQUIRE(p->proto == "pop3");
  // a disconnect without authentication attempts is neither a failure nor a login
  REQUIRE_FALSE(parseMailLine(sl(mailLine("dovecot", "imap-login: Disconnected (no auth attempts in 0 secs): user=<>, rip=203.0.113.1, lip=10.0.0.5"))));
}

TEST_CASE("mail parsers: postfix") {
  auto f = parseMailLine(sl(mailLine("postfix/smtpd[22]", "warning: unknown[203.0.113.5]: SASL LOGIN authentication failed: UGFzc3dvcmQ6")));
  REQUIRE(f);
  REQUIRE(f->kind == MailEvent::Kind::LoginFail);
  REQUIRE(f->proto == "smtp");
  REQUIRE(f->src_ip == "203.0.113.5");
  auto v6 = parseMailLine(sl(mailLine("postfix/submission/smtpd[22]", "warning: host.example[ipv6:2001:db8::1]: SASL PLAIN authentication failed: ")));
  REQUIRE(v6);
  REQUIRE(v6->src_ip == "2001:db8::1");
  auto ok = parseMailLine(sl(mailLine("postfix/smtpd[22]", "ABCDEF123: client=host.example[198.51.100.2], sasl_method=PLAIN, sasl_username=alice@example.com")));
  REQUIRE(ok);
  REQUIRE(ok->kind == MailEvent::Kind::LoginOk);
  REQUIRE(ok->user == "alice@example.com");
  struct Case { const char* text; const char* reason; };
  for (const auto& c : {Case{"NOQUEUE: reject: RCPT from unknown[203.0.113.5]: 554 5.7.1 <x@y.z>: Relay access denied; from=<a@b.c> to=<x@y.z> proto=ESMTP", "relay_denied"},
                        Case{"NOQUEUE: reject: RCPT from bad[203.0.113.5]: 554 5.7.1 Service unavailable; Client host [203.0.113.5] blocked using zen.spamhaus.org", "rbl"},
                        Case{"NOQUEUE: reject: RCPT from bad[203.0.113.5]: 550 5.1.1 <nobody@example.com>: Recipient address rejected: User unknown in virtual mailbox table", "user_unknown"},
                        Case{"NOQUEUE: reject: RCPT from bad[203.0.113.5]: 450 4.7.1 Client host rejected: cannot find your hostname, [203.0.113.5]", "bad_client"}}) {
    auto e = parseMailLine(sl(mailLine("postfix/smtpd[22]", c.text)));
    REQUIRE(e);
    REQUIRE(e->kind == MailEvent::Kind::Reject);
    REQUIRE(e->reason == c.reason);
    REQUIRE(e->src_ip == "203.0.113.5");
  }
}

TEST_CASE("mail parsers: SPF, DKIM and DMARC verdicts") {
  auto spf = parseMailLine(sl(mailLine("policyd-spf[9]", "prepend Received-SPF: Fail (mailfrom) identity=mailfrom; client-ip=203.0.113.8; helo=mail.evil.example; envelope-from=ceo@Example.com; receiver=mx1")));
  REQUIRE(spf);
  REQUIRE(spf->kind == MailEvent::Kind::AuthCheck);
  REQUIRE(spf->reason == "spf_fail");
  REQUIRE(spf->src_ip == "203.0.113.8");
  REQUIRE(spf->domain == "example.com");
  REQUIRE_FALSE(parseMailLine(sl(mailLine("policyd-spf[9]", "prepend Received-SPF: Pass (mailfrom) identity=mailfrom; client-ip=203.0.113.8; envelope-from=a@b.c"))));
  auto dm = parseMailLine(sl(mailLine("opendmarc[3]", "ABC123: example.com fail")));
  REQUIRE(dm);
  REQUIRE(dm->reason == "dmarc_fail");
  REQUIRE(dm->domain == "example.com");
  REQUIRE_FALSE(parseMailLine(sl(mailLine("opendmarc[3]", "ABC123: example.com pass"))));
  auto dk = parseMailLine(sl(mailLine("opendkim[4]", "1A2B3C: bad signature data")));
  REQUIRE(dk);
  REQUIRE(dk->reason == "dkim_fail");
}

TEST_CASE("database parsers") {
  auto my = parseDbLine("mysql", "2026-11-21T10:00:01.123456Z 12 [Warning] Access denied for user 'root'@'203.0.113.4' (using password: YES)");
  REQUIRE(my);
  REQUIRE(my->kind == DbEvent::Kind::AuthFail);
  REQUIRE(my->user == "root");
  REQUIRE(my->src_ip == "203.0.113.4");
  auto blocked = parseDbLine("mysql", "2026-11-21T10:00:01Z 8 [Note] Host '203.0.113.4' is blocked because of many connection errors; unblock with 'mysqladmin flush-hosts'");
  REQUIRE(blocked);
  REQUIRE(blocked->kind == DbEvent::Kind::Probe);
  REQUIRE(blocked->src_ip == "203.0.113.4");

  auto pg = parseDbLine("postgres", "2026-11-21 10:00:01.123 UTC [77]: [1-1] user=postgres,db=postgres,app=[unknown],client=203.0.113.4 FATAL:  password authentication failed for user \"postgres\"");
  REQUIRE(pg);
  REQUIRE(pg->kind == DbEvent::Kind::AuthFail);
  REQUIRE(pg->user == "postgres");
  REQUIRE(pg->src_ip == "203.0.113.4");
  auto hba = parseDbLine("postgres", "2026-11-21 10:00:01 UTC [77] FATAL:  no pg_hba.conf entry for host \"203.0.113.4\", user \"app\", database \"shop\", SSL off");
  REQUIRE(hba);
  REQUIRE(hba->reason == "host_not_allowed");
  REQUIRE(hba->src_ip == "203.0.113.4");
  auto syn = parseDbLine("postgres", "2026-11-21 10:00:01 UTC [77] client=203.0.113.4 ERROR:  syntax error at or near \"'\" at character 40");
  REQUIRE(syn);
  REQUIRE(syn->kind == DbEvent::Kind::SyntaxError);
  auto st = parseDbLine("postgres", "2026-11-21 10:00:01 UTC [77] STATEMENT:  SELECT * FROM users WHERE id = '1' OR '1'='1' --'");
  REQUIRE(st);
  REQUIRE(st->kind == DbEvent::Kind::Statement);

  auto rd = parseDbLine("redis", "1234:M 21 Nov 2026 10:00:01.000 # Possible SECURITY ATTACK detected. It looks like somebody is sending POST or Host: commands to Redis.");
  REQUIRE(rd);
  REQUIRE(rd->reason == "cross_protocol");

  auto mg = parseDbLine("mongodb", R"({"t":{"$date":"2026-11-21T10:00:01.000+00:00"},"s":"I","c":"ACCESS","id":20249,"ctx":"conn5","msg":"Authentication failed","attr":{"mechanism":"SCRAM-SHA-256","principalName":"admin","remote":"203.0.113.4:51234","error":"UserNotFound: no user"}})");
  REQUIRE(mg);
  REQUIRE(mg->user == "admin");
  REQUIRE(mg->src_ip == "203.0.113.4");
  REQUIRE(mg->reason == "unknown_user");
  REQUIRE_FALSE(parseDbLine("mongodb", "not json but mentions Authentication failed here"));
}

TEST_CASE("sql statements: injection classes and literals removed") {
  const auto c = classifySqlStatement("SELECT name FROM users WHERE id = 1 UNION SELECT password FROM information_schema.tables");
  REQUIRE(has(c, "sqli_union"));
  REQUIRE(has(c, "sqli_meta"));
  REQUIRE(has(classifySqlStatement("SELECT * FROM t WHERE a = '' OR '1'='1'"), "sqli_boolean"));
  REQUIRE(has(classifySqlStatement("SELECT pg_sleep(10)"), "sqli_time"));
  REQUIRE(classifySqlStatement("SELECT id, name FROM customers WHERE email = 'a@b.c' AND status = 2").empty());
  const std::string shape = sqlShape("SELECT * FROM users WHERE email = 'secret@example.com' AND card = 4111111111111111", 200);
  REQUIRE(shape.find("secret") == std::string::npos);
  REQUIRE(shape.find("4111") == std::string::npos);
  REQUIRE(shape.find("''") == std::string::npos);
  REQUIRE(shape.find("'?'") != std::string::npos);
  // an unterminated literal swallows the rest instead of leaking it
  REQUIRE(sqlShape("SELECT 'abc", 200).find("abc") == std::string::npos);
  REQUIRE(sqlShape(std::string(5000, 'a'), 100).size() <= 110);
}

TEST_CASE("dns parsers") {
  auto q = parseDnsLine(sl("Nov 21 10:00:01 gw dnsmasq[55]: query[A] example.com from 192.168.1.20"));
  REQUIRE(q);
  REQUIRE(q->kind == DnsEvent::Kind::Query);
  REQUIRE(q->client == "192.168.1.20");
  REQUIRE(q->name == "example.com");
  REQUIRE(q->qtype == "A");
  auto u = parseDnsLine(sl("Nov 21 10:00:01 gw unbound[9]: [9:0] info: 192.168.1.30 example.org. TXT IN"));
  REQUIRE(u);
  REQUIRE(u->client == "192.168.1.30");
  REQUIRE(u->qtype == "TXT");
  auto n = parseDnsLine(sl("Nov 21 10:00:01 gw named[5]: client @0x7f 192.168.1.40#5353 (example.net): query: example.net IN MX +E (10.0.0.1)"));
  REQUIRE(n);
  REQUIRE(n->client == "192.168.1.40");
  REQUIRE(n->qtype == "MX");
  auto rb = parseDnsLine(sl("Nov 21 10:00:01 gw dnsmasq[55]: possible DNS-rebind attack detected: evil.example"));
  REQUIRE(rb);
  REQUIRE(rb->kind == DnsEvent::Kind::Anomaly);
  REQUIRE(rb->reason == "rebinding");
  auto sec = parseDnsLine(sl("Nov 21 10:00:01 gw unbound[9]: [9:0] info: validation failure <bank.example. A IN>: no DNSKEY"));
  REQUIRE(sec);
  REQUIRE(sec->reason == "dnssec_failure");
  auto den = parseDnsLine(sl("Nov 21 10:00:01 gw named[5]: client @0x7f 203.0.113.50#4242 (x.example): query (cache) 'x.example/A/IN' denied"));
  REQUIRE(den);
  REQUIRE(den->reason == "refused");
  REQUIRE(den->client == "203.0.113.50");
  REQUIRE_FALSE(parseDnsLine(sl("Nov 21 10:00:01 gw sshd[1]: whatever")));  // other programs are not DNS servers
}

TEST_CASE("service analyzer: mail brute force, success after failures, abuse and verdicts") {
  ServiceAnalyzer a;
  std::vector<std::string> lines;
  for (int i = 0; i < 9; ++i) lines.push_back(dovecotFail("203.0.113.9", "user" + std::to_string(i) + "@example.com"));
  lines.push_back(dovecotOk("203.0.113.9", "user3@example.com"));
  for (int i = 0; i < 4; ++i) lines.push_back(dovecotFail("203.0.113.77", "bob@example.com"));  // below the threshold
  for (int i = 0; i < 16; ++i) lines.push_back(mailLine("postfix/smtpd[1]", "NOQUEUE: reject: RCPT from x[203.0.113.20]: 554 5.7.1 <a@b.c>: Relay access denied"));
  lines.push_back(mailLine("policyd-spf[9]", "prepend Received-SPF: Fail (mailfrom) identity=mailfrom; client-ip=203.0.113.8; envelope-from=ceo@example.com"));
  lines.push_back(dovecotOk("10.0.0.8", "carol@example.com"));  // internal login: no line of its own
  a.feedMail(lines, 1000);
  const auto out = a.drain(1000);
  const auto* bf = find(out, "log.mail.bruteforce", "203.0.113.9");
  REQUIRE(bf);
  REQUIRE(has(bf->tags, "external_ip"));
  REQUIRE(has(bf->tags, "many_users"));
  REQUIRE(has(bf->tags, "success_after_failures"));
  REQUIRE(bf->data["success_user"] == "user3@example.com");
  REQUIRE_FALSE(find(out, "log.mail.bruteforce", "203.0.113.77"));
  const auto* ab = find(out, "log.mail.abuse", "203.0.113.20");
  REQUIRE(ab);
  REQUIRE(has(ab->tags, "relay_attempt"));
  REQUIRE(find(out, "log.mail.authcheck", "spf_fail"));
  REQUIRE(find(out, "log.mail.login", "user3@example.com"));
  REQUIRE_FALSE(find(out, "log.mail.login", "carol"));
  // the per-address view carries everything, internal addresses included
  const auto* src = find(out, "log.svc_source", "mail|203.0.113.9");
  REQUIRE(src);
  REQUIRE(src->data["fail"] == 9);
  REQUIRE(src->data["ok"] == 1);
  REQUIRE(find(out, "log.svc_source", "mail|10.0.0.8"));
  // counters are deltas: the next cycle starts empty
  REQUIRE(find(a.drain(1001), "log.svc_source") == nullptr);
}

TEST_CASE("service analyzer: databases") {
  ServiceAnalyzer a;
  std::vector<std::string> lines;
  for (int i = 0; i < 10; ++i) lines.push_back("2026-11-21T10:00:01Z 12 [Warning] Access denied for user 'root'@'203.0.113.4' (using password: YES)");
  a.feedDb("mysql", lines, 1000);
  a.feedDb("postgres",
           {"2026-11-21 10:00:01 UTC [7] client=203.0.113.6 ERROR:  syntax error at or near \"'\" at character 9",
            "2026-11-21 10:00:01 UTC [7] STATEMENT:  SELECT * FROM t WHERE id = '' UNION SELECT password FROM pg_catalog.pg_shadow --'"},
           1000);
  a.feedDb("redis", {"1:M 21 Nov 2026 10:00:01.000 # Possible SECURITY ATTACK detected. It looks like somebody is sending POST or Host: commands to Redis."}, 1000);
  const auto out = a.drain(1000);
  const auto* bf = find(out, "log.db.bruteforce", "mysql|203.0.113.4");
  REQUIRE(bf);
  REQUIRE(has(bf->tags, "admin_targeted"));
  REQUIRE(has(bf->tags, "external_ip"));
  const auto* inj = find(out, "log.db.injection", "postgres|203.0.113.6");
  REQUIRE(inj);
  REQUIRE(has(inj->tags, "sqli_union"));
  REQUIRE(inj->data["sample"].get<std::string>().find("pg_shadow") != std::string::npos);
  REQUIRE(find(out, "log.db.probe", "redis"));
}

TEST_CASE("service analyzer: DNS anomalies and tunnelling") {
  ServiceAnalyzer a;
  std::vector<std::string> lines;
  const std::string longname = std::string(50, 'a') + ".tunnel.example";
  for (int i = 0; i < 25; ++i) lines.push_back("Nov 21 10:00:01 gw dnsmasq[55]: query[TXT] " + longname + " from 192.168.1.66");
  for (int i = 0; i < 30; ++i) lines.push_back("Nov 21 10:00:01 gw dnsmasq[55]: query[A] example.com from 192.168.1.20");
  lines.push_back("Nov 21 10:00:02 gw unbound[9]: [9:0] info: validation failure <bank.example. A IN>: no DNSKEY");
  a.feedDns(lines, 1000);
  const auto out = a.drain(1000);
  const auto* t = find(out, "log.dns.anomaly", "dnstunnel|192.168.1.66");
  REQUIRE(t);
  REQUIRE(has(t->tags, "tunnel_hint"));
  REQUIRE_FALSE(find(out, "log.dns.anomaly", "192.168.1.20"));
  REQUIRE(find(out, "log.dns.anomaly", "dnssec_failure"));
}

TEST_CASE("web logins: brute force, redirect, distributed") {
  ServiceAnalyzer svc;
  LogAnalyzer a;
  a.setServices(&svc);
  auto post = [](const std::string& ip, const std::string& uri, int status) {
    return ip + " - - [21/Nov/2026:10:00:01 +0000] \"POST " + uri + " HTTP/1.1\" " + std::to_string(status) + " 512 \"-\" \"Mozilla/5.0\"";
  };
  std::vector<std::string> lines;
  for (int i = 0; i < 25; ++i) lines.push_back(post("203.0.113.9", "/wp-login.php", 200));
  lines.push_back(post("203.0.113.9", "/wp-login.php", 302));
  for (int i = 0; i < 3; ++i) lines.push_back(post("203.0.113.30", "/wp-login.php", 200));  // quiet
  for (int i = 0; i < 12; ++i) for (int k = 0; k < 3; ++k) lines.push_back(post("198.51.100." + std::to_string(i + 1), "/user/login", 403));
  lines.push_back("203.0.113.40 - - [21/Nov/2026:10:00:01 +0000] \"GET /login HTTP/1.1\" 200 1 \"-\" \"x\"");  // GET: reading the page is not an attempt
  a.feedWeb("/var/log/nginx/access.log", lines, 1000);
  const auto out = a.drain(1000);
  const auto* single = find(out, "log.web.bruteforce", "203.0.113.9");
  REQUIRE(single);
  REQUIRE(has(single->tags, "possible_success"));
  REQUIRE(single->data["attempts"] == 26);
  REQUIRE_FALSE(find(out, "log.web.bruteforce", "203.0.113.30"));
  REQUIRE_FALSE(find(out, "log.web.bruteforce", "203.0.113.40"));
  const auto* dist = find(out, "log.web.bruteforce", "/user/login");
  REQUIRE(dist);
  REQUIRE(has(dist->tags, "distributed"));
  REQUIRE(dist->data["addresses"] == 12);
  const auto sv = svc.drain(1000);
  REQUIRE(find(sv, "log.svc_source", "weblogin|203.0.113.9"));
}

TEST_CASE("web requests: XSS, SSRF and NoSQL injection") {
  auto cats = [](const std::string& uri) {
    WebLine w;
    w.ip = "203.0.113.1";
    w.method = "GET";
    w.uri = uri;
    w.status = 200;
    return classifyWebRequest(w);
  };
  REQUIRE(has(cats("/search?q=%3Cscript%3Ealert(1)%3C/script%3E"), "xss"));
  REQUIRE(has(cats("/p?x=%22%20onerror=%22alert(1)"), "xss"));
  REQUIRE(has(cats("/fetch?url=http://169.254.169.254/latest/meta-data/iam"), "ssrf"));
  REQUIRE(has(cats("/login?user[$ne]=x&pass[$ne]=x"), "nosqli"));
  REQUIRE_FALSE(has(cats("/search?q=scripting+languages"), "xss"));
  REQUIRE(cats("/index.html").empty());
}

namespace {

class MemState final : public IStateStore {
 public:
  std::map<std::string, std::string> kv;
  std::optional<std::string> get(const std::string& k) override {
    auto it = kv.find(k);
    return it == kv.end() ? std::nullopt : std::optional<std::string>(it->second);
  }
  void set(const std::string& k, const std::string& v) override { kv[k] = v; }
};

std::unique_ptr<LogCollector> makeCollector(MemState& st, bool services = true) {
  auto c = std::make_unique<LogCollector>();
  CollectorOptions o;
  o.target = "mx1";
  o.state = &st;
  o.log_services = services;
  c->configure(o);
  c->setClock([] { return 1000; });
  return c;
}

}  // namespace

TEST_CASE("log collector reads mail and database logs incrementally") {
  FakeTransport t;
  MemState st;
  t.files["/var/log/mail.log"] = dovecotFail("203.0.113.1", "old@example.com") + "\n";  // history: never replayed
  t.files["/var/log/mysql/error.log"] = "";
  auto c = makeCollector(st);
  auto r0 = c->collect(t);
  REQUIRE(r0.ok());
  REQUIRE(find(r0.value().observations, "log.mail.bruteforce") == nullptr);
  REQUIRE(st.kv.count("log|mx1|/var/log/mail.log") == 1);
  REQUIRE(st.kv.count("log|mx1|/var/log/mysql/error.log") == 1);

  for (int i = 0; i < 9; ++i) t.files["/var/log/mail.log"] += dovecotFail("203.0.113.9", "bob@example.com") + "\n";
  for (int i = 0; i < 9; ++i) t.files["/var/log/mysql/error.log"] += "2026-11-21T10:00:01Z 12 [Warning] Access denied for user 'root'@'203.0.113.4' (using password: YES)\n";
  auto r1 = c->collect(t);
  REQUIRE(r1.ok());
  REQUIRE(find(r1.value().observations, "log.mail.bruteforce", "203.0.113.9"));
  REQUIRE(find(r1.value().observations, "log.db.bruteforce", "mysql|203.0.113.4"));
  REQUIRE_FALSE(find(r1.value().observations, "log.mail.bruteforce", "203.0.113.1"));
  REQUIRE(find(r1.value().observations, "log.svc_source", "mail|203.0.113.9"));
  REQUIRE(c->collect(t).value().observations.empty());  // consumed once
}

TEST_CASE("log collector: services can be switched off, and an absent service costs nothing") {
  FakeTransport t;
  MemState st;
  t.files["/var/log/mail.log"] = "";
  auto off = makeCollector(st, false);
  off->collect(t);
  REQUIRE(st.kv.count("log|mx1|/var/log/mail.log") == 0);  // never even looked at

  FakeTransport bare;  // nothing but an auth log
  MemState st2;
  bare.files["/var/log/auth.log"] = "";
  auto on = makeCollector(st2);
  REQUIRE(on->collect(bare).ok());
  REQUIRE(st2.kv.size() == 1);
}

TEST_CASE("log collector: a combined syslog stands in for the mail log only when a mail service is installed") {
  FakeTransport t;
  MemState st;
  t.files["/var/log/auth.log"] = "";
  t.files["/var/log/syslog"] = "";
  t.dirs["/etc/postfix"] = {};
  auto c = makeCollector(st);
  c->collect(t);
  for (int i = 0; i < 9; ++i) t.files["/var/log/syslog"] += dovecotFail("203.0.113.9", "bob@example.com") + "\n";
  REQUIRE(find(c->collect(t).value().observations, "log.mail.bruteforce", "203.0.113.9"));

  FakeTransport plain;  // no mail software: the same lines in syslog are not parsed as mail
  MemState st2;
  plain.files["/var/log/auth.log"] = "";
  plain.files["/var/log/syslog"] = "";
  auto c2 = makeCollector(st2);
  c2->collect(plain);
  for (int i = 0; i < 9; ++i) plain.files["/var/log/syslog"] += dovecotFail("203.0.113.9", "bob@example.com") + "\n";
  REQUIRE(find(c2->collect(plain).value().observations, "log.mail.bruteforce") == nullptr);
}

// ---------------------------------------------------------------------------------------------------------------
#include "collectors/dns_collector.h"
#include "collectors/mail_headers.h"
#include "collectors/mailhdr_collector.h"
#include "core/config.h"
#include "analysis/analyzer.h"
#include "analysis/rule.h"
#include "store/store.h"

TEST_CASE("dns collector: resolvers, pinned well-known names, name-service order") {
  FakeTransport t;
  t.files["/etc/resolv.conf"] = "nameserver 127.0.0.53\nnameserver 8.8.8.8\nnameserver 203.0.113.53\nnameserver 192.168.1.1\nsearch lan\n";
  t.files["/etc/hosts"] = "127.0.0.1 localhost\n127.0.1.1 web01\n203.0.113.5 github.com www.github.com # pinned\n10.0.0.9 internal.example.lan\n";
  t.files["/etc/dnsmasq.conf"] = "# a comment\naddress=/security.debian.org/203.0.113.9\naddress=/printer.lan/192.168.1.50\nhost-record=archive.ubuntu.com,198.51.100.4\n";
  t.files["/etc/nsswitch.conf"] = "passwd: files\nhosts: files mdns4_minimal [NOTFOUND=return UNAVAIL=return] dns evilmod\n";
  DnsCollector c;
  auto r = c.collect(t);
  REQUIRE(r.ok());
  const auto& obs = r.value().observations;
  const auto* loop = find(obs, "dns.resolver", "ns|127.0.0.53");
  REQUIRE(loop);
  REQUIRE(has(loop->tags, "loopback_resolver"));
  const auto* google = find(obs, "dns.resolver", "ns|8.8.8.8");
  REQUIRE(google);
  REQUIRE(google->data["provider"] == "Google");
  REQUIRE_FALSE(has(google->tags, "public_resolver_unknown"));
  REQUIRE(has(find(obs, "dns.resolver", "ns|203.0.113.53")->tags, "public_resolver_unknown"));
  REQUIRE_FALSE(has(find(obs, "dns.resolver", "ns|192.168.1.1")->tags, "public_resolver_unknown"));

  const auto* gh = find(obs, "dns.override", "hosts|github.com");
  REQUIRE(gh);
  REQUIRE(has(gh->tags, "hosts_override"));
  REQUIRE(has(gh->tags, "public_target"));
  REQUIRE(find(obs, "dns.override", "hosts|www.github.com"));
  REQUIRE_FALSE(find(obs, "dns.override", "internal.example.lan"));  // not a well-known service
  REQUIRE_FALSE(find(obs, "dns.override", "localhost"));
  REQUIRE(find(obs, "dns.override", "dnsmasq|security.debian.org"));
  REQUIRE(find(obs, "dns.override", "dnsmasq|archive.ubuntu.com"));
  REQUIRE_FALSE(find(obs, "dns.override", "printer.lan"));

  const auto* nss = find(obs, "dns.nss", "hosts");
  REQUIRE(nss);
  REQUIRE(has(nss->tags, "unusual_module"));
  REQUIRE(nss->data["unusual"].size() == 1);
  REQUIRE(nss->data["unusual"][0] == "evilmod");

  // a clean machine produces nothing alarming
  FakeTransport clean;
  clean.files["/etc/resolv.conf"] = "nameserver 127.0.0.53\n";
  clean.files["/etc/hosts"] = "127.0.0.1 localhost\n";
  clean.files["/etc/nsswitch.conf"] = "hosts: files mdns4_minimal [NOTFOUND=return] dns\n";
  const auto rc = c.collect(clean);
  for (const auto& o : rc.value().observations) {
    REQUIRE_FALSE(has(o.tags, "public_resolver_unknown"));
    REQUIRE_FALSE(has(o.tags, "unusual_module"));
    REQUIRE(o.type != "dns.override");
  }
  REQUIRE(DnsCollector::isSensitiveDomain("deb.debian.org"));
  REQUIRE_FALSE(DnsCollector::isSensitiveDomain("notdebian.org"));
}

namespace {
const char* kSpoofOwn =
    "Return-Path: <bounce@evil.example>\nReceived: from unknown (unknown [203.0.113.7])\n\tby mx1.example.com with ESMTP id 1\nReceived: from x by y\n"
    "Authentication-Results: mx1.example.com; spf=fail smtp.mailfrom=evil.example; dkim=none; dmarc=fail header.from=example.com\n"
    "From: \"The CEO\" <ceo@example.com>\nReply-To: <pay@freemail.example>\nSubject: urgent wire transfer\nMessage-ID: <1@evil.example>\n\nbody must never be read\n";
}

TEST_CASE("mail headers: spoofing of an own domain, hidden origin, reply chain") {
  const auto v = analyzeMailHeaders(kSpoofOwn, {"example.com"});
  REQUIRE(v.from_domain == "example.com");
  REQUIRE(v.origin_ip == "203.0.113.7");
  REQUIRE(v.spf == "fail");
  REQUIRE(v.dmarc == "fail");
  for (const char* t : {"spoofs_own_domain", "spf_fail", "dmarc_fail", "from_returnpath_mismatch", "reply_to_mismatch", "no_reverse_dns"}) REQUIRE(has(v.tags, t));
  REQUIRE_FALSE(has(v.tags, "lookalike_domain"));
  // the same message to a server that does not handle that domain: nobody is being impersonated here
  const auto other = analyzeMailHeaders(kSpoofOwn, {"another.org"});
  REQUIRE_FALSE(has(other.tags, "spoofs_own_domain"));
}

TEST_CASE("mail headers: look-alike domains, display-name tricks, X-Originating-IP") {
  const auto lk = analyzeMailHeaders("From: <boss@examp1e.com>\nMessage-ID: <1@x>\nReceived: from a (a [198.51.100.2]) by b\n\n", {"example.com"});
  REQUIRE(has(lk.tags, "lookalike_domain"));
  const auto rn = analyzeMailHeaders("From: <boss@rnycompany.com>\nMessage-ID: <1@x>\n\n", {"mycompany.com"});
  REQUIRE(has(rn.tags, "lookalike_domain"));
  const auto tld = analyzeMailHeaders("From: <boss@example.net>\nMessage-ID: <1@x>\n\n", {"example.com"});
  REQUIRE(has(tld.tags, "lookalike_domain"));
  const auto sub = analyzeMailHeaders("From: <boss@mail.example.com>\nMessage-ID: <1@x>\n\n", {"example.com"});  // a subdomain of ours is ours
  REQUIRE_FALSE(has(sub.tags, "lookalike_domain"));
  const auto unrelated = analyzeMailHeaders("From: <a@totally-different.org>\nMessage-ID: <1@x>\n\n", {"example.com"});
  REQUIRE_FALSE(has(unrelated.tags, "lookalike_domain"));

  const auto dn = analyzeMailHeaders("From: \"ceo@example.com\" <random@evil.example>\nMessage-ID: <1@x>\n\n", {"example.com"});
  REQUIRE(has(dn.tags, "display_name_spoof"));
  const auto fine = analyzeMailHeaders("From: \"Alice Rossi\" <alice@example.com>\nMessage-ID: <1@x>\nAuthentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n\n", {"example.com"});
  REQUIRE_FALSE(has(fine.tags, "display_name_spoof"));
  REQUIRE_FALSE(has(fine.tags, "spoofs_own_domain"));

  const auto hid = analyzeMailHeaders("Received: from relay (relay [203.0.113.10]) by mx\nX-Originating-IP: [198.51.100.77]\nFrom: <a@b.example>\nMessage-ID: <1@x>\n\n", {});
  REQUIRE(has(hid.tags, "origin_ip_mismatch"));
  REQUIRE(hid.x_origin_ip == "198.51.100.77");
  REQUIRE(has(analyzeMailHeaders("From: <a@xn--pypal-4ve.example>\nMessage-ID: <1@x>\n\n", {}).tags, "idn_domain"));
}

TEST_CASE("mail headers: folded fields, the body is never part of the verdict") {
  const auto f = parseMailHeaderFields("Subject: one\n two\nFrom: a@b.c\n\nFrom: not-a-header@evil.example\n");
  REQUIRE(f.size() == 2);
  REQUIRE(f[0].second == "one two");
  REQUIRE(mailDomainOf("\"Name\" <A@Example.COM>") == "example.com");
  REQUIRE(sameMailDomain("mail.example.com", "example.com"));
  REQUIRE_FALSE(sameMailDomain("example.com", "evil.com"));
  REQUIRE(mailLookalikeDistance("rnycompany", "mycompany") == 0);
}

namespace {

std::string mailMsg(const std::string& from, const std::string& ip = "198.51.100.7", const std::string& auth = "spf=fail; dmarc=fail") {
  return "Received: from h (h [" + ip + "]) by mx\nAuthentication-Results: mx; " + auth + "\nFrom: <" + from + ">\nMessage-ID: <1@x>\n\nsecret body\n";
}

}  // namespace

TEST_CASE("mailhdr collector: never replays a mailbox, reads only what is new, flags spoofing") {
  FakeTransport t;
  MemState st;
  t.dirs["/var/mail"] = {"bob"};
  t.dirs["/var/mail/bob"] = {"new"};
  t.dirs["/var/mail/bob/new"] = {"1500.M1.host"};  // old: before the agent started
  t.files["/var/mail/bob/new/1500.M1.host"] = mailMsg("ceo@example.com");
  t.infos["/var/mail/bob/new"].mtime = 1500;
  MailHeaderCollector c;
  CollectorOptions o;
  o.target = "mx1";
  o.state = &st;
  o.mail_dirs = {"/var/mail/*/new"};
  o.mail_domains = {"example.com"};
  c.configure(o);
  c.setClock([] { return 2000; });

  auto r0 = c.collect(t);
  REQUIRE(r0.ok());
  REQUIRE(find(r0.value().observations, "mail.header") == nullptr);  // history stays history
  REQUIRE(find(r0.value().observations, "mail.summary")->data["inspected"] == 0);

  t.dirs["/var/mail/bob/new"].push_back("2100.M2.host");
  t.files["/var/mail/bob/new/2100.M2.host"] = mailMsg("ceo@example.com", "203.0.113.9");
  t.dirs["/var/mail/bob/new"].push_back("2101.M3.host");
  t.files["/var/mail/bob/new/2101.M3.host"] = mailMsg("alice@example.com", "198.51.100.1", "spf=pass; dkim=pass; dmarc=pass");  // legitimate: not reported
  t.infos["/var/mail/bob/new"].mtime = 2101;
  auto r1 = c.collect(t);
  REQUIRE(r1.ok());
  const auto* h = find(r1.value().observations, "mail.header");
  REQUIRE(h);
  REQUIRE(has(h->tags, "spoofs_own_domain"));
  REQUIRE(h->data["origin_ip"] == "203.0.113.9");
  REQUIRE(h->data["mailbox"] == "/var/mail/bob");
  REQUIRE(h->data.dump().find("secret body") == std::string::npos);  // nothing of the body, nothing of the subject
  REQUIRE(find(r1.value().observations, "mail.summary")->data["inspected"] == 2);
  REQUIRE(find(r1.value().observations, "mail.summary")->data["flagged"] == 1);

  auto r2 = c.collect(t);  // nothing new: the directory is not even listed again
  REQUIRE(find(r2.value().observations, "mail.header") == nullptr);
  REQUIRE(find(r2.value().observations, "mail.summary")->data["inspected"] == 0);
}

TEST_CASE("mailhdr collector: a flood is read in slices, oldest first, nothing lost") {
  FakeTransport t;
  MemState st;
  t.dirs["/m/new"] = {};
  t.infos["/m/new"].mtime = 1;
  MailHeaderCollector c;
  CollectorOptions o;
  o.target = "mx1";
  o.state = &st;
  o.mail_dirs = {"/m/new"};
  o.mail_domains = {"example.com"};
  c.configure(o);
  c.setClock([] { return 2000; });
  c.collect(t);
  for (int i = 0; i < 55; ++i) {
    const std::string name = std::to_string(3000 + i) + ".M" + std::to_string(i) + ".host";
    t.dirs["/m/new"].push_back(name);
    t.files["/m/new/" + name] = mailMsg("ceo@example.com", "203.0.113." + std::to_string(i + 1));
  }
  t.infos["/m/new"].mtime = 2;
  auto r1 = c.collect(t);
  REQUIRE(find(r1.value().observations, "mail.summary")->data["inspected"] == MailHeaderCollector::kMaxPerRun);
  auto r2 = c.collect(t);  // the rest, although the directory did not change meanwhile
  REQUIRE(find(r2.value().observations, "mail.summary")->data["inspected"] == 55 - MailHeaderCollector::kMaxPerRun);
  REQUIRE(find(c.collect(t).value().observations, "mail.summary")->data["inspected"] == 0);
}

TEST_CASE("mailhdr collector is off without mail_dirs, and the options are validated") {
  FakeTransport t;
  MailHeaderCollector c;
  REQUIRE(c.collect(t).value().observations.empty());
  REQUIRE(parseConfig("targets:\n  - {name: a, transport: local, mail_dirs: ['/var/mail/*/new'], mail_domains: [example.com]}").ok());
  REQUIRE_FALSE(parseConfig("targets:\n  - {name: a, transport: local, mail_dirs: ['relative/dir']}").ok());
  REQUIRE_FALSE(parseConfig("targets:\n  - {name: a, transport: local, mail_dirs: ['/var/../etc']}").ok());
  REQUIRE_FALSE(parseConfig("targets:\n  - {name: a, transport: local, mail_domains: ['not a domain']}").ok());
  REQUIRE_FALSE(parseConfig("targets:\n  - {name: a, transport: local, mail_domains: ['x@example.com']}").ok());
  const auto off = parseConfig("analysis:\n  logs: {services: false}\ntargets:\n  - {name: a, transport: local, log_paths: ['mail:/var/log/mail.log', 'mysql:/var/log/mysql/error.log']}");
  REQUIRE(off.ok());
  REQUIRE_FALSE(off.value().analysis.log_services);
  REQUIRE(parseConfig("targets:\n  - {name: a, transport: local}").value().analysis.log_services);  // on by default
}

#ifdef DEFAULT_RULES_DIR
namespace {

std::set<std::string> ruleIdsFor(const std::vector<Observation>& obs, const std::string& collector, int64_t ts = 5000) {
  auto store = std::move(Store::open(":memory:").value());
  Analyzer analyzer(*store, std::move(loadRulesDir(DEFAULT_RULES_DIR).value()), std::chrono::seconds(100));
  Snapshot s;
  s.target = "mx1";
  s.collector = collector;
  s.ts = ts;
  s.observations = obs;
  auto r = analyzer.analyze(s);
  REQUIRE(r.ok());
  std::set<std::string> ids;
  for (const auto& f : r.value().fresh) ids.insert(f.rule_id);
  return ids;
}

}  // namespace

TEST_CASE("service rules: mail, database, DNS and web-login findings fire on what the collectors produce") {
  ServiceAnalyzer a;
  std::vector<std::string> mail;
  for (int i = 0; i < 9; ++i) mail.push_back(dovecotFail("203.0.113.9", "user" + std::to_string(i) + "@example.com"));
  mail.push_back(dovecotOk("203.0.113.9", "user3@example.com"));
  for (int i = 0; i < 16; ++i) mail.push_back(mailLine("postfix/smtpd[1]", "NOQUEUE: reject: RCPT from x[203.0.113.20]: 554 5.7.1 <a@b.c>: Relay access denied"));
  a.feedMail(mail, 1000);
  std::vector<std::string> db;
  for (int i = 0; i < 20; ++i) db.push_back("2026-11-21T10:00:01Z 12 [Warning] Access denied for user 'root'@'203.0.113.4' (using password: YES)");
  a.feedDb("mysql", db, 1000);
  a.feedDb("postgres", {"2026-11-21 10:00:01 UTC [7] client=203.0.113.6 ERROR:  syntax error at or near \"'\" at character 9",
                        "2026-11-21 10:00:01 UTC [7] STATEMENT:  SELECT 1 UNION SELECT password FROM users --"}, 1000);
  a.feedDns({"Nov 21 10:00:02 gw dnsmasq[55]: possible DNS-rebind attack detected: evil.example"}, 1000);
  const auto ids = ruleIdsFor(a.drain(1000), "logs");
  for (const char* id : {"MAIL-001", "MAIL-002", "MAIL-003", "MAIL-006", "DB-001", "DB-002", "DB-003", "DNS-002"}) REQUIRE(ids.count(id));
  REQUIRE_FALSE(ids.count("DNS-001"));

  ServiceAnalyzer svc;
  LogAnalyzer web;
  web.setServices(&svc);
  std::vector<std::string> lines;
  for (int i = 0; i < 25; ++i) lines.push_back("203.0.113.9 - - [21/Nov/2026:10:00:01 +0000] \"POST /wp-login.php HTTP/1.1\" 200 5 \"-\" \"x\"");
  lines.push_back("203.0.113.9 - - [21/Nov/2026:10:00:01 +0000] \"POST /wp-login.php HTTP/1.1\" 302 5 \"-\" \"x\"");
  lines.push_back("203.0.113.9 - - [21/Nov/2026:10:00:01 +0000] \"GET /s?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\" 200 5 \"-\" \"x\"");
  web.feedWeb("/var/log/nginx/access.log", lines, 1000);
  const auto wids = ruleIdsFor(web.drain(1000), "logs");
  REQUIRE(wids.count("LOG-070"));
  REQUIRE(wids.count("LOG-071"));
  REQUIRE(wids.count("LOG-073"));
}

TEST_CASE("service rules: DNS configuration and mail headers") {
  FakeTransport t;
  t.files["/etc/resolv.conf"] = "nameserver 127.0.0.53\n";
  t.files["/etc/hosts"] = "127.0.0.1 localhost\n";
  t.files["/etc/nsswitch.conf"] = "hosts: files dns\n";
  DnsCollector dns;
  auto base = std::move(Store::open(":memory:").value());
  Analyzer an(*base, std::move(loadRulesDir(DEFAULT_RULES_DIR).value()), std::chrono::seconds(100));
  Snapshot s0 = runCollector(dns, t, "gw");
  s0.ts = 1000;
  REQUIRE(an.analyze(s0).ok());
  REQUIRE(base->lockBaseline("gw", 1001).ok());
  t.files["/etc/resolv.conf"] = "nameserver 127.0.0.53\nnameserver 203.0.113.53\n";  // a new, unknown public resolver
  t.files["/etc/hosts"] += "203.0.113.5 security.debian.org\n";
  t.files["/etc/nsswitch.conf"] = "hosts: files evilmod dns\n";
  Snapshot s1 = runCollector(dns, t, "gw");
  s1.ts = 5000;
  auto r = an.analyze(s1);
  REQUIRE(r.ok());
  std::set<std::string> ids;
  for (const auto& f : r.value().fresh) ids.insert(f.rule_id);
  for (const char* id : {"DNS-010", "DNS-011", "DNS-013"}) REQUIRE(ids.count(id));

  FakeTransport mt;
  MemState st;
  mt.dirs["/m/new"] = {};
  mt.infos["/m/new"].mtime = 1;
  MailHeaderCollector c;
  CollectorOptions o;
  o.target = "mx1";
  o.state = &st;
  o.mail_dirs = {"/m/new"};
  o.mail_domains = {"example.com"};
  c.configure(o);
  c.setClock([] { return 2000; });
  c.collect(mt);
  mt.dirs["/m/new"] = {"2100.M1.host", "2101.M2.host", "2102.M3.host"};
  mt.files["/m/new/2100.M1.host"] = mailMsg("ceo@example.com");
  mt.files["/m/new/2101.M2.host"] = mailMsg("boss@examp1e.com", "203.0.113.30", "spf=pass");
  mt.files["/m/new/2102.M3.host"] = "Received: from a (a [203.0.113.31]) by b\nFrom: \"cfo@example.com\" <x@evil.example>\nReply-To: <p@other.example>\nReturn-Path: <q@third.example>\nMessage-ID: <1@x>\n\n";
  mt.infos["/m/new"].mtime = 3;
  Snapshot ms = runCollector(c, mt, "mx1");
  ms.ts = 5000;
  const auto mids = ruleIdsFor(ms.observations, "mailhdr");
  for (const char* id : {"MAILH-001", "MAILH-002", "MAILH-003", "MAILH-005"}) REQUIRE(mids.count(id));
  // header findings are events: they stay open when a later run finds nothing new
  auto store2 = std::move(Store::open(":memory:").value());
  Analyzer an2(*store2, std::move(loadRulesDir(DEFAULT_RULES_DIR).value()), std::chrono::seconds(100));
  REQUIRE(an2.analyze(ms).ok());
  Snapshot quiet = runCollector(c, mt, "mx1");
  quiet.ts = 6000;
  auto rq = an2.analyze(quiet);
  REQUIRE(rq.ok());
  REQUIRE(rq.value().resolved == 0);
}
#endif

TEST_CASE("web error logs: failed HTTP authentication, Apache and nginx, with the account and the reason") {
  const auto ap = parseWebErrorLine("[Sat Nov 21 21:30:00.123456 2026] [auth_basic:error] [pid 123:tid 456] [client 203.0.113.9:51234] AH01617: user bob: authentication failure for \"/secret/\": Password Mismatch");
  REQUIRE(ap);
  REQUIRE(ap->ip == "203.0.113.9");
  REQUIRE(ap->user == "bob");
  REQUIRE(ap->reason == "password_mismatch");
  REQUIRE(ap->uri == "/secret/");
  const auto nf = parseWebErrorLine("[Sat Nov 21 21:30:00.1 2026] [auth_basic:error] [pid 1] [client 203.0.113.9:5] AH01618: user mallory not found: /secret/");
  REQUIRE(nf);
  REQUIRE(nf->reason == "unknown_user");
  REQUIRE(nf->user == "mallory");
  REQUIRE(nf->uri == "/secret/");
  const auto old22 = parseWebErrorLine("[Sat Nov 21 21:30:00 2026] [error] [client 203.0.113.9] user bob: authentication failure for \"/x\": Password Mismatch");
  REQUIRE(old22);
  REQUIRE(old22->ip == "203.0.113.9");
  const auto v6 = parseWebErrorLine("[Sat Nov 21 21:30:00.1 2026] [auth_basic:error] [pid 1] [client [2001:db8::7]:51234] AH01617: user bob: authentication failure for \"/x\": Password Mismatch");
  REQUIRE(v6);
  REQUIRE(v6->ip == "2001:db8::7");
  const auto ngx = parseWebErrorLine("2026/11/21 21:30:00 [error] 12#12: *45 user \"alice\" was not found in \"/etc/nginx/.htpasswd\", client: 203.0.113.9, server: example.com, request: \"GET /admin/ HTTP/1.1\", host: \"example.com:8443\"");
  REQUIRE(ngx);
  REQUIRE(ngx->ip == "203.0.113.9");
  REQUIRE(ngx->user == "alice");
  REQUIRE(ngx->reason == "unknown_user");
  REQUIRE(ngx->uri == "/admin/");
  const auto ngx2 = parseWebErrorLine("2026/11/21 21:30:00 [error] 12#12: *45 user \"alice\": password mismatch, client: 203.0.113.9, server: example.com, request: \"GET /admin/ HTTP/1.1\", host: \"x\"");
  REQUIRE(ngx2);
  REQUIRE(ngx2->reason == "password_mismatch");
  // every browser's first request to a protected page, and the rest of the error log, are not failures
  REQUIRE_FALSE(parseWebErrorLine("2026/11/21 21:30:00 [error] 12#12: *46 no user/password was provided for basic authentication, client: 203.0.113.9, server: x, request: \"GET / HTTP/1.1\""));
  REQUIRE_FALSE(parseWebErrorLine("2026/11/21 21:30:00 [error] 12#12: *47 open() \"/var/www/x\" failed (2: No such file or directory), client: 203.0.113.9, server: x"));
  REQUIRE_FALSE(parseWebErrorLine("[Sat Nov 21 21:30:00.1 2026] [core:error] [pid 1] [client 203.0.113.9:5] AH00126: Invalid URI in request GET / HTTP/1.1"));
}

TEST_CASE("web error logs: a few failures stay in the address view, a run of them is a finding that names the accounts") {
  ServiceAnalyzer svc;
  LogAnalyzer a;
  a.setServices(&svc);
  auto fail = [](const std::string& ip, const std::string& user) {
    return "[Sat Nov 21 21:30:00.1 2026] [auth_basic:error] [pid 1] [client " + ip + ":5000] AH01617: user " + user + ": authentication failure for \"/secret/\": Password Mismatch";
  };
  std::vector<std::string> lines = {fail("203.0.113.30", "bob"), fail("203.0.113.30", "bob")};  // two wrong passwords: below the threshold
  for (int i = 0; i < 6; ++i) lines.push_back(fail("203.0.113.9", i < 3 ? "admin" : "bob"));
  a.feedWebError("/var/log/apache2/error.log", lines, 1000);
  const auto out = a.drain(1000);
  REQUIRE_FALSE(find(out, "log.web.authfail", "203.0.113.30"));
  const auto* o = find(out, "log.web.authfail", "203.0.113.9");
  REQUIRE(o);
  REQUIRE(has(o->tags, "external_ip"));
  REQUIRE(o->data["attempts"] == 6);
  REQUIRE(o->data["wrong_password"] == 6);
  REQUIRE(o->data["distinct_users"] == 2);
  REQUIRE(o->data["path"] == "/secret/");
  // both addresses reach the per-address view (Services tab, address card), with the account tried
  const auto sv = svc.drain(1000);
  const auto* s30 = find(sv, "log.svc_source", "weblogin|203.0.113.30");
  REQUIRE(s30);
  REQUIRE(s30->data["fail"] == 2);
  REQUIRE(s30->data["users"][0] == "bob");
  REQUIRE(ruleIdsFor(out, "logs").count("LOG-076"));

  // Apache writes the account into the access log of a 401 too (nginx leaves it "-")
  LogAnalyzer b;
  b.feedWeb("/var/log/apache2/access.log", {"203.0.113.50 - carol [21/Nov/2026:10:00:01 +0000] \"GET /secret/ HTTP/1.1\" 401 480 \"-\" \"curl/8\"",
                                            "203.0.113.50 - - [21/Nov/2026:10:00:02 +0000] \"GET /secret/ HTTP/1.1\" 401 480 \"-\" \"curl/8\""}, 1000);
  const auto bout = b.drain(1000);
  const auto* src = find(bout, "log.source", "203.0.113.50");
  REQUIRE(src);
  REQUIRE(src->data["users"][0] == "carol");
}

TEST_CASE("log collector: every access and error log of the web servers is found without configuration") {
  FakeTransport t;
  MemState st;
  t.dirs["/var/log/apache2"] = {"access.log", "error.log", "site8443-access.log", "site8443-error.log", "other_vhosts_access.log", "access.log.1", "error.log.2.gz", "modsec_audit.log", "access.log-20261101"};
  t.dirs["/var/log/nginx"] = {"access.log", "shop.log", "error.log"};
  for (const char* f : {"access.log", "error.log", "site8443-access.log", "site8443-error.log", "other_vhosts_access.log", "access.log.1", "modsec_audit.log"}) t.files[std::string("/var/log/apache2/") + f] = "";
  for (const char* f : {"access.log", "shop.log", "error.log"}) t.files[std::string("/var/log/nginx/") + f] = "";
  auto c = makeCollector(st);
  REQUIRE(c->collect(t).ok());
  for (const char* p : {"/var/log/apache2/access.log", "/var/log/apache2/error.log", "/var/log/apache2/site8443-access.log", "/var/log/apache2/site8443-error.log",
                        "/var/log/apache2/other_vhosts_access.log", "/var/log/nginx/access.log", "/var/log/nginx/shop.log", "/var/log/nginx/error.log"}) {
    INFO(p);
    REQUIRE(st.kv.count(std::string("log|mx1|") + p) == 1);
  }
  for (const char* p : {"/var/log/apache2/access.log.1", "/var/log/apache2/modsec_audit.log", "/var/log/apache2/access.log-20261101"}) {
    INFO(p);
    REQUIRE(st.kv.count(std::string("log|mx1|") + p) == 0);  // rotated copies and audit logs are never read
  }

  // new lines of a virtual host's own logs are analysed: the error log names the account, the access log counts the 401s
  for (int i = 0; i < 6; ++i) {
    t.files["/var/log/apache2/site8443-error.log"] += "[Sat Nov 21 21:30:00.1 2026] [auth_basic:error] [pid 1] [client 203.0.113.9:5] AH01617: user bob: authentication failure for \"/secret/\": Password Mismatch\n";
    t.files["/var/log/apache2/site8443-access.log"] += "203.0.113.9 - bob [21/Nov/2026:10:00:01 +0000] \"GET /secret/ HTTP/1.1\" 401 480 \"-\" \"curl/8\"\n";
  }
  auto r = c->collect(t);
  REQUIRE(r.ok());
  REQUIRE(find(r.value().observations, "log.web.authfail", "203.0.113.9"));
  REQUIRE(find(r.value().observations, "log.source", "203.0.113.9"));
}
