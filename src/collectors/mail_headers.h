#pragma once
#include <map>
#include <string>
#include <vector>

namespace agent {

// What can be learned from the header of one message: who it claims to be from, who it really came from and what the
// receiving server's own checks said. Only headers are looked at, never the body or the subject.
struct MailVerdict {
  std::string from_address, from_domain, return_domain, reply_domain, sender_domain;
  std::string origin_ip;       // address that delivered the message to this server (topmost Received header)
  std::string x_origin_ip;     // address the sender's webmail claims (X-Originating-IP), often hidden behind a relay
  std::string spf, dkim, dmarc;  // pass | fail | softfail | none | ... as written by the receiving server ("" = no verdict)
  int hops = 0;
  bool has_message_id = false;
  std::vector<std::string> tags;
};

// Header text only (everything up to the first empty line is used). `own_domains` are the domains this server handles.
MailVerdict analyzeMailHeaders(const std::string& raw, const std::vector<std::string>& own_domains);

// Header fields with continuation lines unfolded; names lower-cased. A field that repeats (Received) keeps every occurrence in order.
std::vector<std::pair<std::string, std::string>> parseMailHeaderFields(const std::string& raw);

// Domain of an address ("Name <a@b.c>" and "a@b.c" both give "b.c"), lower-cased; empty when there is none.
std::string mailDomainOf(const std::string& field);

// True when the two domains are the same organisation for this purpose: equal, or one a subdomain of the other.
bool sameMailDomain(const std::string& a, const std::string& b);

// Edit distance between two domain labels, with look-alike characters (0/o, 1/l, rn/m, vv/w) folded first.
int mailLookalikeDistance(const std::string& a, const std::string& b);

}  // namespace agent
