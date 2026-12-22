// Liest Sperrlisten Stück für Stück (so wie sie aus dem Netz kommen) und füllt
// eine DomainSet. Erkannte Formate:
//   hosts:    "0.0.0.0 ads.example.com"        -> genau diese Domain
//   Adblock:  "||example.com^"                 -> Domain inkl. aller Subdomains
//   Wildcard: "*.example.com"                  -> Domain inkl. aller Subdomains
//   einfach:  "ads.example.com"                -> genau diese Domain
// Kommentare (#, !) und alles andere wird übersprungen.
#pragma once
#include <cstddef>
#include <cstdint>

#include "domain_set.h"

namespace dnsb {

class ListParser {
 public:
  explicit ListParser(DomainSet& out) : out_(out) {}
  void feed(const char* data, size_t n);
  void finish();  // letzte Zeile ohne Zeilenumbruch verarbeiten

  uint32_t lines() const { return lines_; }
  uint32_t added() const { return added_; }
  uint32_t skipped() const { return skipped_; }
  bool full() const { return full_; }

 private:
  void handleLine(char* s, size_t n);
  void addDomain(const char* s, size_t n, bool wildcard);

  DomainSet& out_;
  char line_[512];
  size_t len_ = 0;
  bool overflow_ = false;
  uint32_t lines_ = 0, added_ = 0, skipped_ = 0;
  bool full_ = false;
};

}  // namespace dnsb
