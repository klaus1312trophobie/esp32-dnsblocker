#include "domain_set.h"

#include <algorithm>
#include <cstring>

#include "platform.h"

namespace dnsb {

uint64_t fnv1a64(const char* s, size_t n) {
  uint64_t h = 1469598103934665603ULL;
  for (size_t i = 0; i < n; i++) {
    h ^= (uint8_t)s[i];
    h *= 1099511628211ULL;
  }
  return h;
}

static bool isSpace(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

size_t normalizeDomain(const char* in, size_t n, char* out, size_t outCap, bool requireDot) {
  while (n && isSpace(in[0])) {
    in++;
    n--;
  }
  while (n && isSpace(in[n - 1])) n--;
  if (n && in[n - 1] == '.') n--;
  if (n == 0 || n > 253 || n + 1 > outCap) return 0;

  size_t labelLen = 0;
  bool hasDot = false;
  bool allDigitsOrDots = true;
  for (size_t i = 0; i < n; i++) {
    char c = in[i];
    if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    if (c == '.') {
      if (labelLen == 0) return 0;  // leeres Label ("a..b" oder ".a")
      labelLen = 0;
      hasDot = true;
    } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
      if (++labelLen > 63) return 0;
      if (!(c >= '0' && c <= '9')) allDigitsOrDots = false;
    } else {
      return 0;
    }
    out[i] = c;
  }
  if (labelLen == 0) return 0;
  if (requireDot && !hasDot) return 0;
  if (allDigitsOrDots) return 0;  // IP-Adresse, keine Domain
  out[n] = 0;
  return n;
}

DomainSet::~DomainSet() { bigFree(d_); }

void DomainSet::clear() {
  bigFree(d_);
  d_ = nullptr;
  n_ = cap_ = 0;
  sortedN_ = 0;
  sorted_ = true;
  limitHit_ = false;
}

bool DomainSet::grow() {
  if (cap_ >= max_) {
    limitHit_ = true;
    return false;
  }
  size_t newCap = cap_ ? cap_ * 2 : 4096;
  if (newCap > max_) newCap = max_;
  void* p = bigRealloc(d_, newCap * sizeof(uint64_t));
  if (!p) {
    limitHit_ = true;
    return false;
  }
  d_ = (uint64_t*)p;
  cap_ = newCap;
  return true;
}

bool DomainSet::reserve(size_t entries) {
  if (entries > max_) entries = max_;
  if (entries <= cap_) return true;
  void* p = bigRealloc(d_, entries * sizeof(uint64_t));
  if (!p) return false;
  d_ = (uint64_t*)p;
  cap_ = entries;
  return true;
}

void DomainSet::shrinkToFit() {
  if (n_ == cap_) return;
  if (n_ == 0) {
    bigFree(d_);
    d_ = nullptr;
    cap_ = 0;
    return;
  }
  void* p = bigRealloc(d_, n_ * sizeof(uint64_t));
  if (p) {
    d_ = (uint64_t*)p;
    cap_ = n_;
  }
}

bool DomainSet::addKey(uint64_t key) {
  // Schon aus einer früheren Liste da? Dann keinen Platz verschwenden.
  if (sortedN_ && std::binary_search(d_, d_ + sortedN_, key)) return true;
  if (n_ == cap_ && !grow()) return false;
  if (n_ && sorted_ && d_[n_ - 1] >= key) sorted_ = false;
  d_[n_++] = key;
  return true;
}

bool DomainSet::add(const char* domain, size_t n, bool wildcard) {
  return addKey(domainKey(domain, n, wildcard));
}

void DomainSet::finalize() {
  if (!sorted_) {
    std::sort(d_, d_ + n_);
    n_ = (size_t)(std::unique(d_, d_ + n_) - d_);
    sorted_ = true;
  }
  sortedN_ = n_;
}

bool DomainSet::has(uint64_t key) const { return std::binary_search(d_, d_ + n_, key); }

int DomainSet::match(const char* name, size_t n) const {
  if (n_ == 0 || n == 0) return -1;
  uint64_t base = fnv1a64(name, n) & ~1ULL;
  if (has(base) || has(base | 1ULL)) return 0;
  for (size_t i = 0; i < n; i++) {
    if (name[i] != '.') continue;
    const char* suffix = name + i + 1;
    size_t sl = n - i - 1;
    if (sl == 0) break;
    if (has(domainKey(suffix, sl, true))) return (int)(i + 1);
  }
  return -1;
}

bool DomainSet::sameAs(const DomainSet& o) const {
  if (n_ != o.n_) return false;
  return n_ == 0 || std::memcmp(d_, o.d_, n_ * sizeof(uint64_t)) == 0;
}

static const char kMagic[4] = {'D', 'N', 'S', 'B'};
static const uint32_t kVersion = 1;

bool DomainSet::save(FILE* f) const {
  if (!sorted_) return false;
  uint64_t count = n_;
  if (fwrite(kMagic, 1, 4, f) != 4) return false;
  if (fwrite(&kVersion, sizeof(kVersion), 1, f) != 1) return false;
  if (fwrite(&count, sizeof(count), 1, f) != 1) return false;
  // in Blöcken schreiben, damit das Dateisystem nicht einen 2-MB-Puffer braucht
  const size_t chunk = 2048;
  for (size_t i = 0; i < n_; i += chunk) {
    size_t k = std::min(chunk, n_ - i);
    if (fwrite(d_ + i, sizeof(uint64_t), k, f) != k) return false;
  }
  return true;
}

bool DomainSet::load(FILE* f) {
  char magic[4];
  uint32_t version = 0;
  uint64_t count = 0;
  if (fread(magic, 1, 4, f) != 4 || std::memcmp(magic, kMagic, 4) != 0) return false;
  if (fread(&version, sizeof(version), 1, f) != 1 || version != kVersion) return false;
  if (fread(&count, sizeof(count), 1, f) != 1 || count > max_) return false;
  clear();
  if (count) {
    d_ = (uint64_t*)bigAlloc((size_t)count * sizeof(uint64_t));
    if (!d_) return false;
    cap_ = (size_t)count;
  }
  const size_t chunk = 2048;
  for (size_t i = 0; i < count; i += chunk) {
    size_t k = std::min(chunk, (size_t)count - i);
    if (fread(d_ + i, sizeof(uint64_t), k, f) != k) {
      clear();
      return false;
    }
  }
  n_ = (size_t)count;
  // Sicherheitshalber prüfen, ob die Datei wirklich sortiert ist.
  sorted_ = std::is_sorted(d_, d_ + n_);
  finalize();
  return true;
}

}  // namespace dnsb
