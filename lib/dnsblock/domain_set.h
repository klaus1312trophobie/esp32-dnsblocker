// Speichersparende Domain-Menge: pro Domain nur ein 64-Bit-Hash (8 Byte),
// sortiert, Suche per Binärsuche. 300.000 Domains = 2,4 MB im PSRAM.
//
// Das unterste Bit des Hashes sagt, ob der Eintrag auch Subdomains sperrt:
//   exakt    (hosts-Listen):     "ads.example.com" sperrt nur genau diesen Namen
//   wildcard (Adblock "||x^"):   "example.com" sperrt auch "a.b.example.com"
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstdio>

namespace dnsb {

constexpr size_t kNameBuf = 256;  // reicht für jede gültige Domain (max. 253 Zeichen)

uint64_t fnv1a64(const char* s, size_t n);

inline uint64_t domainKey(const char* s, size_t n, bool wildcard) {
  return (fnv1a64(s, n) & ~1ULL) | (wildcard ? 1ULL : 0ULL);
}

// Normalisiert eine Domain (Kleinbuchstaben, Leerraum und Punkt am Ende weg)
// und prüft sie. Gibt die Länge in out zurück oder 0, wenn sie ungültig ist.
// requireDot: Listeneinträge ohne Punkt ("localhost") werden verworfen.
size_t normalizeDomain(const char* in, size_t n, char* out, size_t outCap, bool requireDot);

class DomainSet {
 public:
  explicit DomainSet(size_t maxEntries = 400000) : max_(maxEntries) {}
  ~DomainSet();
  DomainSet(const DomainSet&) = delete;
  DomainSet& operator=(const DomainSet&) = delete;

  // Domain muss bereits normalisiert sein. false = Speicher voll / Limit erreicht.
  bool add(const char* domain, size_t n, bool wildcard);
  bool addKey(uint64_t key);
  void finalize();  // sortieren und Doppelte entfernen; vor dem Suchen aufrufen
  void clear();
  // Platz vorab reservieren: vermeidet das Umkopieren beim Wachsen (spart Spitzen-RAM).
  bool reserve(size_t entries);
  void shrinkToFit();

  // Prüft name und (bei Wildcard-Einträgen) alle übergeordneten Domains.
  // Gibt den Offset des passenden Teils in name zurück, oder -1.
  int match(const char* name, size_t n) const;
  bool contains(const char* name, size_t n) const { return match(name, n) >= 0; }

  size_t size() const { return n_; }
  // Gleicher Inhalt? (beide müssen finalize() hinter sich haben)
  bool sameAs(const DomainSet& o) const;
  size_t maxEntries() const { return max_; }
  size_t bytesUsed() const { return cap_ * sizeof(uint64_t); }
  bool limitReached() const { return limitHit_; }

  // Binärformat für den Flash: "DNSB" + Version + Anzahl + Hashes.
  bool save(FILE* f) const;
  bool load(FILE* f);

 private:
  bool has(uint64_t key) const;
  bool grow();

  uint64_t* d_ = nullptr;
  size_t n_ = 0;
  size_t cap_ = 0;
  size_t max_;
  bool sorted_ = true;
  size_t sortedN_ = 0;  // so viele Einträge sind sortiert und doppelt-frei (vom letzten finalize)
  bool limitHit_ = false;
};

}  // namespace dnsb
