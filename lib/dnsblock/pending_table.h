// Merkt sich weitergeleitete Anfragen, bis die Antwort vom Upstream-DNS kommt.
// Jede Anfrage bekommt eine neue, zufällige ID. Das untere Byte ist der
// Tabellenplatz, das obere Byte ist zufällig – gefälschte Antworten mit
// erratener ID werden so (zusammen mit der Prüfung der Frage) verworfen.
#pragma once
#include <cstddef>
#include <cstdint>

#include "net_addr.h"

namespace dnsb {

struct PendingEntry {
  bool used = false;
  uint16_t newId = 0;
  uint16_t origId = 0;
  ClientAddr client;        // wohin die Antwort zurück muss (IPv4 oder IPv6)
  uint16_t qtype = 0;
  uint64_t nameKey = 0;
  uint64_t sentMs = 0;
};

class PendingTable {
 public:
  static constexpr size_t kSlots = 256;

  // Gibt die neue ID zurück oder -1, wenn alle Plätze belegt sind.
  int insert(const ClientAddr& client, uint16_t origId, uint64_t nameKey, uint16_t qtype,
             uint64_t nowMs, uint8_t randomHigh);
  int insert(uint32_t clientIp, uint16_t clientPort, uint16_t origId, uint64_t nameKey,
             uint16_t qtype, uint64_t nowMs, uint8_t randomHigh) {
    return insert(ClientAddr::v4(clientIp, clientPort), origId, nameKey, qtype, nowMs, randomHigh);
  }
  // Liefert den Eintrag zu einer ID (oder nullptr), ohne ihn zu entfernen.
  const PendingEntry* find(uint16_t newId) const;
  void remove(uint16_t newId);
  // Entfernt Einträge älter als timeoutMs, gibt die Anzahl zurück.
  size_t expire(uint64_t nowMs, uint64_t timeoutMs);
  size_t inUse() const { return used_; }

 private:
  PendingEntry slots_[kSlots];
  size_t next_ = 0;
  size_t used_ = 0;
};

}  // namespace dnsb
