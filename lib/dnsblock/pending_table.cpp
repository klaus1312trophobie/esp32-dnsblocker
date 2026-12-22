#include "pending_table.h"

#include <cstring>

namespace dnsb {

int PendingTable::insert(const ClientAddr& client, uint16_t origId, uint64_t nameKey, uint16_t qtype,
                         uint64_t nowMs, uint8_t randomHigh, const uint8_t* query, size_t qlen,
                         uint8_t primary) {
  for (size_t tries = 0; tries < kSlots; tries++) {
    size_t slot = next_;
    next_ = (next_ + 1) % kSlots;
    PendingEntry& e = slots_[slot];
    if (e.used) continue;
    e.used = true;
    e.newId = (uint16_t)((randomHigh << 8) | slot);
    e.origId = origId;
    e.client = client;
    e.qtype = qtype;
    e.nameKey = nameKey;
    e.sentMs = nowMs;
    e.primary = primary;
    e.hedged = false;
    e.answered = false;
    e.qlen = 0;
    if (query && qlen >= 2 && qlen <= sizeof(e.query)) {
      std::memcpy(e.query, query, qlen);
      e.query[0] = (uint8_t)(e.newId >> 8);  // neue ID eintragen
      e.query[1] = (uint8_t)(e.newId & 0xFF);
      e.qlen = (uint16_t)qlen;
    }
    used_++;
    return e.newId;
  }
  return -1;
}

const PendingEntry* PendingTable::find(uint16_t newId) const {
  const PendingEntry& e = slots_[newId & 0xFF];
  if (!e.used || e.newId != newId) return nullptr;
  return &e;
}

void PendingTable::remove(uint16_t newId) {
  PendingEntry& e = slots_[newId & 0xFF];
  if (e.used && e.newId == newId) {
    e.used = false;
    used_--;
  }
}

size_t PendingTable::expire(uint64_t nowMs, uint64_t timeoutMs, size_t* primaryMisses) {
  size_t n = 0, misses = 0;
  if (primaryMisses) *primaryMisses = 0;
  if (used_ == 0) return 0;
  for (auto& e : slots_) {
    if (e.used && nowMs >= e.sentMs && nowMs - e.sentMs >= timeoutMs) {
      e.used = false;
      used_--;
      if (e.answered) misses++;  // Client war bedient – kein Timeout, nur der Hauptserver schwieg
      else n++;
    }
  }
  if (primaryMisses) *primaryMisses = misses;
  return n;
}

void PendingTable::markAnswered(uint16_t newId) {
  PendingEntry& e = slots_[newId & 0xFF];
  if (e.used && e.newId == newId) e.answered = true;
}

size_t PendingTable::takeHedges(uint64_t nowMs, uint64_t hedgeMs, PendingEntry* out, size_t max) {
  size_t n = 0;
  if (used_ == 0) return 0;
  for (auto& e : slots_) {
    if (n >= max) break;
    if (!e.used || e.hedged || e.answered || e.qlen == 0 || nowMs < e.sentMs || nowMs - e.sentMs < hedgeMs) continue;
    e.hedged = true;
    out[n++] = e;
  }
  return n;
}

}  // namespace dnsb
