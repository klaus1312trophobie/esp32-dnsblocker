#include "pending_table.h"

namespace dnsb {

int PendingTable::insert(const ClientAddr& client, uint16_t origId, uint64_t nameKey, uint16_t qtype,
                         uint64_t nowMs, uint8_t randomHigh) {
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

size_t PendingTable::expire(uint64_t nowMs, uint64_t timeoutMs) {
  size_t n = 0;
  if (used_ == 0) return 0;
  for (auto& e : slots_) {
    if (e.used && nowMs >= e.sentMs && nowMs - e.sentMs >= timeoutMs) {
      e.used = false;
      used_--;
      n++;
    }
  }
  return n;
}

}  // namespace dnsb
