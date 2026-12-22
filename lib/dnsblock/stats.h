// Zähler, Verlauf der letzten 24 Stunden, letzte Anfragen und Top-Listen.
#pragma once
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "dns_packet.h"
#include "filter.h"
#include "net_addr.h"

namespace dnsb {

struct LogEntry {
  int64_t wall = 0;       // Unix-Zeit, 0 = Uhr noch nicht gestellt
  uint64_t uptimeMs = 0;
  ClientAddr client;
  uint16_t qtype = 0;
  Verdict verdict = Verdict::Forward;
  char name[kMaxName + 1] = {0};
};

struct Counters {
  uint64_t total = 0, blocked = 0, forwarded = 0, allowed = 0, errors = 0;
  uint64_t upstreamTimeouts = 0, upstreamFailovers = 0, droppedFull = 0, upstreamRetries = 0;
};

struct HourBucket {
  uint64_t hour = 0;  // uptimeMs / 3.600.000
  uint32_t total = 0, blocked = 0;
};

class Stats {
 public:
  explicit Stats(size_t logSize = 200);
  ~Stats();
  Stats(const Stats&) = delete;
  Stats& operator=(const Stats&) = delete;

  void record(const char* name, uint16_t qtype, const ClientAddr& client, Verdict v, uint64_t nowMs);
  void record(const char* name, uint16_t qtype, uint32_t clientIp, Verdict v, uint64_t nowMs) {
    record(name, qtype, ClientAddr::v4(clientIp), v, nowMs);
  }
  void addUpstreamTimeouts(uint64_t n);
  void addFailover();
  void addRetry();
  void addDroppedFull();

  Counters counters() const;
  // Neueste zuerst. onlyBlocked: nur gesperrte Anfragen.
  std::vector<LogEntry> recent(size_t limit, bool onlyBlocked) const;
  // 24 Werte, ältester zuerst, letzter = aktuelle Stunde
  std::vector<HourBucket> hourly(uint64_t nowMs) const;
  std::vector<std::pair<std::string, uint32_t>> topBlocked(size_t limit) const;
  std::vector<std::pair<std::string, uint32_t>> topQueried(size_t limit) const;
  void reset();

  // So viele Domains werden für die Top-Liste gezählt (je ~100 Byte im internen RAM).
  static constexpr size_t kTopTrack = 200;

 private:
  static void bump(std::unordered_map<std::string, uint32_t>& m, const char* name);
  static std::vector<std::pair<std::string, uint32_t>> top(
      const std::unordered_map<std::string, uint32_t>& m, size_t limit);

  mutable std::mutex m_;
  Counters c_;
  LogEntry* ring_ = nullptr;
  size_t ringSize_;
  size_t ringNext_ = 0, ringCount_ = 0;
  HourBucket hours_[24];
  std::unordered_map<std::string, uint32_t> topBlocked_, topQueried_;
};

}  // namespace dnsb
