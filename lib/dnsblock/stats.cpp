#include "stats.h"

#include <algorithm>
#include <cstring>
#include <new>

#include "platform.h"

namespace dnsb {

static constexpr uint64_t kHourMs = 3600000ULL;

Stats::Stats(size_t logSize) : ringSize_(logSize ? logSize : 1) {
  ring_ = (LogEntry*)bigAlloc(ringSize_ * sizeof(LogEntry));
  if (!ring_) ringSize_ = 0;
  for (size_t i = 0; i < ringSize_; i++) new (&ring_[i]) LogEntry();
}

Stats::~Stats() { bigFree(ring_); }

void Stats::bump(std::unordered_map<std::string, uint32_t>& m, const char* name) {
  auto it = m.find(name);
  if (it != m.end()) {
    it->second++;
    return;
  }
  // Voll: die am seltensten gesehenen Domains fliegen raus, häufige bleiben.
  if (m.size() >= kTopTrack) {
    uint32_t minCount = UINT32_MAX;
    for (auto& kv : m) minCount = std::min(minCount, kv.second);
    for (auto i = m.begin(); i != m.end();) {
      if (i->second == minCount) i = m.erase(i);
      else ++i;
    }
  }
  m.emplace(name, 1);
}

void Stats::record(const char* name, uint16_t qtype, const ClientAddr& client, Verdict v,
                   uint64_t nowMs) {
  std::lock_guard<std::mutex> lock(m_);
  c_.total++;
  bool blocked = v == Verdict::Blocked || v == Verdict::BlockedUser;
  if (blocked) c_.blocked++;
  else if (v == Verdict::Error) c_.errors++;
  else c_.forwarded++;
  if (v == Verdict::Allowed) c_.allowed++;

  uint64_t hour = nowMs / kHourMs;
  HourBucket& b = hours_[hour % 24];
  if (b.hour != hour) b = HourBucket{hour, 0, 0};
  b.total++;
  if (blocked) b.blocked++;

  if (ringSize_) {
    LogEntry& e = ring_[ringNext_];
    e.wall = wallTime();
    e.uptimeMs = nowMs;
    e.client = client;
    e.qtype = qtype;
    e.verdict = v;
    std::strncpy(e.name, name, kMaxName);
    e.name[kMaxName] = 0;
    ringNext_ = (ringNext_ + 1) % ringSize_;
    if (ringCount_ < ringSize_) ringCount_++;
  }

  if (v != Verdict::Error && name[0]) {
    bump(topQueried_, name);
    if (blocked) bump(topBlocked_, name);
  }
}

void Stats::addUpstreamTimeouts(uint64_t n) {
  std::lock_guard<std::mutex> lock(m_);
  c_.upstreamTimeouts += n;
}

void Stats::addFailover() {
  std::lock_guard<std::mutex> lock(m_);
  c_.upstreamFailovers++;
}

void Stats::addRetry() {
  std::lock_guard<std::mutex> lock(m_);
  c_.upstreamRetries++;
}

void Stats::addDroppedFull() {
  std::lock_guard<std::mutex> lock(m_);
  c_.droppedFull++;
}

Counters Stats::counters() const {
  std::lock_guard<std::mutex> lock(m_);
  return c_;
}

std::vector<LogEntry> Stats::recent(size_t limit, bool onlyBlocked) const {
  std::lock_guard<std::mutex> lock(m_);
  std::vector<LogEntry> out;
  for (size_t i = 0; i < ringCount_ && out.size() < limit; i++) {
    size_t idx = (ringNext_ + ringSize_ - 1 - i) % ringSize_;
    const LogEntry& e = ring_[idx];
    bool blocked = e.verdict == Verdict::Blocked || e.verdict == Verdict::BlockedUser;
    if (onlyBlocked && !blocked) continue;
    out.push_back(e);
  }
  return out;
}

std::vector<HourBucket> Stats::hourly(uint64_t nowMs) const {
  std::lock_guard<std::mutex> lock(m_);
  std::vector<HourBucket> out;
  uint64_t cur = nowMs / kHourMs;
  for (int i = 23; i >= 0; i--) {
    if ((uint64_t)i > cur) {
      out.push_back(HourBucket{0, 0, 0});
      continue;
    }
    uint64_t h = cur - (uint64_t)i;
    const HourBucket& b = hours_[h % 24];
    out.push_back(b.hour == h ? b : HourBucket{h, 0, 0});
  }
  return out;
}

std::vector<std::pair<std::string, uint32_t>> Stats::top(
    const std::unordered_map<std::string, uint32_t>& m, size_t limit) {
  std::vector<std::pair<std::string, uint32_t>> v(m.begin(), m.end());
  std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) {
    return a.second != b.second ? a.second > b.second : a.first < b.first;
  });
  if (v.size() > limit) v.resize(limit);
  return v;
}

std::vector<std::pair<std::string, uint32_t>> Stats::topBlocked(size_t limit) const {
  std::lock_guard<std::mutex> lock(m_);
  return top(topBlocked_, limit);
}

std::vector<std::pair<std::string, uint32_t>> Stats::topQueried(size_t limit) const {
  std::lock_guard<std::mutex> lock(m_);
  return top(topQueried_, limit);
}

void Stats::reset() {
  std::lock_guard<std::mutex> lock(m_);
  c_ = Counters();
  ringNext_ = ringCount_ = 0;
  for (auto& b : hours_) b = HourBucket();
  topBlocked_.clear();
  topQueried_.clear();
}

}  // namespace dnsb
