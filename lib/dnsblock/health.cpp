#include "health.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>

#include "dns_packet.h"
#include "platform.h"

namespace dnsb {

// Baut eine A-Anfrage, schickt sie ab und prüft die Antwort (ID, kein Fehler, mind. 1 Eintrag).
bool dnsProbe(uint32_t ip, uint16_t port, const char* name, int timeoutMs) {
  uint8_t q[280];
  uint16_t id = (uint16_t)(randomU32() & 0xFFFF);
  std::memset(q, 0, sizeof(q));
  wr16(q, id);
  wr16(q + 2, kFlagRD);
  wr16(q + 4, 1);
  size_t off = kHeaderLen;
  const char* n = name;
  while (*n) {
    const char* dot = std::strchr(n, '.');
    size_t l = dot ? (size_t)(dot - n) : std::strlen(n);
    if (l == 0 || l > 63 || off + l + 6 > sizeof(q)) return false;
    q[off++] = (uint8_t)l;
    std::memcpy(q + off, n, l);
    off += l;
    n += l + (dot ? 1 : 0);
  }
  q[off++] = 0;
  wr16(q + off, kTypeA);
  wr16(q + off + 2, kClassIN);
  off += 4;

  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return false;
  timeval tv;
  tv.tv_sec = timeoutMs / 1000;
  tv.tv_usec = (timeoutMs % 1000) * 1000;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  sockaddr_in to;
  std::memset(&to, 0, sizeof(to));
  to.sin_family = AF_INET;
  to.sin_addr.s_addr = ip;
  to.sin_port = htons(port);
  bool ok = false;
  if (sendto(fd, q, off, 0, (sockaddr*)&to, sizeof(to)) == (ssize_t)off) {
    uint64_t end = monoMs() + (uint64_t)timeoutMs;
    uint8_t r[512];
    while (!ok && monoMs() < end) {
      ssize_t got = recv(fd, r, sizeof(r), 0);
      if (got <= 0) break;  // Zeitüberschreitung
      if ((size_t)got < off || rd16(r) != id) continue;
      uint16_t fl = rd16(r + 2);
      ok = (fl & kFlagQR) && (fl & 0xF) == kRcodeNoError && rd16(r + 6) >= 1;
      break;
    }
  }
  close(fd);
  return ok;
}

bool dnsSelfTest(uint32_t ip, uint16_t port, int timeoutMs) {
  return dnsProbe(ip, port, kSelfTestName, timeoutMs);
}

FirmwareVerdict checkFirmware(const FirmwareCheck& c) {
  if (!c.dnsStarted && c.uptimeMs >= 30000) return FirmwareVerdict::Rollback;
  if (c.uptimeMs >= 90000 && c.selfTestsOk >= 3 && c.consecutiveFails == 0 && c.forwardingOk &&
      !c.updateRunning)
    return FirmwareVerdict::Confirm;
  // Nach 10 Min immer noch nicht gesund, obwohl das WLAN steht (15 Min, falls noch ein
  // Listen-Update läuft): zurück zur alten Firmware. Ohne WLAN abwarten – dort greift die
  // Selbstüberwachung mit einem Neustart, und dabei stellt der Bootloader die alte her.
  uint64_t limit = c.updateRunning ? 15ULL * 60000 : 10ULL * 60000;
  if (c.wifiConnected && c.uptimeMs >= limit) return FirmwareVerdict::Rollback;
  return FirmwareVerdict::Wait;
}

uint32_t nextCrashStreak(uint32_t previous, bool rtcValid, BootKind kind) {
  if (!rtcValid || kind == BootKind::PowerOn || kind == BootKind::Other) return 0;
  return previous < 1000 ? previous + 1 : previous;
}

const char* restartReasonText(RestartReason r) {
  switch (r) {
    case RestartReason::None: return "";
    case RestartReason::SelfTestFailed: return "DNS-Selbsttest schlug mehrmals fehl";
    case RestartReason::UdpLoopStalled: return "DNS-Aufgabe hing";
    case RestartReason::WifiDown: return "WLAN war zu lange weg";
    case RestartReason::LowMemory: return "Arbeitsspeicher wurde knapp";
  }
  return "?";
}

bool HealthMonitor::selfTestDue(uint64_t now, bool wifi) const {
  std::lock_guard<std::mutex> lock(m_);
  if (!wifi) return false;
  return lastSelfTestMs_ == 0 || now - lastSelfTestMs_ >= cfg_.selfTestIntervalMs;
}

RestartReason HealthMonitor::tick(uint64_t now, bool wifi, int selfTest, uint64_t beats,
                                  uint32_t freeHeap) {
  std::lock_guard<std::mutex> lock(m_);
  if (!started_) {
    started_ = true;
    startMs_ = now;
    lastBeats_ = beats;
    lastBeatChangeMs_ = now;
  }

  // Zustand immer mitführen, auch in der Schonfrist
  if (beats != lastBeats_) {
    lastBeats_ = beats;
    lastBeatChangeMs_ = now;
  }
  if (selfTest >= 0) {
    lastSelfTestMs_ = now;
    if (selfTest == 1) {
      consecutiveFails_ = 0;
      okCount_++;
      lastSelfTestOkMs_ = now;
      haveSelfTestOk_ = true;
    } else {
      consecutiveFails_++;
      failCount_++;
    }
  }
  if (wifi) wifiDownSince_ = 0;
  else if (!wifiDownSince_) wifiDownSince_ = now;
  if (freeHeap >= cfg_.minFreeHeap) lowHeapSince_ = 0;
  else if (!lowHeapSince_) lowHeapSince_ = now;

  if (now - startMs_ < cfg_.graceMs) return RestartReason::None;

  if (now - lastBeatChangeMs_ >= cfg_.udpStallMs) return RestartReason::UdpLoopStalled;
  if (wifi && consecutiveFails_ >= cfg_.selfTestFailures) return RestartReason::SelfTestFailed;
  if (wifiDownSince_ && now - wifiDownSince_ >= cfg_.wifiDownMs) return RestartReason::WifiDown;
  if (lowHeapSince_ && now - lowHeapSince_ >= cfg_.lowHeapMs) return RestartReason::LowMemory;
  return RestartReason::None;
}

void HealthMonitor::reset() {
  std::lock_guard<std::mutex> lock(m_);
  started_ = false;
  startMs_ = lastSelfTestMs_ = lastSelfTestOkMs_ = 0;
  haveSelfTestOk_ = false;
  consecutiveFails_ = okCount_ = failCount_ = 0;
  lastBeats_ = lastBeatChangeMs_ = wifiDownSince_ = lowHeapSince_ = 0;
}

uint32_t HealthMonitor::selfTestsOk() const {
  std::lock_guard<std::mutex> lock(m_);
  return okCount_;
}

uint32_t HealthMonitor::consecutiveFailures() const {
  std::lock_guard<std::mutex> lock(m_);
  return consecutiveFails_;
}

uint32_t HealthMonitor::selfTestsFailed() const {
  std::lock_guard<std::mutex> lock(m_);
  return failCount_;
}

std::string HealthMonitor::statusJson(uint64_t now) const {
  std::lock_guard<std::mutex> lock(m_);
  std::string o = "{\"ok\":" + std::to_string(okCount_);
  o += ",\"failed\":" + std::to_string(failCount_);
  o += ",\"consecutive_failed\":" + std::to_string(consecutiveFails_);
  o += ",\"last_ok_ago_ms\":" +
       std::to_string(haveSelfTestOk_ ? (long long)(now - lastSelfTestOkMs_) : -1LL);
  o += "}";
  return o;
}

}  // namespace dnsb
