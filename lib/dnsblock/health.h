// Selbstüberwachung: erkennt, wenn der DNS-Blocker nicht mehr richtig arbeitet,
// und verlangt dann einen Neustart. Bewusst KEIN Neustart, wenn nur das Internet
// weg ist – das würde nicht helfen, der Selbsttest braucht kein Internet.
#pragma once
#include <cstdint>
#include <mutex>
#include <string>

namespace dnsb {

// Diesen Namen beantwortet der Server selbst (0.0.0.0), ohne Upstream und ohne Log-Eintrag.
// ".invalid" ist per RFC 2606 reserviert und existiert garantiert nirgends.
constexpr const char* kSelfTestName = "selftest.dnsblocker.invalid";

// Schickt eine Testanfrage an den eigenen DNS-Server. true = richtige Antwort kam.
bool dnsSelfTest(uint32_t ipNetworkOrder, uint16_t port, int timeoutMs);

enum class RestartReason : uint8_t {
  None = 0,
  SelfTestFailed = 1,  // DNS-Server antwortet sich selbst nicht mehr
  UdpLoopStalled = 2,  // DNS-Aufgabe hängt
  WifiDown = 3,        // WLAN lange weg, Neuverbinden klappt nicht
  LowMemory = 4,       // RAM wird knapp (z. B. Speicherleck)
};
const char* restartReasonText(RestartReason r);

struct HealthConfig {
  uint64_t graceMs = 60000;             // nach dem Start erst mal in Ruhe lassen
  uint64_t selfTestIntervalMs = 30000;
  uint32_t selfTestFailures = 3;        // so viele Fehlschläge in Folge -> Neustart
  uint64_t udpStallMs = 15000;          // DNS-Schleife so lange ohne Lebenszeichen -> Neustart
  uint64_t wifiDownMs = 15ULL * 60000;  // WLAN so lange weg -> Neustart
  uint32_t minFreeHeap = 16 * 1024;     // darunter gilt der RAM als knapp ...
  uint64_t lowHeapMs = 60000;           // ... und wenn das so lange anhält -> Neustart
};

class HealthMonitor {
 public:
  explicit HealthMonitor(HealthConfig cfg = HealthConfig()) : cfg_(cfg) {}

  // Soll jetzt ein Selbsttest laufen? (nur mit WLAN sinnvoll)
  bool selfTestDue(uint64_t nowMs, bool wifiConnected) const;

  // Einmal pro Sekunde aufrufen. selfTest: -1 = nicht gelaufen, 0 = fehlgeschlagen, 1 = ok.
  // udpBeats: Zähler, den die DNS-Schleife bei jedem Durchlauf erhöht.
  RestartReason tick(uint64_t nowMs, bool wifiConnected, int selfTest, uint64_t udpBeats,
                     uint32_t freeHeap);

  std::string statusJson(uint64_t nowMs) const;
  void reset();  // Zustand wie nach einem Neustart
  uint32_t selfTestsOk() const;
  uint32_t selfTestsFailed() const;
  uint32_t consecutiveFailures() const;

 private:
  HealthConfig cfg_;
  mutable std::mutex m_;
  bool started_ = false;
  uint64_t startMs_ = 0;
  uint64_t lastSelfTestMs_ = 0;
  uint64_t lastSelfTestOkMs_ = 0;
  bool haveSelfTestOk_ = false;
  uint32_t consecutiveFails_ = 0;
  uint32_t okCount_ = 0, failCount_ = 0;
  uint64_t lastBeats_ = 0, lastBeatChangeMs_ = 0;
  uint64_t wifiDownSince_ = 0;
  uint64_t lowHeapSince_ = 0;
};

}  // namespace dnsb
