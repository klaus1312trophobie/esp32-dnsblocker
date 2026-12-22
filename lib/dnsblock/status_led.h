// Status-LED: normalerweise AUS, leuchtet nur bei Problemen.
// Die Farbe sagt, welches Problem vorliegt (wichtigstes zuerst).
#pragma once
#include <cstdint>

namespace dnsb {

enum class LedState : uint8_t {
  Off = 0,          // alles in Ordnung
  WifiDown,         // rot blinkend
  SelfTestFailing,  // rot dauerhaft
  NoBlocklist,      // orange
  UpstreamTrouble,  // lila blinkend
};

// Zuwachs eines Zählers in etwa den letzten 60 s (12 Stützpunkte im 5-Sekunden-Abstand).
// Wird der Zähler zurückgesetzt, beginnt das Fenster neu (statt riesig überzulaufen).
class MinuteWindow {
 public:
  uint64_t update(uint64_t nowMs, uint64_t value);

 private:
  uint64_t samples_[12] = {0};
  uint32_t n_ = 0;
  uint64_t lastSlotMs_ = 0;
  uint64_t lastValue_ = 0;
};

struct LedInputs {
  uint64_t uptimeMs = 0;
  bool wifiConnected = true;
  uint64_t wifiDownForMs = 0;            // seit wann das WLAN weg ist (0 = verbunden)
  uint32_t selfTestConsecutiveFails = 0;
  uint64_t gravitySize = 0;
  bool updateRunning = false;
  uint64_t upstreamTimeoutsLastMinute = 0;
  uint64_t forwardedLastMinute = 0;
};

struct Rgb {
  uint8_t r = 0, g = 0, b = 0;
  bool operator==(const Rgb& o) const { return r == o.r && g == o.g && b == o.b; }
  bool operator!=(const Rgb& o) const { return !(*this == o); }
};

LedState ledState(const LedInputs& in);
// Farbe zum Zeitpunkt nowMs (Blinken), brightness 0–255
Rgb ledColor(LedState s, uint64_t nowMs, uint8_t brightness);
const char* ledStateText(LedState s);
const char* ledStateCode(LedState s);  // "off", "wifi", "selftest", "nolist", "upstream"

}  // namespace dnsb
