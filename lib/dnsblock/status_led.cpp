#include "status_led.h"

namespace dnsb {

LedState ledState(const LedInputs& in) {
  // Kurze WLAN-Aussetzer (unter 5 s) nicht anzeigen
  if (!in.wifiConnected && in.wifiDownForMs >= 5000) return LedState::WifiDown;
  if (in.selfTestConsecutiveFails >= 1) return LedState::SelfTestFailing;
  // Beim allerersten Start lädt die Liste noch: erst nach 3 Minuten als Problem zeigen
  if (in.gravitySize == 0 && (!in.updateRunning || in.uptimeMs > 180000) && in.uptimeMs > 30000)
    return LedState::NoBlocklist;
  if (in.upstreamTimeoutsLastMinute >= 3) return LedState::UpstreamTrouble;
  return LedState::Off;
}

static uint8_t scale(uint8_t v, uint8_t brightness) { return (uint8_t)((v * brightness + 127) / 255); }

Rgb ledColor(LedState s, uint64_t now, uint8_t brightness) {
  Rgb c;
  bool blinkFast = (now / 500) % 2 == 0;   // 1 Hz
  bool blinkSlow = (now / 1000) % 2 == 0;  // 0,5 Hz
  switch (s) {
    case LedState::Off: return c;
    case LedState::WifiDown:
      if (blinkFast) c = {255, 0, 0};
      break;
    case LedState::SelfTestFailing: c = {255, 0, 0}; break;
    case LedState::NoBlocklist: c = {255, 90, 0}; break;
    case LedState::UpstreamTrouble:
      if (blinkSlow) c = {160, 0, 255};
      break;
  }
  return Rgb{scale(c.r, brightness), scale(c.g, brightness), scale(c.b, brightness)};
}

const char* ledStateText(LedState s) {
  switch (s) {
    case LedState::Off: return "aus (alles in Ordnung)";
    case LedState::WifiDown: return "rot blinkend: WLAN weg";
    case LedState::SelfTestFailing: return "rot: Selbsttest schlägt fehl";
    case LedState::NoBlocklist: return "orange: keine Sperrliste geladen";
    case LedState::UpstreamTrouble: return "lila blinkend: Internet/Quad9 antwortet nicht";
  }
  return "?";
}

const char* ledStateCode(LedState s) {
  switch (s) {
    case LedState::Off: return "off";
    case LedState::WifiDown: return "wifi";
    case LedState::SelfTestFailing: return "selftest";
    case LedState::NoBlocklist: return "nolist";
    case LedState::UpstreamTrouble: return "upstream";
  }
  return "off";
}

}  // namespace dnsb
