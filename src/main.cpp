// DNS-Blocker für den ESP32-S3: der ESP-spezifische Teil (WLAN, Flash, Download,
// Webserver). Die eigentliche Logik liegt in lib/dnsblock und ist auf dem PC getestet.
#include <Arduino.h>
#include <Update.h>
#include <ESPmDNS.h>
#include <HTTPClient.h>
#include <LittleFS.h>
#include <WebServer.h>
#include <detail/RequestHandler.h>
#include <uri/UriGlob.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <esp_system.h>
#include <esp_task_wdt.h>
#include <esp_wifi.h>
#include <esp_netif.h>
#include <esp_ota_ops.h>
#include <arpa/inet.h>

#include <atomic>
#include <cstdio>
#include <string>
#include <vector>

#if __has_include("config.h")
#include "config.h"
#else
#error "Bitte include/config.example.h nach include/config.h kopieren und ausfüllen."
#endif

#include "api.h"
#include "ca_roots.h"
#include "dns_server.h"
#include "filter.h"
#include "health.h"
#include "status_led.h"
#include "json.h"
#include "platform.h"
#include "stats.h"
#include "updater.h"

using namespace dnsb;

static const char* kFsBase = "/littlefs";
static const std::string kGravityFile = "/littlefs/gravity.bin";
static const std::string kAllowFile = "/littlefs/allow.txt";
static const std::string kDenyFile = "/littlefs/deny.txt";
static const std::string kSourcesFile = "/littlefs/sources.txt";
static const std::string kUpdatedFile = "/littlefs/updated.txt";

static Filter gFilter;
static Stats* gStats = nullptr;
static DnsServer* gDns = nullptr;
static Updater* gUpdater = nullptr;
static Api* gApi = nullptr;
static WebServer gWeb(80);
static std::atomic<bool> gStop{false};
static std::atomic<bool> gUpdateRequested{false};
static std::atomic<uint32_t> gWifiReconnects{0};  // erzwungene Neuverbindungen
static std::atomic<uint32_t> gWifiDrops{0};       // wie oft die Verbindung abriss
static SemaphoreHandle_t gSourcesMutex;
static std::vector<std::string> gSources;
static bool gFsOk = false;
static HealthMonitor gHealth;
static std::atomic<uint8_t> gLedState{0};
static std::atomic<bool> gFwPending{false};  // neue Firmware, noch nicht bestätigt
static bool gRolledBack = false;             // letzte Firmware war fehlerhaft, alte läuft wieder
static bool gDnsOpen = false;
static bool gSafeMode = false;               // nach wiederholten Abstürzen: nur weiterleiten
static uint64_t gUpdateHoldUntil = 0;        // nach Absturz beim Listen-Update erst mal warten
static TaskHandle_t gTaskUdp, gTaskTcp, gTaskHealth, gTaskLed, gTaskUpdate;

// Arduino würde eine neue Firmware sofort beim Start als gut bestätigen. Wir tun das erst,
// wenn sie sich bewährt hat (siehe healthTask). Stürzt sie vorher ab oder startet neu,
// bootet der Bootloader automatisch wieder die vorherige Firmware.
extern "C" bool verifyRollbackLater() { return true; }

#ifndef STATUS_LED_MODE  // ältere config.h ohne LED-Einstellungen
#define STATUS_LED_MODE 1
#define STATUS_LED_PIN 48
#define STATUS_LED_BRIGHTNESS 40
#endif

// Überlebt einen Software-Neustart (nicht aber Stromausfall): warum hat die
// Überwachung neu gestartet, und wie oft seit dem Einstecken?
static const uint32_t kRtcMagic = 0xD45B10C7;
RTC_NOINIT_ATTR static uint32_t gRtcMagic;
RTC_NOINIT_ATTR static uint32_t gRtcReason;
RTC_NOINIT_ATTR static uint32_t gRtcRestarts;
RTC_NOINIT_ATTR static uint32_t gRtcCrashStreak;   // Abstürze in Folge
RTC_NOINIT_ATTR static uint32_t gRtcUpdateMarker;  // gesetzt, solange ein Listen-Update läuft
static const uint32_t kUpdateMarker = 0x55AA7E11;
static RestartReason gLastRestartReason = RestartReason::None;

// ---------------------------------------------------------------- Dateien

static std::vector<std::string> readLines(const std::string& path) {
  std::vector<std::string> out;
  FILE* f = std::fopen(path.c_str(), "r");
  if (!f) return out;
  char line[512];
  while (std::fgets(line, sizeof(line), f)) {
    std::string s(line);
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
    if (!s.empty()) out.push_back(s);
  }
  std::fclose(f);
  return out;
}

static bool writeLines(const std::string& path, const std::vector<std::string>& lines) {
  std::string tmp = path + ".tmp";
  FILE* f = std::fopen(tmp.c_str(), "w");
  if (!f) return false;
  bool ok = true;
  for (auto& l : lines) ok = ok && std::fprintf(f, "%s\n", l.c_str()) > 0;
  ok = (std::fclose(f) == 0) && ok;
  if (ok) {
    // LittleFS ersetzt beim Umbenennen in einem Schritt – bei Stromausfall bleibt eine Version.
    ok = std::rename(tmp.c_str(), path.c_str()) == 0;
    if (!ok) {
      std::remove(path.c_str());
      ok = std::rename(tmp.c_str(), path.c_str()) == 0;
    }
  }
  return ok;
}

static std::vector<std::string> splitLines(const char* s) {
  std::vector<std::string> out;
  std::string cur;
  for (const char* p = s;; p++) {
    if (*p == '\n' || *p == 0) {
      if (!cur.empty()) out.push_back(cur);
      cur.clear();
      if (*p == 0) break;
    } else {
      cur += *p;
    }
  }
  return out;
}

static std::vector<std::string> getSources() {
  xSemaphoreTake(gSourcesMutex, portMAX_DELAY);
  auto s = gSources;
  xSemaphoreGive(gSourcesMutex);
  return s;
}

static bool setSources(const std::vector<std::string>& s) {
  xSemaphoreTake(gSourcesMutex, portMAX_DELAY);
  gSources = s;
  xSemaphoreGive(gSourcesMutex);
  return gFsOk && writeLines(kSourcesFile, s);
}

static int64_t savedUpdateTime() {
  auto l = readLines(kUpdatedFile);
  return l.empty() ? 0 : std::atoll(l[0].c_str());
}

// ---------------------------------------------------------------- Download

// Lädt eine Liste per HTTP(S) und reicht sie stückweise an den Parser weiter.
// Bei HTTPS wird das Zertifikat gegen die eingebauten Stammzertifikate geprüft.
static int fetchUrl(const std::string& url, const ChunkSink& sink, std::string& err) {
  bool https = url.rfind("https://", 0) == 0;
  WiFiClientSecure tls;
  WiFiClient plain;
  if (https) {
    tls.setCACert(kCaRoots);
    tls.setHandshakeTimeout(20);
  }
  HTTPClient http;
  http.useHTTP10(true);  // kein "chunked": der Datenstrom ist dann genau die Datei
  http.setTimeout(20000);
  http.setConnectTimeout(10000);
  http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
  http.setUserAgent("esp32-dnsblocker/1.0");
  WiFiClient& client = https ? static_cast<WiFiClient&>(tls) : plain;
  if (!http.begin(client, url.c_str())) {
    err = "Adresse ungültig";
    return -1;
  }
  int code = http.GET();
  if (code != 200) {
    if (code < 0) err = http.errorToString(code).c_str();
    http.end();
    return code;
  }
  int remaining = http.getSize();  // -1 = unbekannt
  WiFiClient* stream = http.getStreamPtr();
  static uint8_t buf[2048];  // nur der Update-Task nutzt das
  uint32_t lastData = millis();
  size_t total = 0;
  while (remaining != 0) {
    size_t avail = stream->available();
    if (avail) {
      int n = stream->readBytes(buf, std::min(avail, sizeof(buf)));
      if (n > 0) {
        sink((const char*)buf, (size_t)n);
        total += (size_t)n;
        if (remaining > 0) remaining -= n;
        lastData = millis();
      }
    } else {
      if (!http.connected()) break;
      if (millis() - lastData > 20000) {
        err = "Zeitüberschreitung beim Download";
        break;
      }
      delay(5);
    }
  }
  if (remaining > 0 && err.empty()) err = "Download unvollständig";
  DNSB_LOG("%u KB geladen von %s", (unsigned)(total / 1024), url.c_str());
  http.end();
  return 200;
}

// ---------------------------------------------------------------- Tasks

static void feedWatchdog() { esp_task_wdt_reset(); }

static void udpTask(void*) {
  // Hardware-Watchdog: meldet sich diese Aufgabe 5 s lang nicht, startet der ESP neu.
  if (esp_task_wdt_add(nullptr) == ESP_OK) gDns->setLoopHook(feedWatchdog);
  else DNSB_LOG("WARNUNG: Watchdog für DNS-Aufgabe nicht verfügbar");
  gDns->runUdp(gStop);
  vTaskDelete(nullptr);
}

static void tcpTask(void*) {
  gDns->runTcp(gStop);
  vTaskDelete(nullptr);
}

// Neue Firmware: Selbsttests plus eine echte weitergeleitete Anfrage. Erst dann behalten.
static void judgeFirmware(uint64_t now, bool wifi) {
  static bool forwardingOk = false;
  static uint64_t nextProbe = 0;
  if (!forwardingOk && wifi && gDnsOpen && now >= nextProbe) {
    forwardingOk = dnsProbe((uint32_t)WiFi.localIP(), 53, "example.com", 2000);
    nextProbe = monoMs() + 10000;
  }
  FirmwareCheck c;
  c.uptimeMs = monoMs();
  c.wifiConnected = wifi;
  c.dnsStarted = gDnsOpen;
  c.selfTestsOk = gHealth.selfTestsOk();
  c.consecutiveFails = gHealth.consecutiveFailures();
  c.forwardingOk = forwardingOk;
  c.updateRunning = gUpdater && gUpdater->running();
  switch (checkFirmware(c)) {
    case FirmwareVerdict::Wait: break;
    case FirmwareVerdict::Confirm:
      if (esp_ota_mark_app_valid_cancel_rollback() == ESP_OK) {
        gFwPending = false;
        DNSB_LOG("Neue Firmware hat sich bewährt und bleibt");
      }
      break;
    case FirmwareVerdict::Rollback:
      DNSB_LOG("Neue Firmware arbeitet nicht richtig – starte wieder die vorherige");
      delay(300);
      esp_ota_mark_app_invalid_rollback_and_reboot();
      gFwPending = false;  // nur falls es keine vorherige gibt
      break;
  }
}

// Selbstüberwachung: prüft jede Sekunde, alle 30 s ein echter DNS-Selbsttest.
static void healthTask(void*) {
  for (;;) {
    vTaskDelay(pdMS_TO_TICKS(1000));
    bool wifi = WiFi.status() == WL_CONNECTED;
    uint64_t now = monoMs();
    int st = -1;
    if (gHealth.selfTestDue(now, wifi)) {
      uint32_t ip = (uint32_t)WiFi.localIP();
      st = dnsSelfTest(ip, 53, 2000) ? 1 : 0;
      if (!st) DNSB_LOG("Selbsttest fehlgeschlagen");
    }
    if (gFwPending) judgeFirmware(now, wifi);
    RestartReason r = gHealth.tick(monoMs(), wifi, st, gDns ? gDns->udpBeats() : 0,
                                   (uint32_t)ESP.getFreeHeap());
    if (r != RestartReason::None) {
      DNSB_LOG("NEUSTART durch Selbstüberwachung: %s", restartReasonText(r));
      gRtcMagic = kRtcMagic;
      gRtcReason = (uint32_t)r;
      gRtcRestarts++;
      delay(300);
      esp_restart();
    }
  }
}

// Status-LED: aus, solange alles läuft; bei Problemen Farbe/Blinken je nach Ursache.
static void ledTask(void*) {
  Rgb last{1, 1, 1};  // erzwingt das erste Schreiben (= LED aus)
  uint64_t wifiDownSince = 0;
  MinuteWindow timeouts, forwarded;
  for (;;) {
    uint64_t now = monoMs();
    bool wifi = WiFi.status() == WL_CONNECTED;
    if (wifi) wifiDownSince = 0;
    else if (!wifiDownSince) wifiDownSince = now;
    Counters cnt = gStats ? gStats->counters() : Counters();

    LedInputs in;
    in.uptimeMs = now;
    in.wifiConnected = wifi;
    in.wifiDownForMs = wifiDownSince ? now - wifiDownSince : 0;
    in.selfTestConsecutiveFails = gHealth.consecutiveFailures();
    in.gravitySize = gFilter.gravitySize();
    in.updateRunning = gUpdater && gUpdater->running();
    in.upstreamTimeoutsLastMinute = timeouts.update(now, cnt.upstreamTimeouts);
    in.forwardedLastMinute = forwarded.update(now, cnt.forwarded);
    LedState st = ledState(in);
    gLedState = (uint8_t)st;
    Rgb c = STATUS_LED_MODE ? ledColor(st, now, STATUS_LED_BRIGHTNESS) : Rgb{};
    if (c != last) {
      neopixelWrite(STATUS_LED_PIN, c.r, c.g, c.b);
      last = c;
    }
    vTaskDelay(pdMS_TO_TICKS(100));
  }
}

static std::string resetText() {
  switch (esp_reset_reason()) {
    case ESP_RST_POWERON: return "Strom eingeschaltet";
    case ESP_RST_UNKNOWN: return "Reset über USB (z. B. nach dem Flashen)";
    case ESP_RST_EXT: return "Reset-Taste";
    case ESP_RST_SW:
      if (gLastRestartReason != RestartReason::None)
        return std::string("Selbstüberwachung: ") + restartReasonText(gLastRestartReason);
      return "Software / nach dem Flashen";
    case ESP_RST_PANIC: return "Absturz (Fehler im Programm)";
    case ESP_RST_INT_WDT:
    case ESP_RST_TASK_WDT:
    case ESP_RST_WDT: return "Watchdog (eine Aufgabe hing)";
    case ESP_RST_BROWNOUT: return "Spannungseinbruch (Netzteil/Kabel prüfen)";
    default: return "unbekannt (" + std::to_string((int)esp_reset_reason()) + ")";
  }
}

#ifndef UPDATE_HOUR  // ältere config.h
#define UPDATE_HOUR 4
#endif

// Lädt beim Start (falls nötig) und dann jede Nacht um UPDATE_HOUR Uhr die Listen neu.
// Nachts, weil der ESP während des Downloads etwas langsamer antwortet.
static void updateTask(void*) {
  uint64_t lastAttempt = 0;
  for (;;) {
    vTaskDelay(pdMS_TO_TICKS(2000));
    if (WiFi.status() != WL_CONNECTED) continue;
    bool requested = gUpdateRequested.exchange(false);
    if (!requested && monoMs() < gUpdateHoldUntil) continue;  // letztes Update endete im Absturz
    if (!requested) {
      uint64_t sinceAttempt = lastAttempt ? monoMs() - lastAttempt : UINT64_MAX;
      if (gFilter.gravitySize() == 0) {
        if (sinceAttempt < 5ULL * 60 * 1000) continue;  // ohne Liste alle 5 Min neu versuchen
      } else {
        int64_t now = wallTime();
        if (!now) continue;  // ohne Uhrzeit wissen wir nicht, ob ein Update fällig ist
        int64_t last = std::max<int64_t>(gUpdater->lastSuccessWall(), savedUpdateTime());
        time_t tt = (time_t)now;
        struct tm lt;
        localtime_r(&tt, &lt);
        if (!updateDue(now, last, lt.tm_hour, UPDATE_HOUR)) continue;
        if (sinceAttempt < 60ULL * 60 * 1000) continue;  // nach Fehler erst in 1 Std wieder
      }
    }
    // HTTPS prüft das Ablaufdatum der Zertifikate: dafür muss die Uhr stimmen.
    for (int i = 0; i < 30 && !wallTime(); i++) vTaskDelay(pdMS_TO_TICKS(1000));
    lastAttempt = monoMs();
    DNSB_LOG("Starte Listen-Update (freier PSRAM: %u KB)", (unsigned)(ESP.getFreePsram() / 1024));
    // Seit 3 Tagen kein Erfolg: dann auch übernehmen, wenn eine einzelne Liste ausfällt.
    int64_t saved = savedUpdateTime();
    bool stale = wallTime() && saved && wallTime() - saved > 72 * 3600;
    gRtcUpdateMarker = kUpdateMarker;
    if (gUpdater->runOnce(getSources(), stale) && wallTime()) {
      writeLines(kUpdatedFile, {std::to_string((long long)wallTime())});
    }
    gRtcUpdateMarker = 0;
    DNSB_LOG("Update fertig (freier PSRAM: %u KB, freier RAM: %u KB)",
             (unsigned)(ESP.getFreePsram() / 1024), (unsigned)(ESP.getFreeHeap() / 1024));
  }
}

// ---------------------------------------------------------------- IPv6

// Alle IPv6-Adressen des ESP (link-lokal, fd…-Heimnetz, 2003…-Internet).
static std::vector<std::string> ipv6Addrs() {
  std::vector<std::string> out;
  esp_netif_t* nif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  if (!nif) return out;
  esp_ip6_addr_t a[8];
  int n = esp_netif_get_all_ip6(nif, a);
  for (int i = 0; i < n && i < 8; i++) {
    char buf[64] = {0};
    inet_ntop(AF_INET6, a[i].addr, buf, sizeof(buf));
    for (char* c = buf; *c; c++) *c = (char)tolower((unsigned char)*c);  // lwIP schreibt groß
    out.push_back(buf);
  }
  return out;
}

// Die Heimnetz-Adresse (fd…/fc…): ändert sich nie, gehört in die FritzBox als DNSv6-Server.
static std::string ipv6HomeAddr() {
  for (auto& s : ipv6Addrs())
    if (s.size() > 2 && s[0] == 'f' && (s[1] == 'd' || s[1] == 'c')) return s;
  return "";
}

// ---------------------------------------------------------------- Web

static std::string systemJson() {
  std::string o = "{";
  auto num = [&](const char* k, long long v) {
    if (o.size() > 1) o += ',';
    o += jsonStr(k) + ":" + std::to_string(v);
  };
  auto str = [&](const char* k, const std::string& v) {
    if (o.size() > 1) o += ',';
    o += jsonStr(k) + ":" + jsonStr(v);
  };
  auto flag = [&](const char* k, bool v) {
    if (o.size() > 1) o += ',';
    o += jsonStr(k) + (v ? ":true" : ":false");
  };
  LedState led = (LedState)gLedState.load();
  str("platform", "ESP32-S3");
  str("ip", WiFi.localIP().toString().c_str());
  str("ipv6_dns", ipv6HomeAddr());
  flag("ipv6_active", gDns && gDns->ipv6Active());
  {
    std::string l = "[";
    for (auto& a : ipv6Addrs()) l += (l.size() > 1 ? "," : "") + jsonStr(a);
    if (o.size() > 1) o += ',';
    o += "\"ipv6\":" + l + "]";
  }
  str("ssid", WiFi.SSID().c_str());
  if (WiFi.status() == WL_CONNECTED) num("rssi", WiFi.RSSI());
  num("wifi_drops", gWifiDrops.load());
  wifi_ps_type_t ps = WIFI_PS_NONE;
  esp_wifi_get_ps(&ps);
  num("wifi_ps", (int)ps);  // 0 = kein Stromsparen (gewollt), 1/2 = Stromsparen aktiv
  num("reconnects", gWifiReconnects.load());
  num("heap_free", ESP.getFreeHeap());
  num("heap_min", ESP.getMinFreeHeap());
  num("heap_total", ESP.getHeapSize());
  num("psram_free", ESP.getFreePsram());
  num("psram_total", ESP.getPsramSize());
  flag("fs_ok", gFsOk);
  if (gFsOk) {
    // Belegung nur jede Minute neu ermitteln: das Durchsuchen liest viel aus dem Flash.
    static long long fsUsed = 0;
    static uint64_t fsAt = 0;
    if (!fsAt || monoMs() - fsAt > 60000) {
      fsUsed = (long long)LittleFS.usedBytes();
      fsAt = monoMs();
    }
    num("fs_used", fsUsed);
    num("fs_total", (long long)LittleFS.totalBytes());
  }
  const esp_partition_t* run = esp_ota_get_running_partition();
  str("partition", run ? run->label : "?");
  flag("fw_confirmed", !gFwPending.load());
  flag("rolled_back", gRolledBack);
  flag("safe_mode", gSafeMode);
  {
    // Kleinster je freier Stack-Rest pro Aufgabe (Byte): Frühwarnung vor Überläufen
    std::string st = "{";
    auto add = [&](const char* name, TaskHandle_t h) {
      if (st.size() > 1) st += ',';
      st += jsonStr(name) + ":" + std::to_string((unsigned)uxTaskGetStackHighWaterMark(h));
    };
    if (gTaskUdp) add("dns", gTaskUdp);
    if (gTaskTcp) add("tcp", gTaskTcp);
    if (gTaskHealth) add("pruefung", gTaskHealth);
    if (gTaskLed) add("led", gTaskLed);
    if (gTaskUpdate) add("listen", gTaskUpdate);
    add("web", nullptr);
    o += ",\"stack_free\":" + st + "}";
  }
  num("pending", gDns ? (long long)gDns->pendingCount() : 0);
  str("reset", resetText());
  num("restarts", gRtcRestarts);
  num("selftest_ok", gHealth.selfTestsOk());
  num("selftest_failed", gHealth.selfTestsFailed());
  str("led", STATUS_LED_MODE ? ledStateCode(led) : "off");
  str("led_text", STATUS_LED_MODE ? ledStateText(led) : "abgeschaltet");
  flag("time_set", wallTime() != 0);
  str("firmware", std::string(__DATE__) + " " + __TIME__);
#ifdef DNSB_TEST_HOOKS
  flag("test_build", true);
#else
  flag("test_build", false);
#endif
  return o + "}";
}

// ---- Firmware-Update übers WLAN (HTTP-Upload, nur mit Passwort) ----
static bool gOtaWriting = false;   // Daten werden gerade in die andere Partition geschrieben
static bool gOtaComplete = false;  // in dieser Anfrage vollständig geschrieben und geprüft
static int gOtaCode = 400;
static String gOtaError = "keine Datei erhalten";

static bool otaPasswordOk() {
#ifdef OTA_PASSWORD
  if (sizeof(OTA_PASSWORD) <= 8 || !gWeb.hasHeader("X-OTA-Password")) return false;
  String got = gWeb.header("X-OTA-Password");
  const char* want = OTA_PASSWORD;
  size_t n = strlen(want);
  if (got.length() != n) return false;
  uint8_t diff = 0;  // Vergleich in konstanter Zeit
  for (size_t i = 0; i < n; i++) diff |= (uint8_t)(got[i] ^ want[i]);
  return diff == 0;
#else
  return false;
#endif
}

static void otaFail(int code, const char* why) {
  gOtaCode = code;
  gOtaError = why;
  gOtaComplete = false;
  if (gOtaWriting) Update.abort();
  gOtaWriting = false;
}

static void otaUploadChunk(HTTPUpload& up) {
  if (up.status == UPLOAD_FILE_START) {
    if (gOtaWriting) Update.abort();
    gOtaWriting = gOtaComplete = false;
    if (!otaPasswordOk()) otaFail(403, "falsches Passwort");
    else if (gFwPending) otaFail(409, "Die laufende Firmware wird noch geprüft, bitte in 2 Minuten erneut");
    else if (!Update.begin(UPDATE_SIZE_UNKNOWN)) otaFail(500, Update.errorString());
    else {
      gOtaWriting = true;
      DNSB_LOG("WLAN-Update startet – DNS läuft bis zum Neustart weiter");
    }
  } else if (up.status == UPLOAD_FILE_WRITE) {
    if (gOtaWriting && Update.write(up.buf, up.currentSize) != up.currentSize) otaFail(500, Update.errorString());
  } else if (up.status == UPLOAD_FILE_END) {
    if (!gOtaWriting) return;
    if (Update.end(true)) {  // prüft die Firmware, bevor sie aktiviert wird
      gOtaComplete = true;
      gOtaWriting = false;
    } else {
      otaFail(500, Update.errorString());
    }
  } else if (up.status == UPLOAD_FILE_ABORTED) {
    otaFail(400, "Upload abgebrochen");
  }
}

static void otaUploadDone() {
  bool ok = gOtaComplete;
  int code = gOtaCode;
  String why = gOtaError;
  gOtaComplete = false;
  gOtaCode = 400;
  gOtaError = "keine Datei erhalten";
  gWeb.sendHeader("Cache-Control", "no-store");
  if (!ok) {
    DNSB_LOG("WLAN-Update abgelehnt: %s", why.c_str());
    gWeb.send(code, "application/json", String("{\"ok\":false,\"error\":\"") + why + "\"}");
    return;
  }
  DNSB_LOG("WLAN-Update erfolgreich geschrieben, starte neu");
  gWeb.send(200, "application/json", "{\"ok\":true}");
  delay(500);
  ESP.restart();
}

// Nur echte Datei-Uploads (multipart) dürfen zum Update-Code. Der Standard-Handler des
// Webservers ruft ihn auch bei anderen POSTs auf und greift dann auf ein Upload-Objekt zu,
// das es nicht gibt – damit ließ sich der ESP ohne Passwort zum Absturz bringen.
class OtaHandler : public RequestHandler {
 public:
  bool canHandle(HTTPMethod method, String uri) override { return method == HTTP_POST && uri == "/api/firmware"; }
  bool canUpload(String uri) override { return uri == "/api/firmware"; }
  bool handle(WebServer&, HTTPMethod method, String uri) override {
    if (!canHandle(method, uri)) return false;
    otaUploadDone();
    return true;
  }
  void upload(WebServer&, String, HTTPUpload& up) override { otaUploadChunk(up); }
};

#ifdef DNSB_TEST_HOOKS
#include <lwip/etharp.h>
// ---- Testschalter (nur in der Test-Firmware, env:esp32s3_test) ----
// Lösen absichtlich Hänger, Aussetzer, WLAN-Abbruch und Neustart aus, um die
// Selbstüberwachung am echten Gerät zu prüfen. In der normalen Firmware fehlen sie.
static std::atomic<int> gDebugAction{0};  // 1 = WLAN trennen, 2 = Neustart
static uint32_t gDebugAt = 0;

static HttpResponse handleDebug(const HttpRequest& req) {
  HttpResponse r;
  auto it = req.headers.find("x-dnsb");
  if (req.method != "POST" || it == req.headers.end() || it->second != "1") {
    r.code = 403;
    r.body = "{\"ok\":false}";
    return r;
  }
  uint64_t ms = 20000;
  auto p = req.params.find("ms");
  if (p != req.params.end()) ms = std::strtoull(p->second.c_str(), nullptr, 10);
  if (req.path == "/api/debug/stall") gDns->stallForTest(ms);           // Watchdog muss zuschlagen
  else if (req.path == "/api/debug/drop") gDns->dropForTest(ms);        // Selbsttest muss anschlagen
  else if (req.path == "/api/debug/wifi-drop") { gDebugAt = millis(); gDebugAction = 1; }
  else if (req.path == "/api/debug/restart") { gDebugAt = millis(); gDebugAction = 2; }
  else if (req.path == "/api/debug/arp") {  // an welche MAC schickt der ESP Antworten?
    std::string o = "{\"ok\":true,\"arp\":[";
    bool first = true;
    for (size_t i = 0; i < ARP_TABLE_SIZE; i++) {
      ip4_addr_t* ip = nullptr;
      struct netif* nif = nullptr;
      struct eth_addr* eth = nullptr;
      if (!etharp_get_entry(i, &ip, &nif, &eth) || !ip || !eth) continue;
      char buf[96];
      snprintf(buf, sizeof(buf), "%s{\"ip\":\"%s\",\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\"}", first ? "" : ",",
               ip4addr_ntoa(ip), eth->addr[0], eth->addr[1], eth->addr[2], eth->addr[3], eth->addr[4], eth->addr[5]);
      o += buf;
      first = false;
    }
    r.body = o + "]}";
    return r;
  }
  else {
    r.code = 404;
    r.body = "{\"ok\":false}";
    return r;
  }
  DNSB_LOG("TEST-SCHALTER: %s (%llu ms)", req.path.c_str(), (unsigned long long)ms);
  r.body = "{\"ok\":true}";
  return r;
}
#endif

static void handleWeb() {
  if (WEB_PASSWORD[0] && !gWeb.authenticate("admin", WEB_PASSWORD)) {
    gWeb.requestAuthentication(BASIC_AUTH, "DNS-Blocker");
    return;
  }
  HttpRequest req;
  HTTPMethod m = gWeb.method();
  req.method = m == HTTP_GET ? "GET" : m == HTTP_POST ? "POST" : "OTHER";
  req.path = gWeb.uri().c_str();
  for (int i = 0; i < gWeb.args(); i++) {
    if (gWeb.argName(i) == "plain") continue;  // roher Body, schon als Formular gelesen
    req.params[gWeb.argName(i).c_str()] = gWeb.arg(i).c_str();
  }
  if (gWeb.hasHeader("X-DNSB")) req.headers["x-dnsb"] = gWeb.header("X-DNSB").c_str();
  if (gWeb.hostHeader().length()) req.headers["host"] = gWeb.hostHeader().c_str();
#ifdef DNSB_TEST_HOOKS
  HttpResponse r = req.path.rfind("/api/debug/", 0) == 0 ? handleDebug(req) : gApi->handle(req, monoMs());
#else
  HttpResponse r = gApi->handle(req, monoMs());
#endif
  gWeb.sendHeader("Cache-Control", "no-store");
  gWeb.sendHeader("X-Content-Type-Options", "nosniff");
  gWeb.send(r.code, r.type.c_str(), r.body.c_str());
}

// ---------------------------------------------------------------- Start

static bool parseIp(const char* s, IPAddress& ip) { return ip.fromString(s); }

// Log-Zeilen gehen an beide USB-Buchsen des Boards: die native ("USB") und die
// über den Seriell-Chip ("COM"/"UART"). So sieht man sie, egal wo das Kabel steckt.
static void logToSerials(const char* line) {
  Serial.println(line);
  Serial0.println(line);
}

void setup() {
  Serial.begin(115200);
  // Ausgabe darf nie warten: an der FritzBox liest niemand mit, und ein volles
  // USB-Puffer würde sonst bei jeder Log-Zeile bremsen.
  Serial.setTxTimeoutMs(0);
  Serial0.begin(115200);
  setLogSink(logToSerials);
  delay(1500);  // Zeit, damit ein angeschlossener PC die Startmeldungen mitbekommt
  DNSB_LOG("DNS-Blocker startet. PSRAM: %u KB", (unsigned)(ESP.getPsramSize() / 1024));
  if (!psramFound()) DNSB_LOG("WARNUNG: kein PSRAM gefunden – Board-Einstellung prüfen!");
  gSourcesMutex = xSemaphoreCreateMutex();
  neopixelWrite(STATUS_LED_PIN, 0, 0, 0);  // LED sofort aus (kann noch an sein von früher)

  esp_reset_reason_t rr = esp_reset_reason();
  const bool rtcValid = gRtcMagic == kRtcMagic && rr != ESP_RST_POWERON && rr != ESP_RST_BROWNOUT;
  const bool crashed = rr == ESP_RST_PANIC || rr == ESP_RST_INT_WDT || rr == ESP_RST_TASK_WDT || rr == ESP_RST_WDT;
  if (!rtcValid) {
    gRtcMagic = kRtcMagic;  // nach Stromausfall ist RTC-Speicher zufällig: neu anfangen
    gRtcReason = 0;
    gRtcRestarts = 0;
    gRtcCrashStreak = 0;
    gRtcUpdateMarker = 0;
  } else {
    if (rr == ESP_RST_SW && gRtcReason <= (uint32_t)RestartReason::LowMemory)
      gLastRestartReason = (RestartReason)gRtcReason;
    // Absturz und Watchdog zählen als unerwartet (Selbstüberwachung zählt schon selbst).
    // Flashen, Reset-Taste und gewollte Neustarts zählen nicht.
    if (crashed) gRtcRestarts++;
    gRtcReason = 0;
  }
  DNSB_LOG("Grund für den Start: %s", resetText().c_str());

  BootKind kind = !rtcValid ? BootKind::PowerOn
                  : crashed ? BootKind::Crash
                  : (gLastRestartReason == RestartReason::SelfTestFailed || gLastRestartReason == RestartReason::UdpLoopStalled ||
                     gLastRestartReason == RestartReason::LowMemory)
                      ? BootKind::HealthRestart
                      : BootKind::Other;
  gRtcCrashStreak = nextCrashStreak(gRtcCrashStreak, rtcValid, kind);
  gSafeMode = gRtcCrashStreak >= kSafeModeCrashes;
  if (gSafeMode) DNSB_LOG("SICHERHEITSMODUS nach %u Abstürzen: nur weiterleiten, keine Sperrliste", (unsigned)gRtcCrashStreak);
  if (crashed && rtcValid && gRtcUpdateMarker == kUpdateMarker) gUpdateHoldUntil = monoMs() + 3600000ULL;
  gRtcUpdateMarker = 0;

  const esp_partition_t* run = esp_ota_get_running_partition();
  esp_ota_img_states_t otaState;
  if (run && esp_ota_get_state_partition(run, &otaState) == ESP_OK && otaState == ESP_OTA_IMG_PENDING_VERIFY) {
    gFwPending = true;
    DNSB_LOG("Neue Firmware: wird erst nach bestandenen Prüfungen übernommen");
  }
  gRolledBack = esp_ota_get_last_invalid_partition() != nullptr;

  gFsOk = LittleFS.begin(true, kFsBase);
  if (!gFsOk) DNSB_LOG("FEHLER: Dateisystem konnte nicht eingebunden werden");

  gStats = new Stats(200);
  gUpdater = new Updater(gFilter, fetchUrl, MAX_DOMAINS, kGravityFile);

  // Einstellungen und gespeicherte Liste laden – so blockt der ESP sofort nach dem Start
  gFilter.setUserList(UserList::Allow, readLines(kAllowFile));
  gFilter.setUserList(UserList::Deny, readLines(kDenyFile));
  auto src = readLines(kSourcesFile);
  if (src.empty()) src = splitLines(DEFAULT_BLOCKLISTS);
  gSources = src;
  if (!gSafeMode) gUpdater->loadSaved();

  // WLAN mit fester Adresse. Der ESP selbst fragt direkt Quad9 & Co. (nicht die
  // FritzBox), sonst würde er sich über die FritzBox im Kreis selbst fragen.
  IPAddress ip, gw, sn, d1, d2;
  bool cfgOk = parseIp(STATIC_IP, ip) && parseIp(GATEWAY, gw) && parseIp(SUBNET, sn) &&
               parseIp(UPSTREAM_DNS_1, d1) && parseIp(UPSTREAM_DNS_2, d2);
  if (!cfgOk) DNSB_LOG("FEHLER: IP-Adressen in config.h prüfen");
  WiFi.mode(WIFI_STA);
  // Deutschland: Kanäle 1–13 erlauben (Werkseinstellung kann bei 11 enden –
  // dann findet der ESP eine FritzBox auf Kanal 12/13 nicht).
  wifi_country_t country = {};
  memcpy(country.cc, "DE", 3);
  country.schan = 1;
  country.nchan = 13;
  country.policy = WIFI_COUNTRY_POLICY_MANUAL;
  esp_wifi_set_country(&country);
  WiFi.setHostname(HOSTNAME);
  WiFi.config(ip, gw, sn, d1, d2);
  WiFi.setSleep(false);  // Stromsparen aus: sonst bis zu 100 ms Verzögerung pro Anfrage
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  DNSB_LOG("Verbinde mit WLAN \"%s\" ...", WIFI_SSID);
  for (int i = 0; i < 40 && WiFi.status() != WL_CONNECTED; i++) delay(250);
  if (WiFi.status() == WL_CONNECTED) {
    DNSB_LOG("WLAN verbunden, IP %s, Signal %d dBm", WiFi.localIP().toString().c_str(), WiFi.RSSI());
  } else {
    DNSB_LOG("WLAN noch nicht verbunden – versuche weiter im Hintergrund");
  }
  configTzTime(TIMEZONE, "pool.ntp.org", "time.cloudflare.com");

  // DNS-Server
  ServerConfig cfg;
  cfg.port = 53;
  cfg.ipv6 = true;  // auch über IPv6 antworten (alle Adressen)
  sockaddr_in up;
  if (parseHostPort(UPSTREAM_DNS_1, 53, up)) cfg.upstreams.push_back(up);
  if (parseHostPort(UPSTREAM_DNS_2, 53, up)) cfg.upstreams.push_back(up);
  gDns = new DnsServer(gFilter, *gStats, cfg);
  gDnsOpen = gDns->open();
  if (gDnsOpen) {
    xTaskCreatePinnedToCore(udpTask, "dns_udp", 12288, nullptr, 3, &gTaskUdp, 1);
    xTaskCreatePinnedToCore(tcpTask, "dns_tcp", 12288, nullptr, 2, &gTaskTcp, 1);
  } else {
    DNSB_LOG("FEHLER: DNS-Server konnte nicht starten");
  }
  xTaskCreatePinnedToCore(healthTask, "health", 6144, nullptr, 2, &gTaskHealth, 0);
  xTaskCreatePinnedToCore(ledTask, "led", 4096, nullptr, 1, &gTaskLed, 0);
  // Kern 1: dort überwacht der Watchdog den Leerlauf nicht. Auf Kern 0 würde das
  // Sortieren von 300.000 Einträgen (1–3 s) neben dem WLAN einen Neustart riskieren.
  // DNS (Priorität 3/2) hat Vorrang, die Weboberfläche (loop, Prio 1) teilt sich die Zeit.
  if (!gSafeMode) xTaskCreatePinnedToCore(updateTask, "lists", 16384, nullptr, 1, &gTaskUpdate, 1);

  // Weboberfläche
  ApiHooks hooks;
  hooks.systemJson = systemJson;
  hooks.updateJson = [] { return gUpdater->statusJson(); };
  hooks.upstream = [] { return gDns->currentUpstream(); };
  hooks.triggerUpdate = [] { gUpdateRequested = true; };
  hooks.getSources = getSources;
  hooks.setSources = setSources;
  hooks.hostName = HOSTNAME;
  hooks.userListChanged = [](UserList which) {
    if (!gFsOk) return;
    writeLines(which == UserList::Allow ? kAllowFile : kDenyFile, gFilter.userList(which));
  };
  gApi = new Api(gFilter, *gStats, hooks);
  const char* headers[] = {"X-DNSB", "X-OTA-Password"};
  gWeb.collectHeaders(headers, 2);
  gWeb.addHandler(new OtaHandler());  // vor den anderen Regeln
  // Alle Adressen gehen an die API (die kennt auch "nicht gefunden").
  // Feste Einträge, damit der Webserver nicht bei jedem Aufruf eine Fehlermeldung loggt.
  gWeb.on("/", HTTP_ANY, handleWeb);
  gWeb.on(UriGlob("/api/*"), HTTP_ANY, handleWeb);
  gWeb.onNotFound(handleWeb);
  gWeb.begin();
  if (MDNS.begin(HOSTNAME)) MDNS.addService("http", "tcp", 80);

  // Firmware-Update übers WLAN: tools/ota_upload.py schickt sie per HTTP (Passwort aus ota_secret.ini)
#ifdef OTA_PASSWORD
  if (sizeof(OTA_PASSWORD) <= 8) DNSB_LOG("WLAN-Update aus: Passwort in ota_secret.ini zu kurz");
#endif
  DNSB_LOG("Weboberfläche: http://%s.local  bzw. http://%s", HOSTNAME, STATIC_IP);
}

void loop() {
  gWeb.handleClient();
  if (gRtcCrashStreak && monoMs() > 10 * 60000) gRtcCrashStreak = 0;  // 10 Min stabil

  // WLAN überwachen: nach 20 s ohne Verbindung aktiv neu verbinden
  static uint32_t lostSince = 0;
  static bool wasConnected = false;
  bool connected = WiFi.status() == WL_CONNECTED;
  if (connected) {
    if (!wasConnected) {
      DNSB_LOG("WLAN verbunden");
      // Stromsparen nach jedem Verbindungsaufbau sicher abschalten: sonst puffert der
      // Router Pakete bis zum nächsten Beacon und jede Antwort kommt bis zu 100 ms später.
      esp_err_t e = esp_wifi_set_ps(WIFI_PS_NONE);
      wifi_ps_type_t ps = WIFI_PS_MIN_MODEM;
      esp_wifi_get_ps(&ps);
      DNSB_LOG("WLAN-Stromsparen: %s (set_ps=%d)", ps == WIFI_PS_NONE ? "aus" : "AN", (int)e);
      WiFi.enableIpV6();  // IPv6 an: die FritzBox fragt auch über IPv6
    }
    lostSince = 0;
  } else {
    if (wasConnected) {
      DNSB_LOG("WLAN-Verbindung verloren");
      gWifiDrops++;
    }
    if (!lostSince) lostSince = millis();
    if (millis() - lostSince > 20000) {
      gWifiReconnects++;
      WiFi.disconnect();
      WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
      lostSince = millis();
    }
  }
  wasConnected = connected;

  // Sobald die IPv6-Heimnetz-Adresse da ist (kommt per Router-Ankündigung), einmal melden.
  static std::string lastV6;
  static uint32_t lastV6Check = 0;
  if (connected && millis() - lastV6Check > 5000) {
    lastV6Check = millis();
    std::string v6 = ipv6HomeAddr();
    if (v6 != lastV6) {
      lastV6 = v6;
      if (!v6.empty()) DNSB_LOG("IPv6-Adresse für die FritzBox (DNSv6-Server): %s", v6.c_str());
    }
  }
#ifdef DNSB_TEST_HOOKS
  int act = gDebugAction.load();
  if (act && millis() - gDebugAt > 400) {  // erst die HTTP-Antwort rausgehen lassen
    gDebugAction = 0;
    if (act == 1) WiFi.disconnect();
    if (act == 2) ESP.restart();
  }
#endif
  delay(2);
}
