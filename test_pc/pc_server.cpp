// Startet den DNS-Blocker auf dem PC – mit genau dem Code, der auch auf dem ESP läuft.
// Nur für Tests: lokale Listen-Dateien statt Download, ein Mini-Webserver für die API.
//
//   ./pc_server --port 5353 --http 8080 --upstream 127.0.0.1:5399 --list file://liste.txt
//
// Befehle über stdin: pause <ms> | resume | allow <d> | deny <d> | unallow <d> | undeny <d>
//                     update | stats | quit
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cmath>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "api.h"
#include "dns_server.h"
#include "filter.h"
#include "health.h"
#include "status_led.h"
#include "json.h"
#include "platform.h"
#include "stats.h"
#include "updater.h"

using namespace dnsb;

static std::atomic<bool> gStop{false};

// "Download" aus einer Datei, in zufällig großen Stücken (testet die Stückelung).
static int fileFetch(const std::string& url, const ChunkSink& sink, std::string& err) {
  if (url.compare(0, 7, "file://") != 0) {
    err = "nur file:// im PC-Test";
    return -1;
  }
  std::ifstream in(url.substr(7), std::ios::binary);
  if (!in) {
    err = "Datei nicht gefunden";
    return 404;
  }
  std::vector<char> buf(4096);
  while (in) {
    size_t want = 1 + randomU32() % buf.size();
    in.read(buf.data(), (std::streamsize)want);
    std::streamsize got = in.gcount();
    if (got > 0) sink(buf.data(), (size_t)got);
  }
  return 200;
}

static void httpServe(int port, Api& api) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_port = htons((uint16_t)port);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(fd, (sockaddr*)&a, sizeof(a)) != 0 || listen(fd, 16) != 0) {
    std::perror("http bind");
    return;
  }
  while (!gStop) {
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(fd, &rf);
    timeval tv{0, 300000};
    if (select(fd + 1, &rf, nullptr, nullptr, &tv) <= 0) continue;
    int c = accept(fd, nullptr, nullptr);
    if (c < 0) continue;
    timeval to{3, 0};
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &to, sizeof(to));
    std::string data;
    char buf[4096];
    size_t headerEnd = std::string::npos;
    size_t contentLen = 0;
    while (true) {
      ssize_t n = recv(c, buf, sizeof(buf), 0);
      if (n <= 0) break;
      data.append(buf, (size_t)n);
      if (headerEnd == std::string::npos) {
        headerEnd = data.find("\r\n\r\n");
        if (headerEnd != std::string::npos) {
          std::string lower = data.substr(0, headerEnd);
          for (auto& ch : lower) ch = (char)tolower(ch);
          size_t cl = lower.find("content-length:");
          if (cl != std::string::npos) contentLen = std::strtoul(lower.c_str() + cl + 15, nullptr, 10);
        }
      }
      if (headerEnd != std::string::npos && data.size() >= headerEnd + 4 + contentLen) break;
      if (data.size() > 1 << 20) break;
    }
    HttpRequest req;
    HttpResponse resp;
    if (headerEnd == std::string::npos) {
      resp.code = 400;
      resp.body = "{}";
    } else {
      std::istringstream hs(data.substr(0, headerEnd));
      std::string line, target, version;
      std::getline(hs, line);
      std::istringstream rl(line);
      rl >> req.method >> target >> version;
      while (std::getline(hs, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string k = line.substr(0, colon), v = line.substr(colon + 1);
        for (auto& ch : k) ch = (char)tolower(ch);
        while (!v.empty() && v[0] == ' ') v.erase(0, 1);
        req.headers[k] = v;
      }
      size_t q = target.find('?');
      req.path = target.substr(0, q);
      if (q != std::string::npos) parseForm(target.substr(q + 1), req.params);
      std::string body = data.substr(headerEnd + 4, contentLen);
      parseForm(body, req.params);
      resp = api.handle(req, monoMs());
    }
    std::string out = "HTTP/1.1 " + std::to_string(resp.code) + " X\r\nContent-Type: " + resp.type +
                      "\r\nContent-Length: " + std::to_string(resp.body.size()) +
                      "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n" + resp.body;
    send(c, out.data(), out.size(), MSG_NOSIGNAL);
    close(c);
  }
  close(fd);
}

int main(int argc, char** argv) {
  setvbuf(stdout, nullptr, _IOLBF, 0);
  ServerConfig cfg;
  cfg.port = 5353;
  cfg.bindIp = htonl(INADDR_LOOPBACK);
  int httpPort = 0;
  size_t maxEntries = 400000;
  std::vector<std::string> sources;
  std::string savePath = "/tmp/dnsb_gravity_test.bin";
  HealthConfig hc;
  bool health = false;
  bool demo = false;
  for (int i = 1; i + 1 < argc; i += 2) {
    std::string k = argv[i], v = argv[i + 1];
    if (k == "--port") cfg.port = (uint16_t)std::stoi(v);
    else if (k == "--http") httpPort = std::stoi(v);
    else if (k == "--list") sources.push_back(v);
    else if (k == "--save") savePath = v;
    else if (k == "--max") maxEntries = std::stoul(v);
    else if (k == "--timeout") cfg.upstreamTimeoutMs = std::stoul(v);
    else if (k == "--ttl") cfg.blockTtl = (uint32_t)std::stoul(v);
    else if (k == "--health") health = v == "1";
    else if (k == "--demo") demo = v == "1";
    else if (k == "--ipv6" && v == "1") {
      cfg.ipv6 = true;
      cfg.bindIp6[15] = 1;  // ::1
    }
    else if (k == "--health-grace") hc.graceMs = std::stoull(v);
    else if (k == "--health-interval") hc.selfTestIntervalMs = std::stoull(v);
    else if (k == "--health-fails") hc.selfTestFailures = (uint32_t)std::stoul(v);
    else if (k == "--health-stall") hc.udpStallMs = std::stoull(v);
    else if (k == "--upstream") {
      sockaddr_in a;
      if (!parseHostPort(v, 53, a)) {
        std::cerr << "ungültiger Upstream " << v << "\n";
        return 2;
      }
      cfg.upstreams.push_back(a);
    }
  }

  Filter filter;
  Stats stats(200);
  Updater updater(filter, fileFetch, maxEntries, savePath);
  DnsServer server(filter, stats, cfg);
  if (!server.open()) return 1;

  if (!sources.empty()) updater.runOnce(sources);

  if (demo) {
    const char* ok[] = {"www.google.com", "i.ytimg.com", "www.youtube.com", "api.spotify.com", "github.com",
                        "www.heise.de", "web.whatsapp.com", "www.netflix.com", "fonts.gstatic.com", "de.wikipedia.org"};
    const char* bad[] = {"ads.doubleclick.net", "pagead2.googlesyndication.com", "app-measurement.com",
                         "static.criteo.net", "cdn.taboola.com", "analytics.tiktok.com", "bat.bing.com"};
    uint64_t now = monoMs();
    for (int hAgo = 23; hAgo >= 0; hAgo--) {
      // Tagesverlauf: nachts wenig, abends viel
      int lt = (int)((std::time(nullptr) / 3600 - hAgo) % 24 + 1) % 24;
      double day = 0.15 + 0.85 * std::max(0.0, std::sin((lt - 6) / 18.0 * 3.14159));
      int n = (int)(40 + 420 * day) + (int)(randomU32() % 40);
      for (int i = 0; i < n; i++) {
        bool b = randomU32() % 100 < 31;
        const char* name = b ? bad[randomU32() % 7] : ok[randomU32() % 10];
        uint64_t t = now - (uint64_t)hAgo * 3600000ULL - (randomU32() % 3500000);
        stats.record(name, randomU32() % 4 == 0 ? 28 : 1, htonl(0xC0A8B201), b ? Verdict::Blocked : Verdict::Forward,
                     t > now ? now : t);
      }
    }
  }

  std::mutex srcMutex;
  auto getSources = [&] {
    std::lock_guard<std::mutex> lock(srcMutex);
    return sources;
  };
  HealthMonitor hm(hc);
  ApiHooks hooks;
  hooks.systemJson = [&] {
    LedInputs li;
    li.uptimeMs = 3600000;
    li.gravitySize = filter.gravitySize();
    li.selfTestConsecutiveFails = hm.consecutiveFailures();
    LedState led = ledState(li);
    std::string o = "{\"platform\":\"PC-Test\",\"ip\":\"127.0.0.1\",\"ssid\":\"PC-Test\",\"rssi\":-61,";
    o += "\"wifi_drops\":0,\"reconnects\":0,\"heap_free\":231424,\"heap_min\":209715,\"heap_total\":337920,";
    o += "\"psram_free\":6690816,\"psram_total\":8386560,\"fs_ok\":true,\"fs_used\":1630208,\"fs_total\":7208960,";
    o += "\"pending\":" + std::to_string(server.pendingCount()) + ",\"reset\":\"PC-Test\",\"restarts\":0,";
    o += "\"selftest_ok\":" + std::to_string(hm.selfTestsOk()) + ",\"selftest_failed\":" + std::to_string(hm.selfTestsFailed());
    o += ",\"led\":" + jsonStr(ledStateCode(led)) + ",\"led_text\":" + jsonStr(ledStateText(led));
    o += ",\"time_set\":true,\"firmware\":\"PC-Test\",\"test_build\":false}";
    return o;
  };
  hooks.updateJson = [&] { return updater.statusJson(); };
  hooks.upstream = [&] { return server.currentUpstream(); };
  hooks.triggerUpdate = [&] {
    auto s = getSources();
    std::thread([&updater, s] { updater.runOnce(s); }).detach();
  };
  hooks.getSources = getSources;
  hooks.setSources = [&](const std::vector<std::string>& s) {
    std::lock_guard<std::mutex> lock(srcMutex);
    sources = s;
    return true;
  };
  Api api(filter, stats, hooks);

  std::thread udp([&] { server.runUdp(gStop); });
  std::thread tcp([&] { server.runTcp(gStop); });
  std::thread http;
  if (httpPort) http = std::thread([&] { httpServe(httpPort, api); });

  // Selbstüberwachung wie auf dem ESP – nur dass hier statt Neustart "RESTART" gemeldet wird.
  std::thread mon;
  if (health) {
    mon = std::thread([&] {
      while (!gStop) {
        uint64_t now = monoMs();
        int st = -1;
        if (hm.selfTestDue(now, true)) st = dnsSelfTest(htonl(INADDR_LOOPBACK), cfg.port, 400) ? 1 : 0;
        RestartReason r = hm.tick(monoMs(), true, st, server.udpBeats(), 1u << 20);
        if (r != RestartReason::None) {
          std::cout << "RESTART " << (int)r << " " << restartReasonText(r) << std::endl;
          hm.reset();  // "neu gestartet"
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
      }
    });
  }

  std::cout << "READY " << filter.gravitySize() << std::endl;
  std::string line;
  while (std::getline(std::cin, line)) {
    std::istringstream ss(line);
    std::string cmd, arg;
    ss >> cmd >> arg;
    uint64_t now = monoMs();
    if (cmd == "quit") break;
    else if (cmd == "pause") filter.pauseFor(std::stoull(arg), now);
    else if (cmd == "resume") filter.resume();
    else if (cmd == "allow") filter.addUser(UserList::Allow, arg);
    else if (cmd == "deny") filter.addUser(UserList::Deny, arg);
    else if (cmd == "unallow") filter.removeUser(UserList::Allow, arg);
    else if (cmd == "undeny") filter.removeUser(UserList::Deny, arg);
    else if (cmd == "update") updater.runOnce(getSources());
    else if (cmd == "stall") server.stallForTest(std::stoull(arg));
    else if (cmd == "selftest") {
      bool ok = dnsSelfTest(htonl(INADDR_LOOPBACK), cfg.port, 1000);
      std::cout << "SELFTEST " << (ok ? "ok" : "fail") << "\n";
    }
    else if (cmd == "stats") {
      Counters c = stats.counters();
      std::cout << "STATS total=" << c.total << " blocked=" << c.blocked
                << " forwarded=" << c.forwarded << " allowed=" << c.allowed
                << " errors=" << c.errors << " timeouts=" << c.upstreamTimeouts
                << " failovers=" << c.upstreamFailovers << " retries=" << c.upstreamRetries << " dropped=" << c.droppedFull
                << " pending=" << server.pendingCount() << " gravity=" << filter.gravitySize()
                << " upstream=" << server.currentUpstream() << "\n";
    }
    std::cout << "OK " << cmd << std::endl;
  }
  gStop = true;
  udp.join();
  tcp.join();
  if (http.joinable()) http.join();
  if (mon.joinable()) mon.join();
  return 0;
}
