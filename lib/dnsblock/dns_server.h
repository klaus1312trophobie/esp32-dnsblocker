// Der eigentliche DNS-Server: nimmt Anfragen per UDP und TCP an, sperrt oder
// leitet an den Upstream-DNS (z. B. Quad9) weiter. Nutzt normale BSD-Sockets,
// die es auf dem ESP32 (lwIP) und auf dem PC gleichermaßen gibt.
#pragma once
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include "filter.h"
#include "net_addr.h"
#include "pending_table.h"
#include "stats.h"

#ifdef ESP_PLATFORM
#include <lwip/sockets.h>
#else
#include <netinet/in.h>
#endif

namespace dnsb {

struct ServerConfig {
  uint16_t port = 53;
  uint32_t bindIp = 0;                  // Netzwerk-Byte-Reihenfolge, 0 = alle
  bool ipv6 = false;                    // zusätzlich über IPv6 antworten
  uint8_t bindIp6[16] = {0};            // IPv6-Adresse zum Lauschen, alles 0 = alle
  std::vector<sockaddr_in> upstreams;   // in Reihenfolge der Bevorzugung
  uint32_t blockTtl = 10;               // Sekunden; kurz, damit "Pause" schnell wirkt
  uint64_t upstreamTimeoutMs = 4000;
  uint32_t failoverAfterTimeouts = 3;   // so viele Aussetzer in Folge -> nächster Upstream
  uint64_t hedgeMs = 500;               // so lange ohne Antwort -> zusätzlich den zweiten Upstream fragen (0 = aus)
  int tcpIoTimeoutMs = 3000;
  uint64_t tcpMaxMs = 10000;            // höchstens so lange pro TCP-Verbindung (gegen Trödler)
};

// "9.9.9.9" oder "9.9.9.9:53" -> sockaddr_in. false bei Fehler.
// Signal-Domains: antwortet der DNS-Server darauf mit "gibt es nicht" (NXDOMAIN),
// schalten Firefox sein DNS über HTTPS und Apple iCloud Private Relay von selbst ab –
// beide würden sonst am Blocker vorbei auflösen.
bool isCanaryDomain(const char* name, size_t n);

bool parseHostPort(const std::string& s, uint16_t defaultPort, sockaddr_in& out);
std::string formatHostPort(const sockaddr_in& a);
std::string formatIp(uint32_t ipNetworkOrder);

class DnsServer {
 public:
  DnsServer(Filter& filter, Stats& stats, ServerConfig cfg);
  ~DnsServer();

  bool open();  // Sockets anlegen; false bei Fehler (z. B. Port belegt)
  // Diese beiden laufen jeweils in einem eigenen Task/Thread, bis stop gesetzt ist.
  void runUdp(const std::atomic<bool>& stop);
  void runTcp(const std::atomic<bool>& stop);
  void close();

  std::string currentUpstream() const;
  bool ipv6Active() const { return udp6Fd_ >= 0; }
  size_t pendingCount() const;

  // Lebenszeichen: steigt bei jedem Durchlauf der UDP-Schleife (mind. alle 200 ms).
  uint64_t udpBeats() const { return beats_; }
  // Wird bei jedem Durchlauf der UDP-Schleife aufgerufen (ESP: Watchdog füttern).
  void setLoopHook(void (*hook)()) { loopHook_ = hook; }
  // Nur für Tests: UDP-Schleife für ms Millisekunden anhalten (simuliert einen Hänger).
  void stallForTest(uint64_t ms) { stallUntil_ = monoMsForStall() + ms; }
  // Nur für Tests: Client-Anfragen ms Millisekunden lang ignorieren (Schleife läuft weiter).
  void dropForTest(uint64_t ms) { dropUntil_ = monoMsForStall() + ms; }

 private:
  enum class Action { Drop, Reply, Forward };
  // Gemeinsame Entscheidung für UDP und TCP. Bei Reply steht die Antwort in reply.
  Action decide(const uint8_t* buf, size_t n, const ClientAddr& client, Question& q, uint8_t* reply,
                size_t replyCap, size_t& replyLen, uint64_t now);
  void onClientPacket(int fd, uint8_t* buf, size_t n, const ClientAddr& from, uint64_t now);
  void sendToClient(const ClientAddr& to, const uint8_t* buf, size_t n);
  void onUpstreamPacket(uint8_t* buf, size_t n, const sockaddr_in& from);
  void handleTcpConnection(int fd);
  // Verarbeitet eine Anfrage synchron (für TCP). Antwort in out; false = keine Antwort.
  bool answerSync(const uint8_t* q, size_t n, const ClientAddr& client, std::vector<uint8_t>& out);
  bool tcpForward(const uint8_t* q, size_t n, std::vector<uint8_t>& out);
  bool isUpstream(const sockaddr_in& a) const;
  void primaryMissed(uint32_t n);  // zählt Aussetzer des Haupt-Upstreams, wechselt ggf.
  void openIpv6();
  sockaddr_in upstream() const;

  Filter& filter_;
  Stats& stats_;
  ServerConfig cfg_;
  int udpFd_ = -1, upFd_ = -1, tcpFd_ = -1;
  int udp6Fd_ = -1, tcp6Fd_ = -1;  // IPv6 (optional)
  mutable std::mutex pendingMutex_;
  PendingTable pending_;
  static constexpr size_t kHedgeBuf = 16;
  PendingEntry hedgeBuf_[kHedgeBuf];  // nur von der UDP-Schleife benutzt
  std::atomic<size_t> upIdx_{0};
  uint32_t consecutiveTimeouts_ = 0;
  std::atomic<uint64_t> beats_{0};
  std::atomic<uint64_t> stallUntil_{0};
  std::atomic<uint64_t> dropUntil_{0};
  void (*loopHook_)() = nullptr;
  static uint64_t monoMsForStall();
};

}  // namespace dnsb
