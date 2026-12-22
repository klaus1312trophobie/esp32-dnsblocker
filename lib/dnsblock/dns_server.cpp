#include "dns_server.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

#include "dns_packet.h"
#include "health.h"
#include "platform.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

namespace dnsb {

bool isCanaryDomain(const char* name, size_t n) {
  static const char* const kCanaries[] = {"use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com"};
  for (const char* c : kCanaries) {
    size_t cl = std::strlen(c);
    if (n == cl && std::memcmp(name, c, n) == 0) return true;
    if (n > cl && name[n - cl - 1] == '.' && std::memcmp(name + n - cl, c, cl) == 0) return true;
  }
  return false;
}

bool parseHostPort(const std::string& s, uint16_t defaultPort, sockaddr_in& out) {
  std::memset(&out, 0, sizeof(out));
  out.sin_family = AF_INET;
  std::string host = s;
  uint16_t port = defaultPort;
  size_t colon = s.find(':');
  if (colon != std::string::npos) {
    host = s.substr(0, colon);
    std::string p = s.substr(colon + 1);
    if (p.empty() || p.size() > 5) return false;
    unsigned long v = 0;
    for (char c : p) {
      if (c < '0' || c > '9') return false;
      v = v * 10 + (unsigned long)(c - '0');
    }
    if (v == 0 || v > 65535) return false;
    port = (uint16_t)v;
  }
  if (inet_pton(AF_INET, host.c_str(), &out.sin_addr) != 1) return false;
  out.sin_port = htons(port);
  return true;
}

std::string formatIp(uint32_t ip) {
  char buf[INET_ADDRSTRLEN] = {0};
  in_addr a;
  a.s_addr = ip;
  inet_ntop(AF_INET, &a, buf, sizeof(buf));
  return buf;
}

std::string formatHostPort(const sockaddr_in& a) {
  return formatIp(a.sin_addr.s_addr) + ":" + std::to_string(ntohs(a.sin_port));
}

static bool setNonBlocking(int fd, bool on) {
  int fl = fcntl(fd, F_GETFL, 0);
  if (fl < 0) return false;
  fl = on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK);
  return fcntl(fd, F_SETFL, fl) == 0;
}

static void setTimeouts(int fd, int ms) {
  timeval tv;
  tv.tv_sec = ms / 1000;
  tv.tv_usec = (ms % 1000) * 1000;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

// deadline: Zeitpunkt (monoMs), nach dem abgebrochen wird – auch wenn Byte für Byte etwas kommt
static bool readExact(int fd, uint8_t* p, size_t n, uint64_t deadline) {
  while (n) {
    if (monoMs() >= deadline) return false;
    ssize_t r = recv(fd, p, n, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return false;
    p += r;
    n -= (size_t)r;
  }
  return true;
}

static bool writeAll(int fd, const uint8_t* p, size_t n) {
  while (n) {
    ssize_t r = send(fd, p, n, MSG_NOSIGNAL);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return false;
    p += r;
    n -= (size_t)r;
  }
  return true;
}

uint64_t DnsServer::monoMsForStall() { return monoMs(); }

DnsServer::DnsServer(Filter& filter, Stats& stats, ServerConfig cfg)
    : filter_(filter), stats_(stats), cfg_(std::move(cfg)) {}

DnsServer::~DnsServer() { close(); }

bool DnsServer::open() {
  if (cfg_.upstreams.empty()) {
    DNSB_LOG("kein Upstream-DNS konfiguriert");
    return false;
  }
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(cfg_.port);
  addr.sin_addr.s_addr = cfg_.bindIp;
  int one = 1;

  udpFd_ = socket(AF_INET, SOCK_DGRAM, 0);
  if (udpFd_ < 0) goto fail;
  setsockopt(udpFd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (bind(udpFd_, (sockaddr*)&addr, sizeof(addr)) != 0) goto fail;
  setNonBlocking(udpFd_, true);

  upFd_ = socket(AF_INET, SOCK_DGRAM, 0);
  if (upFd_ < 0) goto fail;
  setNonBlocking(upFd_, true);

  tcpFd_ = socket(AF_INET, SOCK_STREAM, 0);
  if (tcpFd_ < 0) goto fail;
  setsockopt(tcpFd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (bind(tcpFd_, (sockaddr*)&addr, sizeof(addr)) != 0) goto fail;
  if (listen(tcpFd_, 4) != 0) goto fail;

  if (cfg_.ipv6) openIpv6();
  DNSB_LOG("DNS-Server läuft auf Port %u (IPv6: %s), Upstream %s", (unsigned)cfg_.port,
           udp6Fd_ >= 0 ? "ja" : "nein", currentUpstream().c_str());
  return true;

fail:
  DNSB_LOG("Socket-Fehler beim Start: %s", std::strerror(errno));
  close();
  return false;
}

void DnsServer::openIpv6() {
  sockaddr_in6 a6;
  std::memset(&a6, 0, sizeof(a6));
  a6.sin6_family = AF_INET6;
  a6.sin6_port = htons(cfg_.port);
  std::memcpy(&a6.sin6_addr, cfg_.bindIp6, 16);
  int one = 1;
  int u = socket(AF_INET6, SOCK_DGRAM, 0);
  int t = socket(AF_INET6, SOCK_STREAM, 0);
  bool ok = u >= 0 && t >= 0;
  if (ok) {
    // Nur IPv6 auf diesen Sockets – IPv4 läuft über die eigenen Sockets.
    setsockopt(u, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    setsockopt(t, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    setsockopt(u, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(t, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    ok = bind(u, (sockaddr*)&a6, sizeof(a6)) == 0 && bind(t, (sockaddr*)&a6, sizeof(a6)) == 0 &&
         listen(t, 4) == 0;
  }
  if (!ok) {
    DNSB_LOG("IPv6-DNS konnte nicht starten: %s", std::strerror(errno));
    if (u >= 0) ::close(u);
    if (t >= 0) ::close(t);
    return;
  }
  setNonBlocking(u, true);
  udp6Fd_ = u;
  tcp6Fd_ = t;
}

void DnsServer::close() {
  if (udp6Fd_ >= 0) ::close(udp6Fd_);
  if (tcp6Fd_ >= 0) ::close(tcp6Fd_);
  udp6Fd_ = tcp6Fd_ = -1;
  if (udpFd_ >= 0) ::close(udpFd_);
  if (upFd_ >= 0) ::close(upFd_);
  if (tcpFd_ >= 0) ::close(tcpFd_);
  udpFd_ = upFd_ = tcpFd_ = -1;
}

sockaddr_in DnsServer::upstream() const { return cfg_.upstreams[upIdx_ % cfg_.upstreams.size()]; }

std::string DnsServer::currentUpstream() const { return formatHostPort(upstream()); }

size_t DnsServer::pendingCount() const {
  std::lock_guard<std::mutex> lock(pendingMutex_);
  return pending_.inUse();
}

bool DnsServer::isUpstream(const sockaddr_in& a) const {
  for (auto& u : cfg_.upstreams) {
    if (u.sin_addr.s_addr == a.sin_addr.s_addr && u.sin_port == a.sin_port) return true;
  }
  return false;
}

DnsServer::Action DnsServer::decide(const uint8_t* buf, size_t n, const ClientAddr& clientIp, Question& q,
                                    uint8_t* reply, size_t replyCap, size_t& replyLen,
                                    uint64_t now) {
  replyLen = 0;
  uint8_t rcode = kRcodeNoError;
  switch (parseQuestion(buf, n, q, false)) {
    case ParseResult::Ok: break;
    case ParseResult::TooShort:
    case ParseResult::WrongQR: return Action::Drop;
    case ParseResult::BadOpcode: rcode = kRcodeNotImp; break;
    case ParseResult::BadCount:
    case ParseResult::Truncated: rcode = kRcodeFormErr; break;
    case ParseResult::BadName: rcode = kRcodeRefused; break;
  }
  if (rcode != kRcodeNoError) {
    stats_.record(q.name, q.qtype, clientIp, Verdict::Error, now);
    replyLen = buildErrorResponse(buf, q, rcode, reply, replyCap);
    return replyLen ? Action::Reply : Action::Drop;
  }
  Verdict v = filter_.check(q.name, q.nameLen, now);
  if (std::strcmp(q.name, kSelfTestName) == 0) {
    // Selbsttest: immer lokal beantworten, nicht ins Log (prüft trotzdem den Filter mit)
    replyLen = buildBlockedResponse(buf, q, reply, replyCap, 0);
    return replyLen ? Action::Reply : Action::Drop;
  }
  if (isCanaryDomain(q.name, q.nameLen) && !filter_.paused(now) && !filter_.isAllowed(q.name, q.nameLen)) {
    stats_.record(q.name, q.qtype, clientIp, Verdict::Blocked, now);
    replyLen = buildErrorResponse(buf, q, kRcodeNxDomain, reply, replyCap);
    return replyLen ? Action::Reply : Action::Drop;
  }
  stats_.record(q.name, q.qtype, clientIp, v, now);
  if (v == Verdict::Blocked || v == Verdict::BlockedUser) {
    replyLen = buildBlockedResponse(buf, q, reply, replyCap, cfg_.blockTtl);
    return replyLen ? Action::Reply : Action::Drop;
  }
  return Action::Forward;
}

void DnsServer::sendToClient(const ClientAddr& to, const uint8_t* buf, size_t n) {
  sockaddr_storage ss;
  socklen_t sl = toSockaddr(to, ss);
  int fd = to.family == 6 ? udp6Fd_ : udpFd_;
  if (fd >= 0) sendto(fd, buf, n, 0, (const sockaddr*)&ss, sl);
}

void DnsServer::onClientPacket(int fd, uint8_t* buf, size_t n, const ClientAddr& from, uint64_t now) {
  (void)fd;
  if (now < dropUntil_) return;  // nur im Test
  Question q;
  uint8_t reply[512];
  size_t rl = 0;
  Action a = decide(buf, n, from, q, reply, sizeof(reply), rl, now);
  if (a == Action::Drop) return;
  if (a == Action::Reply) {
    sendToClient(from, reply, rl);
    return;
  }
  int id, evicted;
  uint8_t cur = (uint8_t)(upIdx_ % cfg_.upstreams.size());
  {
    std::lock_guard<std::mutex> lock(pendingMutex_);
    id = pending_.insert(from, q.id, domainKey(q.name, q.nameLen, false), q.qtype, now,
                         (uint8_t)(randomU32() & 0xFF), buf, n, cur, &evicted);
  }
  if (evicted == cur) primaryMissed(1);  // verdrängt, ohne dass der Hauptserver je antwortete
  bool sent = false;
  if (id >= 0) {
    wr16(buf, (uint16_t)id);
    sockaddr_in up = upstream();
    sent = sendto(upFd_, buf, n, 0, (const sockaddr*)&up, sizeof(up)) == (ssize_t)n;
    if (!sent) {
      std::lock_guard<std::mutex> lock(pendingMutex_);
      pending_.remove((uint16_t)id);
    }
    wr16(buf, q.id);
  } else {
    stats_.addDroppedFull();
  }
  if (!sent) {
    rl = buildErrorResponse(buf, q, kRcodeServFail, reply, sizeof(reply));
    if (rl) sendToClient(from, reply, rl);
  }
}

void DnsServer::onUpstreamPacket(uint8_t* buf, size_t n, const sockaddr_in& from) {
  if (n < kHeaderLen || !isUpstream(from)) return;
  uint16_t id = rd16(buf);
  Question q;
  ParseResult pr = parseQuestion(buf, n, q, true);
  PendingEntry e;
  {
    std::lock_guard<std::mutex> lock(pendingMutex_);
    const PendingEntry* p = pending_.find(id);
    if (!p) return;  // zu spät, doppelt oder gefälscht
    bool ok = false;
    if (pr == ParseResult::Ok) {
      ok = domainKey(q.name, q.nameLen, false) == p->nameKey && q.qtype == p->qtype;
    } else if (pr == ParseResult::BadCount && rd16(buf + 4) == 0 && (q.flags & 0xF) != 0) {
      ok = true;  // Fehlerantwort ohne Frage (manche Server machen das bei FORMERR)
    }
    if (!ok) return;
    e = *p;
    const sockaddr_in& prim = cfg_.upstreams[e.primary % cfg_.upstreams.size()];
    bool fromPrimary = prim.sin_addr.s_addr == from.sin_addr.s_addr && prim.sin_port == from.sin_port;
    if (fromPrimary) {
      // Hauptserver hat geantwortet (evtl. verspätet): alles gut, Eintrag fertig
      pending_.remove(id);
      consecutiveTimeouts_ = 0;
      if (e.answered) return;  // Client hatte schon die Antwort vom zweiten
    } else {
      // Der zweite war schneller: Client bedienen, aber weiter auf den Hauptserver warten.
      // Antwortet der bis zum Timeout gar nicht, zählt das als sein Aussetzer.
      if (e.answered) return;
      pending_.markAnswered(id);
    }
  }
  wr16(buf, e.origId);
  sendToClient(e.client, buf, n);
}

void DnsServer::primaryMissed(uint32_t n) {
  consecutiveTimeouts_ += n;
  if (cfg_.upstreams.size() > 1 && consecutiveTimeouts_ >= cfg_.failoverAfterTimeouts) {
    upIdx_ = (upIdx_ + 1) % cfg_.upstreams.size();
    consecutiveTimeouts_ = 0;
    stats_.addFailover();
    DNSB_LOG("Upstream antwortet nicht zuverlässig, wechsle zu %s", currentUpstream().c_str());
  }
}

void DnsServer::runUdp(const std::atomic<bool>& stop) {
  std::vector<uint8_t> buf(4096);
  uint64_t lastExpire = 0;
  while (!stop) {
    while (!stop && monoMs() < stallUntil_) usleep(50000);  // nur im Test
    beats_++;
    if (loopHook_) loopHook_();
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(udpFd_, &rf);
    FD_SET(upFd_, &rf);
    int maxFd = udpFd_ > upFd_ ? udpFd_ : upFd_;
    if (udp6Fd_ >= 0) {
      FD_SET(udp6Fd_, &rf);
      if (udp6Fd_ > maxFd) maxFd = udp6Fd_;
    }
    timeval tv{0, 200000};
    int r = select(maxFd + 1, &rf, nullptr, nullptr, &tv);
    if (r < 0) usleep(10000);  // bei einem Socket-Fehler nicht mit 100 % CPU im Kreis laufen
    uint64_t now = monoMs();
    if (r > 0) {
      // Erst Antworten vom Upstream abholen, dann neue Anfragen (max. 64 pro Runde).
      if (FD_ISSET(upFd_, &rf)) {
        for (int i = 0; i < 64; i++) {
          sockaddr_in from;
          socklen_t fl = sizeof(from);
          ssize_t n = recvfrom(upFd_, buf.data(), buf.size(), 0, (sockaddr*)&from, &fl);
          if (n <= 0) break;
          onUpstreamPacket(buf.data(), (size_t)n, from);
        }
      }
      for (int fd : {udpFd_, udp6Fd_}) {
        if (fd < 0 || !FD_ISSET(fd, &rf)) continue;
        for (int i = 0; i < 64; i++) {
          sockaddr_storage from;
          socklen_t fl = sizeof(from);
          ssize_t n = recvfrom(fd, buf.data(), buf.size(), 0, (sockaddr*)&from, &fl);
          if (n <= 0) break;
          onClientPacket(fd, buf.data(), (size_t)n, fromSockaddr((sockaddr*)&from), now);
        }
      }
    }
    if (now - lastExpire >= 100) {
      lastExpire = now;
      size_t expired, misses;
      {
        std::lock_guard<std::mutex> lock(pendingMutex_);
        expired = pending_.expire(now, cfg_.upstreamTimeoutMs,
                                  (uint8_t)(upIdx_ % cfg_.upstreams.size()), &misses);
      }
      if (expired) stats_.addUpstreamTimeouts(expired);
      if (misses) primaryMissed((uint32_t)misses);
      // Ausweichanfrage: nach hedgeMs ohne Antwort dieselbe Anfrage an den anderen Upstream
      if (cfg_.hedgeMs && cfg_.upstreams.size() > 1) {
        // Zwischenspeicher ist Teil des Objekts (nicht auf dem Stack: ein Eintrag ist ~370 Byte,
        // der Stack der DNS-Aufgabe auf dem ESP nur wenige KB)
        size_t nh;
        {
          std::lock_guard<std::mutex> lock(pendingMutex_);
          nh = pending_.takeHedges(now, cfg_.hedgeMs, hedgeBuf_, kHedgeBuf);
        }
        for (size_t i = 0; i < nh; i++) {
          const sockaddr_in& alt = cfg_.upstreams[(hedgeBuf_[i].primary + 1) % cfg_.upstreams.size()];
          sendto(upFd_, hedgeBuf_[i].query, hedgeBuf_[i].qlen, 0, (const sockaddr*)&alt, sizeof(alt));
          stats_.addRetry();
        }
      }
    }
  }
}

void DnsServer::runTcp(const std::atomic<bool>& stop) {
  while (!stop) {
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(tcpFd_, &rf);
    int maxFd = tcpFd_;
    if (tcp6Fd_ >= 0) {
      FD_SET(tcp6Fd_, &rf);
      if (tcp6Fd_ > maxFd) maxFd = tcp6Fd_;
    }
    timeval tv{0, 300000};
    if (select(maxFd + 1, &rf, nullptr, nullptr, &tv) <= 0) continue;
    for (int lfd : {tcpFd_, tcp6Fd_}) {
      if (lfd < 0 || !FD_ISSET(lfd, &rf)) continue;
      int c = accept(lfd, nullptr, nullptr);
      if (c < 0) continue;
      handleTcpConnection(c);
      ::close(c);
    }
  }
}

void DnsServer::handleTcpConnection(int fd) {
  setNonBlocking(fd, false);
  setTimeouts(fd, cfg_.tcpIoTimeoutMs);
  sockaddr_storage peer;
  socklen_t pl = sizeof(peer);
  ClientAddr clientIp;
  if (getpeername(fd, (sockaddr*)&peer, &pl) == 0) clientIp = fromSockaddr((sockaddr*)&peer);
  std::vector<uint8_t> q, out;
  const uint64_t deadline = monoMs() + cfg_.tcpMaxMs;
  for (int i = 0; i < 16; i++) {  // mehrere Anfragen pro Verbindung sind erlaubt
    uint8_t lb[2];
    if (!readExact(fd, lb, 2, deadline)) return;
    size_t len = rd16(lb);
    if (len < kHeaderLen) return;
    q.resize(len);
    if (!readExact(fd, q.data(), len, deadline)) return;
    if (!answerSync(q.data(), len, clientIp, out)) return;
    uint8_t ob[2];
    wr16(ob, (uint16_t)out.size());
    if (!writeAll(fd, ob, 2) || !writeAll(fd, out.data(), out.size())) return;
  }
}

bool DnsServer::answerSync(const uint8_t* buf, size_t n, const ClientAddr& clientIp,
                           std::vector<uint8_t>& out) {
  Question q;
  uint8_t reply[512];
  size_t rl = 0;
  Action a = decide(buf, n, clientIp, q, reply, sizeof(reply), rl, monoMs());
  if (a == Action::Drop) return false;
  if (a == Action::Forward) {
    if (tcpForward(buf, n, out) && out.size() >= kHeaderLen && rd16(out.data()) == q.id) {
      return true;
    }
    rl = buildErrorResponse(buf, q, kRcodeServFail, reply, sizeof(reply));
    if (!rl) return false;
  }
  out.assign(reply, reply + rl);
  return true;
}

bool DnsServer::tcpForward(const uint8_t* q, size_t n, std::vector<uint8_t>& out) {
  size_t count = cfg_.upstreams.size();
  for (size_t k = 0; k < count; k++) {
    sockaddr_in up = cfg_.upstreams[(upIdx_ + k) % count];
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    bool ok = false;
    setNonBlocking(fd, true);
    int r = connect(fd, (sockaddr*)&up, sizeof(up));
    if (r != 0 && errno == EINPROGRESS) {
      fd_set wf;
      FD_ZERO(&wf);
      FD_SET(fd, &wf);
      timeval tv{cfg_.tcpIoTimeoutMs / 1000, (cfg_.tcpIoTimeoutMs % 1000) * 1000};
      if (select(fd + 1, nullptr, &wf, nullptr, &tv) == 1) {
        int err = 0;
        socklen_t el = sizeof(err);
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
        r = err == 0 ? 0 : -1;
      } else {
        r = -1;
      }
    }
    if (r == 0) {
      setNonBlocking(fd, false);
      setTimeouts(fd, cfg_.tcpIoTimeoutMs);
      uint8_t lb[2];
      wr16(lb, (uint16_t)n);
      const uint64_t deadline = monoMs() + (uint64_t)cfg_.tcpIoTimeoutMs;
      if (writeAll(fd, lb, 2) && writeAll(fd, q, n) && readExact(fd, lb, 2, deadline)) {
        size_t len = rd16(lb);
        out.resize(len);
        ok = len >= kHeaderLen && readExact(fd, out.data(), len, deadline);
      }
    }
    ::close(fd);
    if (ok) return true;
  }
  return false;
}

}  // namespace dnsb
