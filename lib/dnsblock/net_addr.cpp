#include "net_addr.h"

#include <arpa/inet.h>

#include <cstring>

namespace dnsb {

ClientAddr ClientAddr::v4(uint32_t ip, uint16_t port) {
  ClientAddr a;
  a.family = 4;
  std::memcpy(a.ip, &ip, 4);
  a.port = port;
  return a;
}

bool ClientAddr::operator==(const ClientAddr& o) const {
  return family == o.family && port == o.port && std::memcmp(ip, o.ip, family == 4 ? 4 : 16) == 0;
}

ClientAddr fromSockaddr(const sockaddr* sa) {
  ClientAddr a;
  if (sa->sa_family == AF_INET6) {
    const sockaddr_in6* s6 = (const sockaddr_in6*)sa;
    a.family = 6;
    std::memcpy(a.ip, &s6->sin6_addr, 16);
    a.port = s6->sin6_port;
  } else {
    const sockaddr_in* s4 = (const sockaddr_in*)sa;
    a.family = 4;
    std::memcpy(a.ip, &s4->sin_addr.s_addr, 4);
    a.port = s4->sin_port;
  }
  return a;
}

socklen_t toSockaddr(const ClientAddr& a, sockaddr_storage& ss) {
  std::memset(&ss, 0, sizeof(ss));
  if (a.family == 6) {
    sockaddr_in6* s6 = (sockaddr_in6*)&ss;
    s6->sin6_family = AF_INET6;
    std::memcpy(&s6->sin6_addr, a.ip, 16);
    s6->sin6_port = a.port;
    return sizeof(sockaddr_in6);
  }
  sockaddr_in* s4 = (sockaddr_in*)&ss;
  s4->sin_family = AF_INET;
  std::memcpy(&s4->sin_addr.s_addr, a.ip, 4);
  s4->sin_port = a.port;
  return sizeof(sockaddr_in);
}

std::string formatClient(const ClientAddr& a) {
  char buf[64] = {0};
  inet_ntop(a.family == 6 ? AF_INET6 : AF_INET, a.ip, buf, sizeof(buf));
  for (char* c = buf; *c; c++)
    if (*c >= 'A' && *c <= 'F') *c = (char)(*c + 32);  // lwIP schreibt IPv6 groß
  return buf;
}

}  // namespace dnsb
