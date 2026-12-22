// Adresse eines DNS-Clients – IPv4 oder IPv6 (die FritzBox fragt über beide).
#pragma once
#include <cstdint>
#include <string>

#ifdef ESP_PLATFORM
#include <lwip/sockets.h>
#else
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace dnsb {

struct ClientAddr {
  uint8_t family = 4;     // 4 oder 6
  uint8_t ip[16] = {0};   // IPv4: die ersten 4 Byte (Netzwerk-Reihenfolge)
  uint16_t port = 0;      // Netzwerk-Byte-Reihenfolge

  static ClientAddr v4(uint32_t ipNetworkOrder, uint16_t portNetworkOrder = 0);
  bool operator==(const ClientAddr& o) const;
};

ClientAddr fromSockaddr(const sockaddr* sa);
// Füllt ss für sendto(); gibt die Länge zurück.
socklen_t toSockaddr(const ClientAddr& a, sockaddr_storage& ss);
std::string formatClient(const ClientAddr& a);

}  // namespace dnsb
