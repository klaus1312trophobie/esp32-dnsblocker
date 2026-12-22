// Lesen und Bauen von DNS-Paketen (RFC 1035), nur was ein Werbeblocker braucht.
#pragma once
#include <cstddef>
#include <cstdint>

namespace dnsb {

constexpr size_t kHeaderLen = 12;
constexpr size_t kMaxName = 253;

constexpr uint16_t kFlagQR = 0x8000;
constexpr uint16_t kFlagAA = 0x0400;
constexpr uint16_t kFlagTC = 0x0200;
constexpr uint16_t kFlagRD = 0x0100;
constexpr uint16_t kFlagRA = 0x0080;
constexpr uint16_t kFlagCD = 0x0010;

constexpr uint16_t kTypeA = 1;
constexpr uint16_t kTypeAAAA = 28;
constexpr uint16_t kClassIN = 1;

constexpr uint8_t kRcodeNoError = 0;
constexpr uint8_t kRcodeFormErr = 1;
constexpr uint8_t kRcodeServFail = 2;
constexpr uint8_t kRcodeNxDomain = 3;
constexpr uint8_t kRcodeNotImp = 4;
constexpr uint8_t kRcodeRefused = 5;

struct Question {
  uint16_t id = 0;
  uint16_t flags = 0;
  char name[kMaxName + 1] = {0};  // klein geschrieben, ohne Punkt am Ende, "" = Root
  size_t nameLen = 0;
  uint16_t qtype = 0;
  uint16_t qclass = 0;
  size_t questionEnd = 0;  // Offset hinter der Frage, 0 = Frage nicht lesbar
};

enum class ParseResult {
  Ok,
  TooShort,   // kürzer als der Header: verwerfen
  WrongQR,    // Antwort statt Frage (oder umgekehrt): verwerfen
  BadOpcode,  // keine normale Anfrage: NOTIMP
  BadCount,   // nicht genau eine Frage: FORMERR
  Truncated,  // Paket hört mitten drin auf: FORMERR
  BadName,    // Name kaputt oder mit unerlaubten Zeichen: REFUSED
};

uint16_t rd16(const uint8_t* p);
void wr16(uint8_t* p, uint16_t v);
void wr32(uint8_t* p, uint32_t v);

// expectResponse=false: Anfrage eines Clients; true: Antwort vom Upstream.
ParseResult parseQuestion(const uint8_t* buf, size_t len, Question& q, bool expectResponse);

// Antwort für eine gesperrte Domain: A -> 0.0.0.0, AAAA -> ::, alles andere ohne Eintrag.
// Gibt die Länge zurück oder 0, wenn out zu klein ist.
size_t buildBlockedResponse(const uint8_t* query, const Question& q, uint8_t* out, size_t outCap,
                            uint32_t ttl);

// Fehlerantwort. Wenn q.questionEnd > 0 wird die Frage mitgeschickt.
size_t buildErrorResponse(const uint8_t* query, const Question& q, uint8_t rcode, uint8_t* out,
                          size_t outCap);

const char* qtypeName(uint16_t qtype);  // "A", "AAAA", ... oder nullptr

}  // namespace dnsb
