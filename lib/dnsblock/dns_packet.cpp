#include "dns_packet.h"

#include <cstring>

namespace dnsb {

uint16_t rd16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }

void wr16(uint8_t* p, uint16_t v) {
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)(v & 0xff);
}

void wr32(uint8_t* p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

// Erlaubt sind nur Zeichen, die in echten Hostnamen vorkommen. Alles andere
// (Leerzeichen, Anführungszeichen, Steuerzeichen ...) wird abgelehnt. So bleiben
// Namen im Log und in der Weboberfläche immer harmlos.
static bool nameCharOk(uint8_t c) {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
}

ParseResult parseQuestion(const uint8_t* buf, size_t len, Question& q, bool expectResponse) {
  q = Question();
  if (len < kHeaderLen) return ParseResult::TooShort;
  q.id = rd16(buf);
  q.flags = rd16(buf + 2);
  bool isResponse = (q.flags & kFlagQR) != 0;
  if (isResponse != expectResponse) return ParseResult::WrongQR;
  if (!expectResponse && ((q.flags >> 11) & 0xF) != 0) return ParseResult::BadOpcode;
  if (rd16(buf + 4) != 1) return ParseResult::BadCount;

  // 1. Durchlauf: Struktur prüfen (Labels, Länge), Zeichen erst danach.
  size_t off = kHeaderLen;
  size_t outLen = 0;
  bool badChars = false;
  for (;;) {
    if (off >= len) return ParseResult::Truncated;
    uint8_t l = buf[off++];
    if (l == 0) break;
    if (l > 63) return ParseResult::BadName;  // auch Kompressionszeiger (0xC0) sind in Fragen nicht üblich
    if (off + l > len) return ParseResult::Truncated;
    size_t need = outLen + (outLen ? 1 : 0) + l;
    if (need > kMaxName) return ParseResult::BadName;
    if (outLen) q.name[outLen++] = '.';
    for (size_t i = 0; i < l; i++) {
      uint8_t c = buf[off + i];
      if (c >= 'A' && c <= 'Z') c = (uint8_t)(c + 32);
      if (!nameCharOk(c)) {
        badChars = true;
        c = '?';
      }
      q.name[outLen++] = (char)c;
    }
    off += l;
  }
  q.name[outLen] = 0;
  q.nameLen = outLen;
  if (off + 4 > len) return ParseResult::Truncated;
  q.qtype = rd16(buf + off);
  q.qclass = rd16(buf + off + 2);
  q.questionEnd = off + 4;
  return badChars ? ParseResult::BadName : ParseResult::Ok;
}

size_t buildBlockedResponse(const uint8_t* query, const Question& q, uint8_t* out, size_t outCap,
                            uint32_t ttl) {
  if (q.questionEnd < kHeaderLen) return 0;
  bool answer = q.qclass == kClassIN && (q.qtype == kTypeA || q.qtype == kTypeAAAA);
  size_t rdlen = q.qtype == kTypeA ? 4 : 16;
  size_t total = q.questionEnd + (answer ? 12 + rdlen : 0);
  if (total > outCap) return 0;
  if (out != query) std::memmove(out, query, q.questionEnd);
  wr16(out + 2, (uint16_t)(kFlagQR | (q.flags & (kFlagRD | kFlagCD)) | kFlagRA));
  wr16(out + 4, 1);
  wr16(out + 6, answer ? 1 : 0);
  wr16(out + 8, 0);
  wr16(out + 10, 0);
  if (answer) {
    uint8_t* p = out + q.questionEnd;
    wr16(p, 0xC00C);  // Zeiger auf den Namen in der Frage
    wr16(p + 2, q.qtype);
    wr16(p + 4, kClassIN);
    wr32(p + 6, ttl);
    wr16(p + 10, (uint16_t)rdlen);
    std::memset(p + 12, 0, rdlen);
  }
  return total;
}

size_t buildErrorResponse(const uint8_t* query, const Question& q, uint8_t rcode, uint8_t* out,
                          size_t outCap) {
  size_t qlen = q.questionEnd >= kHeaderLen ? q.questionEnd : kHeaderLen;
  if (qlen > outCap) return 0;
  if (out != query) std::memmove(out, query, qlen);
  uint16_t opcodeBits = (uint16_t)(q.flags & 0x7800);
  wr16(out + 2, (uint16_t)(kFlagQR | opcodeBits | (q.flags & kFlagRD) | kFlagRA | (rcode & 0xF)));
  wr16(out + 4, q.questionEnd >= kHeaderLen ? 1 : 0);
  wr16(out + 6, 0);
  wr16(out + 8, 0);
  wr16(out + 10, 0);
  return qlen;
}

const char* qtypeName(uint16_t t) {
  switch (t) {
    case 1: return "A";
    case 2: return "NS";
    case 5: return "CNAME";
    case 6: return "SOA";
    case 12: return "PTR";
    case 15: return "MX";
    case 16: return "TXT";
    case 28: return "AAAA";
    case 33: return "SRV";
    case 64: return "SVCB";
    case 65: return "HTTPS";
    case 255: return "ANY";
    default: return nullptr;
  }
}

}  // namespace dnsb
