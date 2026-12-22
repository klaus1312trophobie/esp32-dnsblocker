// Unit-Tests für die DNS-Blocker-Logik. Läuft auf dem PC mit AddressSanitizer.
#include <atomic>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include "api.h"
#include "dns_packet.h"
#include "domain_set.h"
#include "dns_server.h"
#include "filter.h"
#include "health.h"
#include "json.h"
#include "list_parser.h"
#include "net_addr.h"
#include "pending_table.h"
#include "platform.h"
#include "stats.h"
#include "status_led.h"
#include "updater.h"

using namespace dnsb;

static int gFail = 0, gChecks = 0;
static const char* gTest = "";
#define CHECK(c)                                                                \
  do {                                                                          \
    gChecks++;                                                                  \
    if (!(c)) {                                                                 \
      gFail++;                                                                  \
      std::printf("  FEHLER [%s] %s:%d: %s\n", gTest, __FILE__, __LINE__, #c); \
    }                                                                           \
  } while (0)
#define CHECK_EQ(a, b) CHECK((a) == (b))

static std::mt19937 rng(12345);

// ---------- Hilfen ----------

static std::vector<uint8_t> makeQuery(const std::string& name, uint16_t qtype, uint16_t id = 0x1234,
                                      uint16_t flags = kFlagRD, bool edns = false,
                                      uint16_t qclass = kClassIN) {
  std::vector<uint8_t> b(12, 0);
  wr16(&b[0], id);
  wr16(&b[2], flags);
  wr16(&b[4], 1);
  wr16(&b[10], edns ? 1 : 0);
  size_t i = 0;
  while (i < name.size()) {
    size_t dot = name.find('.', i);
    if (dot == std::string::npos) dot = name.size();
    b.push_back((uint8_t)(dot - i));
    for (size_t k = i; k < dot; k++) b.push_back((uint8_t)name[k]);
    i = dot + 1;
  }
  b.push_back(0);
  uint8_t t[4];
  wr16(t, qtype);
  wr16(t + 2, qclass);
  b.insert(b.end(), t, t + 4);
  if (edns) {
    uint8_t opt[11] = {0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0};  // OPT, 1232 Byte
    b.insert(b.end(), opt, opt + 11);
  }
  return b;
}

static ParseResult parse(const std::vector<uint8_t>& b, Question& q, bool resp = false) {
  return parseQuestion(b.data(), b.size(), q, resp);
}

static std::string randLabel(size_t minL, size_t maxL) {
  static const char cs[] = "abcdefghijklmnopqrstuvwxyz0123456789-";
  size_t n = minL + rng() % (maxL - minL + 1);
  std::string s;
  for (size_t i = 0; i < n; i++) s += cs[rng() % (sizeof(cs) - 1)];
  return s;
}

static std::string randDomain() {
  int labels = 2 + (int)(rng() % 3);
  std::string d;
  for (int i = 0; i < labels; i++) {
    if (i) d += '.';
    d += randLabel(1, 12);
  }
  return d;
}

// ---------- DNS-Pakete ----------

static void testPacketParse() {
  gTest = "packet_parse";
  Question q;
  auto b = makeQuery("Ads.Example.COM", kTypeA);
  CHECK(parse(b, q) == ParseResult::Ok);
  CHECK_EQ(std::string(q.name), "ads.example.com");
  CHECK_EQ(q.nameLen, 15u);
  CHECK_EQ(q.qtype, kTypeA);
  CHECK_EQ(q.qclass, kClassIN);
  CHECK_EQ(q.id, 0x1234);
  CHECK_EQ(q.questionEnd, b.size());

  // Root-Name (z. B. ". NS")
  b = makeQuery("", 2);
  CHECK(parse(b, q) == ParseResult::Ok);
  CHECK_EQ(q.nameLen, 0u);

  // genau 253 Zeichen ist ok, 254 nicht
  std::string n253;
  while (n253.size() < 253) {
    if (!n253.empty()) n253 += '.';
    n253 += std::string(std::min<size_t>(63, 253 - n253.size()), 'a');
  }
  CHECK_EQ(n253.size(), 253u);
  b = makeQuery(n253, kTypeA);
  CHECK(parse(b, q) == ParseResult::Ok);
  CHECK_EQ(q.nameLen, 253u);
  b = makeQuery(n253 + "b", kTypeA);  // letztes Label 1 länger -> 254
  CHECK(parse(b, q) == ParseResult::BadName);

  // Label mit 64 Zeichen
  b = makeQuery(std::string(64, 'a') + ".com", kTypeA);
  CHECK(parse(b, q) == ParseResult::BadName);

  // Kompressionszeiger in der Frage
  b = makeQuery("example.com", kTypeA);
  b[12] = 0xC0;
  CHECK(parse(b, q) == ParseResult::BadName);

  // Antwort statt Frage
  b = makeQuery("example.com", kTypeA, 1, kFlagQR);
  CHECK(parse(b, q) == ParseResult::WrongQR);
  CHECK(parse(b, q, true) == ParseResult::Ok);

  // Opcode != 0 (z. B. NOTIFY = 4, UPDATE = 5)
  b = makeQuery("example.com", kTypeA, 1, (uint16_t)(5 << 11));
  CHECK(parse(b, q) == ParseResult::BadOpcode);

  // Anzahl Fragen
  b = makeQuery("example.com", kTypeA);
  wr16(&b[4], 0);
  CHECK(parse(b, q) == ParseResult::BadCount);
  wr16(&b[4], 2);
  CHECK(parse(b, q) == ParseResult::BadCount);

  // Unerlaubte Zeichen -> BadName, aber Frage bleibt lesbar (für REFUSED)
  b = makeQuery("my printer.local", kTypeA);
  CHECK(parse(b, q) == ParseResult::BadName);
  CHECK_EQ(q.questionEnd, b.size());
  CHECK(std::strchr(q.name, ' ') == nullptr);
  b = makeQuery("evil\"<script>.com", kTypeA);
  CHECK(parse(b, q) == ParseResult::BadName);
  CHECK(std::strchr(q.name, '<') == nullptr && std::strchr(q.name, '"') == nullptr);

  // Jede abgeschnittene Länge darf nie "Ok" sein und nie abstürzen
  b = makeQuery("www.example.com", kTypeAAAA, 7, kFlagRD, true);
  size_t qEnd = b.size() - 11;  // ohne OPT
  for (size_t len = 0; len < qEnd; len++) {
    ParseResult r = parseQuestion(b.data(), len, q, false);
    CHECK(r != ParseResult::Ok);
    if (len < 12) CHECK(r == ParseResult::TooShort);
  }
  CHECK(parseQuestion(b.data(), qEnd, q, false) == ParseResult::Ok);
  CHECK(parse(b, q) == ParseResult::Ok);
  CHECK_EQ(q.questionEnd, qEnd);
}

static void testPacketBuild() {
  gTest = "packet_build";
  Question q;
  uint8_t out[512];

  auto b = makeQuery("ads.example.com", kTypeA, 0xBEEF, kFlagRD | kFlagCD, true);
  CHECK(parse(b, q) == ParseResult::Ok);
  size_t n = buildBlockedResponse(b.data(), q, out, sizeof(out), 10);
  CHECK_EQ(n, q.questionEnd + 16);
  CHECK_EQ(rd16(out), 0xBEEF);
  CHECK_EQ(rd16(out + 2), kFlagQR | kFlagRD | kFlagCD | kFlagRA);
  CHECK_EQ(rd16(out + 4), 1);
  CHECK_EQ(rd16(out + 6), 1);
  CHECK_EQ(rd16(out + 8), 0);
  CHECK_EQ(rd16(out + 10), 0);  // OPT wird nicht übernommen
  const uint8_t* a = out + q.questionEnd;
  CHECK_EQ(rd16(a), 0xC00C);
  CHECK_EQ(rd16(a + 2), kTypeA);
  CHECK_EQ(rd16(a + 4), kClassIN);
  CHECK_EQ(((uint32_t)rd16(a + 6) << 16) | rd16(a + 8), 10u);
  CHECK_EQ(rd16(a + 10), 4);
  CHECK(a[12] == 0 && a[13] == 0 && a[14] == 0 && a[15] == 0);
  Question rq;
  CHECK(parseQuestion(out, n, rq, true) == ParseResult::Ok);
  CHECK_EQ(std::string(rq.name), "ads.example.com");

  b = makeQuery("ads.example.com", kTypeAAAA);
  parse(b, q);
  n = buildBlockedResponse(b.data(), q, out, sizeof(out), 10);
  CHECK_EQ(n, q.questionEnd + 28);
  CHECK_EQ(rd16(out + q.questionEnd + 10), 16);

  // HTTPS / MX / TXT: keine Antwort-Einträge (NODATA)
  for (uint16_t t : {15, 16, 65, 64, 255}) {
    b = makeQuery("ads.example.com", t);
    parse(b, q);
    n = buildBlockedResponse(b.data(), q, out, sizeof(out), 10);
    CHECK_EQ(n, q.questionEnd);
    CHECK_EQ(rd16(out + 6), 0);
    CHECK_EQ(rd16(out + 2) & 0xF, 0);
  }
  // Klasse CH -> ebenfalls keine Antwort
  b = makeQuery("ads.example.com", kTypeA, 1, kFlagRD, false, 3);
  parse(b, q);
  CHECK_EQ(buildBlockedResponse(b.data(), q, out, sizeof(out), 10), q.questionEnd);

  // Puffer zu klein
  b = makeQuery("ads.example.com", kTypeA);
  parse(b, q);
  CHECK_EQ(buildBlockedResponse(b.data(), q, out, q.questionEnd + 15, 10), 0u);
  CHECK_EQ(buildBlockedResponse(b.data(), q, out, q.questionEnd + 16, 10), q.questionEnd + 16);

  // In-place (out == query) funktioniert auch
  std::vector<uint8_t> big = b;
  big.resize(512);
  n = buildBlockedResponse(big.data(), q, big.data(), big.size(), 10);
  CHECK_EQ(n, q.questionEnd + 16);
  CHECK(parseQuestion(big.data(), n, rq, true) == ParseResult::Ok);

  // Fehlerantworten
  b = makeQuery("bad name.com", kTypeA);
  parse(b, q);
  n = buildErrorResponse(b.data(), q, kRcodeRefused, out, sizeof(out));
  CHECK_EQ(n, q.questionEnd);
  CHECK_EQ(rd16(out + 2) & 0xF, kRcodeRefused);
  CHECK(rd16(out + 2) & kFlagQR);
  CHECK_EQ(rd16(out + 4), 1);

  b = makeQuery("example.com", kTypeA, 9, (uint16_t)(4 << 11));
  CHECK(parse(b, q) == ParseResult::BadOpcode);
  n = buildErrorResponse(b.data(), q, kRcodeNotImp, out, sizeof(out));
  CHECK_EQ(n, 12u);
  CHECK_EQ((rd16(out + 2) >> 11) & 0xF, 4);
  CHECK_EQ(rd16(out + 2) & 0xF, kRcodeNotImp);
  CHECK_EQ(rd16(out + 4), 0);
}

// Zufällig verändern/abschneiden: darf nie abstürzen (ASan prüft Speicherzugriffe).
static void testPacketFuzz() {
  gTest = "packet_fuzz";
  uint8_t out[512];
  size_t ok = 0;
  for (int iter = 0; iter < 300000; iter++) {
    auto b = makeQuery(randDomain(), (uint16_t)(rng() % 70), (uint16_t)rng(), kFlagRD, rng() % 2);
    int muts = (int)(rng() % 4);
    for (int m = 0; m < muts; m++) {
      switch (rng() % 4) {
        case 0: b[rng() % b.size()] = (uint8_t)rng(); break;
        case 1: b.resize(rng() % (b.size() + 1)); if (b.empty()) b.push_back(0); break;
        case 2: b.push_back((uint8_t)rng()); break;
        case 3: if (b.size() > 13) b[12 + rng() % (b.size() - 12)] = (uint8_t)(rng() % 70); break;
      }
    }
    // Ganz zufällige Pakete auch
    if (iter % 10 == 0) {
      b.resize(rng() % 600);
      for (auto& c : b) c = (uint8_t)rng();
    }
    // Kopie exakt so groß wie das Paket, damit ASan jedes Überlesen merkt
    std::vector<uint8_t> exact(b.begin(), b.end());
    Question q;
    ParseResult r = parseQuestion(exact.empty() ? nullptr : exact.data(), exact.size(), q, false);
    if (r == ParseResult::Ok) {
      ok++;
      CHECK(q.questionEnd <= exact.size());
      CHECK(q.nameLen == std::strlen(q.name));
      CHECK(q.nameLen <= kMaxName);
      size_t n = buildBlockedResponse(exact.data(), q, out, sizeof(out), 10);
      CHECK(n > 0);
      Question rq;
      CHECK(parseQuestion(out, n, rq, true) == ParseResult::Ok);
      CHECK(std::strcmp(rq.name, q.name) == 0);
    }
    if (r != ParseResult::TooShort && r != ParseResult::WrongQR) {
      size_t n = buildErrorResponse(exact.data(), q, kRcodeFormErr, out, sizeof(out));
      CHECK(n >= 12 && n <= exact.size());
    }
    // Für Namen gilt immer: nur sichere Zeichen
    for (size_t i = 0; i < q.nameLen; i++) {
      char c = q.name[i];
      CHECK((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
            c == '.' || c == '?');
    }
  }
  std::printf("  (%zu von 300000 Zufallspaketen waren gültig)\n", ok);
}

// ---------- Domains ----------

static std::string norm(const std::string& s, bool requireDot = true) {
  char buf[kNameBuf];
  size_t n = normalizeDomain(s.data(), s.size(), buf, sizeof(buf), requireDot);
  return n ? std::string(buf, n) : std::string("<ungültig>");
}

static void testNormalize() {
  gTest = "normalize";
  CHECK_EQ(norm("Example.COM"), "example.com");
  CHECK_EQ(norm("  example.com.  "), "example.com");
  CHECK_EQ(norm("a-b_c.example.com"), "a-b_c.example.com");
  CHECK_EQ(norm("localhost"), "<ungültig>");
  CHECK_EQ(norm("localhost", false), "localhost");
  CHECK_EQ(norm(""), "<ungültig>");
  CHECK_EQ(norm("."), "<ungültig>");
  CHECK_EQ(norm("a..b.com"), "<ungültig>");
  CHECK_EQ(norm(".a.com"), "<ungültig>");
  CHECK_EQ(norm("a.com.."), "<ungültig>");
  CHECK_EQ(norm("0.0.0.0"), "<ungültig>");
  CHECK_EQ(norm("192.168.1.1"), "<ungültig>");
  CHECK_EQ(norm("1.2.3.example"), "1.2.3.example");
  CHECK_EQ(norm("exa mple.com"), "<ungültig>");
  CHECK_EQ(norm("ex\"ample.com"), "<ungültig>");
  CHECK_EQ(norm("münchen.de"), "<ungültig>");  // Umlaute nur als xn--...
  CHECK_EQ(norm("xn--mnchen-3ya.de"), "xn--mnchen-3ya.de");
  CHECK_EQ(norm(std::string(63, 'a') + ".com"), std::string(63, 'a') + ".com");
  CHECK_EQ(norm(std::string(64, 'a') + ".com"), "<ungültig>");
  std::string longName;
  for (int i = 0; i < 4; i++) longName += std::string(62, 'b') + ".";
  longName += "com";  // 4*63+3 = 255
  CHECK_EQ(norm(longName), "<ungültig>");
  // zu kleiner Ausgabepuffer
  char tiny[5];
  CHECK_EQ(normalizeDomain("abc.de", 6, tiny, sizeof(tiny), true), 0u);
  char ok7[7];
  CHECK_EQ(normalizeDomain("abc.de", 6, ok7, sizeof(ok7), true), 6u);
}

static void testDomainSetBasics() {
  gTest = "domainset_basics";
  DomainSet s;
  s.add("ads.example.com", 15, false);  // exakt
  s.add("tracker.net", 11, true);       // inkl. Subdomains
  s.add("ads.example.com", 15, false);  // doppelt
  s.finalize();
  CHECK_EQ(s.size(), 2u);
  auto has = [&](const char* n) { return s.contains(n, std::strlen(n)); };
  CHECK(has("ads.example.com"));
  CHECK(!has("x.ads.example.com"));  // exakt sperrt keine Subdomains
  CHECK(!has("example.com"));
  CHECK(has("tracker.net"));
  CHECK(has("a.tracker.net"));
  CHECK(has("a.b.c.tracker.net"));
  CHECK(!has("nottracker.net"));     // nur ganze Labels zählen
  CHECK(!has("tracker.net.evil"));
  CHECK(!has("net"));
  CHECK(!has(""));
  CHECK_EQ(s.match("x.y.tracker.net", 15), 4);

  DomainSet empty;
  CHECK(!empty.contains("a.com", 5));

  // Limit
  DomainSet lim(10);
  for (int i = 0; i < 20; i++) {
    std::string d = "d" + std::to_string(i) + ".com";
    bool ok = lim.add(d.data(), d.size(), false);
    CHECK_EQ(ok, i < 10);
  }
  CHECK(lim.limitReached());
  CHECK_EQ(lim.size(), 10u);
}

// Vergleich mit einer einfachen Referenz-Implementierung über viele Zufallsdaten.
static void testDomainSetProperty() {
  gTest = "domainset_property";
  std::set<std::string> exact, wild;
  std::vector<std::string> all;
  DomainSet s;
  for (int i = 0; i < 50000; i++) {
    std::string d = randDomain();
    bool w = rng() % 3 == 0;
    (w ? wild : exact).insert(d);
    all.push_back(d);
    s.add(d.data(), d.size(), w);
  }
  s.finalize();
  CHECK_EQ(s.size(), exact.size() + wild.size());
  auto ref = [&](const std::string& n) {
    if (exact.count(n) || wild.count(n)) return true;
    for (size_t i = 0; i < n.size(); i++)
      if (n[i] == '.' && wild.count(n.substr(i + 1))) return true;
    return false;
  };
  int mismatches = 0, hits = 0;
  for (int i = 0; i < 200000; i++) {
    std::string n;
    switch (rng() % 4) {
      case 0: n = all[rng() % all.size()]; break;                          // genau ein Eintrag
      case 1: n = randLabel(1, 8) + "." + all[rng() % all.size()]; break;  // Subdomain
      case 2: n = randDomain(); break;                                     // zufällig
      case 3: {                                                           // Elternteil eines Eintrags
        std::string e = all[rng() % all.size()];
        size_t dot = e.find('.');
        n = e.substr(dot + 1);
        break;
      }
    }
    bool got = s.contains(n.data(), n.size());
    if (got) hits++;
    if (got != ref(n)) mismatches++;
  }
  CHECK_EQ(mismatches, 0);
  std::printf("  (200000 Abfragen, %d Treffer, %d Abweichungen)\n", hits, mismatches);
}

static void testDomainSetFile() {
  gTest = "domainset_file";
  const char* path = "/tmp/dnsb_unit_set.bin";
  DomainSet s;
  for (int i = 0; i < 10000; i++) {
    std::string d = "host" + std::to_string(i) + ".example.org";
    s.add(d.data(), d.size(), i % 2);
  }
  s.finalize();
  FILE* f = std::fopen(path, "wb");
  CHECK(s.save(f));
  std::fclose(f);

  DomainSet l;
  f = std::fopen(path, "rb");
  CHECK(l.load(f));
  std::fclose(f);
  CHECK_EQ(l.size(), s.size());
  CHECK(l.contains("host42.example.org", 18));
  CHECK(l.contains("x.host43.example.org", 20));   // ungerade = wildcard
  CHECK(!l.contains("x.host42.example.org", 20));  // gerade = exakt

  // Abgeschnittene Datei
  std::vector<char> all;
  f = std::fopen(path, "rb");
  char c;
  while (std::fread(&c, 1, 1, f) == 1) all.push_back(c);
  std::fclose(f);
  for (size_t cut : {0ul, 3ul, 8ul, 15ul, all.size() / 2, all.size() - 1}) {
    f = std::fopen(path, "wb");
    std::fwrite(all.data(), 1, cut, f);
    std::fclose(f);
    DomainSet bad;
    f = std::fopen(path, "rb");
    CHECK(!bad.load(f));
    std::fclose(f);
    CHECK_EQ(bad.size(), 0u);
  }
  // Falsche Kennung
  all[0] = 'X';
  f = std::fopen(path, "wb");
  std::fwrite(all.data(), 1, all.size(), f);
  std::fclose(f);
  DomainSet bad;
  f = std::fopen(path, "rb");
  CHECK(!bad.load(f));
  std::fclose(f);
  // Mehr Einträge als erlaubt
  DomainSet small(100);
  all[0] = 'D';
  f = std::fopen(path, "wb");
  std::fwrite(all.data(), 1, all.size(), f);
  std::fclose(f);
  f = std::fopen(path, "rb");
  CHECK(!small.load(f));
  std::fclose(f);
  // Unsortierte Datei wird beim Laden repariert
  uint64_t keys[3] = {domainKey("c.com", 5, false), domainKey("a.com", 5, false),
                      domainKey("c.com", 5, false)};
  f = std::fopen(path, "wb");
  uint32_t ver = 1;
  uint64_t cnt = 3;
  std::fwrite("DNSB", 1, 4, f);
  std::fwrite(&ver, 4, 1, f);
  std::fwrite(&cnt, 8, 1, f);
  std::fwrite(keys, 8, 3, f);
  std::fclose(f);
  DomainSet uns;
  f = std::fopen(path, "rb");
  CHECK(uns.load(f));
  std::fclose(f);
  CHECK_EQ(uns.size(), 2u);
  CHECK(uns.contains("a.com", 5));
  CHECK(uns.contains("c.com", 5));
  std::remove(path);
}

// ---------- Listen ----------

static void parseAll(const std::string& text, DomainSet& s, ListParser& p, size_t chunk) {
  for (size_t i = 0; i < text.size(); i += chunk) p.feed(text.data() + i, std::min(chunk, text.size() - i));
  p.finish();
  s.finalize();
}

static const char* kSampleList =
    "\xEF\xBB\xBF# Kommentar\r\n"
    "! Adblock-Kommentar\n"
    "[Adblock Plus 2.0]\n"
    "127.0.0.1 localhost\n"
    "127.0.0.1 localhost.localdomain\n"
    "::1 localhost ip6-localhost\n"
    "255.255.255.255 broadcasthost\n"
    "0.0.0.0 0.0.0.0\n"
    "0.0.0.0 ads.one.com\r\n"
    "0.0.0.0\tads.two.com   # mit Kommentar\n"
    "0.0.0.0 multi1.com multi2.com\n"
    "127.0.0.1 UPPER.Case.COM\n"
    "||wild.adblock.com^\n"
    "||important.com^$important\n"
    "||thirdparty.com^$third-party\n"
    "@@||exception.com^\n"
    "/regex.*/\n"
    "||path.com/ads^\n"
    "*.star.com\n"
    "plain.domain.com\n"
    "two words.com here\n"
    "0.0.0.0\n"
    "   \n"
    "\n"
    "nodot\n"
    "lastline.com";  // ohne Zeilenumbruch

static void testListParser() {
  gTest = "list_parser";
  DomainSet s;
  ListParser p(s);
  parseAll(kSampleList, s, p, 1u << 20);
  auto has = [&](const char* n) { return s.contains(n, std::strlen(n)); };
  CHECK(has("ads.one.com"));
  CHECK(!has("x.ads.one.com"));
  CHECK(has("ads.two.com"));
  CHECK(has("multi1.com"));
  CHECK(has("multi2.com"));
  CHECK(has("upper.case.com"));
  CHECK(has("wild.adblock.com"));
  CHECK(has("sub.wild.adblock.com"));
  CHECK(has("important.com"));
  CHECK(!has("thirdparty.com"));
  CHECK(!has("exception.com"));
  CHECK(!has("path.com"));
  CHECK(has("star.com"));
  CHECK(has("a.star.com"));
  CHECK(has("plain.domain.com"));
  CHECK(!has("sub.plain.domain.com"));
  CHECK(has("lastline.com"));
  CHECK(!has("localhost.localdomain"));
  CHECK(!has("words.com"));
  CHECK(!has("nodot"));
  CHECK_EQ(p.added(), 10u);
  CHECK_EQ(s.size(), 10u);

  // Das Ergebnis darf nicht davon abhängen, wie die Daten gestückelt ankommen
  for (size_t chunk : {1ul, 2ul, 3ul, 7ul, 13ul, 64ul, 100ul}) {
    DomainSet s2;
    ListParser p2(s2);
    parseAll(kSampleList, s2, p2, chunk);
    CHECK_EQ(p2.added(), p.added());
    CHECK_EQ(s2.size(), s.size());
    CHECK(s2.contains("sub.wild.adblock.com", 20));
    CHECK(s2.contains("lastline.com", 12));
  }

  // Überlange Zeilen werden übersprungen, die nächste Zeile funktioniert
  DomainSet s3;
  ListParser p3(s3);
  std::string longLine = "0.0.0.0 " + std::string(2000, 'a') + ".com\nok.after.com\n";
  parseAll(longLine, s3, p3, 50);
  CHECK(s3.contains("ok.after.com", 12));
  CHECK_EQ(p3.added(), 1u);

  // Liste voll
  DomainSet s4(3);
  ListParser p4(s4);
  parseAll("a.com\nb.com\nc.com\nd.com\ne.com\n", s4, p4, 4);
  CHECK(p4.full());
  CHECK_EQ(s4.size(), 3u);

  // Zufälliger Müll stürzt nicht ab
  for (int i = 0; i < 200; i++) {
    std::string junk(rng() % 5000, 0);
    for (auto& c : junk) c = (char)(rng() % 256);
    DomainSet sj;
    ListParser pj(sj);
    parseAll(junk, sj, pj, 1 + rng() % 300);
  }
}

// ---------- Warteschlange ----------

static void testPendingTable() {
  gTest = "pending_table";
  PendingTable t;
  std::set<int> ids;
  for (size_t i = 0; i < PendingTable::kSlots; i++) {
    int id = t.insert(0x0100007F, 1000, (uint16_t)i, i, 1, 100, (uint8_t)(i * 7));
    CHECK(id >= 0);
    ids.insert(id);
  }
  CHECK_EQ(ids.size(), PendingTable::kSlots);
  CHECK_EQ(t.insert(1, 1, 1, 1, 1, 100, 0), -1);  // voll
  CHECK_EQ(t.inUse(), PendingTable::kSlots);

  int some = *ids.begin();
  const PendingEntry* e = t.find((uint16_t)some);
  CHECK(e != nullptr);
  CHECK(t.find((uint16_t)(some ^ 0x0100)) == nullptr);  // falsches oberes Byte
  t.remove((uint16_t)some);
  CHECK(t.find((uint16_t)some) == nullptr);
  t.remove((uint16_t)some);  // doppelt entfernen ist harmlos
  CHECK_EQ(t.inUse(), PendingTable::kSlots - 1);
  CHECK(t.insert(2, 2, 2, 2, 1, 5000, 9) >= 0);

  CHECK_EQ(t.expire(3000, 4000), 0u);  // Eintrag von 5000 liegt "in der Zukunft": bleibt
  CHECK_EQ(t.expire(4100, 4000), PendingTable::kSlots - 1);  // alle vom Zeitpunkt 100
  CHECK_EQ(t.inUse(), 1u);
  CHECK_EQ(t.expire(9000, 4000), 1u);
  CHECK_EQ(t.inUse(), 0u);
}

// ---------- Filter ----------

static void testFilter() {
  gTest = "filter";
  Filter f;
  auto g = std::make_shared<DomainSet>();
  g->add("ads.com", 7, true);
  g->add("exact.org", 9, false);
  g->finalize();
  f.setGravity(g);
  auto v = [&](const char* n, uint64_t now = 1000) { return f.check(n, std::strlen(n), now); };

  CHECK(v("ads.com") == Verdict::Blocked);
  CHECK(v("x.ads.com") == Verdict::Blocked);
  CHECK(v("exact.org") == Verdict::Blocked);
  CHECK(v("www.exact.org") == Verdict::Forward);
  CHECK(v("google.com") == Verdict::Forward);

  CHECK(f.addUser(UserList::Allow, "X.ADS.COM."));
  CHECK(v("x.ads.com") == Verdict::Allowed);
  CHECK(v("y.x.ads.com") == Verdict::Allowed);
  CHECK(v("ads.com") == Verdict::Blocked);
  CHECK(f.addUser(UserList::Deny, "*.google.com"));
  CHECK(v("google.com") == Verdict::BlockedUser);
  CHECK(v("mail.google.com") == Verdict::BlockedUser);
  CHECK(f.addUser(UserList::Deny, "||facebook.com^"));
  CHECK(v("www.facebook.com") == Verdict::BlockedUser);
  CHECK(f.addUser(UserList::Allow, "google.com"));
  CHECK(v("mail.google.com") == Verdict::Allowed);  // Ausnahme schlägt eigene Sperre

  CHECK(!f.addUser(UserList::Deny, "kein domain"));
  CHECK(!f.addUser(UserList::Deny, ""));
  CHECK(!f.addUser(UserList::Deny, "<script>"));
  CHECK(f.addUser(UserList::Deny, "intranet"));  // ohne Punkt ist bei eigenen Listen ok
  CHECK(v("intranet") == Verdict::BlockedUser);
  CHECK(f.addUser(UserList::Deny, "google.com"));  // doppelt = ok, aber nur einmal drin
  auto deny = f.userList(UserList::Deny);
  CHECK_EQ(deny.size(), 3u);

  CHECK(f.removeUser(UserList::Allow, "google.com"));
  CHECK(!f.removeUser(UserList::Allow, "google.com"));
  CHECK(v("mail.google.com") == Verdict::BlockedUser);

  // Pause
  f.pauseFor(5000, 1000);
  CHECK(f.paused(1000));
  CHECK(v("ads.com", 2000) == Verdict::Forward);
  CHECK(v("google.com", 2000) == Verdict::Forward);
  CHECK(v("x.ads.com", 2000) == Verdict::Allowed);
  CHECK_EQ(f.pauseRemaining(2000), 4000u);
  CHECK(v("ads.com", 6000) == Verdict::Blocked);  // Pause vorbei
  f.pauseFor(0, 1000);
  CHECK_EQ(f.pauseRemaining(999999999), UINT64_MAX);
  f.resume();
  CHECK(!f.paused(1000));

  f.setUserList(UserList::Deny, {"B.com", "a.com", "b.com", "bad entry", "*.c.com"});
  deny = f.userList(UserList::Deny);
  CHECK_EQ(deny.size(), 3u);
  CHECK_EQ(deny[0], "a.com");
  CHECK(v("x.c.com") == Verdict::BlockedUser);
  CHECK(v("google.com") == Verdict::Forward);

  // Liste austauschen, während andere Threads prüfen (darf nie abstürzen)
  std::atomic<bool> stop{false};
  std::atomic<uint64_t> checks{0};
  std::vector<std::thread> ts;
  for (int i = 0; i < 4; i++) {
    ts.emplace_back([&] {
      while (!stop) {
        f.check("x.ads.com", 9, 1000);
        f.check("ads.com", 7, 1000);
        checks++;
      }
    });
  }
  for (int i = 0; i < 300; i++) {
    auto ng = std::make_shared<DomainSet>();
    for (int k = 0; k < 200; k++) {
      std::string d = randDomain();
      ng->add(d.data(), d.size(), true);
    }
    ng->add("ads.com", 7, true);
    ng->finalize();
    f.setGravity(ng);
    if (i % 10 == 0) f.addUser(UserList::Allow, randDomain());
  }
  stop = true;
  for (auto& t : ts) t.join();
  CHECK(checks > 0);
  CHECK(v("ads.com") == Verdict::Blocked);
}

// ---------- Statistik ----------

static void testStats() {
  gTest = "stats";
  Stats s(5);
  for (int i = 0; i < 8; i++) {
    std::string n = "d" + std::to_string(i) + ".com";
    s.record(n.c_str(), 1, 0, i % 2 ? Verdict::Blocked : Verdict::Forward, 1000 + (uint64_t)i);
  }
  auto r = s.recent(100, false);
  CHECK_EQ(r.size(), 5u);
  CHECK_EQ(std::string(r[0].name), "d7.com");  // neueste zuerst
  CHECK_EQ(std::string(r[4].name), "d3.com");
  auto rb = s.recent(100, true);
  CHECK_EQ(rb.size(), 3u);  // d7, d5, d3
  CHECK_EQ(s.recent(2, false).size(), 2u);
  Counters c = s.counters();
  CHECK_EQ(c.total, 8u);
  CHECK_EQ(c.blocked, 4u);
  CHECK_EQ(c.forwarded, 4u);

  // Stunden-Verlauf
  Stats h(10);
  const uint64_t H = 3600000;
  h.record("a.com", 1, 0, Verdict::Blocked, 0);
  h.record("a.com", 1, 0, Verdict::Forward, H * 2 + 5);
  h.record("a.com", 1, 0, Verdict::Forward, H * 2 + 6);
  auto hr = h.hourly(H * 2 + 10);
  CHECK_EQ(hr.size(), 24u);
  CHECK_EQ(hr[23].total, 2u);
  CHECK_EQ(hr[22].total, 0u);
  CHECK_EQ(hr[21].total, 1u);
  CHECK_EQ(hr[21].blocked, 1u);
  // 25 Stunden später ist alles alte vergessen
  h.record("b.com", 1, 0, Verdict::Forward, H * 27);
  hr = h.hourly(H * 27);
  uint32_t sum = 0;
  for (auto& b : hr) sum += b.total;
  CHECK_EQ(sum, 1u);

  // Top-Liste bleibt begrenzt und behält häufige Domains
  Stats t(10);
  for (int i = 0; i < 50; i++) t.record("oft.com", 1, 0, Verdict::Blocked, 1);
  for (int i = 0; i < 5000; i++) {
    std::string n = "selten" + std::to_string(i) + ".com";
    t.record(n.c_str(), 1, 0, Verdict::Blocked, 1);
  }
  auto tb = t.topBlocked(10);
  CHECK(!tb.empty());
  CHECK_EQ(tb[0].first, "oft.com");
  CHECK(tb.size() <= 10);
  t.reset();
  CHECK_EQ(t.counters().total, 0u);
  CHECK(t.recent(10, false).empty());
  CHECK(t.topBlocked(10).empty());

  // Fehler zählen nicht als weitergeleitet
  Stats e(4);
  e.record("x?y.com", 1, 0, Verdict::Error, 1);
  CHECK_EQ(e.counters().errors, 1u);
  CHECK_EQ(e.counters().forwarded, 0u);
  CHECK(e.topQueried(10).empty());
}

// ---------- JSON / Formulare ----------

static void testJson() {
  gTest = "json";
  CHECK_EQ(jsonStr("abc"), "\"abc\"");
  CHECK_EQ(jsonStr("a\"b\\c"), "\"a\\\"b\\\\c\"");
  CHECK_EQ(jsonStr("<script>&"), "\"\\u003cscript\\u003e\\u0026\"");
  CHECK_EQ(jsonStr(std::string("\x01\n", 2)), "\"\\u0001\\n\"");
  CHECK_EQ(urlDecode("a+b%20c%2Fd"), "a b c/d");
  CHECK_EQ(urlDecode("100%"), "100%");
  CHECK_EQ(urlDecode("%zz%4"), "%zz%4");
  CHECK_EQ(urlDecode("%41%42"), "AB");
  std::map<std::string, std::string> m;
  parseForm("a=1&b=x%20y&flag&=leer&c=", m);
  CHECK_EQ(m["a"], "1");
  CHECK_EQ(m["b"], "x y");
  CHECK(m.count("flag"));
  CHECK_EQ(m["c"], "");
  m.clear();
  parseForm("", m);
  CHECK(m.empty());
  parseForm("&&&", m);
  CHECK(m.empty());
}

// ---------- Web-API ----------

static HttpRequest req(const std::string& method, const std::string& path,
                       std::map<std::string, std::string> params = {}, bool header = true) {
  HttpRequest r;
  r.method = method;
  r.path = path;
  r.params = std::move(params);
  if (header && method == "POST") r.headers["x-dnsb"] = "1";
  return r;
}

static void testApi() {
  gTest = "api";
  Filter f;
  Stats s(50);
  auto g = std::make_shared<DomainSet>();
  g->add("ads.com", 7, true);
  g->finalize();
  f.setGravity(g);
  std::vector<std::string> sources = {"https://a.example/list.txt"};
  int updates = 0;
  int changed = 0;
  ApiHooks h;
  h.systemJson = [] { return std::string("{\"x\":1}"); };
  h.updateJson = [] { return std::string("{}"); };
  h.upstream = [] { return std::string("9.9.9.9:53"); };
  h.triggerUpdate = [&] { updates++; };
  h.getSources = [&] { return sources; };
  h.setSources = [&](const std::vector<std::string>& v) {
    sources = v;
    return true;
  };
  h.userListChanged = [&](UserList) { changed++; };
  Api api(f, s, h);

  auto r = api.handle(req("GET", "/"), 1);
  CHECK_EQ(r.code, 200);
  CHECK(r.type.find("text/html") == 0);
  CHECK(r.body.find("DNS-Blocker") != std::string::npos);

  r = api.handle(req("GET", "/api/status"), 1);
  CHECK_EQ(r.code, 200);
  CHECK(r.body.find("\"gravity\":1") != std::string::npos);
  CHECK(r.body.find("\"hourly\":[[") != std::string::npos);

  // Ohne Schutz-Header keine Änderungen
  r = api.handle(req("POST", "/api/pause", {{"minutes", "5"}}, false), 1000);
  CHECK_EQ(r.code, 403);
  CHECK(!f.paused(1000));
  r = api.handle(req("POST", "/api/pause", {{"minutes", "5"}}), 1000);
  CHECK_EQ(r.code, 200);
  CHECK_EQ(f.pauseRemaining(1000), 300000u);
  r = api.handle(req("POST", "/api/pause", {{"minutes", "abc"}}), 1000);
  CHECK_EQ(r.code, 400);
  r = api.handle(req("POST", "/api/pause", {{"minutes", "999999"}}), 1000);  // wird begrenzt
  CHECK_EQ(f.pauseRemaining(1000), 24u * 60 * 60000);
  r = api.handle(req("POST", "/api/resume"), 1000);
  CHECK(!f.paused(1000));

  // Eigene Listen
  r = api.handle(req("POST", "/api/allow", {{"action", "add"}, {"domain", "X.Ads.Com"}}), 1);
  CHECK_EQ(r.code, 200);
  CHECK(r.body.find("\"x.ads.com\"") != std::string::npos);
  CHECK_EQ(changed, 1);
  r = api.handle(req("POST", "/api/allow", {{"action", "add"}, {"domain", "<b>"}}), 1);
  CHECK_EQ(r.code, 400);
  r = api.handle(req("POST", "/api/allow", {{"action", "remove"}, {"domain", "nicht.da"}}), 1);
  CHECK_EQ(r.code, 404);
  r = api.handle(req("POST", "/api/allow", {{"action", "kaputt"}}), 1);
  CHECK_EQ(r.code, 400);
  r = api.handle(req("GET", "/api/allow"), 1);
  CHECK(r.body.find("x.ads.com") != std::string::npos);

  // Domain prüfen
  r = api.handle(req("GET", "/api/check", {{"domain", "foo.ads.com"}}), 1);
  CHECK(r.body.find("\"verdict\":\"blocked\"") != std::string::npos);
  CHECK(r.body.find("\"list_match\":\"ads.com\"") != std::string::npos);
  r = api.handle(req("GET", "/api/check", {{"domain", "x.ads.com"}}), 1);
  CHECK(r.body.find("\"verdict\":\"allowed\"") != std::string::npos);
  r = api.handle(req("GET", "/api/check", {{"domain", "a b"}}), 1);
  CHECK_EQ(r.code, 400);

  // Listen-Adressen
  r = api.handle(req("POST", "/api/sources", {{"urls", " https://x.org/a.txt \r\n\nhttp://y.org/b\n"}}), 1);
  CHECK_EQ(r.code, 200);
  CHECK_EQ(sources.size(), 2u);
  CHECK_EQ(sources[0], "https://x.org/a.txt");
  r = api.handle(req("POST", "/api/sources", {{"urls", "javascript:alert(1)"}}), 1);
  CHECK_EQ(r.code, 400);
  r = api.handle(req("POST", "/api/sources", {{"urls", "https://x.org/a b"}}), 1);
  CHECK_EQ(r.code, 400);
  std::string many;
  for (int i = 0; i < 11; i++) many += "https://x.org/" + std::to_string(i) + "\n";
  r = api.handle(req("POST", "/api/sources", {{"urls", many}}), 1);
  CHECK_EQ(r.code, 400);
  CHECK_EQ(sources.size(), 2u);

  r = api.handle(req("POST", "/api/update"), 1);
  CHECK_EQ(updates, 1);

  // Log enthält gefährliche Zeichen nur maskiert
  s.record("a?b.com", 1, 0x0100007F, Verdict::Error, 5);
  s.record("ads.com", 65, 0x0100007F, Verdict::Blocked, 6);
  r = api.handle(req("GET", "/api/log", {{"limit", "10"}}), 10);
  CHECK(r.body.find("\"q\":\"HTTPS\"") != std::string::npos);
  CHECK(r.body.find("\"c\":\"127.0.0.1\"") != std::string::npos);
  r = api.handle(req("GET", "/api/log", {{"blocked", "1"}}), 10);
  CHECK(r.body.find("a?b.com") == std::string::npos);

  // Protokoll "nur Neues ab Zeitpunkt" (die Weboberfläche holt so nur neue Einträge)
  s.record("alt.example.com", 1, 0, Verdict::Forward, 100);
  s.record("neu.example.com", 1, 0, Verdict::Forward, 200);
  r = api.handle(req("GET", "/api/log", {{"since", "150"}}), 300);
  CHECK(r.body.find("neu.example.com") != std::string::npos);
  CHECK(r.body.find("alt.example.com") == std::string::npos);
  r = api.handle(req("GET", "/api/log", {{"since", "200"}}), 300);  // gleicher Zeitpunkt zählt mit
  CHECK(r.body.find("neu.example.com") != std::string::npos);
  r = api.handle(req("GET", "/api/log", {{"since", "201"}}), 300);
  CHECK(r.body == "{\"entries\":[]}");
  for (const char* bad : {"abc", "-5", "1e9", "99999999999999999999", ""}) {
    r = api.handle(req("GET", "/api/log", {{"since", bad}}), 300);  // Unsinn wird ignoriert
    CHECK(r.body.find("alt.example.com") != std::string::npos);
  }

  r = api.handle(req("GET", "/api/gibtsnicht"), 1);
  CHECK_EQ(r.code, 404);
  r = api.handle(req("DELETE", "/api/status"), 1);
  CHECK_EQ(r.code, 405);
  r = api.handle(req("POST", "/api/status"), 1);
  CHECK_EQ(r.code, 404);
  r = api.handle(req("GET", "/etc/passwd"), 1);
  CHECK_EQ(r.code, 404);
}

// ---------- Listen-Update ----------

static void testUpdater() {
  gTest = "updater";
  const std::string path = "/tmp/dnsb_unit_upd.bin";
  std::remove(path.c_str());
  std::map<std::string, std::pair<int, std::string>> web = {
      {"u1", {200, "0.0.0.0 one.com\n0.0.0.0 two.com\n"}},
      {"u2", {200, "||three.com^\n"}},
      {"down", {503, ""}},
      {"empty", {200, "# nur Kommentar\n"}},
  };
  Fetcher fetch = [&](const std::string& url, const ChunkSink& sink, std::string& err) {
    auto it = web.find(url);
    if (it == web.end()) {
      err = "nicht erreichbar";
      return -1;
    }
    const std::string& body = it->second.second;
    for (size_t i = 0; i < body.size(); i += 3) sink(body.data() + i, std::min<size_t>(3, body.size() - i));
    return it->second.first;
  };
  Filter f;
  Updater u(f, fetch, 1000, path);
  CHECK(!u.loadSaved());  // noch keine Datei

  CHECK(u.runOnce({"u1", "u2"}));
  CHECK_EQ(f.gravitySize(), 3u);
  CHECK(f.check("x.three.com", 11, 1) == Verdict::Blocked);
  CHECK(u.statusJson().find("Fertig: 3 Domains") != std::string::npos);

  // Eine Liste fällt aus: alte Liste bleibt
  web["u1"].second = "0.0.0.0 neu.com\n";
  CHECK(!u.runOnce({"u1", "down"}));
  CHECK_EQ(f.gravitySize(), 3u);
  CHECK(f.check("one.com", 7, 1) == Verdict::Blocked);
  CHECK(u.statusJson().find("alte Liste bleibt") != std::string::npos);
  CHECK(!u.runOnce({"empty"}));
  CHECK(!u.runOnce({"gibtsnicht"}));
  CHECK(!u.runOnce({}));
  CHECK_EQ(f.gravitySize(), 3u);

  // Nach Neustart: gespeicherte Liste laden
  Filter f2;
  Updater u2(f2, fetch, 1000, path);
  CHECK(u2.loadSaved());
  CHECK_EQ(f2.gravitySize(), 3u);
  CHECK(f2.check("two.com", 7, 1) == Verdict::Blocked);

  // Ohne alte Liste wird auch ein Teilerfolg genommen
  Filter f3;
  Updater u3(f3, fetch, 1000, path + "3");
  CHECK(u3.runOnce({"u2", "down"}));
  CHECK_EQ(f3.gravitySize(), 1u);

  // Limit
  Filter f4;
  Updater u4(f4, fetch, 1, path + "4");
  CHECK(u4.runOnce({"u1", "u2"}));  // u1 füllt das Limit, u2 passt nicht mehr rein
  CHECK_EQ(f4.gravitySize(), 1u);
  CHECK(u4.statusJson().find("nicht alle") == std::string::npos);
  CHECK(u4.statusJson().find("Limit") != std::string::npos);

  // Eine Liste dauerhaft kaputt: normal bleibt die alte, bei veralteter Liste wird übernommen
  {
    Filter f7;
    Updater u7(f7, fetch, 1000, path + "7");
    web["u1"].second = "0.0.0.0 one.com\n";
    CHECK(u7.runOnce({"u1"}));
    web["u1"].second = "0.0.0.0 neu7.com\n";
    CHECK(!u7.runOnce({"u1", "down"}));
    CHECK(f7.check("one.com", 7, 1) == Verdict::Blocked);
    CHECK(u7.runOnce({"u1", "down"}, true));
    CHECK(f7.check("neu7.com", 8, 1) == Verdict::Blocked);
    CHECK(u7.statusJson().find("nicht alle") != std::string::npos);
    std::remove((path + "7").c_str());
    web["u1"].second = "0.0.0.0 one.com\n0.0.0.0 two.com\n";
  }

  // Unveränderte Liste: kein Austausch, kein neues Schreiben in den Flash
  {
    Filter f6;
    Updater u6(f6, fetch, 1000, path + "6");
    web["u1"].second = "0.0.0.0 one.com\n0.0.0.0 two.com\n";
    CHECK(u6.runOnce({"u1"}));
    auto g1 = f6.gravity();
    CHECK(u6.statusJson().find("unverändert") == std::string::npos);
    CHECK(u6.runOnce({"u1"}));  // gleicher Inhalt
    CHECK(f6.gravity().get() == g1.get());
    CHECK(u6.statusJson().find("Fertig: 2 Domains (unverändert)") != std::string::npos);
    std::remove((path + "6").c_str());  // Datei weg -> muss trotz gleichem Inhalt neu schreiben
    CHECK(u6.runOnce({"u1"}));
    FILE* chk = std::fopen((path + "6").c_str(), "rb");
    CHECK(chk != nullptr);
    if (chk) std::fclose(chk);
    CHECK(u6.statusJson().find("unverändert") == std::string::npos);
    web["u1"].second = "0.0.0.0 one.com\n0.0.0.0 three.com\n";  // geänderter Inhalt
    CHECK(u6.runOnce({"u1"}));
    CHECK(f6.gravity().get() != g1.get());
    CHECK(f6.check("three.com", 9, 1) == Verdict::Blocked);
    CHECK(f6.check("two.com", 7, 1) == Verdict::Forward);
    std::remove((path + "6").c_str());
  }

  // Zeitplan: nachts um 4 Uhr, spätestens nach 36 Stunden
  {
    const int64_t H = 3600, now = 1800000000;
    CHECK(updateDue(now, 0, 15, 4));              // noch nie aktualisiert -> sofort
    CHECK(!updateDue(now, now - 2 * H, 4, 4));    // gerade erst (z. B. von Hand) -> nicht nochmal
    CHECK(updateDue(now, now - 13 * H, 4, 4));    // nachts um 4, letztes Update gestern
    CHECK(updateDue(now, now - 9 * H, 4, 4));     // letztes Update gestern Abend um 19 Uhr -> trotzdem nachts
    CHECK(!updateDue(now, now - 30 * 60, 4, 4));  // gerade eben um 4:05 schon gelaufen -> nicht doppelt
    CHECK(!updateDue(now, now - 20 * H, 15, 4));  // nachmittags: warten bis zur Nacht
    CHECK(!updateDue(now, now - 35 * H, 15, 4));
    CHECK(updateDue(now, now - 36 * H, 15, 4));   // ESP war nachts aus -> spätestens jetzt
    CHECK(!updateDue(now, now - 23 * H, 3, 4));   // 3 Uhr ist nicht 4 Uhr
  }

  // Zwei Updates gleichzeitig: nur eins läuft
  std::atomic<int> started{0};
  Fetcher slow = [&](const std::string&, const ChunkSink& sink, std::string&) {
    started++;
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    sink("a.com\n", 6);
    return 200;
  };
  Filter f5;
  Updater u5(f5, slow, 100, path + "5");
  std::thread t1([&] { u5.runOnce({"x"}); });
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  CHECK(u5.running());
  CHECK(!u5.runOnce({"x"}));
  t1.join();
  CHECK_EQ(started.load(), 1);
  CHECK(!u5.running());

  for (auto p : {path, path + "3", path + "4", path + "5"}) std::remove(p.c_str());
}


// ---------- Selbstüberwachung ----------

static void testHealthMonitor() {
  gTest = "health_monitor";
  HealthConfig c;  // Standardwerte wie auf dem ESP
  const uint32_t okHeap = 100000, lowHeap = 1000;
  using R = RestartReason;

  // Normalbetrieb über 24 Stunden (simuliert): nie ein Neustart
  {
    HealthMonitor h(c);
    uint64_t beats = 0;
    int restarts = 0;
    for (uint64_t t = 0; t < 24ULL * 3600 * 1000; t += 1000) {
      beats += 5;
      int st = h.selfTestDue(t, true) ? 1 : -1;
      if (h.tick(t, true, st, beats, okHeap) != R::None) restarts++;
    }
    CHECK_EQ(restarts, 0);
    CHECK_EQ(h.selfTestsOk(), 24u * 3600 / 30 + 1);
  }
  // Schonfrist: in der ersten Minute nie, danach sofort
  {
    HealthMonitor h(c);
    for (uint64_t t = 0; t < 60000; t += 1000) CHECK(h.tick(t, true, 0, 0, lowHeap) == R::None);
    CHECK(h.tick(60000, true, 0, 0, lowHeap) != R::None);
  }
  // DNS-Schleife hängt (Lebenszeichen bleibt stehen)
  {
    HealthMonitor h(c);
    uint64_t beats = 0;
    R r = R::None;
    uint64_t t = 0;
    for (; t < 120000 && r == R::None; t += 1000) {
      if (t < 70000) beats++;  // ab 70 s hängt sie
      r = h.tick(t, true, -1, beats, okHeap);
    }
    CHECK(r == R::UdpLoopStalled);
    CHECK(t - 1000 >= 70000 + 14000 && t - 1000 <= 70000 + 16000);
  }
  // Selbsttest: 2 Fehler + 1 ok = kein Neustart, 3 Fehler in Folge = Neustart
  {
    HealthMonitor h(c);
    uint64_t b = 0;
    for (uint64_t t = 0; t <= 60000; t += 1000) h.tick(t, true, -1, ++b, okHeap);
    CHECK(h.tick(61000, true, 0, ++b, okHeap) == R::None);
    CHECK(h.tick(62000, true, 0, ++b, okHeap) == R::None);
    CHECK(h.tick(63000, true, 1, ++b, okHeap) == R::None);
    CHECK(h.tick(64000, true, 0, ++b, okHeap) == R::None);
    CHECK(h.tick(65000, true, 0, ++b, okHeap) == R::None);
    CHECK(h.tick(66000, true, 0, ++b, okHeap) == R::SelfTestFailed);
    CHECK_EQ(h.selfTestsFailed(), 5u);
  }
  // Selbsttest zählt nicht, solange das WLAN weg ist
  {
    HealthMonitor h(c);
    uint64_t b = 0;
    for (uint64_t t = 0; t <= 60000; t += 1000) h.tick(t, true, -1, ++b, okHeap);
    h.tick(61000, true, 0, ++b, okHeap);
    h.tick(62000, true, 0, ++b, okHeap);
    h.tick(63000, true, 0, ++b, okHeap);  // -> Neustart, aber schauen wir:
    HealthMonitor h2(c);
    for (uint64_t t = 0; t <= 60000; t += 1000) h2.tick(t, false, -1, ++b, okHeap);
    CHECK(!h2.selfTestDue(61000, false));
    CHECK(h2.selfTestDue(61000, true));
  }
  // WLAN 15 Minuten weg -> Neustart; kurz da gewesen setzt die Uhr zurück
  {
    HealthMonitor h(c);
    uint64_t b = 0;
    R r = R::None;
    uint64_t t = 0;
    for (; t < 14 * 60000; t += 1000) r = h.tick(t, false, -1, ++b, okHeap);
    CHECK(r == R::None);
    h.tick(t, true, -1, ++b, okHeap);  // kurz verbunden
    uint64_t lost = t + 1000;
    for (t = lost; t < lost + 14 * 60000; t += 1000) r = h.tick(t, false, -1, ++b, okHeap);
    CHECK(r == R::None);
    for (; t <= lost + 15 * 60000 + 1000 && r == R::None; t += 1000) r = h.tick(t, false, -1, ++b, okHeap);
    CHECK(r == R::WifiDown);
  }
  // Wenig RAM: kurze Spitzen sind ok, eine Minute dauerhaft nicht
  {
    HealthMonitor h(c);
    uint64_t b = 0;
    for (uint64_t t = 0; t <= 60000; t += 1000) h.tick(t, true, -1, ++b, okHeap);
    R r = R::None;
    for (uint64_t t = 61000; t < 61000 + 59000; t += 1000) r = h.tick(t, true, -1, ++b, lowHeap);
    CHECK(r == R::None);
    h.tick(120000, true, -1, ++b, okHeap);  // erholt
    for (uint64_t t = 121000; t < 121000 + 59000; t += 1000) r = h.tick(t, true, -1, ++b, lowHeap);
    CHECK(r == R::None);
    r = h.tick(121000 + 60000, true, -1, ++b, lowHeap);
    CHECK(r == R::LowMemory);
  }
  // reset() = wie frisch gestartet (Schonfrist gilt wieder)
  {
    HealthMonitor h(c);
    for (uint64_t t = 0; t <= 80000; t += 1000) h.tick(t, true, 0, 0, okHeap);
    h.reset();
    CHECK(h.tick(90000, true, 0, 0, okHeap) == R::None);
    CHECK_EQ(h.selfTestsFailed(), 1u);
  }
  CHECK(std::string(restartReasonText(R::WifiDown)).find("WLAN") != std::string::npos);
}

// Echter Selbsttest gegen einen echten DNS-Server auf dem PC
static void testSelfTestReal() {
  gTest = "selftest_real";
  Filter f;
  Stats st(10);
  ServerConfig cfg;
  cfg.port = (uint16_t)(20000 + randomU32() % 20000);
  cfg.bindIp = htonl(INADDR_LOOPBACK);
  sockaddr_in up;
  parseHostPort("127.0.0.1:9", 53, up);  // Upstream wird nie gebraucht
  cfg.upstreams.push_back(up);
  DnsServer srv(f, st, cfg);
  CHECK(srv.open());
  std::atomic<bool> stop{false};
  std::thread t([&] { srv.runUdp(stop); });
  uint32_t lo = htonl(INADDR_LOOPBACK);

  uint64_t b0 = srv.udpBeats();
  std::this_thread::sleep_for(std::chrono::milliseconds(500));
  CHECK(srv.udpBeats() > b0);  // Lebenszeichen läuft
  for (int i = 0; i < 20; i++) CHECK(dnsSelfTest(lo, cfg.port, 1000));
  CHECK_EQ(st.counters().total, 0u);  // Selbsttest landet nicht in der Statistik

  // Eigene Sperre auf den Selbsttest-Namen ändert nichts
  f.addUser(UserList::Allow, kSelfTestName);
  CHECK(dnsSelfTest(lo, cfg.port, 1000));
  // Hänger simulieren: Selbsttest schlägt fehl, Lebenszeichen steht
  srv.stallForTest(1500);
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  uint64_t b1 = srv.udpBeats();
  uint64_t t0 = monoMs();
  CHECK(!dnsSelfTest(lo, cfg.port, 500));
  uint64_t took = monoMs() - t0;
  CHECK(took >= 450 && took < 1000);  // Zeitlimit wird eingehalten
  CHECK_EQ(srv.udpBeats(), b1);
  std::this_thread::sleep_for(std::chrono::milliseconds(1200));
  CHECK(srv.udpBeats() > b1);  // erholt sich danach
  // Antwort auf die alte Anfrage darf nicht als neue gelten: nächster Test frisch ok
  CHECK(dnsSelfTest(lo, cfg.port, 1000));

  stop = true;
  t.join();
  srv.close();
  // Kein Server mehr da -> fehlgeschlagen, ohne zu hängen
  t0 = monoMs();
  CHECK(!dnsSelfTest(lo, cfg.port, 300));
  CHECK(monoMs() - t0 < 1000);
}

// ---------- Client-Adressen (IPv4/IPv6) ----------

static void testNetAddr() {
  gTest = "net_addr";
  ClientAddr a = ClientAddr::v4(htonl(0xC0A8B201), htons(5353));
  CHECK_EQ(formatClient(a), "192.168.178.1");
  sockaddr_storage ss;
  socklen_t l = toSockaddr(a, ss);
  CHECK_EQ(l, (socklen_t)sizeof(sockaddr_in));
  CHECK(fromSockaddr((sockaddr*)&ss) == a);
  sockaddr_in6 s6{};
  s6.sin6_family = AF_INET6;
  s6.sin6_port = htons(53);
  inet_pton(AF_INET6, "fd00:1234:5678::53", &s6.sin6_addr);
  ClientAddr b = fromSockaddr((sockaddr*)&s6);
  CHECK_EQ(b.family, 6);
  CHECK_EQ(formatClient(b), "fd00:1234:5678::53");
  l = toSockaddr(b, ss);
  CHECK_EQ(l, (socklen_t)sizeof(sockaddr_in6));
  CHECK(fromSockaddr((sockaddr*)&ss) == b);
  CHECK(!(a == b));
  // Warteschlange merkt sich IPv6-Absender vollständig
  PendingTable t;
  int id = t.insert(b, 77, 1, 28, 0, 5);
  CHECK(id >= 0);
  const PendingEntry* e = t.find((uint16_t)id);
  CHECK(e && e->client == b && e->origId == 77);
  // Log zeigt IPv6-Absender
  Stats s(4);
  s.record("x.example.com", 1, b, Verdict::Forward, 1);
  CHECK_EQ(formatClient(s.recent(1, false)[0].client), "fd00:1234:5678::53");
}

// ---------- Signal-Domains ----------

static void testCanary() {
  gTest = "canary";
  auto c = [](const char* n) { return isCanaryDomain(n, std::strlen(n)); };
  CHECK(c("use-application-dns.net"));
  CHECK(c("mask.icloud.com"));
  CHECK(c("mask-h2.icloud.com"));
  CHECK(c("x.use-application-dns.net"));
  CHECK(!c("application-dns.net"));
  CHECK(!c("xuse-application-dns.net"));
  CHECK(!c("icloud.com"));
  CHECK(!c("www.icloud.com"));
  CHECK(!c("mask.icloud.com.evil"));
  CHECK(!c(""));
}

// ---------- Minutenfenster, Warteschlange, Host-Prüfung, Firmware-Bewährung ----------

static void testHardening() {
  gTest = "hardening";
  MinuteWindow w;
  CHECK_EQ(w.update(0, 0), 0u);
  CHECK_EQ(w.update(5000, 3), 3u);
  CHECK_EQ(w.update(5100, 4), 4u);
  CHECK_EQ(w.update(10000, 0), 0u);  // zurückgesetzt: nie riesig
  CHECK_EQ(w.update(15000, 2), 2u);
  for (uint64_t t = 20000; t <= 200000; t += 5000) w.update(t, 100);
  CHECK_EQ(w.update(205000, 100), 0u);  // alte Zuwächse fallen nach ~60 s heraus
  CHECK_EQ(w.update(205100, 107), 7u);

  // Nach einem Wechsel zählen Einträge an den alten Hauptserver nicht gegen den neuen
  PendingTable t;
  int a = t.insert(1, 1, 1, 1, 1, 100, 0);  // Hauptserver 0
  (void)a;
  size_t misses = 99;
  CHECK_EQ(t.expire(5000, 4000, 1, &misses), 1u);  // unbeantwortet (Statistik) ...
  CHECK_EQ(misses, 0u);                             // ... aber kein Aussetzer von Server 1
  t.insert(1, 1, 1, 1, 1, 100, 0);
  CHECK_EQ(t.expire(5000, 4000, 0, &misses), 1u);
  CHECK_EQ(misses, 1u);

  // Volle Tabelle: beantwortete Einträge werden verdrängt, unbeantwortete nicht
  PendingTable f;
  std::vector<int> ids;
  for (size_t i = 0; i < PendingTable::kSlots; i++) ids.push_back(f.insert(1, 1, 1, 1, 1, 100 + i, 0));
  int ev = 7;
  CHECK_EQ(f.insert(ClientAddr::v4(2, 2), 2, 2, 1, 9000, 5, nullptr, 0, 0, &ev), -1);
  CHECK_EQ(ev, -1);
  f.markAnswered((uint16_t)ids[10]);
  f.markAnswered((uint16_t)ids[3]);  // der ältere von beiden
  int got = f.insert(ClientAddr::v4(2, 2), 2, 2, 1, 9000, 5, nullptr, 0, 1, &ev);
  CHECK(got >= 0);
  CHECK_EQ(ev, 0);
  CHECK(f.find((uint16_t)ids[3]) == nullptr);
  CHECK(f.find((uint16_t)ids[10]) != nullptr);
  CHECK_EQ(f.inUse(), PendingTable::kSlots);

  // Host-Header
  for (const char* h : {"", "192.168.178.253", "192.168.178.253:80", "[fe80::1]:80", "dnsblocker", "DnsBlocker.local",
                        "dnsblocker.fritz.box.", "dnsblocker.lan:80"})
    CHECK(hostAllowed(h, "dnsblocker"));
  for (const char* h : {"evil.com", "dnsblocker.evil.com", "xdnsblocker", "192.168.178.253.nip.io", "1.2.3.4.5",
                        "localhost.evil.com"})
    CHECK(!hostAllowed(h, "dnsblocker"));

  // Firmware-Bewährung
  FirmwareCheck c;
  c.dnsStarted = true;
  c.wifiConnected = true;
  c.uptimeMs = 60000;
  c.selfTestsOk = 3;
  c.forwardingOk = true;
  CHECK(checkFirmware(c) == FirmwareVerdict::Wait);  // noch zu früh
  c.uptimeMs = 90000;
  CHECK(checkFirmware(c) == FirmwareVerdict::Confirm);
  c.updateRunning = true;
  CHECK(checkFirmware(c) == FirmwareVerdict::Wait);  // erst nach dem Listen-Update
  c.updateRunning = false;
  c.consecutiveFails = 1;
  CHECK(checkFirmware(c) == FirmwareVerdict::Wait);
  c.consecutiveFails = 0;
  c.forwardingOk = false;
  CHECK(checkFirmware(c) == FirmwareVerdict::Wait);
  c.uptimeMs = 10 * 60000;
  CHECK(checkFirmware(c) == FirmwareVerdict::Rollback);  // leitet nie weiter
  c.wifiConnected = false;
  CHECK(checkFirmware(c) == FirmwareVerdict::Wait);  // ohne WLAN nicht urteilen
  c.wifiConnected = true;
  c.updateRunning = true;
  CHECK(checkFirmware(c) == FirmwareVerdict::Wait);  // Update läuft: 15 Min
  c.uptimeMs = 15 * 60000;
  CHECK(checkFirmware(c) == FirmwareVerdict::Rollback);
  FirmwareCheck d;
  d.uptimeMs = 30000;
  CHECK(checkFirmware(d) == FirmwareVerdict::Rollback);  // DNS-Server ging nicht auf

  // Abstürze in Folge
  CHECK_EQ(nextCrashStreak(2, true, BootKind::Crash), 3u);
  CHECK_EQ(nextCrashStreak(0, true, BootKind::HealthRestart), 1u);
  CHECK_EQ(nextCrashStreak(5, true, BootKind::Other), 0u);
  CHECK_EQ(nextCrashStreak(5, true, BootKind::PowerOn), 0u);
  CHECK_EQ(nextCrashStreak(5, false, BootKind::Crash), 0u);

  // Doppelte Einträge zwischen Listen belegen keinen Platz
  DomainSet s(10);
  Filter dummy;
  for (int i = 0; i < 6; i++) {
    std::string n = "a" + std::to_string(i) + ".com";
    s.add(n.data(), n.size(), true);
  }
  s.finalize();
  for (int i = 0; i < 10; i++) {  // 6 davon doppelt, 4 neu
    std::string n = "a" + std::to_string(i) + ".com";
    CHECK(s.add(n.data(), n.size(), true));
  }
  s.finalize();
  CHECK_EQ(s.size(), 10u);
  CHECK(!s.limitReached());
  CHECK(s.contains("x.a9.com", 8));
}

// Echte Anfrage über den Server (mit Weiterleitung an einen Mini-Upstream)
static void testProbe() {
  gTest = "probe";
  int up = socket(AF_INET, SOCK_DGRAM, 0);
  sockaddr_in ua{};
  ua.sin_family = AF_INET;
  ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  CHECK(bind(up, (sockaddr*)&ua, sizeof(ua)) == 0);
  socklen_t ul = sizeof(ua);
  getsockname(up, (sockaddr*)&ua, &ul);
  std::atomic<bool> stop{false};
  std::thread upstream([&] {
    timeval tv{0, 100000};
    setsockopt(up, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t b[512];
    while (!stop) {
      sockaddr_in from;
      socklen_t fl = sizeof(from);
      ssize_t n = recvfrom(up, b, sizeof(b), 0, (sockaddr*)&from, &fl);
      if (n < 12) continue;
      Question q;
      if (parseQuestion(b, (size_t)n, q, false) != ParseResult::Ok) continue;
      uint8_t out[512];
      size_t len = buildBlockedResponse(b, q, out, sizeof(out), 60);
      if (std::string(q.name) == "kaputt.example") out[3] = (uint8_t)((out[3] & 0xF0) | kRcodeServFail);
      sendto(up, out, len, 0, (sockaddr*)&from, fl);
    }
  });
  Filter f;
  Stats st(10);
  ServerConfig cfg;
  cfg.port = (uint16_t)(20000 + randomU32() % 20000);
  cfg.bindIp = htonl(INADDR_LOOPBACK);
  cfg.upstreams.push_back(ua);
  DnsServer srv(f, st, cfg);
  CHECK(srv.open());
  std::thread t([&] { srv.runUdp(stop); });
  uint32_t lo = htonl(INADDR_LOOPBACK);
  CHECK(dnsProbe(lo, cfg.port, "example.com", 1500));
  CHECK(!dnsProbe(lo, cfg.port, "kaputt.example", 800));  // SERVFAIL ist kein Erfolg
  CHECK(!dnsProbe(lo, cfg.port, "a..b", 200));
  stop = true;
  t.join();
  upstream.join();
  srv.close();
  close(up);
}

// ---------- Status-LED ----------

static void testStatusLed() {
  gTest = "status_led";
  using S = LedState;
  LedInputs ok;
  ok.uptimeMs = 3600000;
  ok.gravitySize = 200000;
  CHECK(ledState(ok) == S::Off);
  // Im Normalbetrieb ist die LED zu jedem Zeitpunkt wirklich aus
  bool anyLight = false;
  for (uint64_t t = 0; t < 10000; t += 37) anyLight |= ledColor(S::Off, t, 255) != Rgb{};
  CHECK(!anyLight);

  LedInputs w = ok;
  w.wifiConnected = false;
  w.wifiDownForMs = 3000;
  CHECK(ledState(w) == S::Off);  // kurzer Aussetzer: nichts anzeigen
  w.wifiDownForMs = 6000;
  CHECK(ledState(w) == S::WifiDown);
  CHECK(ledColor(S::WifiDown, 100, 255) == (Rgb{255, 0, 0}));
  CHECK(ledColor(S::WifiDown, 600, 255) == Rgb{});  // blinkt

  LedInputs f = ok;
  f.selfTestConsecutiveFails = 1;
  CHECK(ledState(f) == S::SelfTestFailing);
  CHECK(ledColor(S::SelfTestFailing, 600, 255) == (Rgb{255, 0, 0}));  // dauerhaft

  LedInputs n = ok;
  n.gravitySize = 0;
  n.uptimeMs = 20000;
  CHECK(ledState(n) == S::Off);  // direkt nach dem Start: noch kein Problem
  n.uptimeMs = 60000;
  n.updateRunning = true;
  CHECK(ledState(n) == S::Off);  // lädt gerade
  n.updateRunning = false;
  CHECK(ledState(n) == S::NoBlocklist);
  n.updateRunning = true;
  n.uptimeMs = 200000;
  CHECK(ledState(n) == S::NoBlocklist);  // lädt zu lange
  CHECK(ledColor(S::NoBlocklist, 0, 255).g > 0 && ledColor(S::NoBlocklist, 0, 255).b == 0);

  LedInputs u = ok;
  u.upstreamTimeoutsLastMinute = 4;
  CHECK(ledState(u) == S::Off);  // einzelne Aussetzer sind normal
  u.upstreamTimeoutsLastMinute = 5;
  CHECK(ledState(u) == S::UpstreamTrouble);
  u.forwardedLastMinute = 240;  // 5 von 240 = 2 % -> kein Alarm
  CHECK(ledState(u) == S::Off);
  u.upstreamTimeoutsLastMinute = 60;  // jede vierte
  CHECK(ledState(u) == S::UpstreamTrouble);

  // Wichtigstes Problem gewinnt
  LedInputs all = ok;
  all.wifiConnected = false;
  all.wifiDownForMs = 10000;
  all.selfTestConsecutiveFails = 2;
  all.gravitySize = 0;
  all.upstreamTimeoutsLastMinute = 9;
  CHECK(ledState(all) == S::WifiDown);
  all.wifiConnected = true;
  all.wifiDownForMs = 0;
  CHECK(ledState(all) == S::SelfTestFailing);

  // Helligkeit wird angewendet
  CHECK(ledColor(S::SelfTestFailing, 0, 40).r == 40);
  CHECK(ledColor(S::SelfTestFailing, 0, 0) == Rgb{});
  for (auto st : {S::Off, S::WifiDown, S::SelfTestFailing, S::NoBlocklist, S::UpstreamTrouble})
    CHECK(std::strlen(ledStateText(st)) > 0);
  CHECK(std::string(ledStateCode(S::Off)) == "off");
  CHECK(std::string(ledStateCode(S::WifiDown)) == "wifi");
  CHECK(std::string(ledStateCode(S::SelfTestFailing)) == "selftest");
  CHECK(std::string(ledStateCode(S::NoBlocklist)) == "nolist");
  CHECK(std::string(ledStateCode(S::UpstreamTrouble)) == "upstream");
}

int main() {
  struct T {
    const char* name;
    void (*fn)();
  } tests[] = {
      {"DNS-Pakete lesen", testPacketParse},
      {"DNS-Antworten bauen", testPacketBuild},
      {"DNS-Pakete Zufallstest", testPacketFuzz},
      {"Domains normalisieren", testNormalize},
      {"Domain-Menge Grundlagen", testDomainSetBasics},
      {"Domain-Menge gegen Referenz", testDomainSetProperty},
      {"Domain-Menge speichern/laden", testDomainSetFile},
      {"Sperrlisten lesen", testListParser},
      {"Warteschlange", testPendingTable},
      {"Filter", testFilter},
      {"Statistik", testStats},
      {"JSON/Formulare", testJson},
      {"Web-API", testApi},
      {"Listen-Update", testUpdater},
      {"Selbstüberwachung", testHealthMonitor},
      {"Selbsttest am echten Server", testSelfTestReal},
      {"Status-LED", testStatusLed},
      {"Client-Adressen IPv4/IPv6", testNetAddr},
      {"Signal-Domains", testCanary},
      {"Absicherung", testHardening},
      {"Test-Anfrage über den Server", testProbe},
  };
  for (auto& t : tests) {
    int before = gFail;
    std::printf("%s ...\n", t.name);
    t.fn();
    std::printf("  %s\n", gFail == before ? "ok" : "FEHLGESCHLAGEN");
  }
  std::printf("\n%d Prüfungen, %d Fehler\n", gChecks, gFail);
  return gFail ? 1 : 0;
}
