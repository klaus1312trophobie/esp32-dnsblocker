#include "api.h"

#include <arpa/inet.h>

#include <cstdio>
#include <cstdlib>

#include "dns_packet.h"
#include "dns_server.h"
#include "json.h"
#include "platform.h"
#include "web_ui.h"

namespace dnsb {

static HttpResponse jsonResp(int code, std::string body) {
  HttpResponse r;
  r.code = code;
  r.body = std::move(body);
  return r;
}

static HttpResponse err(int code, const std::string& msg) {
  return jsonResp(code, "{\"ok\":false,\"error\":" + jsonStr(msg) + "}");
}

static std::string param(const HttpRequest& r, const char* k) {
  auto it = r.params.find(k);
  return it == r.params.end() ? std::string() : it->second;
}

// Ganze Zahl lesen; bei Unsinn def zurückgeben.
static long toLong(const std::string& s, long def, long lo, long hi) {
  if (s.empty() || s.size() > 9) return def;
  char* end = nullptr;
  long v = std::strtol(s.c_str(), &end, 10);
  if (!end || *end != 0) return def;
  if (v < lo) v = lo;
  if (v > hi) v = hi;
  return v;
}

std::string listJson(const std::vector<std::string>& v) {
  std::string o = "[";
  for (size_t i = 0; i < v.size(); i++) {
    if (i) o += ',';
    o += jsonStr(v[i]);
  }
  return o + "]";
}

static std::string u64(uint64_t v) { return std::to_string((unsigned long long)v); }

bool hostAllowed(const std::string& host, const std::string& ownName) {
  std::string h = host;
  if (h.empty()) return true;    // Werkzeuge ohne Host-Angabe (Browser schicken sie immer)
  if (h[0] == '[') return true;  // IPv6-Adresse in Klammern
  size_t colon = h.find(':');
  if (colon != std::string::npos) h.resize(colon);
  if (!h.empty() && h.back() == '.') h.pop_back();
  auto lower = [](std::string s) {
    for (char& c : s)
      if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    return s;
  };
  h = lower(h);
  in_addr a;
  if (inet_pton(AF_INET, h.c_str(), &a) == 1) return true;
  std::string own = lower(ownName);
  for (const char* suffix : {"", ".local", ".fritz.box", ".lan", ".home", ".home.arpa"}) {
    if (h == own + suffix) return true;
  }
  return false;
}

HttpResponse Api::handle(const HttpRequest& req, uint64_t nowMs) {
  const std::string& p = req.path;
  bool post = req.method == "POST";

  auto hostIt = req.headers.find("host");
  if (hostIt != req.headers.end() && !hostAllowed(hostIt->second, h_.hostName)) {
    return err(403, "Unbekannter Host-Name – bitte über die IP-Adresse oder " + h_.hostName +
                        ".local aufrufen");
  }

  if (p == "/" || p == "/index.html") {
    if (post) return err(405, "Methode nicht erlaubt");
    HttpResponse r;
    r.type = "text/html; charset=utf-8";
    r.body = kWebUi;
    return r;
  }
  if (p.compare(0, 5, "/api/") != 0) return err(404, "Nicht gefunden");

  // Schutz gegen fremde Webseiten, die heimlich Formulare an den ESP schicken:
  // Änderungen nur mit eigenem Header (den eine fremde Seite nicht setzen darf).
  if (post) {
    auto it = req.headers.find("x-dnsb");
    if (it == req.headers.end() || it->second != "1") return err(403, "Header X-DNSB fehlt");
  } else if (req.method != "GET") {
    return err(405, "Methode nicht erlaubt");
  }

  if (p == "/api/status" && !post) return status(nowMs);
  if (p == "/api/log" && !post) return log(req);
  if (p == "/api/top" && !post) return top();
  if (p == "/api/check" && !post) return check(req, nowMs);
  if (p == "/api/allow") return userList(req, UserList::Allow);
  if (p == "/api/deny") return userList(req, UserList::Deny);
  if (p == "/api/sources") return sources(req);
  if (p == "/api/pause" && post) {
    long minutes = toLong(param(req, "minutes"), -1, 0, 24 * 60);
    if (minutes < 0) return err(400, "minutes fehlt");
    f_.pauseFor((uint64_t)minutes * 60000ULL, nowMs);
    return jsonResp(200, "{\"ok\":true}");
  }
  if (p == "/api/resume" && post) {
    f_.resume();
    return jsonResp(200, "{\"ok\":true}");
  }
  if (p == "/api/update" && post) {
    if (h_.triggerUpdate) h_.triggerUpdate();
    return jsonResp(200, "{\"ok\":true}");
  }
  if (p == "/api/stats/reset" && post) {
    s_.reset();
    return jsonResp(200, "{\"ok\":true}");
  }
  return err(404, "Nicht gefunden");
}

HttpResponse Api::status(uint64_t nowMs) {
  Counters c = s_.counters();
  uint64_t pause = f_.pauseRemaining(nowMs);
  char pct[16];
  std::snprintf(pct, sizeof(pct), "%.1f", c.total ? 100.0 * (double)c.blocked / (double)c.total : 0.0);
  std::string o = "{";
  o += "\"uptime_ms\":" + u64(nowMs);
  o += ",\"wall\":" + std::to_string((long long)wallTime());
  o += ",\"total\":" + u64(c.total);
  o += ",\"blocked\":" + u64(c.blocked);
  o += ",\"forwarded\":" + u64(c.forwarded);
  o += ",\"allowed\":" + u64(c.allowed);
  o += ",\"errors\":" + u64(c.errors);
  o += ",\"upstream_timeouts\":" + u64(c.upstreamTimeouts);
  o += ",\"failovers\":" + u64(c.upstreamFailovers);
  o += ",\"retries\":" + u64(c.upstreamRetries);
  o += ",\"dropped\":" + u64(c.droppedFull);
  o += ",\"blocked_pct\":" + std::string(pct);
  o += ",\"gravity\":" + u64(f_.gravitySize());
  o += ",\"paused\":";
  o += pause ? "true" : "false";
  o += ",\"pause_ms\":" + (pause == UINT64_MAX ? std::string("-1") : u64(pause));
  o += ",\"upstream\":" + jsonStr(h_.upstream ? h_.upstream() : "");
  o += ",\"system\":" + (h_.systemJson ? h_.systemJson() : std::string("{}"));
  o += ",\"update\":" + (h_.updateJson ? h_.updateJson() : std::string("{}"));
  o += ",\"hourly\":[";
  auto hours = s_.hourly(nowMs);
  for (size_t i = 0; i < hours.size(); i++) {
    if (i) o += ',';
    o += "[" + std::to_string(hours[i].total) + "," + std::to_string(hours[i].blocked) + "]";
  }
  o += "]}";
  return jsonResp(200, o);
}

HttpResponse Api::log(const HttpRequest& req) {
  size_t limit = (size_t)toLong(param(req, "limit"), 100, 1, 500);
  bool onlyBlocked = param(req, "blocked") == "1";
  // since = Laufzeit in ms: nur Einträge ab diesem Zeitpunkt (die Seite holt so nur Neues)
  uint64_t since = 0;
  std::string sv = param(req, "since");
  if (!sv.empty() && sv.size() <= 19 && sv.find_first_not_of("0123456789") == std::string::npos)
    since = std::strtoull(sv.c_str(), nullptr, 10);
  auto entries = s_.recent(limit, onlyBlocked);
  std::string o = "{\"entries\":[";
  bool first = true;
  for (size_t i = 0; i < entries.size(); i++) {
    const LogEntry& e = entries[i];
    if (e.uptimeMs < since) continue;
    if (!first) o += ',';
    first = false;
    const char* tn = qtypeName(e.qtype);
    o += "{\"t\":" + std::to_string((long long)e.wall);
    o += ",\"up\":" + u64(e.uptimeMs);
    o += ",\"n\":" + jsonStr(e.name);
    o += ",\"q\":" + jsonStr(tn ? tn : ("TYPE" + std::to_string(e.qtype)));
    o += ",\"v\":" + jsonStr(verdictName(e.verdict));
    o += ",\"c\":" + jsonStr(formatClient(e.client));
    o += "}";
  }
  o += "]}";
  return jsonResp(200, o);
}

static std::string topJson(const std::vector<std::pair<std::string, uint32_t>>& v) {
  std::string o = "[";
  for (size_t i = 0; i < v.size(); i++) {
    if (i) o += ',';
    o += "[" + jsonStr(v[i].first) + "," + std::to_string(v[i].second) + "]";
  }
  return o + "]";
}

HttpResponse Api::top() {
  return jsonResp(200, "{\"blocked\":" + topJson(s_.topBlocked(10)) +
                           ",\"queried\":" + topJson(s_.topQueried(10)) + "}");
}

HttpResponse Api::userList(const HttpRequest& req, UserList which) {
  if (req.method == "POST") {
    std::string action = param(req, "action");
    std::string domain = param(req, "domain");
    bool ok;
    if (action == "add") {
      ok = f_.addUser(which, domain);
      if (!ok) return err(400, "Ungültige Domain oder Liste voll");
    } else if (action == "remove") {
      ok = f_.removeUser(which, domain);
      if (!ok) return err(404, "Domain nicht in der Liste");
    } else {
      return err(400, "action muss add oder remove sein");
    }
    if (h_.userListChanged) h_.userListChanged(which);
  }
  return jsonResp(200, "{\"ok\":true,\"domains\":" + listJson(f_.userList(which)) + "}");
}

HttpResponse Api::sources(const HttpRequest& req) {
  if (req.method == "POST") {
    std::string raw = param(req, "urls");
    std::vector<std::string> urls;
    size_t i = 0;
    while (i <= raw.size()) {
      size_t nl = raw.find('\n', i);
      if (nl == std::string::npos) nl = raw.size();
      std::string line = raw.substr(i, nl - i);
      while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
        line.pop_back();
      while (!line.empty() && (line[0] == ' ' || line[0] == '\t')) line.erase(0, 1);
      if (!line.empty()) {
        bool http = line.compare(0, 7, "http://") == 0 || line.compare(0, 8, "https://") == 0;
        if (!http || line.size() > 300) return err(400, "Ungültige Adresse: " + line);
        for (char c : line) {
          if ((unsigned char)c <= 0x20 || c == '"' || c == '<' || c == '>' || (unsigned char)c >= 0x7F)
            return err(400, "Ungültige Zeichen in: " + line);
        }
        urls.push_back(line);
      }
      i = nl + 1;
    }
    if (urls.size() > kMaxSources) return err(400, "Höchstens 10 Listen");
    if (!h_.setSources || !h_.setSources(urls)) return err(500, "Speichern fehlgeschlagen");
  }
  std::vector<std::string> cur = h_.getSources ? h_.getSources() : std::vector<std::string>();
  return jsonResp(200, "{\"ok\":true,\"urls\":" + listJson(cur) + "}");
}

HttpResponse Api::check(const HttpRequest& req, uint64_t nowMs) {
  std::string raw = param(req, "domain");
  char buf[kNameBuf];
  size_t n = normalizeDomain(raw.data(), raw.size(), buf, sizeof(buf), false);
  if (!n) return err(400, "Ungültige Domain");
  Verdict v = f_.check(buf, n, nowMs);
  // Welcher Teil hat gegriffen? (z. B. "example.com" sperrt "ads.example.com")
  std::string matched;
  auto g = f_.gravity();
  if (g) {
    int off = g->match(buf, n);
    if (off >= 0) matched = std::string(buf + off, n - (size_t)off);
  }
  return jsonResp(200, "{\"ok\":true,\"domain\":" + jsonStr(std::string(buf, n)) +
                           ",\"verdict\":" + jsonStr(verdictName(v)) +
                           ",\"list_match\":" + jsonStr(matched) + "}");
}

}  // namespace dnsb
