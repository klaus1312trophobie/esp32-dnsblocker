// Die Web-Schnittstelle (JSON) für die Weboberfläche – unabhängig vom
// Webserver. Der ESP (Arduino-WebServer) und der PC-Test rufen beide handle() auf.
#pragma once
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

#include "filter.h"
#include "stats.h"

namespace dnsb {

struct HttpRequest {
  std::string method;  // "GET" / "POST"
  std::string path;    // ohne Query-String
  std::map<std::string, std::string> params;   // Query + Formular
  std::map<std::string, std::string> headers;  // Schlüssel klein geschrieben
};

struct HttpResponse {
  int code = 200;
  std::string type = "application/json";
  std::string body;
};

// Darf ein Aufruf mit diesem Host-Header an die Weboberfläche? Erlaubt sind IP-Adressen und
// der eigene Name (auch .local, .fritz.box …) – keine fremden Namen (DNS-Rebinding).
bool hostAllowed(const std::string& host, const std::string& ownName);

struct ApiHooks {
  std::string hostName = "dnsblocker";
  std::function<std::string()> systemJson;   // {"ip":..., "rssi":..., ...}
  std::function<std::string()> updateJson;   // Updater::statusJson()
  std::function<std::string()> upstream;     // aktueller Upstream-DNS
  std::function<void()> triggerUpdate;       // Listen-Update anstoßen (asynchron)
  std::function<std::vector<std::string>()> getSources;
  std::function<bool(const std::vector<std::string>&)> setSources;
  std::function<void(UserList)> userListChanged;  // zum Speichern im Flash
};

class Api {
 public:
  Api(Filter& filter, Stats& stats, ApiHooks hooks) : f_(filter), s_(stats), h_(std::move(hooks)) {}
  HttpResponse handle(const HttpRequest& req, uint64_t nowMs);

  static constexpr size_t kMaxSources = 10;

 private:
  HttpResponse status(uint64_t nowMs);
  HttpResponse log(const HttpRequest& req);
  HttpResponse top();
  HttpResponse userList(const HttpRequest& req, UserList which);
  HttpResponse sources(const HttpRequest& req);
  HttpResponse check(const HttpRequest& req, uint64_t nowMs);

  Filter& f_;
  Stats& s_;
  ApiHooks h_;
};

std::string listJson(const std::vector<std::string>& v);

}  // namespace dnsb
