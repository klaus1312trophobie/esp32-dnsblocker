#include "updater.h"

#include <cstdio>
#include <memory>

#include "json.h"
#include "list_parser.h"
#include "platform.h"

namespace dnsb {

bool updateDue(int64_t now, int64_t last, int localHour, int updateHour) {
  if (last <= 0) return true;
  int64_t age = now - last;
  if (age >= 36 * 3600) return true;                        // z. B. ESP war nachts aus
  // planmäßig einmal pro Nacht; 4 Std Mindestabstand verhindert nur ein doppeltes Update in derselben Nacht
  return age >= 4 * 3600 && localHour == updateHour;
}

bool Updater::savedFileMatches(size_t entries) const {
  FILE* f = std::fopen(savePath_.c_str(), "rb");
  if (!f) return false;
  bool ok = std::fseek(f, 0, SEEK_END) == 0 &&
            std::ftell(f) == (long)(4 + sizeof(uint32_t) + sizeof(uint64_t) + entries * sizeof(uint64_t));
  std::fclose(f);
  return ok;
}

Updater::Updater(Filter& filter, Fetcher fetcher, size_t maxEntries, std::string savePath)
    : filter_(filter),
      fetcher_(std::move(fetcher)),
      maxEntries_(maxEntries),
      savePath_(std::move(savePath)) {}

bool Updater::loadSaved() {
  FILE* f = std::fopen(savePath_.c_str(), "rb");
  if (!f) return false;
  auto set = std::make_shared<DomainSet>(maxEntries_);
  bool ok = set->load(f);
  std::fclose(f);
  if (!ok) {
    DNSB_LOG("gespeicherte Sperrliste ist beschädigt, wird ignoriert");
    return false;
  }
  filter_.setGravity(set);
  DNSB_LOG("gespeicherte Sperrliste geladen: %u Domains", (unsigned)set->size());
  std::lock_guard<std::mutex> lock(m_);
  message_ = "Gespeicherte Liste geladen (" + std::to_string(set->size()) + " Domains)";
  return true;
}

bool Updater::save(const DomainSet& set) {
  std::string tmp = savePath_ + ".tmp";
  FILE* f = std::fopen(tmp.c_str(), "wb");
  if (!f) return false;
  bool ok = set.save(f);
  ok = (std::fclose(f) == 0) && ok;
  if (!ok) {
    std::remove(tmp.c_str());
    return false;
  }
  if (std::rename(tmp.c_str(), savePath_.c_str()) != 0) {
    std::remove(savePath_.c_str());
    if (std::rename(tmp.c_str(), savePath_.c_str()) != 0) return false;
  }
  return true;
}

bool Updater::runOnce(const std::vector<std::string>& urls, bool acceptPartial) {
  bool expected = false;
  if (!running_.compare_exchange_strong(expected, true)) return false;  // läuft schon
  uint64_t start = monoMs();
  {
    std::lock_guard<std::mutex> lock(m_);
    message_ = "Aktualisiere ...";
  }

  auto set = std::make_shared<DomainSet>(maxEntries_);
  // Alles auf einmal reservieren: alte + neue Liste passen so sicher ins PSRAM,
  // ohne dass beim Wachsen kurzzeitig drei Kopien existieren.
  if (!set->reserve(maxEntries_)) DNSB_LOG("konnte Speicher nicht vorab reservieren");
  std::vector<SourceResult> results;
  bool allOk = !urls.empty();
  bool anyOk = false;
  for (auto& url : urls) {
    SourceResult r;
    r.url = url;
    ListParser parser(*set);
    std::string err;
    r.status = fetcher_(url, [&](const char* d, size_t n) { parser.feed(d, n); }, err);
    parser.finish();
    set->finalize();  // entdoppeln, damit die nächste Liste keinen Platz an Doppelte verliert
    r.added = parser.added();
    r.error = err;
    // Limit erreicht = Liste wurde gelesen, nur nicht alles passte rein: kein Fehler.
    if (r.status == 200 && err.empty() && (r.added > 0 || parser.full())) {
      anyOk = true;
    } else {
      allOk = false;
      if (r.error.empty()) {
        r.error = r.status == 200 ? "keine Domains gefunden" : "HTTP " + std::to_string(r.status);
      }
    }
    DNSB_LOG("Liste %s: Status %d, %u Domains %s", url.c_str(), r.status, (unsigned)r.added,
             r.error.c_str());
    results.push_back(r);
  }
  set->finalize();
  set->shrinkToFit();

  bool hadOld = filter_.gravitySize() > 0;
  bool replace = anyOk && set->size() > 0 && (allOk || !hadOld || acceptPartial);
  std::string msg;
  if (replace) {
    // Unveränderte Liste: nichts austauschen und den Flash nicht neu beschreiben
    // (Schreiben hält den ESP kurz an und nutzt den Flash ab).
    auto old = filter_.gravity();
    bool unchanged = old && old->sameAs(*set) && savedFileMatches(set->size());
    bool saved = true;
    if (!unchanged) {
      filter_.setGravity(set);
      saved = save(*set);
    }
    msg = "Fertig: " + std::to_string(set->size()) + " Domains";
    if (unchanged) msg += " (unverändert)";
    if (set->limitReached()) msg += " (Limit erreicht, Rest ignoriert)";
    if (!allOk) msg += ", aber nicht alle Listen geladen";
    if (!saved) msg += " – Speichern im Flash fehlgeschlagen";
  } else if (urls.empty()) {
    msg = "Keine Listen eingetragen";
  } else {
    msg = "Fehler beim Laden – alte Liste bleibt aktiv";
  }

  {
    std::lock_guard<std::mutex> lock(m_);
    results_ = results;
    message_ = msg;
    lastDurationMs_ = (uint32_t)(monoMs() - start);
    limitHit_ = set->limitReached();
    if (replace) {
      hasSuccess_ = true;
      lastWall_ = wallTime();
      lastMono_ = monoMs();
    }
  }
  DNSB_LOG("%s", msg.c_str());
  running_ = false;
  return replace;
}

int64_t Updater::lastSuccessWall() const {
  std::lock_guard<std::mutex> lock(m_);
  return lastWall_;
}

uint64_t Updater::lastSuccessMono() const {
  std::lock_guard<std::mutex> lock(m_);
  return hasSuccess_ ? lastMono_ : 0;
}

std::string Updater::statusJson() const {
  std::lock_guard<std::mutex> lock(m_);
  std::string o = "{\"running\":";
  o += running_ ? "true" : "false";
  o += ",\"message\":" + jsonStr(message_);
  o += ",\"last_wall\":" + std::to_string(lastWall_);
  o += ",\"last_ago_ms\":" + std::to_string(hasSuccess_ ? (long long)(monoMs() - lastMono_) : -1LL);
  o += ",\"duration_ms\":" + std::to_string(lastDurationMs_);
  o += ",\"limit_hit\":";
  o += limitHit_ ? "true" : "false";
  o += ",\"sources\":[";
  for (size_t i = 0; i < results_.size(); i++) {
    auto& r = results_[i];
    if (i) o += ',';
    o += "{\"url\":" + jsonStr(r.url) + ",\"status\":" + std::to_string(r.status) +
         ",\"added\":" + std::to_string(r.added) + ",\"error\":" + jsonStr(r.error) + "}";
  }
  o += "]}";
  return o;
}

}  // namespace dnsb
