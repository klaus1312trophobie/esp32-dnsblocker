// Lädt die Sperrlisten, baut daraus eine neue DomainSet und setzt sie ein.
// Das Herunterladen selbst ist austauschbar (ESP: HTTPS, PC-Test: lokale Dateien).
#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "filter.h"

namespace dnsb {

using ChunkSink = std::function<void(const char*, size_t)>;
// Gibt den HTTP-Status zurück (200 = gut) oder eine negative Zahl bei Fehlern; err beschreibt ihn.
using Fetcher = std::function<int(const std::string& url, const ChunkSink& sink, std::string& err)>;

struct SourceResult {
  std::string url;
  int status = 0;
  uint32_t added = 0;
  std::string error;
};

// Ist ein Listen-Update fällig? Jede Nacht zur Stunde updateHour (Ortszeit, sofern das letzte
// Update mind. 4 Std her ist), sonst spätestens 36 Std nach dem letzten Erfolg. lastWall = 0: sofort.
bool updateDue(int64_t nowWall, int64_t lastWall, int localHour, int updateHour);

class Updater {
 public:
  Updater(Filter& filter, Fetcher fetcher, size_t maxEntries, std::string savePath);

  // Läuft synchron (auf dem ESP in einem eigenen Task). false = Liste nicht ersetzt.
  // acceptPartial: auch übernehmen, wenn einzelne Listen ausfallen (wenn die alte Liste schon
  // tagelang alt ist – sonst würde eine dauerhaft kaputte Adresse alle Updates blockieren).
  bool runOnce(const std::vector<std::string>& urls, bool acceptPartial = false);
  // Gespeicherte Liste vom Flash laden (beim Start, damit sofort geblockt wird).
  bool loadSaved();

  bool running() const { return running_; }
  int64_t lastSuccessWall() const;
  uint64_t lastSuccessMono() const;
  std::string statusJson() const;

 private:
  bool save(const DomainSet& set);
  bool savedFileMatches(size_t entries) const;  // liegt diese Liste schon so im Flash?

  Filter& filter_;
  Fetcher fetcher_;
  size_t maxEntries_;
  std::string savePath_;
  std::atomic<bool> running_{false};
  mutable std::mutex m_;
  std::vector<SourceResult> results_;
  std::string message_ = "Noch nicht aktualisiert";
  int64_t lastWall_ = 0;
  uint64_t lastMono_ = 0;
  bool hasSuccess_ = false;
  uint32_t lastDurationMs_ = 0;
  bool limitHit_ = false;
};

}  // namespace dnsb
