#include "platform.h"

#include <chrono>
#include <cstdarg>

#ifdef ESP_PLATFORM
#include <esp_heap_caps.h>
#include <esp_random.h>
#else
#include <mutex>
#include <random>
#endif

namespace dnsb {

uint64_t monoMs() {
  using namespace std::chrono;
  uint64_t t = (uint64_t)duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
#ifndef ESP_PLATFORM
  // Nur PC-Vorschau: Uhr vorstellen, damit ein voller 24-Stunden-Verlauf simuliert werden kann.
  static const uint64_t offset = [] {
    const char* e = std::getenv("DNSB_MONO_OFFSET_MS");
    return e ? (uint64_t)std::strtoull(e, nullptr, 10) : 0ULL;
  }();
  t += offset;
#endif
  return t;
}

int64_t wallTime() {
  time_t t = time(nullptr);
  // Vor 2023 = Uhr noch nicht gestellt.
  return t > 1672531200 ? (int64_t)t : 0;
}

#ifdef ESP_PLATFORM

uint32_t randomU32() { return esp_random(); }

void* bigAlloc(size_t bytes) {
  void* p = heap_caps_malloc(bytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  return p ? p : malloc(bytes);
}

void* bigRealloc(void* p, size_t bytes) {
  if (!p) return bigAlloc(bytes);
  void* n = heap_caps_realloc(p, bytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  return n ? n : heap_caps_realloc(p, bytes, MALLOC_CAP_8BIT);
}

void bigFree(void* p) { heap_caps_free(p); }

#else

uint32_t randomU32() {
  static std::mutex m;
  static std::mt19937 rng{std::random_device{}()};
  std::lock_guard<std::mutex> lock(m);
  return (uint32_t)rng();
}

void* bigAlloc(size_t bytes) { return malloc(bytes); }
void* bigRealloc(void* p, size_t bytes) { return realloc(p, bytes); }
void bigFree(void* p) { free(p); }

#endif

static void (*gLogSink)(const char*) = nullptr;

void setLogSink(void (*sink)(const char*)) { gLogSink = sink; }

void logLine(const char* fmt, ...) {
  char buf[256];
  int n = std::snprintf(buf, sizeof(buf), "[dnsb] ");
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf + n, sizeof(buf) - (size_t)n, fmt, ap);
  va_end(ap);
  if (gLogSink) gLogSink(buf);
  else std::printf("%s\n", buf);
}

}  // namespace dnsb
