// Kleine Plattform-Schicht: derselbe Code läuft auf dem ESP32-S3 und auf dem PC (für Tests).
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>

namespace dnsb {

// Monotone Zeit in Millisekunden (springt nie zurück).
uint64_t monoMs();

// Echte Uhrzeit (Unix-Sekunden) oder 0, wenn noch nicht per NTP gestellt.
int64_t wallTime();

// Zufallszahl (auf dem ESP vom Hardware-Zufallsgenerator).
uint32_t randomU32();

// Speicher für große Tabellen: auf dem ESP im PSRAM, sonst normaler Heap.
void* bigAlloc(size_t bytes);
void* bigRealloc(void* p, size_t bytes);
void bigFree(void* p);

// Eine Zeile ins Log (serielle Konsole bzw. stdout), thread-sicher als ein Stück.
void logLine(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
// Wohin Log-Zeilen gehen (Standard: stdout). Die Zeile kommt ohne Zeilenumbruch.
void setLogSink(void (*sink)(const char* line));

}  // namespace dnsb

#define DNSB_LOG(...) ::dnsb::logLine(__VA_ARGS__)
