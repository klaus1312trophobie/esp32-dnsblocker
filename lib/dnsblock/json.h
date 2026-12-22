// Winzige Helfer für JSON und Formular-Daten (kein ArduinoJson nötig).
#pragma once
#include <map>
#include <string>

namespace dnsb {

// Text als JSON-String inkl. Anführungszeichen. Maskiert auch < > &, damit
// nichts davon im Browser als HTML ausgeführt werden kann.
std::string jsonStr(const std::string& s);

std::string urlDecode(const std::string& s);
// "a=1&b=x%20y" -> {a:1, b:"x y"}
void parseForm(const std::string& body, std::map<std::string, std::string>& out);

}  // namespace dnsb
