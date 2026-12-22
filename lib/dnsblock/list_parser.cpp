#include "list_parser.h"

#include <cstring>

namespace dnsb {

static bool isWs(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

// "0.0.0.0", "127.0.0.1", "::1", "fe80::1%lo0" ... = erste Spalte einer hosts-Datei
static bool looksLikeIp(const char* s, size_t n) {
  bool colon = false, digitsDots = true;
  for (size_t i = 0; i < n; i++) {
    char c = s[i];
    if (c == ':') colon = true;
    if (!((c >= '0' && c <= '9') || c == '.')) digitsDots = false;
  }
  return colon || digitsDots;
}

void ListParser::feed(const char* data, size_t n) {
  for (size_t i = 0; i < n; i++) {
    char c = data[i];
    if (c == '\n') {
      if (!overflow_) handleLine(line_, len_);
      else skipped_++;
      len_ = 0;
      overflow_ = false;
      continue;
    }
    if (len_ < sizeof(line_) - 1) {
      line_[len_++] = c;
    } else {
      overflow_ = true;  // Zeile zu lang: kann keine sinnvolle Domain sein
    }
  }
}

void ListParser::finish() {
  if (len_ && !overflow_) handleLine(line_, len_);
  len_ = 0;
  overflow_ = false;
}

void ListParser::addDomain(const char* s, size_t n, bool wildcard) {
  char norm[kNameBuf];
  size_t len = normalizeDomain(s, n, norm, sizeof(norm), true);
  if (!len || std::strcmp(norm, "localhost.localdomain") == 0) {
    skipped_++;
    return;
  }
  if (!out_.add(norm, len, wildcard)) {
    full_ = true;
    return;
  }
  added_++;
}

void ListParser::handleLine(char* s, size_t n) {
  lines_++;
  s[n] = 0;
  // UTF-8-BOM am Dateianfang (manche Listen haben das) überspringen
  if (lines_ == 1 && n >= 3 && (uint8_t)s[0] == 0xEF && (uint8_t)s[1] == 0xBB && (uint8_t)s[2] == 0xBF) {
    s += 3;
    n -= 3;
  }
  while (n && isWs(*s)) {
    s++;
    n--;
  }
  while (n && isWs(s[n - 1])) s[--n] = 0;
  if (n == 0) return;
  if (s[0] == '#' || s[0] == '!' || s[0] == '[') return;  // Kommentar / Kopfzeile

  // Adblock-Format: ||domain^  (optional $important)
  if (n > 3 && s[0] == '|' && s[1] == '|') {
    char* caret = std::strchr(s + 2, '^');
    if (!caret) {
      skipped_++;
      return;
    }
    const char* rest = caret + 1;
    if (*rest != 0 && std::strcmp(rest, "$important") != 0) {
      skipped_++;  // andere Optionen ändern die Bedeutung: lieber weglassen
      return;
    }
    addDomain(s + 2, (size_t)(caret - (s + 2)), true);
    return;
  }
  if (s[0] == '@' || s[0] == '/' || s[0] == '|') {  // Ausnahmen, Regex, sonstiges Adblock
    skipped_++;
    return;
  }

  // Kommentar am Zeilenende abschneiden
  if (char* hash = std::strchr(s, '#')) {
    *hash = 0;
    n = (size_t)(hash - s);
    while (n && isWs(s[n - 1])) s[--n] = 0;
    if (n == 0) return;
  }

  // In Spalten zerlegen
  const char* tok[8];
  size_t tlen[8];
  size_t count = 0;
  size_t i = 0;
  while (i < n && count < 8) {
    while (i < n && isWs(s[i])) i++;
    if (i >= n) break;
    size_t start = i;
    while (i < n && !isWs(s[i])) i++;
    tok[count] = s + start;
    tlen[count] = i - start;
    count++;
  }
  if (count == 0) return;

  if (looksLikeIp(tok[0], tlen[0])) {
    if (count == 1) {
      skipped_++;
      return;
    }
    for (size_t k = 1; k < count; k++) addDomain(tok[k], tlen[k], false);
    return;
  }
  if (count != 1) {
    skipped_++;
    return;
  }
  if (tlen[0] > 2 && tok[0][0] == '*' && tok[0][1] == '.') {
    addDomain(tok[0] + 2, tlen[0] - 2, true);
  } else {
    addDomain(tok[0], tlen[0], false);
  }
}

}  // namespace dnsb
