#include "filter.h"

#include <algorithm>

namespace dnsb {

const char* verdictName(Verdict v) {
  switch (v) {
    case Verdict::Forward: return "ok";
    case Verdict::Blocked: return "blocked";
    case Verdict::BlockedUser: return "blocked_user";
    case Verdict::Allowed: return "allowed";
    case Verdict::Error: return "error";
  }
  return "?";
}

Verdict Filter::check(const char* name, size_t n, uint64_t nowMs) const {
  std::shared_ptr<DomainSet> g;
  {
    std::lock_guard<std::mutex> lock(m_);
    if (allowSet_.contains(name, n)) {
      // Nur "Allowed" melden, wenn es sonst gesperrt worden wäre – für die Statistik.
      bool wouldBlock = denySet_.contains(name, n) || (gravity_ && gravity_->contains(name, n));
      return wouldBlock ? Verdict::Allowed : Verdict::Forward;
    }
    if (paused(nowMs)) return Verdict::Forward;
    if (denySet_.contains(name, n)) return Verdict::BlockedUser;
    g = gravity_;
  }
  // Große Liste ohne Sperre durchsuchen; das shared_ptr hält sie am Leben,
  // auch wenn gleichzeitig eine neue Liste eingesetzt wird.
  if (g && g->contains(name, n)) return Verdict::Blocked;
  return Verdict::Forward;
}

bool Filter::isAllowed(const char* name, size_t n) const {
  std::lock_guard<std::mutex> lock(m_);
  return allowSet_.contains(name, n);
}

void Filter::setGravity(std::shared_ptr<DomainSet> g) {
  std::lock_guard<std::mutex> lock(m_);
  gravity_ = std::move(g);
}

std::shared_ptr<DomainSet> Filter::gravity() const {
  std::lock_guard<std::mutex> lock(m_);
  return gravity_;
}

size_t Filter::gravitySize() const {
  std::lock_guard<std::mutex> lock(m_);
  return gravity_ ? gravity_->size() : 0;
}

static bool normalizeUser(const std::string& in, std::string& out) {
  std::string s = in;
  // "*.example.com" und "||example.com^" akzeptieren, gemeint ist dasselbe
  if (s.size() > 2 && s[0] == '*' && s[1] == '.') s = s.substr(2);
  if (s.size() > 3 && s[0] == '|' && s[1] == '|' && s.back() == '^') s = s.substr(2, s.size() - 3);
  char buf[kNameBuf];
  size_t n = normalizeDomain(s.data(), s.size(), buf, sizeof(buf), false);
  if (!n) return false;
  out.assign(buf, n);
  return true;
}

void Filter::rebuild(UserList which) {
  auto& list = which == UserList::Allow ? allow_ : deny_;
  auto& set = which == UserList::Allow ? allowSet_ : denySet_;
  set.clear();
  for (auto& d : list) set.add(d.data(), d.size(), true);
  set.finalize();
}

bool Filter::addUser(UserList which, const std::string& domain) {
  std::string d;
  if (!normalizeUser(domain, d)) return false;
  std::lock_guard<std::mutex> lock(m_);
  auto& list = which == UserList::Allow ? allow_ : deny_;
  if (std::find(list.begin(), list.end(), d) != list.end()) return true;
  if (list.size() >= kMaxUserEntries) return false;
  list.push_back(d);
  std::sort(list.begin(), list.end());
  rebuild(which);
  return true;
}

bool Filter::removeUser(UserList which, const std::string& domain) {
  std::string d;
  if (!normalizeUser(domain, d)) return false;
  std::lock_guard<std::mutex> lock(m_);
  auto& list = which == UserList::Allow ? allow_ : deny_;
  auto it = std::find(list.begin(), list.end(), d);
  if (it == list.end()) return false;
  list.erase(it);
  rebuild(which);
  return true;
}

std::vector<std::string> Filter::userList(UserList which) const {
  std::lock_guard<std::mutex> lock(m_);
  return which == UserList::Allow ? allow_ : deny_;
}

void Filter::setUserList(UserList which, const std::vector<std::string>& domains) {
  std::vector<std::string> clean;
  for (auto& raw : domains) {
    std::string d;
    if (normalizeUser(raw, d) && clean.size() < kMaxUserEntries) clean.push_back(d);
  }
  std::sort(clean.begin(), clean.end());
  clean.erase(std::unique(clean.begin(), clean.end()), clean.end());
  std::lock_guard<std::mutex> lock(m_);
  (which == UserList::Allow ? allow_ : deny_) = clean;
  rebuild(which);
}

void Filter::pauseFor(uint64_t ms, uint64_t nowMs) {
  pauseUntil_ = ms == 0 ? UINT64_MAX : nowMs + ms;
}

void Filter::resume() { pauseUntil_ = 0; }

bool Filter::paused(uint64_t nowMs) const { return pauseRemaining(nowMs) > 0; }

uint64_t Filter::pauseRemaining(uint64_t nowMs) const {
  uint64_t until = pauseUntil_.load();
  if (until == UINT64_MAX) return UINT64_MAX;
  return until > nowMs ? until - nowMs : 0;
}

}  // namespace dnsb
