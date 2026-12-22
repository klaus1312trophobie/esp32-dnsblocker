// Entscheidet für jede Domain: sperren oder weiterleiten.
// Reihenfolge: eigene Ausnahmen > Pause > eigene Sperren > Sperrliste.
#pragma once
#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "domain_set.h"

namespace dnsb {

enum class Verdict : uint8_t {
  Forward = 0,      // normal weitergeleitet
  Blocked = 1,      // von der Sperrliste gesperrt
  BlockedUser = 2,  // von deiner eigenen Sperrliste gesperrt
  Allowed = 3,      // stünde auf der Sperrliste, ist aber als Ausnahme erlaubt
  Error = 4,        // kaputte / abgelehnte Anfrage
};

const char* verdictName(Verdict v);

enum class UserList { Allow, Deny };

class Filter {
 public:
  Verdict check(const char* name, size_t n, uint64_t nowMs) const;
  bool isAllowed(const char* name, size_t n) const;  // steht auf der eigenen Ausnahmeliste?

  void setGravity(std::shared_ptr<DomainSet> g);
  std::shared_ptr<DomainSet> gravity() const;
  size_t gravitySize() const;

  // Eigene Listen. Einträge gelten immer auch für Subdomains.
  // add/remove geben false zurück, wenn die Domain ungültig ist bzw. fehlt.
  bool addUser(UserList which, const std::string& domain);
  bool removeUser(UserList which, const std::string& domain);
  std::vector<std::string> userList(UserList which) const;
  void setUserList(UserList which, const std::vector<std::string>& domains);
  static constexpr size_t kMaxUserEntries = 2000;

  void pauseFor(uint64_t ms, uint64_t nowMs);  // ms = 0: unbegrenzt
  void resume();
  bool paused(uint64_t nowMs) const;
  // verbleibende Pause in ms, UINT64_MAX = unbegrenzt, 0 = keine Pause
  uint64_t pauseRemaining(uint64_t nowMs) const;

 private:
  void rebuild(UserList which);  // Mutex muss gehalten werden

  mutable std::mutex m_;
  std::shared_ptr<DomainSet> gravity_;
  std::vector<std::string> allow_, deny_;
  DomainSet allowSet_{kMaxUserEntries}, denySet_{kMaxUserEntries};
  std::atomic<uint64_t> pauseUntil_{0};
};

}  // namespace dnsb
