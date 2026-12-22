#!/usr/bin/env python3
"""Integrationstest: startet den echten DNS-Blocker (pc_server, gleicher Code wie
auf dem ESP) und schickt ihm echte DNS-Anfragen. Statt Quad9 antworten zwei
gefälschte Upstream-Server, damit jedes Verhalten genau prüfbar ist (Ausfall,
langsame Antworten, abgeschnittene Antworten, gefälschte Antworten ...)."""

import json
import os
import random
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

import dns.edns
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import dns.rrset

HERE = os.path.dirname(os.path.abspath(__file__))
random.seed(7)

passed = 0
failed = 0


def check(cond, what):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print(f"  FEHLER: {what}")


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        t.bind(("127.0.0.1", p))
    except OSError:
        t.close()
        return free_port()
    t.close()
    return p


# ---------------------------------------------------------------- Fake-Upstream

class FakeUpstream:
    """Antwortet je nach Name unterschiedlich. Name beginnt mit ...
    drop.    -> nie antworten          slow.   -> nach 1,5 s antworten
    tc.      -> per UDP abgeschnitten (TC), per TCP vollständig
    big.     -> große TXT-Antwort       nx.     -> NXDOMAIN
    noq.     -> FORMERR ohne Frage      wrongq. -> Antwort mit falscher Frage
    hold.    -> festhalten, bis der Test release() aufruft
    sonst    -> A self.ip / AAAA 2001:db8::1"""

    def __init__(self, ip):
        self.ip = ip
        self.port = free_port()
        self.dead = False
        self.drop_prefix = None   # Namen mit diesem Anfang nie beantworten (nur dieser Server)
        self.count = 0
        self.held = []
        self.lock = threading.Lock()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", self.port))
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(("127.0.0.1", self.port))
        self.tcp.listen(8)
        self.stop = False
        threading.Thread(target=self.udp_loop, daemon=True).start()
        threading.Thread(target=self.tcp_loop, daemon=True).start()

    def answer(self, data, via_tcp):
        q = dns.message.from_wire(data)
        name = q.question[0].name.to_text().lower()
        rtype = q.question[0].rdtype
        r = dns.message.make_response(q)
        r.flags |= dns.flags.RA
        if name.startswith("drop."):
            return None
        if name.startswith("nx."):
            r.set_rcode(dns.rcode.NXDOMAIN)
            return r.to_wire()
        if name.startswith("noq."):
            w = bytearray(data[:12])
            struct.pack_into("!HHHHH", w, 2, 0x8001, 0, 0, 0, 0)
            return bytes(w)
        if name.startswith("wrongq."):
            fake = dns.message.make_query("other.example", rtype, id=q.id)
            fr = dns.message.make_response(fake)
            fr.answer.append(dns.rrset.from_text("other.example.", 60, "IN", "A", "6.6.6.6"))
            return fr.to_wire()
        if name.startswith("tc.") and not via_tcp:
            r.flags |= dns.flags.TC
            return r.to_wire()
        if name.startswith("big."):
            txt = " ".join('"' + "x" * 200 + '"' for _ in range(15))
            r.answer.append(dns.rrset.from_text(name, 60, "IN", "TXT", txt))
            return r.to_wire(max_size=65535)
        if rtype == dns.rdatatype.A:
            r.answer.append(dns.rrset.from_text(name, 300, "IN", "A", self.ip))
        elif rtype == dns.rdatatype.AAAA:
            r.answer.append(dns.rrset.from_text(name, 300, "IN", "AAAA", "2001:db8::1"))
        return r.to_wire()

    def udp_loop(self):
        while not self.stop:
            try:
                data, addr = self.udp.recvfrom(4096)
            except OSError:
                return
            with self.lock:
                self.count += 1
            if self.dead:
                continue
            try:
                name = dns.message.from_wire(data).question[0].name.to_text().lower()
            except Exception:
                continue
            if self.drop_prefix and name.startswith(self.drop_prefix):
                continue
            if name.startswith("hold."):
                with self.lock:
                    self.held.append((data, addr))
                continue
            if name.startswith("slow."):
                threading.Timer(0.5, self._send_later, args=(data, addr)).start()
                continue
            if name.startswith("veryslow."):
                threading.Timer(1.5, self._send_later, args=(data, addr)).start()
                continue
            out = self.answer(data, False)
            if out:
                self.udp.sendto(out, addr)

    def _send_later(self, data, addr):
        out = self.answer(data, False)
        if out:
            self.udp.sendto(out, addr)

    def release(self):
        with self.lock:
            held, self.held = self.held, []
        for data, addr in held:
            q = dns.message.from_wire(data)
            r = dns.message.make_response(q)
            r.answer.append(dns.rrset.from_text(q.question[0].name, 60, "IN", "A", self.ip))
            self.udp.sendto(r.to_wire(), addr)

    def tcp_loop(self):
        while not self.stop:
            try:
                c, _ = self.tcp.accept()
            except OSError:
                return
            threading.Thread(target=self.tcp_conn, args=(c,), daemon=True).start()

    def tcp_conn(self, c):
        try:
            c.settimeout(3)
            ln = c.recv(2, socket.MSG_WAITALL)
            data = c.recv(struct.unpack("!H", ln)[0], socket.MSG_WAITALL)
            with self.lock:
                self.count += 1
            if self.dead:
                return
            out = self.answer(data, True)
            if out:
                c.sendall(struct.pack("!H", len(out)) + out)
        except Exception:
            pass
        finally:
            c.close()


# ---------------------------------------------------------------- Server steuern

class Server:
    def __init__(self, args):
        exe = os.path.join(HERE, "pc_server")
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1:abort_on_error=0")
        self.p = subprocess.Popen([exe] + args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, env=env)
        self.lines = []
        self.cv = threading.Condition()
        self.err = []
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._read_err, daemon=True).start()
        self.wait_for("READY", 60)

    def _read(self):
        for line in self.p.stdout:
            with self.cv:
                self.lines.append(line.rstrip("\n"))
                self.cv.notify_all()

    def _read_err(self):
        for line in self.p.stderr:
            self.err.append(line)

    def wait_for(self, prefix, timeout=10):
        end = time.time() + timeout
        with self.cv:
            while True:
                for i, l in enumerate(self.lines):
                    if l.startswith(prefix):
                        del self.lines[: i + 1]
                        return l
                left = end - time.time()
                if left <= 0:
                    raise TimeoutError(f"keine Zeile '{prefix}' vom Server")
                self.cv.wait(left)

    def cmd(self, c):
        self.p.stdin.write(c + "\n")
        self.p.stdin.flush()
        return self.wait_for("OK " + c.split()[0], 120)

    def stats(self):
        self.p.stdin.write("stats\n")
        self.p.stdin.flush()
        line = self.wait_for("STATS")
        self.wait_for("OK stats")
        return dict(kv.split("=", 1) for kv in line.split()[1:])

    def quit(self):
        self.p.stdin.write("quit\n")
        self.p.stdin.flush()
        return self.p.wait(30)


# ---------------------------------------------------------------- Hilfen

def q_udp(name, rtype="A", timeout=1.0, edns=False, port=None):
    q = dns.message.make_query(name, rtype, use_edns=0 if edns else None)
    try:
        return dns.query.udp(q, "127.0.0.1", port=port or DNS_PORT, timeout=timeout)
    except dns.exception.Timeout:
        return None


def q_tcp(name, rtype="A", timeout=3.0):
    q = dns.message.make_query(name, rtype)
    try:
        return dns.query.tcp(q, "127.0.0.1", port=DNS_PORT, timeout=timeout)
    except (dns.exception.Timeout, ConnectionError, EOFError):
        return None


def addrs(r):
    if r is None:
        return None
    out = []
    for rr in r.answer:
        for x in rr:
            out.append(x.to_text())
    return out


FWD_IPS = {"1.2.3.4", "5.6.7.8"}


def fwd(r):
    """Weitergeleitet? (egal ob über Upstream A oder B)"""
    a = addrs(r)
    return a is not None and len(a) == 1 and a[0] in FWD_IPS


def raw_udp(data, timeout=0.5):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    s.sendto(data, ("127.0.0.1", DNS_PORT))
    try:
        return s.recv(4096)
    except socket.timeout:
        return None
    finally:
        s.close()


def http(method, path, data=None, header=True):
    url = f"http://127.0.0.1:{HTTP_PORT}{path}"
    body = None
    headers = {}
    if data is not None:
        body = urllib.parse.urlencode(data).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if header and method == "POST":
        headers["X-DNSB"] = "1"
    req = urllib.request.Request(url, data=body if method == "POST" else None, headers=headers,
                                 method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


import urllib.parse  # noqa: E402

# ---------------------------------------------------------------- Testlauf

tmp = tempfile.mkdtemp(prefix="dnsb_it_")
list1 = os.path.join(tmp, "hosts.txt")
list2 = os.path.join(tmp, "adblock.txt")
filler = set()
while len(filler) < 120000:
    filler.add(f"{random.randrange(1 << 30):x}.filler{random.randrange(500)}.com")
with open(list1, "w") as f:
    f.write("# Testliste im hosts-Format\n127.0.0.1 localhost\n")
    f.write("0.0.0.0 ads.example.com\n0.0.0.0 tracker.example.net\n")
    for d in filler:
        f.write(f"0.0.0.0 {d}\n")
with open(list2, "w") as f:
    f.write("! Adblock-Format\n||wildcard-ads.com^\n||metrics.example.org^\n")

up_a = FakeUpstream("1.2.3.4")
up_b = FakeUpstream("5.6.7.8")
DNS_PORT = free_port()
HTTP_PORT = free_port()

print("Starte Server ...")
t0 = time.time()
srv = Server(["--port", str(DNS_PORT), "--http", str(HTTP_PORT), "--ipv6", "1",
              "--upstream", f"127.0.0.1:{up_a.port}", "--upstream", f"127.0.0.1:{up_b.port}",
              "--timeout", "800", "--list", "file://" + list1, "--list", "file://" + list2,
              "--save", os.path.join(tmp, "gravity.bin")])
st = srv.stats()
print(f"  bereit nach {time.time() - t0:.1f} s, {st['gravity']} Domains auf der Sperrliste")
check(int(st["gravity"]) == 120000 + 2 + 2, f"Anzahl Domains {st['gravity']}")


def section(t):
    print(t + " ...")


# --- Sperren ---
section("Gesperrte Domains")
r = q_udp("ads.example.com")
check(r is not None and addrs(r) == ["0.0.0.0"], f"A gesperrt -> 0.0.0.0, bekam {addrs(r)}")
check(r is not None and r.rcode() == dns.rcode.NOERROR, "rcode NOERROR")
check(r is not None and r.answer and r.answer[0].ttl == 10, "TTL 10")
check(r is not None and (r.flags & dns.flags.RA) and (r.flags & dns.flags.RD), "Flags RA+RD")
r = q_udp("ads.example.com", "AAAA")
check(addrs(r) == ["::"], f"AAAA gesperrt -> ::, bekam {addrs(r)}")
r = q_udp("ads.example.com", "HTTPS")
check(r is not None and r.rcode() == dns.rcode.NOERROR and not r.answer, "HTTPS gesperrt -> leer")
r = q_udp("ads.example.com", "MX")
check(r is not None and not r.answer, "MX gesperrt -> leer")
r = q_udp("x.ads.example.com")
check(fwd(r), f"hosts-Eintrag sperrt keine Subdomain, bekam {addrs(r)}")
r = q_udp("a.b.wildcard-ads.com")
check(addrs(r) == ["0.0.0.0"], f"Adblock-Eintrag sperrt Subdomains, bekam {addrs(r)}")
r = q_udp("wildcard-ads.com")
check(addrs(r) == ["0.0.0.0"], "Adblock-Eintrag sperrt Domain selbst")
r = q_udp("AdS.ExAmPlE.CoM")
check(addrs(r) == ["0.0.0.0"], "Groß/Kleinschreibung egal")
check(r is not None and r.question[0].name.to_text() == "AdS.ExAmPlE.CoM.",
      "Frage wird unverändert zurückgegeben (0x20-Schreibweise)")
d = random.choice(sorted(filler))
check(addrs(q_udp(d)) == ["0.0.0.0"], "zufällige Domain aus der großen Liste gesperrt")
check(addrs(q_udp("ads.example.com.")) == ["0.0.0.0"], "Punkt am Ende")

# --- IPv6 ---
section("IPv6 (so fragt die FritzBox auch)")
def q6(name, rtype="A", tcp=False, timeout=1.5):
    m = dns.message.make_query(name, rtype)
    try:
        return (dns.query.tcp if tcp else dns.query.udp)(m, "::1", port=DNS_PORT, timeout=timeout)
    except Exception:
        return None
check(addrs(q6("ads.example.com")) == ["0.0.0.0"], "über IPv6: gesperrt -> 0.0.0.0")
check(addrs(q6("ads.example.com", "AAAA")) == ["::"], "über IPv6: AAAA gesperrt -> ::")
check(addrs(q6("v6-forward.example.com")) == ["1.2.3.4"], "über IPv6: weitergeleitet, Antwort kommt über IPv6 zurück")
check(addrs(q6("ads.example.com", tcp=True)) == ["0.0.0.0"], "über IPv6 per TCP: gesperrt")
check(addrs(q6("v6-tcp.example.com", tcp=True)) == ["1.2.3.4"], "über IPv6 per TCP: weitergeleitet")
# gemischt: gleichzeitig IPv4- und IPv6-Anfragen, Antworten dürfen nicht vertauscht werden
mix_err = []
def mixer(k):
    for i in range(40):
        n = f"mix{k}-{i}.example.com"
        r = q6(n) if (i + k) % 2 else q_udp(n, timeout=1.5)
        if r is None or r.question[0].name.to_text() != n + ".":
            mix_err.append(n)
ts = [threading.Thread(target=mixer, args=(k,)) for k in range(6)]
[t.start() for t in ts]; [t.join() for t in ts]
check(not mix_err, f"240 gemischte IPv4/IPv6-Anfragen gleichzeitig, alle richtig zugestellt ({len(mix_err)} Fehler)")
raw6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); raw6.settimeout(0.5)
for i in range(500):
    raw6.sendto(bytes(random.getrandbits(8) for _ in range(random.randrange(0, 200))), ("::1", DNS_PORT))
raw6.close()
check(addrs(q6("after-v6-junk.example.com")) == ["1.2.3.4"], "500 Zufallspakete über IPv6 überstanden")

# --- Weiterleiten ---
section("Weiterleiten")
r = q_udp("www.google.com", edns=True)
check(fwd(r), f"normale Domain weitergeleitet, bekam {addrs(r)}")
check(r is not None and r.edns >= 0, "EDNS bleibt erhalten")
check(r is not None and r.answer[0].ttl == 300, "TTL vom Upstream bleibt")
r = q_udp("www.google.com", "AAAA")
check(addrs(r) == ["2001:db8::1"], "AAAA weitergeleitet")
r = q_udp("nx.example.com")
check(r is not None and r.rcode() == dns.rcode.NXDOMAIN, "NXDOMAIN wird durchgereicht")
raw =raw_udp(dns.message.make_query("noq.example.com", "A").to_wire(), 1.0)
check(raw is not None and (struct.unpack("!H", raw[2:4])[0] & 0xF) == 1, "FORMERR ohne Frage durchgereicht")
r = q_udp("slow.example.com", timeout=3)
check(fwd(r), "langsame Antwort (0,5 s) kommt an")
r = q_udp("veryslow.example.com", timeout=2.5)
check(r is None, "zu späte Antwort (1,5 s > 0,8 s Wartezeit) wird verworfen")
r = q_udp("drop.example.com", timeout=0.5)
check(r is None, "keine Antwort vom Upstream -> keine Antwort")
r = q_udp("wrongq.example.com", timeout=0.8)
check(r is None, "Upstream-Antwort mit falscher Frage wird verworfen")
check(fwd(q_udp("after.example.com")), "danach geht alles normal weiter")

# --- Gefälschte Antwort von fremdem Absender ---
section("Gefälschte Antworten")
res = {}


def ask_hold():
    res["r"] = q_udp("hold.example.com", timeout=3)


th = threading.Thread(target=ask_hold)
th.start()
# Nach den absichtlichen Aussetzern oben kann schon Upstream B aktiv sein.
holder = None
for _ in range(100):
    for u in (up_a, up_b):
        with u.lock:
            if u.held:
                holder = u
    if holder:
        break
    time.sleep(0.02)
check(holder is not None, "Anfrage kam beim Upstream an")
with holder.lock:
    held_data, held_addr = holder.held[0]
# Angreifer kennt sogar die richtige ID und Port, sendet aber nicht vom Upstream aus
q = dns.message.from_wire(held_data)
evil = dns.message.make_response(q)
evil.answer.append(dns.rrset.from_text(q.question[0].name, 60, "IN", "A", "6.6.6.6"))
es = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
es.sendto(evil.to_wire(), held_addr)
es.close()
time.sleep(0.2)
holder.release()
th.join()
check(addrs(res.get("r")) == [holder.ip], f"gefälschte Antwort ignoriert, echte kommt an: {addrs(res.get('r'))}")
# Für die folgenden Tests wieder sauber bei Upstream A anfangen:
# B kurz ausfallen lassen, bis der Server zurückwechselt.
if holder is up_b:
    up_b.dead = True
    for i in range(4):
        q_udp(f"back{i}.example.com", timeout=0.3)
    time.sleep(1.0)
    up_b.dead = False
check(fwd(q_udp("reset.example.com")), "wieder bei Upstream A")

# --- Signal-Domains (Firefox-DoH, iCloud Private Relay) ---
section("Signal-Domains")
for n in ("use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com"):
    r = q_udp(n)
    check(r is not None and r.rcode() == dns.rcode.NXDOMAIN, f"{n} -> NXDOMAIN (schaltet die Umgehung ab)")
r = q_udp("use-application-dns.net", edns=True)
check(r is not None and r.rcode() == dns.rcode.NXDOMAIN, "auch mit EDNS")
check(fwd(q_udp("www.icloud.com")), "normale icloud.com-Adressen bleiben erreichbar")
srv.cmd("allow icloud.com")
r = q_udp("mask.icloud.com")
check(r is not None and r.rcode() != dns.rcode.NXDOMAIN, "Ausnahme icloud.com erlaubt Private Relay wieder")
srv.cmd("unallow icloud.com")
srv.cmd("pause 1500")
r = q_udp("use-application-dns.net")
check(r is not None and r.rcode() != dns.rcode.NXDOMAIN, "während der Pause nicht gesperrt")
srv.cmd("resume")

# --- Ausweichanfrage ---
section("Ausweichanfrage an den zweiten Upstream")
st_a = srv.stats()
up_a.drop_prefix = up_b.drop_prefix = None
# Welcher Upstream ist gerade der Hauptserver? Der verschluckt "hedge."-Anfragen.
act = int(st_a["upstream"].rsplit(":", 1)[1])
prim, other = (up_a, up_b) if act == up_a.port else (up_b, up_a)
prim.drop_prefix = "hedge"
t0 = time.time()
r = q_udp("hedge1.example.com", timeout=3)
dt = time.time() - t0
check(addrs(r) == [other.ip], f"Hauptserver schweigt -> zweiter springt ein ({addrs(r)})")
check(0.4 < dt < 1.2, f"nach rund 0,5 s statt erst nach der Wartezeit ({dt:.2f} s)")
check(int(srv.stats()["failovers"]) == int(st_a["failovers"]), "einmal einspringen ist noch kein Serverwechsel")
r = q_udp("hedge2.example.com", timeout=3)
check(addrs(r) == [other.ip], "zweites Mal genauso")
st_b = srv.stats()
check(int(st_b["retries"]) >= int(st_a["retries"]) + 2, f"Ausweichanfragen gezählt ({st_a['retries']} -> {st_b['retries']})")
r = q_udp("hedge3.example.com", timeout=3)   # drittes Einspringen -> nach Ablauf dauerhafter Wechsel
time.sleep(1.0)
st_c = srv.stats()
check(int(st_c["failovers"]) == int(st_a["failovers"]) + 1, "nach 3 Aussetzern dauerhaft gewechselt")
t0 = time.time()
r = q_udp("hedge4.example.com", timeout=3)
check(addrs(r) == [other.ip] and time.time() - t0 < 0.3, "danach antwortet der neue Hauptserver sofort")
prim.drop_prefix = None
t0 = time.time()
r = q_udp("normal-after-hedge.example.com", timeout=3)
check(fwd(r) and time.time() - t0 < 0.3, "normale Anfragen ohne Verzögerung")

# Hauptserver nur langsam (antwortet nach 0,7 s, zweiter schneller): darf NICHT wechseln
st_d = srv.stats()
act = int(st_d["upstream"].rsplit(":", 1)[1])
prim2 = up_a if act == up_a.port else up_b
for i in range(5):
    q_udp(f"slow.lag{i}.example.com", timeout=3)   # "slow." = 0,5 s beim Fake-Upstream, beide gleich
time.sleep(1.0)
check(int(srv.stats()["failovers"]) == int(st_d["failovers"]), "langsamer, aber antwortender Hauptserver wird nicht gewechselt")

# --- Eigene Listen und Pause ---
section("Ausnahmen, eigene Sperren, Pause")
srv.cmd("allow ads.example.com")
check(fwd(q_udp("ads.example.com")), "Ausnahme hebt Sperre auf")
srv.cmd("unallow ads.example.com")
check(addrs(q_udp("ads.example.com")) == ["0.0.0.0"], "Ausnahme entfernt -> wieder gesperrt")
srv.cmd("deny facebook.com")
check(addrs(q_udp("www.facebook.com")) == ["0.0.0.0"], "eigene Sperre inkl. Subdomain")
srv.cmd("allow www.facebook.com")
check(fwd(q_udp("www.facebook.com")), "Ausnahme schlägt eigene Sperre")
check(addrs(q_udp("m.facebook.com")) == ["0.0.0.0"], "andere Subdomain bleibt gesperrt")
srv.cmd("pause 1500")
check(fwd(q_udp("ads.example.com")), "während Pause nichts gesperrt")
time.sleep(1.7)
check(addrs(q_udp("ads.example.com")) == ["0.0.0.0"], "nach Pause wieder gesperrt")

# --- TCP ---
section("TCP")
r = q_udp("tc.example.com")
check(r is not None and (r.flags & dns.flags.TC), "abgeschnittene UDP-Antwort wird durchgereicht")
r = q_tcp("tc.example.com")
check(fwd(r), f"gleiche Anfrage per TCP vollständig, bekam {addrs(r)}")
r = q_tcp("ads.example.com")
check(addrs(r) == ["0.0.0.0"], "Sperre auch per TCP")
r = q_tcp("big.example.com", "TXT")
check(r is not None and len(r.to_wire()) > 2000, "große Antwort (>2 KB) per TCP")
# mehrere Anfragen auf einer Verbindung
s = socket.create_connection(("127.0.0.1", DNS_PORT), timeout=3)
ids = []
for n in ["a1.example.com", "ads.example.com", "a3.example.com"]:
    m = dns.message.make_query(n, "A")
    ids.append(m.id)
    w = m.to_wire()
    s.sendall(struct.pack("!H", len(w)) + w)
got = []
for _ in range(3):
    ln = struct.unpack("!H", s.recv(2, socket.MSG_WAITALL))[0]
    got.append(dns.message.from_wire(s.recv(ln, socket.MSG_WAITALL)))
s.close()
check([g.id for g in got] == ids, "3 Anfragen auf einer TCP-Verbindung")
check(addrs(got[1]) == ["0.0.0.0"], "davon die mittlere gesperrt")
# TCP-Client, der nur halb sendet, blockiert nicht dauerhaft
s = socket.create_connection(("127.0.0.1", DNS_PORT), timeout=5)
s.sendall(b"\x00\x30\x12")
t1 = time.time()
r = q_tcp("after-halfopen.example.com", timeout=6)
check(fwd(r), "halbe TCP-Anfrage legt den Server nicht lahm")
print(f"  (nächste TCP-Anfrage nach {time.time() - t1:.1f} s beantwortet)")
s.close()

# --- Sehr langsamer TCP-Client ---
section("Langsamer TCP-Client (Byte für Byte)")
slow = socket.create_connection(("127.0.0.1", DNS_PORT), timeout=5)
slow.sendall(struct.pack("!H", 200))
stop_slow = threading.Event()


def drip():
    while not stop_slow.wait(1.0):
        try:
            slow.sendall(b"x")
        except OSError:
            return


threading.Thread(target=drip, daemon=True).start()
time.sleep(0.5)
t1 = time.time()
r = q_tcp("after-slowloris.example.com", timeout=16)
stop_slow.set()
slow.close()
check(fwd(r), f"andere TCP-Anfrage wird trotzdem beantwortet ({time.time() - t1:.1f} s)")

# --- Kaputte Pakete ---
section("Kaputte und ungewöhnliche Pakete")
base = dns.message.make_query("example.com", "A").to_wire()
w = bytearray(base)
w[2] |= 0x80  # QR=1: ist eine Antwort
check(raw_udp(bytes(w)) is None, "Antwort-Paket an den Server wird ignoriert")
w = bytearray(base)
w[2] = (w[2] & 0x87) | (5 << 3)  # Opcode UPDATE
r = raw_udp(bytes(w))
check(r is not None and (r[3] & 0xF) == 4, "Opcode UPDATE -> NOTIMP")
w = bytearray(base)
w[5] = 2  # QDCOUNT=2
r = raw_udp(bytes(w))
check(r is not None and (r[3] & 0xF) == 1, "zwei Fragen -> FORMERR")
r = raw_udp(base[:-3])
check(r is not None and (r[3] & 0xF) == 1, "abgeschnitten -> FORMERR")
check(raw_udp(base[:5]) is None, "nur 5 Byte -> ignoriert")
check(raw_udp(b"") is None, "leeres Paket -> ignoriert")
bad = dns.message.make_query(dns.name.from_text("<img src=x>.example.com"), "A").to_wire()
r = raw_udp(bad)
check(r is not None and (r[3] & 0xF) == 5, "Name mit < > -> REFUSED")
print("  20000 Zufallspakete ...")
for i in range(20000):
    if i % 3 == 0:
        pkt = bytes(random.getrandbits(8) for _ in range(random.randrange(0, 300)))
    else:
        b = bytearray(dns.message.make_query(f"h{i}.example.com", random.choice(["A", "AAAA", "TXT"])).to_wire())
        for _ in range(random.randrange(1, 4)):
            b[random.randrange(len(b))] = random.getrandbits(8)
        pkt = bytes(b[: random.randrange(len(b) + 1)])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(pkt, ("127.0.0.1", DNS_PORT))
    s.close()
time.sleep(1.0)
check(fwd(q_udp("still-alive.example.com", timeout=2)), "Server lebt nach Zufallspaketen")
check(srv.p.poll() is None, "Prozess läuft noch")

# --- Last ---
section("Last: 4000 Anfragen von 40 Clients gleichzeitig")
errors = []
lat = []
lock = threading.Lock()


def worker(k):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    for i in range(100):
        blocked = (i % 3 == 0)
        name = "ads.example.com" if blocked else f"load{k}-{i}.example.com"
        m = dns.message.make_query(name, "A")
        t = time.time()
        s.sendto(m.to_wire(), ("127.0.0.1", DNS_PORT))
        try:
            while True:
                data = s.recv(4096)
                r = dns.message.from_wire(data)
                if r.id == m.id:
                    break
        except Exception as e:
            with lock:
                errors.append(f"{name}: {e}")
            continue
        with lock:
            lat.append(time.time() - t)
        ok = addrs(r) == ["0.0.0.0"] if blocked else fwd(r)
        if not ok or r.question[0].name.to_text() != name + ".":
            with lock:
                errors.append(f"{name}: falsche Antwort {addrs(r)}")
    s.close()


t0 = time.time()
ths = [threading.Thread(target=worker, args=(k,)) for k in range(40)]
for t in ths:
    t.start()
for t in ths:
    t.join()
dt = time.time() - t0
lat.sort()
check(not errors, f"{len(errors)} Fehler unter Last, z. B. {errors[:3]}")
if lat:
    print(f"  {len(lat)} Antworten in {dt:.1f} s ({len(lat) / dt:.0f}/s), "
          f"Median {lat[len(lat) // 2] * 1000:.1f} ms, 99% {lat[int(len(lat) * .99)] * 1000:.1f} ms")

# --- Liste aktualisieren, während Anfragen laufen ---
section("Liste neu laden unter Last")
with open(list2, "a") as f:
    f.write("||new-entry.com^\n")
stop_bg = threading.Event()
bg_err = []


def bg():
    while not stop_bg.is_set():
        r = q_udp("ads.example.com", timeout=2)
        if addrs(r) != ["0.0.0.0"]:
            bg_err.append(addrs(r))


bgs = [threading.Thread(target=bg) for _ in range(4)]
for t in bgs:
    t.start()
for _ in range(3):
    srv.cmd("update")
stop_bg.set()
for t in bgs:
    t.join()
check(not bg_err, f"während des Updates immer korrekt gesperrt ({len(bg_err)} Fehler)")
check(addrs(q_udp("x.new-entry.com")) == ["0.0.0.0"], "neuer Eintrag nach Update aktiv")

# --- Web-API ---
section("Weboberfläche / API")
code, body = http("GET", "/")
check(code == 200 and "<title>DNS-Blocker</title>" in body, "Startseite")
code, body = http("GET", "/api/status")
stj = json.loads(body)
check(code == 200 and stj["gravity"] > 120000, "Status-JSON gültig")
check(len(stj["hourly"]) == 24, "24 Stundenwerte")
check(stj["blocked"] > 1000 and stj["total"] > stj["blocked"], "Zähler plausibel")
code, body = http("GET", "/api/log?limit=500")
lj = json.loads(body)
check(code == 200 and len(lj["entries"]) == 200, f"Log hat 200 Einträge ({len(lj['entries'])})")
check("<" not in body and ">" not in body, "keine spitzen Klammern im Log-JSON")
code, body = http("GET", "/api/log?blocked=1&limit=5")
check(all(e["v"].startswith("blocked") for e in json.loads(body)["entries"]), "Filter 'nur blockierte'")
check(isinstance(stj.get("system"), dict) and stj["system"].get("ip") == "127.0.0.1"
      and "selftest_ok" in stj["system"] and stj["system"].get("led") in ("off", "nolist", "selftest"),
      "System-Infos als Zahlen/Codes")
newest = json.loads(http("GET", "/api/log?limit=1")[1])["entries"][0]["up"]
q_udp("since-test.example.com")
code, body = http("GET", f"/api/log?limit=200&since={newest}")
sj = json.loads(body)["entries"]
check(code == 200 and sj and all(e["up"] >= newest for e in sj) and any(e["n"] == "since-test.example.com" for e in sj)
      and len(sj) < 20, f"Protokoll 'nur Neues' liefert nur neue Einträge ({len(sj)})")
code, body = http("GET", "/api/top")
tj = json.loads(body)
check(tj["blocked"] and tj["blocked"][0][0] == "ads.example.com", "Top blockiert = ads.example.com")
code, _ = http("POST", "/api/deny", {"action": "add", "domain": "web-test.org"}, header=False)
check(code == 403, "POST ohne Schutz-Header abgelehnt")
code, body = http("POST", "/api/deny", {"action": "add", "domain": "web-test.org"})
check(code == 200 and "web-test.org" in json.loads(body)["domains"], "Sperre über Web hinzugefügt")
check(addrs(q_udp("sub.web-test.org")) == ["0.0.0.0"], "Web-Sperre wirkt sofort")
code, body = http("GET", "/api/check?domain=sub.wildcard-ads.com")
cj = json.loads(body)
check(cj["verdict"] == "blocked" and cj["list_match"] == "wildcard-ads.com", "Domain prüfen")
code, body = http("POST", "/api/pause", {"minutes": "1"})
check(json.loads(http("GET", "/api/status")[1])["paused"], "Pause über Web")
check(fwd(q_udp("ads.example.com")), "Web-Pause wirkt")
http("POST", "/api/resume", {})
check(addrs(q_udp("ads.example.com")) == ["0.0.0.0"], "Web-Fortsetzen wirkt")
code, body = http("POST", "/api/sources", {"urls": "file://" + list2})
check(code == 400, "nur http(s)-Adressen erlaubt")
def with_host(host):
    req = urllib.request.Request(f"http://127.0.0.1:{HTTP_PORT}/api/status", headers={"Host": host})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
for h in ("127.0.0.1", "192.168.178.253", "dnsblocker", "DNSBlocker.local:80", "dnsblocker.fritz.box",
          "[fd00:1234:5678::1]"):
    check(with_host(h) == 200, f"Aufruf über {h} erlaubt")
for h in ("evil.example", "dnsblocker.evil.example", "dnsblockerx.local", "192.168.178.253.evil.example"):
    check(with_host(h) == 403, f"fremder Host-Name {h} abgelehnt (DNS-Rebinding)")

code, body = http("GET", "/api/nichtda")
check(code == 404, "unbekannte Adresse -> 404")

# --- Upstream fällt aus -> Wechsel ---
section("Upstream fällt aus")
active_port = int(srv.stats()["upstream"].rsplit(":", 1)[1])
dead, other = (up_a, up_b) if active_port == up_a.port else (up_b, up_a)
before = int(srv.stats()["failovers"])
dead.dead = True
for i in range(5):
    q_udp(f"fail{i}.example.com", timeout=0.4)
time.sleep(1.0)
r = q_udp("after-failover.example.com", timeout=2)
check(addrs(r) == [other.ip], f"nach Ausfall antwortet der andere Upstream, bekam {addrs(r)}")
check(int(srv.stats()["failovers"]) > before, "Wechsel wurde gezählt")
r = q_tcp("tcp-failover.example.com")
check(addrs(r) == [other.ip], "TCP nimmt auch den neuen Upstream")
dead.dead = False

# --- Warteschlange voll ---
section("Warteschlange voll (300 offene Anfragen)")
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.05)
for i in range(300):
    s.sendto(dns.message.make_query(f"drop.flood{i}.example.com", "A").to_wire(), ("127.0.0.1", DNS_PORT))
servfail = 0
end = time.time() + 1.0
while time.time() < end:
    try:
        r = dns.message.from_wire(s.recv(4096))
        if r.rcode() == dns.rcode.SERVFAIL:
            servfail += 1
    except socket.timeout:
        pass
s.close()
check(servfail >= 40, f"überzählige Anfragen bekommen SERVFAIL ({servfail})")
time.sleep(1.2)
st = srv.stats()
check(int(st["pending"]) == 0, f"Warteschlange wieder leer ({st['pending']})")
r = q_udp("recovered.example.com", timeout=2)
check(r is not None and addrs(r) in (["1.2.3.4"], ["5.6.7.8"]), "danach wieder normal")

# --- Beenden ---
section("Beenden")
st = srv.stats()
print("  " + " ".join(f"{k}={v}" for k, v in st.items()))
rc = srv.quit()
time.sleep(0.3)
asan = [l for l in srv.err if "Sanitizer" in l or "ERROR" in l or "runtime error" in l]
check(rc == 0, f"sauber beendet (Code {rc})")
check(not asan, "keine Speicherfehler/Race-Conditions:\n" + "".join(srv.err[:40]))

# --- Kein Zurückspringen zum toten Server ---
section("Serverwechsel ohne Zurückspringen")
up_c, up_d = FakeUpstream("7.7.7.7"), FakeUpstream("8.8.4.4")
FPORT = free_port()
srv3 = Server(["--port", str(FPORT), "--upstream", f"127.0.0.1:{up_c.port}",
               "--upstream", f"127.0.0.1:{up_d.port}", "--timeout", "800",
               "--save", os.path.join(tmp, "g3.bin")])
up_c.dead = True
s3 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(14):   # gestaffelt: die Einträge laufen nacheinander ab, nicht alle zugleich
    s3.sendto(dns.message.make_query(f"stale{i}.example.com", "A").to_wire(), ("127.0.0.1", FPORT))
    time.sleep(0.06)
s3.close()
time.sleep(2.0)
st3 = srv3.stats()
check(int(st3["failovers"]) == 1, f"genau ein Wechsel (waren {st3['failovers']})")
check(int(st3["upstream"].rsplit(":", 1)[1]) == up_d.port, "bleibt beim funktionierenden Server")
srv3.quit()
up_c.stop = up_d.stop = True

# --- Selbstüberwachung ---
section("Selbstüberwachung (zweiter Server mit Überwachung)")
DNS_PORT = free_port()
up_a.stop = False
srv2 = Server(["--port", str(DNS_PORT), "--upstream", f"127.0.0.1:{up_a.port}",
               "--list", "file://" + list2, "--save", os.path.join(tmp, "g2.bin"),
               "--health", "1", "--health-grace", "0", "--health-interval", "300",
               "--health-fails", "3", "--health-stall", "1500"])


def restarts(srv, wait):
    """Sammelt RESTART-Meldungen innerhalb von wait Sekunden."""
    end = time.time() + wait
    found = []
    while time.time() < end:
        try:
            found.append(srv.wait_for("RESTART", max(0.05, end - time.time())))
        except TimeoutError:
            break
    return found


before = srv2.stats()["total"]
check(restarts(srv2, 4.0) == [], "4 s Normalbetrieb: kein Neustart")
srv2.p.stdin.write("selftest\n"); srv2.p.stdin.flush()
check(srv2.wait_for("SELFTEST") == "SELFTEST ok", "Selbsttest ok")
check(srv2.stats()["total"] == before, "Selbsttests tauchen nicht in der Statistik auf")
srv2.cmd("stall 300")
check(restarts(srv2, 3.0) == [], "kurzer Hänger (0,3 s): kein Neustart")
srv2.cmd("stall 4000")
r = restarts(srv2, 4.5)
check(len(r) >= 1, f"langer Hänger (4 s): Neustart ausgelöst ({r[:1]})")
check(r and (r[0].startswith("RESTART 1 ") or r[0].startswith("RESTART 2 ")), "mit passendem Grund")
time.sleep(0.5)
check(fwd(q_udp("after-stall.example.com", timeout=2)), "danach antwortet der Server wieder")
check(addrs(q_udp("x.wildcard-ads.com")) == ["0.0.0.0"], "und sperrt wieder")
check(restarts(srv2, 3.0) == [], "nach Erholung keine weiteren Neustarts")
# Upstream komplett tot: Internet weg darf KEINEN Neustart auslösen
up_a.dead = True
for i in range(6):
    q_udp(f"inet-down{i}.example.com", timeout=0.3)
check(restarts(srv2, 3.0) == [], "Internet weg: kein Neustart (bringt nichts)")
up_a.dead = False
rc = srv2.quit()
asan2 = [l for l in srv2.err if "Sanitizer" in l or "runtime error" in l]
check(rc == 0 and not asan2, "zweiter Server sauber beendet:\n" + "".join(srv2.err[:30]))
up_a.stop = up_b.stop = True

print(f"\n{passed} Prüfungen bestanden, {failed} fehlgeschlagen")
sys.exit(1 if failed else 0)
