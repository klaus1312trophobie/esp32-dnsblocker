#!/usr/bin/env python3
"""Härtetest des DNS-Blockers am echten ESP – alles übers Netzwerk.

  python3 test_pc/test_device.py 192.168.178.253                  Funktion, Last, Listen-Update
  python3 test_pc/test_device.py 192.168.178.253 --schnell        nur Grundzustand + DNS-Antworten
  python3 test_pc/test_device.py 192.168.178.253 --destruktiv     + Neustart, Watchdog, Selbsttest, WLAN-Abbruch
  python3 test_pc/test_device.py 192.168.178.253 --dauer 10       + 10 Minuten Dauertest
  --liste multi.txt   prüft zusätzlich 400 zufällige Einträge der echten Sperrliste

--destruktiv braucht die Test-Firmware (pio run -e esp32s3_test -t upload).
Danach wieder die normale Firmware flashen (pio run -t upload).
Benötigt: Python 3 und dnspython.
"""
import argparse
import json
import random
import re
import socket
import statistics
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype

ap = argparse.ArgumentParser(description="Härtetest am echten ESP")
ap.add_argument("ip")
ap.add_argument("--liste", help="Sperrliste (Adblock-Format) für Stichproben")
ap.add_argument("--dauer", type=float, default=0, help="Dauertest in Minuten")
ap.add_argument("--destruktiv", action="store_true", help="Neustarts/Hänger auslösen (Test-Firmware)")
ap.add_argument("--schnell", action="store_true", help="nur Grundzustand und DNS-Antworten")
A = ap.parse_args()
IP = A.ip
BLOCKED = "pagead2.googlesyndication.com"  # steht in jeder gängigen Sperrliste

results = []
current = ""


def section(t):
    global current
    current = t
    print(f"\n== {t}", flush=True)


def check(ok, text):
    results.append((current, text, bool(ok)))
    print(("  ok      " if ok else "  FEHLER  ") + text, flush=True)
    return bool(ok)


def info(text):
    print("          " + text, flush=True)


def q(name, rtype="A", timeout=2.0, tcp=False, edns=False, dnssec=False):
    """Eine DNS-Anfrage an den ESP. Gibt (Antwort, Millisekunden) oder (None, None) zurück."""
    m = dns.message.make_query(name, rtype, use_edns=0 if (edns or dnssec) else None,
                               want_dnssec=dnssec, payload=1232)
    t = time.perf_counter()
    try:
        if tcp:
            r = dns.query.tcp(m, IP, timeout=timeout)
        else:
            r = dns.query.udp(m, IP, timeout=timeout)  # abgeschnittene Antworten kommen mit TC-Flag zurück
    except (dns.exception.Timeout, OSError, EOFError, dns.query.BadResponse, dns.exception.FormError):
        return None, None
    return r, (time.perf_counter() - t) * 1000


def addrs(r):
    if r is None:
        return None
    return [x.to_text() for rr in r.answer if rr.rdtype in (1, 28) for x in rr]


def blocked(r):
    return addrs(r) in (["0.0.0.0"], ["::"])


def http(path, data=None, timeout=6):
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    req = urllib.request.Request(f"http://{IP}{path}", data=body,
                                 headers={"X-DNSB": "1"} if data is not None else {})
    t = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            return r.status, raw, (time.perf_counter() - t) * 1000
    except urllib.error.HTTPError as e:
        return e.code, e.read(), (time.perf_counter() - t) * 1000
    except Exception:
        return None, b"", None


def status():
    c, raw, _ = http("/api/status", timeout=4)
    if c != 200:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return None


def pct(v, p):
    v = sorted(x for x in v if x is not None)
    return v[min(len(v) - 1, int(len(v) * p))] if v else float("nan")


def load(clients, per, pause=0.0):
    """clients Clients schicken je per Anfragen (abwechselnd gesperrt / neu)."""
    lost, lats, lk = [], [], threading.Lock()

    def worker(k):
        for i in range(per):
            n = BLOCKED if i % 2 else f"l{k}-{i}-{random.randrange(10**7)}.example.org"
            r, ms = q(n, timeout=3)
            with lk:
                if r is None:
                    lost.append(n)
                else:
                    lats.append(ms)
            if pause:
                time.sleep(pause)

    t0 = time.time()
    ts = [threading.Thread(target=worker, args=(k,)) for k in range(clients)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return lost, lats, time.time() - t0


def wait_restart(prev_up, timeout=120):
    """Wartet, bis der ESP neu gestartet ist (Laufzeit kleiner als vorher) und antwortet."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        s = status()
        if s and s["uptime_ms"] < prev_up:
            return s, time.time() - t0
        time.sleep(0.5)
    return None, None


def time_to_block(timeout=60):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if blocked(q(BLOCKED, timeout=0.5)[0]):
            return time.time() - t0
        time.sleep(0.2)
    return None


# ------------------------------------------------------------------ 1
section("1. Grundzustand")
st0 = status()
if not check(st0 is not None, f"Status von {IP} abrufbar"):
    sys.exit(2)
y = st0["system"]
info(f"Firmware {y.get('firmware')} · läuft seit {st0['uptime_ms'] / 60000:.1f} Min · "
     f"Test-Firmware: {'ja' if y.get('test_build') else 'nein'} · Start: {y.get('reset')}")
check(st0["gravity"] > 100000, f"Sperrliste geladen ({st0['gravity']:,} Domains)".replace(",", "."))
check(y.get("time_set"), "Uhrzeit per NTP gestellt")
check(y.get("selftest_failed") == 0 and y.get("selftest_ok", 0) > 0,
      f"Selbsttests in Ordnung ({y.get('selftest_ok')} ok, {y.get('selftest_failed')} Fehler)")
check(y.get("led") == "off", f"Status-LED aus ({y.get('led_text')})")
check(y.get("fs_ok"), "Dateisystem eingebunden")
check(y.get("heap_free", 0) > 100_000, f"genug RAM frei ({y.get('heap_free', 0) // 1024} KB, "
                                       f"Tiefstwert {y.get('heap_min', 0) // 1024} KB)")
check(y.get("psram_free", 0) > 3_000_000, f"genug PSRAM frei ({y.get('psram_free', 0) // 1024} KB)")
c, raw, ms = http("/")
check(c == 200 and b"<title>DNS-Blocker</title>" in raw and len(raw) > 40000,
      f"Weboberfläche ausgeliefert ({len(raw) // 1024} KB in {ms or 0:.0f} ms)")
c, _, _ = http("/api/resume", data=None)
check(c == 404, "Änderungen nur per POST mit Schutz-Header (GET wird abgelehnt)")
req = urllib.request.Request(f"http://{IP}/api/pause", data=b"minutes=5")
try:
    urllib.request.urlopen(req, timeout=4)
    code = 200
except urllib.error.HTTPError as e:
    code = e.code
except Exception:
    code = None
check(code == 403, "POST ohne Schutz-Header abgelehnt (Schutz vor fremden Webseiten)")

# ------------------------------------------------------------------ 2
section("2. DNS-Antworten")
if A.liste:
    entries = [m.group(1) for m in (re.match(r"^\|\|(.+)\^$", l.strip()) for l in open(A.liste)) if m]
    random.seed(11)
    sample = random.sample(entries, 400)
    miss = [d for d in sample if not blocked(q(d)[0])]
    check(not miss, f"400 zufällige Einträge der echten Liste gesperrt ({len(miss)} nicht: {miss[:3]})")
    miss = [d for d in sample[:150] if not blocked(q("zz-test." + d)[0])]
    check(not miss, f"150 Subdomains davon gesperrt ({len(miss)} nicht: {miss[:3]})")
check(addrs(q(BLOCKED)[0]) == ["0.0.0.0"], "A gesperrt -> 0.0.0.0")
check(addrs(q(BLOCKED, "AAAA")[0]) == ["::"], "AAAA gesperrt -> ::")
for t in ("HTTPS", "MX", "TXT", "SRV", "ANY"):
    r, _ = q(BLOCKED, t)
    check(r is not None and r.rcode() == 0 and not r.answer, f"{t} gesperrt -> leere Antwort")
check(addrs(q(BLOCKED, tcp=True)[0]) == ["0.0.0.0"], "Sperre auch über TCP")
r, _ = q("PaGeAd2.GoogleSyndication.COM")
check(blocked(r) and r.question[0].name.to_text() == "PaGeAd2.GoogleSyndication.COM.",
      "Groß/Kleinschreibung egal, Frage kommt unverändert zurück")
legit = ["www.google.com", "www.youtube.com", "i.ytimg.com", "www.amazon.de", "www.paypal.com",
         "login.microsoftonline.com", "store.steampowered.com", "www.netflix.com", "web.whatsapp.com",
         "www.spiegel.de", "www.heise.de", "github.com", "de.wikipedia.org", "avm.de", "www.bahn.de",
         "claude.ai", "discord.com", "www.reddit.com", "www.instagram.com", "www.dhl.de"]
bad = []
for d in legit:
    r, _ = q(d)
    if not addrs(r) or blocked(r):
        bad.append(d)
check(not bad, f"20 normale Seiten bekommen echte Adressen ({bad or 'alle'})")
r, _ = q(f"gibt-es-nicht-{random.randrange(10**9)}.de")
check(r is not None and r.rcode() == dns.rcode.NXDOMAIN, "nicht existierende Domain -> NXDOMAIN")
r, _ = q("www.heise.de", edns=True)
check(r is not None and r.edns >= 0, "EDNS bleibt erhalten")
r, _ = q("isc.org", dnssec=True)
check(r is not None and any(rr.rdtype == dns.rdatatype.RRSIG for rr in r.answer),
      "DNSSEC-Signaturen werden durchgereicht" +
      (" (von Quad9 geprüft: AD-Flag gesetzt)" if r is not None and r.flags & dns.flags.AD else ""))
tc = False
for d in ("microsoft.com", "google.com", "apple.com", "amazon.com", "yahoo.com"):
    r, _ = q(d, "TXT")
    if r is not None and r.flags & dns.flags.TC:
        r2, _ = q(d, "TXT", tcp=True, timeout=5)
        check(r2 is not None and not (r2.flags & dns.flags.TC) and r2.answer,
              f"große Antwort ({d} TXT): per UDP abgeschnitten, per TCP vollständig "
              f"({len(r2.to_wire()) if r2 else 0} Byte)")
        tc = True
        break
if not tc:
    info("keine abgeschnittene Antwort gefunden – Übergabe an TCP nicht geprüft")
r, _ = q("8.8.8.8.in-addr.arpa", "PTR")
check(r is not None and any("dns.google" in x.to_text() for rr in r.answer for x in rr),
      "Rückwärtsauflösung (PTR) funktioniert")
r, _ = q("gmail.com", "MX")
check(r is not None and len(r.answer) > 0, "MX-Abfrage funktioniert")
r, _ = q("selftest.dnsblocker.invalid")
check(addrs(r) == ["0.0.0.0"], "Selbsttest-Name wird lokal beantwortet")
try:
    s = socket.create_connection((IP, 53), timeout=4)
    ids, got = [], []
    for n in ("www.heise.de", BLOCKED, "github.com"):
        m = dns.message.make_query(n, "A")
        ids.append(m.id)
        w = m.to_wire()
        s.sendall(struct.pack("!H", len(w)) + w)
    for _ in range(3):
        ln = struct.unpack("!H", s.recv(2, socket.MSG_WAITALL))[0]
        got.append(dns.message.from_wire(s.recv(ln, socket.MSG_WAITALL)))
    s.close()
    check([g.id for g in got] == ids and blocked(got[1]), "3 Anfragen nacheinander auf einer TCP-Verbindung")
except Exception as e:
    check(False, f"3 Anfragen auf einer TCP-Verbindung ({e})")

if not A.schnell:
    # -------------------------------------------------------------- 3
    section("3. Kaputte und zufällige Pakete")
    before = status()
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    random.seed(3)
    for i in range(3000):
        if i % 3 == 0:
            pkt = bytes(random.getrandbits(8) for _ in range(random.randrange(0, 300)))
        else:
            b = bytearray(dns.message.make_query(f"f{i}.example.com", random.choice(["A", "AAAA", "TXT"])).to_wire())
            for _ in range(random.randrange(1, 4)):
                b[random.randrange(len(b))] = random.getrandbits(8)
            pkt = bytes(b[:random.randrange(len(b) + 1)])
        sk.sendto(pkt, (IP, 53))
        if i % 50 == 49:
            time.sleep(0.2)
    sk.close()
    time.sleep(3)
    after = status()
    check(after and after["uptime_ms"] > before["uptime_ms"], "kein Neustart durch 3.000 kaputte Pakete")
    check(after and after["errors"] > before["errors"], f"als fehlerhaft erkannt (+{after['errors'] - before['errors']})")
    r, _ = q("www.heise.de")
    check(addrs(r) and not blocked(r), "danach antwortet der ESP normal")

    # -------------------------------------------------------------- 4
    section("4. Antwortzeiten und Last")
    lb, lf = [], []
    for i in range(40):
        lb.append(q(BLOCKED)[1])
        lf.append(q(f"lat{i}-{random.randrange(10**9)}.example.com")[1])
        time.sleep(0.25)
    info(f"gesperrt: Median {statistics.median([x for x in lb if x]):.0f} ms, 95 % {pct(lb, .95):.0f} ms")
    info(f"weitergeleitet (inkl. Quad9): Median {statistics.median([x for x in lf if x]):.0f} ms, 95 % {pct(lf, .95):.0f} ms")
    check(None not in lb and statistics.median(lb) < 50, "gesperrte Antworten schnell (Median unter 50 ms; vom PC gemessen inkl. WLAN-Weg)")
    check(lf.count(None) <= 1 and statistics.median([x for x in lf if x]) < 150,
          "weitergeleitete Antworten schnell (Median unter 150 ms)")
    lost, lats, dt = load(3, 200)
    check(not lost, f"normale Last, 3 Clients, 600 Anfragen: {len(lost)} verloren, "
                    f"{len(lats) / dt:.0f} Anfragen/s, Median {statistics.median(lats):.0f} ms")
    lost, lats, dt = load(12, 50)
    check(len(lost) <= 12, f"Stoßlast, 12 Clients gleichzeitig, 600 Anfragen: {len(lost)} verloren "
                           f"({len(lost) / 6:.1f} %, Clients fragen dann einfach nochmal)")

    # -------------------------------------------------------------- 5
    section("5. Weboberfläche während DNS-Last")
    stop = threading.Event()
    herr, hms = [], []

    def poller():
        while not stop.is_set():
            for p in ("/api/status", "/api/log?limit=200", "/api/top", "/"):
                c, _, ms = http(p)
                (hms if c == 200 else herr).append(ms if c == 200 else p)

    pts = [threading.Thread(target=poller) for _ in range(2)]
    for t in pts:
        t.start()
    lost, lats, dt = load(3, 150, 0.02)
    stop.set()
    for t in pts:
        t.join()
    check(not herr, f"{len(hms)} Seitenabrufe parallel ohne Fehler (langsamster {max(hms or [0]):.0f} ms)")
    check(not lost, f"DNS dabei ohne Verluste ({len(lats)} Anfragen, Median {statistics.median(lats):.0f} ms)")

    # -------------------------------------------------------------- 6
    section("6. Sperrliste neu laden, während DNS läuft")
    st = status()
    ps0, g0 = st["system"]["psram_free"], st["gravity"]
    c, _, _ = http("/api/update", {})
    check(c == 200, "Update angestoßen")
    t0, n, fails, lat, running_seen, done = time.time(), 0, 0, [], False, False
    while time.time() - t0 < 300:
        r, ms = q(BLOCKED, timeout=2)
        n += 1
        if blocked(r):
            lat.append(ms)
        else:
            fails += 1
        if n % 10 == 0:
            s = status()
            if s:
                if s["update"]["running"]:
                    running_seen = True
                elif running_seen or time.time() - t0 > 30:
                    done = True
                    break
        time.sleep(0.1)
    s = status()
    check(done and s is not None, f"Update fertig nach {time.time() - t0:.0f} s: {s['update']['message'] if s else '?'}")
    check(fails == 0, f"während des Updates {n} Anfragen, {fails} ohne Sperre; langsamste {max(lat or [0]):.0f} ms, "
                      f"99 % unter {pct(lat, .99):.0f} ms")
    if s:
        check(abs(s["gravity"] - g0) < 20000, f"Liste danach {s['gravity']:,} Domains (vorher {g0:,})".replace(",", "."))
        check(s["system"]["psram_free"] >= ps0 - 64 * 1024,
              f"Speicher der alten Liste freigegeben (PSRAM frei: vorher {ps0 // 1024} KB, nachher {s['system']['psram_free'] // 1024} KB)")
        check(s["uptime_ms"] > st["uptime_ms"], "kein Neustart beim Update")

# ------------------------------------------------------------------ 7–10
if A.destruktiv:
    st = status()
    if not (st and st["system"].get("test_build")):
        section("7. Destruktive Tests")
        check(False, "Test-Firmware fehlt (pio run -e esp32s3_test -t upload) – übersprungen")
    else:
        section("7. Einstellungen überleben einen Neustart")
        http("/api/allow", {"action": "add", "domain": "dnsb-test-erlaubt.example"})
        http("/api/deny", {"action": "add", "domain": "dnsb-test-gesperrt.example"})
        st = status()
        t0 = time.time()
        c, _, _ = http("/api/debug/restart", {})
        check(c == 200, "Neustart ausgelöst")
        s, waited = wait_restart(st["uptime_ms"])
        check(s is not None, f"ESP nach {waited:.0f} s wieder erreichbar" if s else "ESP kam nicht wieder")
        tb = time_to_block()
        check(tb is not None, f"sperrt wieder {time.time() - t0:.1f} s nach dem Auslösen")
        if s:
            check(s["gravity"] > 100000, f"Sperrliste sofort aus dem Flash geladen ({s['gravity']:,} Domains)".replace(",", "."))
        check(blocked(q("www.dnsb-test-gesperrt.example")[0]), "eigene Sperre ist nach dem Neustart noch aktiv")
        c, raw, _ = http("/api/allow")
        check(c == 200 and "dnsb-test-erlaubt.example" in json.loads(raw)["domains"], "Ausnahme ist nach dem Neustart noch da")
        http("/api/allow", {"action": "remove", "domain": "dnsb-test-erlaubt.example"})
        http("/api/deny", {"action": "remove", "domain": "dnsb-test-gesperrt.example"})

        section("8. Hängt die DNS-Aufgabe, startet der Hardware-Watchdog neu")
        st = status()
        if st["uptime_ms"] < 65000:
            time.sleep((65000 - st["uptime_ms"]) / 1000)
            st = status()
        r0 = st["system"]["restarts"]
        t0 = time.time()
        http("/api/debug/stall", {"ms": "60000"})
        time.sleep(1.5)
        check(q(BLOCKED, timeout=1)[0] is None, "DNS antwortet nicht mehr (Hänger simuliert)")
        s, waited = wait_restart(st["uptime_ms"], 60)
        check(s is not None and waited < 30, f"Watchdog hat nach {waited:.0f} s neu gestartet" if s else "kein Neustart")
        if s:
            check("Watchdog" in s["system"]["reset"], f"Grund wird angezeigt: „{s['system']['reset']}“")
            check(s["system"]["restarts"] == r0 + 1, f"als unerwarteter Neustart gezählt ({r0} -> {s['system']['restarts']})")
        tb = time_to_block()
        check(tb is not None, f"sperrt wieder, Ausfall insgesamt {time.time() - t0:.0f} s")

        section("9. Antwortet der DNS-Server nicht mehr, greift der Selbsttest")
        st = status()
        if st["uptime_ms"] < 65000:  # Schonfrist nach dem Start abwarten
            time.sleep((65000 - st["uptime_ms"]) / 1000)
            st = status()
        r0 = st["system"]["restarts"]
        http("/api/debug/drop", {"ms": "300000"})
        time.sleep(1)
        check(q(BLOCKED, timeout=1)[0] is None, "DNS ignoriert alle Anfragen (Aussetzer simuliert)")
        t1, led_seen, s = time.time(), set(), None
        while time.time() - t1 < 200:
            x = status()
            if x is None:
                time.sleep(0.5)
                continue
            if x["uptime_ms"] < st["uptime_ms"]:
                s = x
                break
            led_seen.add(x["system"]["led"])
            time.sleep(1)
        waited = time.time() - t1
        check("selftest" in led_seen, f"Status-LED hat das Problem angezeigt (gesehen: {', '.join(sorted(led_seen))})")
        check(s is not None, f"Selbstüberwachung hat nach {waited:.0f} s neu gestartet" if s else "kein Neustart")
        if s:
            check("Selbsttest" in s["system"]["reset"], f"Grund wird angezeigt: „{s['system']['reset']}“")
            check(s["system"]["restarts"] == r0 + 1, f"als unerwarteter Neustart gezählt ({r0} -> {s['system']['restarts']})")
        check(time_to_block() is not None, "sperrt danach wieder")

        section("10. WLAN-Abbruch: verbindet sich der ESP von selbst neu?")
        st = status()
        d0 = st["system"]["wifi_drops"]
        t0 = time.time()
        http("/api/debug/wifi-drop", {})
        time.sleep(3)
        check(status() is None, "ESP ist vom WLAN getrennt")
        back = None
        while time.time() - t0 < 120:
            if blocked(q(BLOCKED, timeout=0.5)[0]):
                back = time.time() - t0
                break
            time.sleep(0.5)
        check(back is not None, f"wieder verbunden und sperrt nach {back:.0f} s" if back else "kam nicht zurück")
        s = status()
        check(s and s["uptime_ms"] > st["uptime_ms"], "ohne Neustart, nur neu verbunden")
        check(s and s["system"]["wifi_drops"] == d0 + 1, "der Abbruch wurde gezählt")
        time.sleep(1)
        s = status()
        check(s and s["system"]["led"] == "off", "Status-LED danach wieder aus")

# ------------------------------------------------------------------ 11
if A.dauer > 0:
    section(f"11. Dauertest über {A.dauer:g} Minuten")
    st = status()
    up0, f0 = st["uptime_ms"], st["system"]["selftest_failed"]
    stop = threading.Event()
    lost, lats, lk, samples = [], [], threading.Lock(), []

    def traffic(k):
        i = 0
        while not stop.is_set():
            x = random.random()
            n = BLOCKED if x < .3 else ("www.heise.de" if x < .6 else f"s{k}-{i}-{random.randrange(10**7)}.example.net")
            r, ms = q(n, timeout=3)
            i += 1
            with lk:
                (lats.append(ms) if r else lost.append(n))
            time.sleep(random.uniform(0.05, 0.25))

    def ui():
        since = 0
        while not stop.is_set():
            http("/api/status")
            c, raw, _ = http(f"/api/log?limit=200&since={since}")
            try:
                e = json.loads(raw)["entries"]
                if e:
                    since = e[0]["up"]
            except Exception:
                pass
            time.sleep(2)

    ts = [threading.Thread(target=traffic, args=(k,)) for k in range(5)] + [threading.Thread(target=ui)]
    for t in ts:
        t.start()
    end = time.time() + A.dauer * 60
    last_print = 0
    while time.time() < end:
        time.sleep(15)
        s = status()
        if s:
            samples.append((s["system"]["heap_free"], s["system"]["heap_min"], s["system"]["psram_free"], s["uptime_ms"]))
        if time.time() - last_print > 60 and s:
            last_print = time.time()
            with lk:
                info(f"{(A.dauer * 60 - (end - time.time())) / 60:.0f} Min: {len(lats) + len(lost)} Anfragen, "
                     f"{len(lost)} ohne Antwort, RAM frei {s['system']['heap_free'] // 1024} KB")
    stop.set()
    for t in ts:
        t.join()
    s = status()
    total = len(lats) + len(lost)
    ups = [x[3] for x in samples]
    check(s and s["uptime_ms"] > up0 and ups == sorted(ups), "kein Neustart während des Dauertests")
    up_to = (s["upstream_timeouts"] - st["upstream_timeouts"]) if s else 0
    info(f"davon {up_to} Anfragen, auf die Quad9 nicht geantwortet hat (kein Fehler des ESP)")
    check(len(lost) - max(0, up_to) <= max(2, total // 500), f"{total} Anfragen, {len(lost)} ohne Antwort "
                                              f"(Median {statistics.median(lats):.0f} ms, 99 % unter {pct(lats, .99):.0f} ms)")
    if samples:
        h_first, h_last = samples[0][0], samples[-1][0]
        h_min = min(x[1] for x in samples)
        info(f"RAM frei: Anfang {h_first // 1024} KB, Ende {h_last // 1024} KB, Tiefstwert {h_min // 1024} KB")
        check(h_last >= h_first - 16 * 1024, "kein Speicherleck beim RAM")
        check(samples[-1][2] >= samples[0][2] - 64 * 1024, "kein Speicherleck beim PSRAM")
    check(s and s["system"]["selftest_failed"] == f0, "alle Selbsttests ohne Fehler")

# ------------------------------------------------------------------ Ergebnis
ok = sum(1 for r in results if r[2])
bad = [r for r in results if not r[2]]
print(f"\n{'=' * 60}\n{ok} von {len(results)} Prüfungen bestanden")
for sec, text, _ in bad:
    print(f"  FEHLER in {sec}: {text}")
sys.exit(1 if bad else 0)
