#!/usr/bin/env python3
"""Schickt eine Firmware per WLAN an den DNS-Blocker (HTTP-Upload mit Passwort).

  python3 tools/ota_upload.py .pio/build/ota/firmware.bin 192.168.178.253
  (oder einfach: pio run -e ota -t upload)

Das Passwort steht in ota_secret.ini. Der ESP prüft die Firmware vollständig,
bevor er sie aktiviert – bei einem Abbruch läuft die alte einfach weiter. Die neue
Firmware muss sich danach bewähren (Selbsttests + weitergeleitete Anfrage); stürzt sie
ab oder arbeitet sie nicht richtig, stellt der ESP selbst die alte wieder her.
"""
import configparser
import json
import os
import sys
import time
import urllib.request
import uuid

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
image, ip = sys.argv[1], sys.argv[2]
cfg = configparser.ConfigParser()
cfg.read(os.path.join(root, "ota_secret.ini"))
password = cfg.get("ota", "password", fallback="")
if len(password) < 9:
    sys.exit("Kein gültiges Passwort in ota_secret.ini")



def status():
    try:
        return json.load(urllib.request.urlopen(f"http://{ip}/api/status", timeout=3))
    except Exception:
        return None


before = status()
old_part = before["system"].get("partition") if before else None

data = open(image, "rb").read()
boundary = uuid.uuid4().hex
body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"firmware\"; filename=\"firmware.bin\"\r\n"
        f"Content-Type: application/octet-stream\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
req = urllib.request.Request(f"http://{ip}/api/firmware", data=body, method="POST", headers={
    "Content-Type": f"multipart/form-data; boundary={boundary}", "X-OTA-Password": password})
print(f"Sende {len(data) // 1024} KB an {ip} ...", flush=True)
t0 = time.time()
try:
    with urllib.request.urlopen(req, timeout=180) as r:
        print("Antwort:", r.read().decode(), f"({time.time() - t0:.0f} s)")
except urllib.error.HTTPError as e:
    sys.exit(f"Abgelehnt ({e.code}): {e.read().decode()}")
except Exception as e:
    sys.exit(f"Fehler: {e}")

print("Warte auf Neustart ...", flush=True)
t1 = time.time()
s = None
while time.time() - t1 < 90:
    s = status()
    if s and s["uptime_ms"] < (time.time() - t1 + 5) * 1000:  # wirklich neu gestartet
        break
    s = None
    time.sleep(1)
if not s:
    sys.exit("ESP meldet sich nicht zurück – bitte Weboberfläche prüfen")
new_part = s["system"].get("partition")
if new_part is None or (old_part and new_part == old_part):
    sys.exit("FEHLGESCHLAGEN: Es läuft wieder die alte Firmware (die neue wurde zurückgerollt).")
print(f"Neue Firmware läuft ({s['system'].get('firmware')}, {new_part}). Bewährungsprobe (~2 Min) ...", flush=True)
t2 = time.time()
while time.time() - t2 < 16 * 60:
    s = status()
    if s:
        if s["system"].get("partition") != new_part:
            sys.exit("ZURÜCKGEROLLT: die neue Firmware hat sich nicht bewährt, die alte läuft wieder.")
        if s["system"].get("fw_confirmed"):
            print(f"Bewährt und übernommen. Sperrliste: {s['gravity']} Domains")
            sys.exit(0)
    time.sleep(5)
sys.exit("Noch nicht bestätigt – bitte später in der Weboberfläche unter System nachsehen.")
