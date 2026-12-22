# DNS-Blocker (ESP32-S3) – Hinweise für Claude

**Dieses Gerät versorgt das ganze Heimnetz mit DNS.** Fällt es aus, hat niemand Internet.

- IP 192.168.178.253, steckt an der FritzBox (kein USB-Zugriff vom PC).
- Vor jedem Aufspielen: `make test` und `make tsan` in `test_pc/`, Firmware ohne Warnungen bauen,
  Stack-Bedarf prüfen (`PLATFORMIO_BUILD_FLAGS=-fstack-usage`), am Gerät `stack_free` in `/api/status`.
- Aufspielen nur mit `pio run -e ota -t upload` (wartet auf die Bewährung und meldet Zurückrollen).
  `verifyRollbackLater()` in `src/main.cpp` nicht entfernen – das ist das Sicherheitsnetz.
- Keine absichtlichen Absturz-/Hänger-Tests am laufenden Gerät (`test_device.py --destruktiv`
  nur, wenn der ESP nicht das Netz versorgt und der Nutzer zustimmt).
- Notfall-Rückweg für den Nutzer: FritzBox → DNS-Server (IPv4 und IPv6) wieder „vom Internetanbieter“.
