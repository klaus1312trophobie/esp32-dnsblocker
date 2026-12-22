# DNS-Blocker für ESP32-S3 (N16R8)

Ein kleiner Werbe- und Tracking-Blocker fürs ganze Heimnetz, ähnlich wie Pi-hole.
Der ESP hängt per USB-Kabel an der FritzBox (nur für Strom) und ist per WLAN im Netz.

```
Handy/PC ──fragt──> FritzBox ──fragt──> ESP32 ──erlaubt?──> Quad9 (9.9.9.9)
                                          └─ gesperrt? ──> 0.0.0.0 (Werbung lädt nicht)
```

Der normale Datenverkehr (Videos, Downloads, Spiele) läuft **nicht** über den ESP.
Er beantwortet nur die Frage „welche IP hat diese Domain?“, das kostet weder Bandbreite noch Ping.

## Was er kann

- Sperrt Domains aus Sperrlisten, bis 380.000 im PSRAM. Standard: **Hagezi Pro** (Werbung, Tracker),
  **Threat Intelligence mini** (Phishing, Malware, Betrug) und die **DoH-Server** – zusammen rund
  335.000 Domains. Weitere (Light/Normal statt Pro, Fake-Shops, Geräte-Tracker …) lassen sich in der
  Weboberfläche unter *Sperrlisten* anklicken. Klemmt eine Seite: Domain als Ausnahme eintragen.
- Lädt die Listen jede Nacht um 4 Uhr per HTTPS neu (mit echter Zertifikatsprüfung) und speichert
  sie im Flash – nur wenn sich etwas geändert hat. Nach einem Stromausfall blockt er sofort wieder.
- Weboberfläche unter `http://dnsblocker.local` bzw. der festen IP (siehe unten)
- Antwortet Quad9 nicht binnen 0,5 s, fragt er zusätzlich den zweiten Server (wer zuerst antwortet,
  gewinnt). Schweigt der Hauptserver dreimal ganz, wechselt er dauerhaft.
- Verhindert, dass Geräte am Blocker vorbeigehen: Firefox schaltet sein „DNS über HTTPS“ automatisch ab
  (über die Signal-Domain `use-application-dns.net`), iCloud Private Relay ebenso (`mask.icloud.com`),
  und die bekannten DoH-Server (Cloudflare, Google, …) stehen auf einer eigenen Sperrliste.
  Wer Private Relay behalten will: `icloud.com` als Ausnahme eintragen.
- Versteht hosts-Listen (`0.0.0.0 domain`) und Adblock-Listen (`||domain^`, inkl. Subdomains)
- Überwacht sich selbst und startet bei Problemen von allein neu (siehe unten)

## Weboberfläche

Dunkles Leitstand-Design (mit Hell-Modus per Knopf oben rechts), funktioniert auch auf dem Handy.
Bernstein heißt „blockiert“, Türkis „durchgelassen“.

- **Oben:** Ring mit dem Anteil blockierter Anfragen, Zähler und „Anfragen pro Minute“ live
- **Letzte 24 Stunden:** Verlauf aller und der blockierten Anfragen – mit der Maus drüberfahren zeigt die Werte
- **Schutz pausieren** (5 Min, 30 Min, 1 Std, unbegrenzt) mit Countdown, **Domain prüfen** (sagt auch, welcher Listeneintrag greift)
- **Live-Protokoll:** neue Anfragen gleiten herein, blockierte sind durchgestrichen; filtern, suchen,
  und mit einem Klick erlauben bzw. sperren
- **Top-Listen, Ausnahmen, Eigene Sperren, Sperrlisten** und **System** (WLAN, Speicher, Selbsttests,
  Status-LED, Neustarts)

Die Seite lädt nichts aus dem Internet nach (keine Schriften, keine Skripte) und funktioniert
deshalb auch, wenn das Internet weg ist. Ihr Quelltext ist `web/index.html` – beim Kompilieren
wird sie automatisch in die Firmware gepackt.

## Selbstüberwachung

| Was wird geprüft | Wann gibt es einen Neustart |
|---|---|
| Hardware-Watchdog auf der DNS-Aufgabe | meldet sich 5 s nicht |
| Lebenszeichen der DNS-Schleife | 15 s keins |
| Selbsttest: der ESP schickt sich alle 30 s eine echte DNS-Anfrage | 3 × hintereinander keine Antwort |
| WLAN | 15 Minuten weg, obwohl er ständig neu verbindet |
| Arbeitsspeicher | 1 Minute lang unter 16 KB frei |

- In der ersten Minute nach dem Start greift die Überwachung nicht (Schonfrist).
- **Kein** Neustart, wenn nur das Internet weg ist. Der Selbsttest braucht kein Internet, ein Neustart würde da nicht helfen.
- Nach einem Neustart ist der ESP in etwa 10 Sekunden zurück und blockt sofort mit der gespeicherten Liste.
- Unter *System* in der Weboberfläche stehen der Grund für den letzten Neustart (z. B. „Selbstüberwachung: DNS-Aufgabe hing“
  oder „Spannungseinbruch“), die Zahl der Neustarts seit dem Einstecken und die Ergebnisse der Selbsttests.
  Steigt die Zahl der Neustarts, stimmt etwas nicht. Dann bitte die Ausgabe im seriellen Monitor ansehen.
- **Nutzt dein WLAN eine Nachtabschaltung** (FritzBox „Nachtschaltung“): Dann startet der ESP nachts alle 15 Minuten
  neu. Das schadet nicht, aber in der Zeit gibt es dann ohnehin kein WLAN.

- **Absturzschutz:** Nach 3 Abstürzen in Folge läuft nur das Nötigste (*Sicherheitsmodus*: nur
  weiterleiten, keine Sperrliste, kein Listen-Update), damit das Internet geht. Nach Strom aus/an
  wieder normal. Endete das Listen-Update im Absturz, wartet er eine Stunde.

## Status-LED

Die RGB-LED auf dem Board ist normalerweise **aus**. Sie leuchtet nur bei Problemen:

| LED | Bedeutung |
|---|---|
| aus | alles in Ordnung |
| rot blinkend | WLAN weg |
| rot dauerhaft | Selbsttest schlägt fehl (Neustart folgt gleich) |
| orange | keine Sperrliste geladen, es wird nichts geblockt |
| lila blinkend | Internet/Quad9 antwortet nicht (mind. jede 4. Anfrage, ab 5 pro Minute) |

Der aktuelle Zustand steht auch in der Weboberfläche unter *System*. In `config.h`:
`STATUS_LED_MODE 0` schaltet die LED ganz ab, `STATUS_LED_BRIGHTNESS` stellt die Helligkeit ein.

## Ordner

| Pfad | Inhalt |
|---|---|
| `lib/dnsblock/` | die ganze Logik (DNS, Listen, Filter, Statistik, Web-API, Selbstüberwachung) |
| `src/main.cpp` | ESP-spezifisch: WLAN, Flash, Download, Webserver, LED |
| `web/index.html` | die Weboberfläche (wird beim Bauen automatisch eingepackt) |
| `include/config.example.h` | Vorlage für deine Einstellungen |
| `test_pc/` | Tests: am PC (gleicher Code, ohne ESP) und `test_device.py` am echten ESP |
| `tools/` | Hilfsprogramme: Stammzertifikate erzeugen, Weboberfläche einpacken |
| `gehaeuse/` | 3D-Druck-Gehäuse (STL + OpenSCAD) |

## 1. Einstellungen

`include/config.h` öffnen (Kopie von `config.example.h`) und eintragen:

- `WIFI_SSID` / `WIFI_PASSWORD`
- `STATIC_IP`: eine freie Adresse **außerhalb** des DHCP-Bereichs der FritzBox.
  Den Bereich findest du unter *Heimnetz → Netzwerk → Netzwerkeinstellungen → IPv4-Einstellungen*
  (z. B. „192.168.178.20 bis 192.168.178.200“, dann passt `192.168.178.253`).
- optional `WEB_PASSWORD` (Benutzer ist dann `admin`)

## 2. Bauen und flashen

```bash
pio run              # nur bauen
pio run -t upload    # auf den ESP schreiben
pio device monitor   # Ausgabe ansehen (115200 Baud)
```

Flashen klappt über beide USB-Buchsen des Boards, die Ausgabe kommt auch auf beiden an.

### Updates übers WLAN

Nach dem ersten Flashen per USB geht jedes weitere Update übers WLAN – der ESP bleibt an der FritzBox:

```bash
pio run -e ota -t upload
```

Das Passwort steht in `ota_secret.ini` (Vorlage: `ota_secret.example.ini`, nicht weitergeben).
Der ESP prüft die neue Firmware vollständig, bevor er sie aktiviert; geht etwas schief, läuft die
alte weiter. DNS fällt nur für ein paar Sekunden beim Neustart aus.

**Bewährungsprobe:** Eine neue Firmware wird erst übernommen, wenn sie 90 s läuft, ihre
Selbsttests besteht und eine Anfrage an Quad9 beantwortet bekommt. Stürzt sie vorher ab oder
arbeitet sie 10 Minuten lang nicht richtig, startet der ESP von selbst wieder die alte. Das
Upload-Werkzeug wartet darauf und meldet, ob sie übernommen oder zurückgerollt wurde.
Im Monitor sollte nach ein paar Sekunden stehen: `WLAN verbunden, IP 192.168.178.253`
und kurz danach `Fertig: ... Domains` (der erste Download dauert etwa 1–2 Minuten).

Dann `http://192.168.178.253` im Browser öffnen und prüfen, ob die Seite kommt.

## 3. FritzBox einrichten

Erst einrichten, wenn die Weboberfläche läuft und „Domains auf der Sperrliste“ > 0 zeigt.

1. *Internet → Zugangsdaten → DNS-Server*
   - „Andere DNSv4-Server verwenden“: **bevorzugter und alternativer** DNSv4-Server = IP des ESP.
     (Steht als Alternative Quad9 drin, fragt die FritzBox manchmal direkt dort und der Blocker wird umgangen.)
   - „Andere DNSv6-Server verwenden“: **bevorzugter und alternativer** DNSv6-Server = IPv6-Adresse des ESP
     (steht in der Weboberfläche unter *System → IPv6 für die FritzBox*, beginnt mit `fd`).
     **Wichtig:** Ohne diesen Eintrag fragt die FritzBox über IPv6 weiter beim Internetanbieter, und viel
     Werbung kommt am ESP vorbei.
   - „Verschlüsselte Namensauflösung (DNS over TLS)“ **aus**, sonst fragt die FritzBox am ESP vorbei.
   - Falls vorhanden: „Fallback auf öffentliche DNS-Server“ **aus**.
2. Übernehmen.

Die Menünamen können je nach FRITZ!OS-Version leicht abweichen.

**Rückgängig machen:** dort wieder „Vom Internetanbieter zugewiesene DNSv4-Server verwenden“ wählen.
Das ist auch der Notfallplan, wenn der ESP mal ausfällt (dann geht sonst kein Internet).

### Prüfen, ob es wirkt

Am PC in einer Konsole:

```bash
nslookup ads.doubleclick.net
```

Antwort `0.0.0.0` = blockiert. In der Weboberfläche taucht die Anfrage unter „Letzte Anfragen“ auf.

Der ESP beantwortet DNS über IPv4 und IPv6. Seine IPv6-Heimnetz-Adresse wird aus seiner
Hardware-Adresse gebildet und ändert sich nicht.

## Tests

### Am PC (ohne ESP)

```bash
cd test_pc
make test   # Unit-Tests + Integrationstests mit AddressSanitizer
make tsan   # dasselbe mit ThreadSanitizer (findet Fehler bei gleichzeitigen Zugriffen)
```

Benötigt `g++`, `python3` und `dnspython`. Getestet wird u. a.:
DNS-Pakete (inkl. 300.000 Zufallspakete), Sperrlogik gegen eine Referenz-Implementierung,
Listenformate, gefälschte Upstream-Antworten, Upstream-Ausfall, TCP, 4.000 gleichzeitige
Anfragen, Selbstüberwachung (simulierte Hänger, 24 Std. Normalbetrieb ohne Fehlalarm),
Listen-Update unter Last, Web-API inkl. Schutz gegen fremde Webseiten.

### Am echten ESP (übers Netzwerk)

```bash
python3 test_pc/test_device.py 192.168.178.253 --schnell    # 1 Minute: läuft alles?
python3 test_pc/test_device.py 192.168.178.253              # + Last, kaputte Pakete, Listen-Update
```

Für den kompletten Härtetest mit absichtlichen Hängern, Aussetzern, Neustarts und WLAN-Abbruch
gibt es eine **Test-Firmware** mit eingebauten Testschaltern:

```bash
pio run -e esp32s3_test -t upload                                         # Test-Firmware
python3 test_pc/test_device.py 192.168.178.253 --destruktiv --dauer 10
pio run -t upload                                                         # danach wieder die normale!
```

Die Weboberfläche zeigt oben „TEST“, solange die Test-Firmware drauf ist.

**Hinweis zu Messwerten vom PC:** Hängt dein PC per Kabel *und* WLAN im Netz, schickt der ESP seine
Antworten oft an die WLAN-Karte des PCs (so beantwortet Linux die Adressanfragen). Schläft die gerade
(WLAN-Stromsparen), kommen bis zu 100 ms dazu – das liegt am PC, nicht am ESP. Im Betrieb fragt die
FritzBox, die schläft nie.

## Grenzen

- **Fällt der ESP aus, geht im ganzen Netz kein Internet** (FritzBox-Einstellung zurückstellen, s. o.).
- YouTube-Werbung lässt sich per DNS nicht blocken (kommt von denselben Servern wie die Videos).
  Das kann Pi-hole auch nicht.
- In der Statistik erscheinen alle Anfragen als von der FritzBox, nicht pro Gerät.
- Geräte mit fest eingestellter DNS-IP (z. B. manche Smart-TVs mit 8.8.8.8) umgehen den Blocker –
  per DNS lässt sich eine feste IP nicht sperren. Bekannte DoH-Server über ihren Namen werden gesperrt.
- Android mit „Privates DNS“ fest auf z. B. `dns.google`: Da dieser Server gesperrt ist, hat das Handy dann
  kein DNS – „Privates DNS“ auf „Automatisch“ oder „Aus“ stellen.
- Geräte und FritzBox merken sich DNS-Antworten eine Weile. Gesperrte Antworten gelten nur 10 Sekunden,
  „Pause“ und „Ausnahme“ wirken also fast sofort. Eine neue *Sperre* für eine schon besuchte Domain
  greift erst, wenn deren gemerkte Antwort abläuft (je nach Domain Sekunden bis etwa eine Stunde).
- Eine hängende TCP-DNS-Verbindung hält andere TCP-Anfragen bis zu 3 s auf (UDP, also fast alles, ist nicht betroffen).
- Während des nächtlichen Listen-Updates (etwa 1 Minute um 4 Uhr) antwortet der ESP etwas langsamer.
  Hat sich die Liste geändert, wird sie danach etwa 20 Sekunden lang in den Flash geschrieben; dabei kann
  vereinzelt eine Anfrage verloren gehen – das Gerät fragt dann nach einer Sekunde automatisch nochmal.
