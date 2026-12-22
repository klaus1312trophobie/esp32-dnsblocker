// Vorlage: kopiere diese Datei nach include/config.h und trage deine Daten ein.
// config.h enthält dein WLAN-Passwort – nicht weitergeben.
#pragma once

// ---- WLAN ----
#define WIFI_SSID "DEIN-WLAN-NAME"
#define WIFI_PASSWORD "DEIN-WLAN-PASSWORT"

// ---- Feste Adresse des ESP im Heimnetz ----
// FritzBox-Standard ist 192.168.178.x. Nimm eine Adresse AUSSERHALB des
// DHCP-Bereichs der FritzBox (Heimnetz > Netzwerk > Netzwerkeinstellungen > IPv4),
// dort steht z. B. "192.168.178.20 bis 192.168.178.200".
#define STATIC_IP "192.168.178.253"
#define GATEWAY "192.168.178.1"
#define SUBNET "255.255.255.0"

// ---- Wohin der ESP erlaubte Anfragen weiterleitet ----
// Quad9 (Schweiz, filtert zusätzlich bekannte Schadseiten, speichert keine IPs).
// Alternativen: Cloudflare "1.1.1.1" / "1.0.0.1", DNS4EU "86.54.11.100".
#define UPSTREAM_DNS_1 "9.9.9.9"
#define UPSTREAM_DNS_2 "149.112.112.112"

// ---- Weboberfläche ----
// Leer = kein Passwort. Sonst Benutzer "admin" mit diesem Passwort.
#define WEB_PASSWORD ""
// Erreichbar unter http://dnsblocker.local (und unter der IP oben)
#define HOSTNAME "dnsblocker"

// ---- Sperrlisten (Startwert, später in der Weboberfläche änderbar) ----
// Hagezi Multi "Pro" (Werbung, Tracker, Schadseiten; kaum Einschränkungen), dazu die
// Bedrohungsliste "mini" (Phishing, Malware, Betrug) und die DoH-Server (Umgehung).
// Weitere Listen lassen sich in der Weboberfläche anklicken. Mehrere mit \n trennen.
#define DEFAULT_BLOCKLISTS \
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt\n" \
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt\n" \
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/doh.txt"

// Höchstzahl Domains im Speicher (8 Byte pro Domain, 380.000 = 3 MB PSRAM; beim Update
// liegen alte und neue Liste gleichzeitig im PSRAM und zwei Dateien im 7-MB-Dateisystem)
#define MAX_DOMAINS 380000
// Um wie viel Uhr (nachts) die Listen täglich neu geladen werden. Während des
// Downloads (~1 Min) antwortet der ESP etwas langsamer – nachts stört das niemanden.
#define UPDATE_HOUR 4

// ---- Status-LED (die RGB-LED auf dem Board) ----
// 0 = immer aus, 1 = nur bei Problemen leuchten
#define STATUS_LED_MODE 1
// Pin der RGB-LED: 48 bei den meisten ESP32-S3-DevKitC-Boards (bei Version 1.1 ist es 38)
#define STATUS_LED_PIN 48
// Helligkeit 1–255 (die LED ist sehr hell, 40 reicht völlig)
#define STATUS_LED_BRIGHTNESS 40

// Zeitzone für die Uhrzeit im Log (Deutschland)
#define TIMEZONE "CET-1CEST,M3.5.0,M10.5.0/3"
