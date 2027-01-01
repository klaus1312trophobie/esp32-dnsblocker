// Template: copy this file to include/config.h and fill in your data.
// config.h contains your Wi-Fi password: do not share it.
#pragma once

// ---- Wi-Fi ----
#define WIFI_SSID "DEIN-WLAN-NAME"
#define WIFI_PASSWORD "DEIN-WLAN-PASSWORT"

// ---- Static address of the ESP in your home network ----
// A FRITZ!Box uses 192.168.178.x by default. Pick an address OUTSIDE its DHCP range
// (Home Network > Network > Network Settings > IPv4), which reads for example
// "192.168.178.20 to 192.168.178.200".
#define STATIC_IP "192.168.178.253"
#define GATEWAY "192.168.178.1"
#define SUBNET "255.255.255.0"

// ---- Where the ESP forwards allowed queries ----
// Quad9 (Switzerland, also filters known malicious sites, does not store IP addresses).
// Alternatives: Cloudflare "1.1.1.1" / "1.0.0.1", DNS4EU "86.54.11.100".
#define UPSTREAM_DNS_1 "9.9.9.9"
#define UPSTREAM_DNS_2 "149.112.112.112"

// ---- Web interface ----
// Empty = no password. Otherwise user "admin" with this password.
#define WEB_PASSWORD ""
// Reachable at http://dnsblocker.local (and at the IP above)
#define HOSTNAME "dnsblocker"

// ---- Blocklists (initial value, can be changed in the web interface later) ----
// Hagezi Multi "Pro" (ads, trackers, malicious sites; restrictions are rare), plus the
// threat list "mini" (phishing, malware, scams) and the DoH servers (bypass protection).
// More lists can be selected in the web interface. Separate several with \n.
#define DEFAULT_BLOCKLISTS \
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt\n" \
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt\n" \
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/doh.txt"

// Maximum number of domains (8 bytes each, 380,000 = 3 MB of PSRAM; during an update the old
// and new list are in PSRAM at the same time, and two files are on the 7 MB file system)
#define MAX_DOMAINS 380000
// Hour (at night) at which the lists are reloaded every day. During the download
// (about 1 min) the ESP answers a bit more slowly, which bothers nobody at night.
#define UPDATE_HOUR 4

// ---- Status LED (the RGB LED on the board) ----
// 0 = always off, 1 = light up only when there is a problem
#define STATUS_LED_MODE 1
// RGB LED pin: 48 on most ESP32-S3 DevKitC boards (38 on version 1.1)
#define STATUS_LED_PIN 48
// Brightness 1-255 (the LED is very bright, 40 is plenty)
#define STATUS_LED_BRIGHTNESS 40

// Time zone for the clock in the log (Germany)
#define TIMEZONE "CET-1CEST,M3.5.0,M10.5.0/3"
