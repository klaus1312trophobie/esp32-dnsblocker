# ESP32-S3 DNS Blocker

A small ad and tracker blocker for the whole home network, similar to Pi-hole, running on an ESP32-S3 (N16R8).
The ESP plugs into the router's USB port (for power only) and joins the network over Wi-Fi.

> The web interface, log messages and code comments are currently in **German**.

```
Phone/PC ──asks──> Router ──asks──> ESP32 ──allowed?──> Quad9 (9.9.9.9)
                                      └─ blocked? ────> 0.0.0.0 (the ad does not load)
```

Your normal traffic (videos, downloads, games) does **not** go through the ESP.
It only answers the question "which IP address does this domain have?", which costs no bandwidth and no ping.

**Hardware:** ESP32-S3 DevKitC-1 style board with 16 MB flash and 8 MB PSRAM (N16R8) and an RGB LED on GPIO 48.
The instructions below use a German FRITZ!Box as the router.

## Features

- Blocks domains from blocklists, up to 380,000 of them in PSRAM. By default **Hagezi Pro** (ads, trackers),
  **Threat Intelligence mini** (phishing, malware, scams) and the list of **DoH servers**, about 335,000 domains
  in total. More lists (Light or Normal instead of Pro, fake shops, device trackers, ...) can be selected with
  one click in the web interface. If a site breaks, add its domain as an exception.
- Reloads the lists every night at 4 a.m. over HTTPS (with real certificate checking) and stores them in flash,
  but only if something changed. After a power cut it blocks again right away.
- Web interface at `http://dnsblocker.local` or at the static IP (see below)
- If Quad9 does not answer within 0.5 s, it also asks the second server (first answer wins). If the primary
  stays silent three times, it switches over permanently.
- Keeps devices from going around the blocker: Firefox turns off its "DNS over HTTPS" by itself (signal domain
  `use-application-dns.net`), iCloud Private Relay does the same (`mask.icloud.com`), and the known DoH servers
  (Cloudflare, Google, ...) are on their own blocklist. To keep Private Relay, add `icloud.com` as an exception.
- Understands hosts lists (`0.0.0.0 domain`) and Adblock lists (`||domain^`, including subdomains)
- Monitors itself and restarts on its own when something goes wrong (see below)

## Web interface

Dark "control room" design (light mode button at the top right), works on phones too.
Amber means "blocked", teal means "allowed".

- **Top:** ring with the share of blocked queries, counters and live queries per minute
- **Last 24 hours:** all queries and blocked queries over time; hover to see the values
- **Pause blocking** (5 min, 30 min, 1 h, unlimited) with a countdown, and **check a domain** (it also shows which
  list entry matches)
- **Live log:** new queries slide in, blocked ones are struck through; filter, search, and allow or block with one click
- **Top lists, exceptions, own blocks, blocklists** and **system** (Wi-Fi, memory, self-tests, status LED,
  firmware, restarts)

The page loads nothing from the internet (no fonts, no scripts), so it works even when the internet is down.
Its source is `web/index.html`; it is packed into the firmware at build time.

## Self-monitoring

| What is checked | Restart when |
|---|---|
| Hardware watchdog on the DNS task | it does not report for 5 s |
| Heartbeat of the DNS loop | none for 15 s |
| Self-test: the ESP sends itself a real DNS query every 30 s | 3 failures in a row |
| Wi-Fi | gone for 15 minutes although it keeps reconnecting |
| Memory | less than 16 KB free for 1 minute |

- During the first minute after boot the monitoring does nothing (grace period).
- **No** restart if only the internet is down: the self-test does not need the internet, and a restart would not help.
- After a restart the ESP is back in about 10 seconds and blocks right away with the stored list.
- The *System* tab of the web interface shows the reason for the last restart, the number of unexpected restarts
  since power-on and the self-test results. If the number of restarts keeps growing, something is wrong; check the
  serial monitor.
- **If your Wi-Fi has a night-time shutdown** (FRITZ!Box "Nachtschaltung"), the ESP restarts every 15 minutes during
  that time. That does no harm, there is no Wi-Fi then anyway.
- **Crash protection:** after 3 crashes in a row only the bare minimum runs (*safe mode*: forwarding only, no
  blocklist, no list updates), so that the internet keeps working. Unplug and plug it back in to return to normal.
  If a list update ended in a crash, the next one waits for an hour.

## Status LED

The RGB LED on the board is normally **off**. It only lights up when there is a problem:

| LED | Meaning |
|---|---|
| off | everything is fine |
| red, blinking | Wi-Fi is gone |
| red, steady | self-test is failing (a restart follows soon) |
| orange | no blocklist loaded, nothing is blocked |
| purple, blinking | internet / Quad9 does not answer (at least every 4th query, from 5 per minute) |

The current state is also shown in the web interface under *System*. In `config.h`, `STATUS_LED_MODE 0` turns the
LED off completely and `STATUS_LED_BRIGHTNESS` sets its brightness.

## Folders

| Path | Content |
|---|---|
| `lib/dnsblock/` | all the logic (DNS, lists, filter, statistics, web API, self-monitoring) |
| `src/main.cpp` | ESP-specific part: Wi-Fi, flash, downloads, web server, LED |
| `web/index.html` | the web interface (packed into the firmware at build time) |
| `include/config.example.h` | template for your settings |
| `test_pc/` | tests: on the PC (same code, no ESP needed) and `test_device.py` against the real ESP |
| `tools/` | helper scripts: create root certificates, pack the web page, upload over Wi-Fi |
| `enclosure/` | 3D-printable case (STL + OpenSCAD) |

## 1. Settings

Copy `include/config.example.h` to `include/config.h` and fill in:

- `WIFI_SSID` / `WIFI_PASSWORD` (the ESP32 only supports 2.4 GHz)
- `STATIC_IP`: a free address **outside** the router's DHCP range. On a FRITZ!Box you find the range under
  *Home Network → Network → Network Settings → IPv4 settings* (German: *Heimnetz → Netzwerk →
  Netzwerkeinstellungen → IPv4-Einstellungen*). If it says 192.168.178.20 to 192.168.178.200,
  then `192.168.178.253` is fine.
- optionally `WEB_PASSWORD` (user name is then `admin`). Without it, anyone in your network can open the web
  interface.

Also copy `ota_secret.example.ini` to `ota_secret.ini` and set a long random password. It protects updates over
Wi-Fi, and the build does not work without this file. Neither `config.h` nor `ota_secret.ini` is committed to git.

## 2. Build and flash

```bash
pio run              # build only
pio run -t upload    # write to the ESP
pio device monitor   # watch the output (115200 baud)
```

Flashing works over both USB ports of the board, and the output appears on both.

After a few seconds the monitor should show `WLAN verbunden, IP 192.168.178.253` (connected), and shortly after
`Fertig: ... Domains` (done; the first download takes about 1 to 2 minutes). Then open `http://192.168.178.253`
in a browser and check that the page loads.

### Updates over Wi-Fi

After the first flash over USB, every further update goes over Wi-Fi, so the ESP can stay at the router:

```bash
pio run -e ota -t upload
```

The target address is set in `platformio.ini` (`[env:ota]`), so change it if you use another `STATIC_IP`.
The ESP checks the new firmware completely before activating it; if anything goes wrong, the old one keeps running.
DNS is only gone for a few seconds while it restarts.

**Probation:** new firmware is only kept once it has run for 90 s, passed its self-tests and received an answer from
Quad9. If it crashes before that, or does not work properly for 10 minutes, the ESP goes back to the old firmware by
itself. The upload tool waits for this and reports whether the update was kept or rolled back.

## 3. Set up the router (FRITZ!Box)

Do this only when the web interface works and the *Sperrliste* (blocklist) tile shows more than 0 domains.

1. *Internet → Account Information → DNS Server* (German: *Internet → Zugangsdaten → DNS-Server*)
   - *Use other DNSv4 servers*: set **both** the preferred and the alternative server to the ESP's IP address.
     (If the alternative is a public server such as Quad9, the FRITZ!Box sometimes asks it directly and the blocker is
     bypassed.)
   - *Use other DNSv6 servers*: set **both** to the ESP's IPv6 address. The web interface shows it under *System*,
     tile *IPv6 für die FritzBox*; it starts with `fd`. **Important:** without this entry the FRITZ!Box keeps asking
     your internet provider over IPv6, and many ads get past the ESP.
   - Turn **off** *DNS over TLS* (encrypted name resolution), otherwise the FRITZ!Box asks past the ESP.
   - Turn off the *fallback to public DNS servers*, if your box has that option.
2. Apply.

Menu names differ slightly between FRITZ!OS versions and languages.

**To undo it**, switch back to the DNS servers assigned by your internet provider. This is also the emergency plan if
the ESP ever fails (otherwise there is no internet then).

### Check that it works

On a PC:

```bash
nslookup pagead2.googlesyndication.com 192.168.178.253
```

asks the ESP directly; the answer `0.0.0.0` means blocked. Without the address at the end the query goes through the
FRITZ!Box, which drops the `0.0.0.0` answer (DNS rebind protection), so you get no address at all. The queries also show
up in the web interface under *Live-Protokoll* (live log).

The ESP answers DNS over IPv4 and IPv6. Its home-network IPv6 address is derived from its hardware address and does
not change.

## Tests

### On the PC (no ESP needed)

```bash
cd test_pc
make test   # unit tests + integration tests with AddressSanitizer
make tsan   # the same with ThreadSanitizer (finds errors in concurrent access)
```

Needs `g++`, `python3` and `dnspython`. Among other things it tests DNS packets (including 300,000 random ones), the
blocking logic against a reference implementation, the list formats, forged upstream answers, upstream outages, TCP,
4,000 concurrent queries, self-monitoring (simulated hangs, 24 h of normal operation without false alarms), the
update probation logic, reloading lists under load and the web API including protection against foreign websites.

### On the real ESP (over the network)

```bash
python3 test_pc/test_device.py 192.168.178.253 --schnell    # quick: is everything working?
python3 test_pc/test_device.py 192.168.178.253              # + load, broken packets, list update
```

The full stress test, with deliberate hangs, dropouts, restarts and a Wi-Fi outage, needs a **test firmware** with
built-in test switches. Only run it while nobody depends on the ESP for DNS:

```bash
pio run -e esp32s3_test -t upload                                         # test firmware
python3 test_pc/test_device.py 192.168.178.253 --destruktiv --dauer 10    # destructive tests + 10 min soak
pio run -t upload                                                         # back to the normal firmware!
```

While the test firmware is installed, the web interface shows "TEST" at the top.

**About timings measured from a PC:** if your PC is connected by cable *and* Wi-Fi, the ESP often sends its answers to
the PC's Wi-Fi card (because of how Linux answers address requests). If that card is in power saving, up to 100 ms are
added. That comes from the PC, not the ESP. In normal operation the router asks, and it never sleeps.

## Limits

- **If the ESP fails, the whole network has no internet** (revert the router setting, see above).
- YouTube ads cannot be blocked with DNS (they come from the same servers as the videos). Pi-hole cannot either.
- In the statistics all queries appear to come from the router, not per device.
- Devices with a fixed DNS IP address (for example some smart TVs with 8.8.8.8) get around the blocker; DNS cannot
  block a fixed IP. Known DoH servers are blocked by name.
- Android with *Private DNS* set to e.g. `dns.google`: that server is blocked, so the phone then has no DNS. Set
  *Private DNS* to *Automatic* or *Off*.
- Devices and the router remember DNS answers for a while. Blocked answers are only valid for 10 seconds, so *pause*
  and *exceptions* take effect almost at once. A new *block* for a domain you already visited applies once its cached
  answer expires (seconds to about an hour, depending on the domain).
- A stuck DNS connection over TCP can delay other TCP queries by up to 10 s (UDP, which is almost everything, is not
  affected).
- During the nightly list update (about 1 to 2 minutes at 4 a.m.) the ESP answers a bit more slowly. While a changed
  list is written to flash, a single query may get lost; the device then simply asks again after about a second.

## License

[MIT](LICENSE). The blocklists are not part of this repository: the ESP downloads them at runtime from
[Hagezi](https://github.com/hagezi/dns-blocklists), and their own license applies to them.
