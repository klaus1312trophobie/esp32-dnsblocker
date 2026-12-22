# Gehäuse

Für das ESP32-S3-N16R8-Board (63,2 × 28 mm) mit nach unten angelöteten Stiftleisten.
Außenmaße zusammengebaut: **32,6 × 67,1 × 19,2 mm**.

| Datei | Teil |
|---|---|
| `gehaeuse_unterteil.stl` | Unterteil (32,6 × 67,1 × 17,6 mm) |
| `gehaeuse_deckel.stl` | Schnappdeckel, schon in Druckposition (Außenseite unten) |
| `gehaeuse.scad` | Quelle, alle Maße oben als Parameter änderbar |

## Drucken

- **Ausrichtung:** so wie in den Dateien, beide Teile flach. **Kein Stützmaterial.**
- **Material:** PLA geht, PETG ist besser (verträgt mehr Wärme und ist zäher bei den Schnappnasen).
- **Einstellungen:** 0,2 mm Schicht, 3 Wände, 15–20 % Füllung
- **Helles Filament** lässt die Status-LED besser durchscheinen.

## Zusammenbauen

1. Board mit den USB-C-Buchsen voran an die dünne Stirnwand schieben, dann hinten herunterdrücken.
   Es steht auf den Stiftspitzen, die Rippen an den Seiten halten es fest.
2. Deckel aufsetzen (LED-Fenster auf der USB-Seite) und an beiden Längsseiten drücken, bis er einrastet.
3. **Öffnen:** an der Kerbe hinten mit dem Fingernagel oder einem kleinen Schraubendreher aufhebeln.

## Wenn etwas nicht passt

Die Maße in `gehaeuse.scad` oben ändern und neu exportieren (oder mir Bescheid sagen):

| Problem | Parameter |
|---|---|
| Board sitzt zu locker / zu stramm | `rib` (Standard 0,35; lockerer 0,2, strammer 0,5) |
| Deckel hält schlecht / geht zu schwer ab | `snap` (Standard 0,7; schwerer 0,9, leichter 0,5) |
| USB-Stecker rastet nicht ganz ein | `wall_usb` verkleinern (Standard 1,2) |
| Steckergriff passt nicht in die Aussparung | `plug` (Standard 14 × 9 mm) |
| USB-Aussparung sitzt zu hoch oder zu tief | `pin_below` (Standard 8,4) oder `usb_zc` |
| LED liegt nicht im Fenster | `led_x` / `led_y` (Standard 7 / 11,5 mm ab Platinenrand) |
| LED-Fenster soll geschlossen sein | `led_membrane = 0.6` (Deckel bleibt dort 0,6 mm dünn) |

**USB-Seite:** eine große, nach oben offene Aussparung über beide Buchsen (der Deckel schließt sie oben).
Darin finden auch dicke Steckergriffe bis 14 × 9 mm Platz. Zwei *dicke* Stecker gleichzeitig passen wegen
der nur 12 mm auseinanderliegenden Buchsen nicht – das liegt am Board, nicht am Gehäuse.
An den Platinenecken bleibt je 1 mm Wand stehen, damit das Board beim Kabelziehen nicht nach vorne rutscht.

Annahmen beim Zeichnen: Die USB-Buchsen stehen etwa 1 mm über die Platine hinaus (nicht gemessen).
Die LED ist mit „12 mm ab USB-C-Kante“ angegeben; das Fenster (5 mm) sitzt 11,5 mm hinter der Platinenkante
und deckt damit beide Lesarten (ab Buchse oder ab Platine) ab.
