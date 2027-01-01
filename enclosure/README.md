# Enclosure

For the ESP32-S3 N16R8 board (63.2 × 28 mm) with pin headers soldered downwards.
Assembled outer size: **32.6 × 67.1 × 19.2 mm**.

![Base and lid](preview.png)

| File | Part |
|---|---|
| `enclosure_base.stl` | base (32.6 × 67.1 × 17.6 mm) |
| `enclosure_lid.stl` | snap-on lid, already in printing position (outside facing down) |
| `enclosure.scad` | OpenSCAD source, all dimensions adjustable at the top |

## Printing

- **Orientation:** as in the files, both parts flat. **No supports.**
- **Material:** PLA works, PETG is better (takes more heat and is tougher for the snap hooks).
- **Settings:** 0.2 mm layers, 3 walls, 15–20 % infill
- **Light-coloured filament** lets the status LED shine through better.

## Assembly

1. Push the board, USB-C ports first, against the thin front wall, then press it down at the back.
   It rests on the pin tips; the ribs on the sides hold it.
2. Put the lid on (LED window on the USB side) and press along both long sides until it clicks.
3. **To open it,** pry at the notch at the back with a fingernail or a small screwdriver.

## If something does not fit

Change the values at the top of `enclosure.scad` and export again:

| Problem | Parameter |
|---|---|
| board sits too loosely / too tightly | `rib` (default 0.35; looser 0.2, tighter 0.5) |
| lid holds badly / is too hard to remove | `snap` (default 0.7; harder 0.9, easier 0.5) |
| USB plug does not click in fully | reduce `wall_usb` (default 1.2) |
| plug grip does not fit into the opening | `plug` (default 14 × 9 mm) |
| USB opening sits too high or too low | `pin_below` (default 8.4) or `usb_zc` |
| LED is not in the window | `led_x` / `led_y` (default 7 / 11.5 mm from the PCB edges) |
| LED window should be closed | `led_membrane = 0.6` (the lid stays 0.6 mm thin there) |

**USB side:** one large opening across both ports, open to the top (the lid closes it). Thick plug grips up to
14 × 9 mm fit. Two *thick* plugs do not fit at the same time, because the ports are only 12 mm apart; that comes from
the board, not the case. 1 mm of wall remains at each PCB corner so the board does not slide forward when you pull a
cable.

![USB side](preview_usb_side.png)

Assumptions made when drawing: the USB ports stick out about 1 mm beyond the PCB (not measured). The LED was given as
"12 mm from the USB-C edge"; the window (5 mm) sits 11.5 mm behind the PCB edge, which covers both readings (from
the port or from the PCB).
