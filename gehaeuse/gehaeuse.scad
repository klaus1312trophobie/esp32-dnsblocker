// Gehäuse für den ESP32-S3 DNS-Blocker (N16R8-Board 63,2 x 28 mm, Stiftleisten nach unten)
// Unterteil + Schnappdeckel, ohne Stützmaterial druckbar. Alle Maße in mm.
$fn = 48;

// ---- Board (gemessen) ----
pcb_l = 63.2;      // Länge
pcb_w = 28.0;      // Breite
pcb_t = 1.6;       // Platinendicke
pin_below = 8.4;   // Stifte unter der Platine (10 mm ab Oberseite - 1,6 mm Platine)
top_clear = 6.0;   // Platz über der Platine (Bauteile ~3,3 mm, Stiftenden ~3 mm)
usb_x = [8, 20];   // USB-C-Mitten ab linkem Platinenrand
usb_zc = 1.65;     // USB-C-Mitte über Platinen-Oberseite
led_x = 7;         // RGB-LED ab linkem Rand
led_y = 11.5;      // RGB-LED ab Platinenkante (gemessen: 12 mm ab Vorderkante USB-C)

// ---- Gehäuse ----
clr = 0.3;         // Luft rund um die Platine
wall = 2.0;        // Wandstärke
wall_usb = 1.2;    // dünnere Stirnwand, damit USB-Stecker ganz einrasten
floor_t = 1.6;     // Boden
lid_t = 1.6;       // Deckel
r_out = 3;         // Eckenradius außen
lip_h = 2.5;       // Rand des Deckels, der ins Unterteil greift
lip_t = 1.2;       // Stärke dieses Randes
lip_gap = 0.2;     // Luft zwischen Deckelrand und Wand
snap = 0.7;        // wie weit die Schnappnase vorsteht
snap_len = 16;     // Länge der Schnappnase
rib = 0.35;        // Klemmrippen halten die Platine seitlich
plug = [14, 9];    // Platz für den Steckergriff (große USB-C-Stecker ~13,5 x 8,5 mm)
corner_stop = 1.0; // so viel Wand bleibt an jeder Platinenecke stehen (Anschlag nach vorne)
led_d = 5;         // LED-Fenster (etwas größer: deckt beide Lesarten der 12 mm ab)
led_membrane = 0;  // 0 = Loch; z. B. 0.6 = Deckel bleibt dort 0,6 mm dünn (scheint bei hellem Filament durch)

// ---- abgeleitete Maße ----
W = 2*wall + pcb_w + 2*clr;
L = wall_usb + 0.2 + pcb_l + 0.5 + wall;
pcb_x0 = wall + clr;
pcb_y0 = wall_usb + 0.2;
pcb_z0 = floor_t + pin_below;       // Unterseite Platine (Stifte stehen auf dem Boden)
pcb_top = pcb_z0 + pcb_t;
Hb = pcb_top + top_clear;           // Höhe Unterteil
snap_z = Hb - lip_h/2;              // Höhe der Schnappverbindung

module rrect(w, l, r) {             // abgerundetes Rechteck, Ecke bei 0,0
  hull() for (x = [r, w - r], y = [r, l - r]) translate([x, y]) circle(r = r);
}
module inner2d(off = 0) {           // Innenraum des Unterteils (2D), off = nach innen versetzt
  translate([wall + off, wall_usb + off]) rrect(W - 2*wall - 2*off, L - wall - wall_usb - 2*off, max(0.25, 0.5 - off));
}
// Keil: Profil der Schnappnase (steht in +x vor), Mitte bei z = 0
module wedge(len, depth, h) {
  hull() {
    translate([0, 0, -h/2]) cube([0.01, len, h]);
    translate([depth - 0.01, 0, -0.1]) cube([0.01, len, 0.2]);
  }
}

// Aussparung in der Stirnwand (2D, x = Breite, -y = Höhe wegen der Drehung)
module usb_opening2d() {
  x0 = max(pcb_x0 + corner_stop, pcb_x0 + min(usb_x) - plug[0]/2);
  x1 = min(pcb_x0 + pcb_w - corner_stop, pcb_x0 + max(usb_x) + plug[0]/2);
  z0 = pcb_top + usb_zc - plug[1]/2;
  mirror([0, 1, 0]) translate([x0, z0]) union() {
    rrect(x1 - x0, Hb + 5 - z0, 0.5);
    translate([0, 3]) square([x1 - x0, Hb + 2 - z0]);  // oben eckig und offen
  }
}

module base() {
  difference() {
    linear_extrude(Hb) rrect(W, L, r_out);
    // Innenraum
    translate([0, 0, floor_t]) linear_extrude(Hb) inner2d();
    // Eine große USB-Aussparung über beide Buchsen, nach oben offen (der Deckel schließt sie)
    translate([0, -1, 0]) rotate([-90, 0, 0]) linear_extrude(wall_usb + 2)
      usb_opening2d();
    // Nuten für die Schnappnasen (beide Längsseiten)
    for (side = [0, 1])
      translate([side ? W - wall : wall, L/2 - (snap_len + 2)/2, snap_z])
        mirror([side ? 0 : 1, 0, 0]) wedge(snap_len + 2, snap + 0.15, lip_h * 0.6);
    // Lüftung: senkrechte Schlitze in beiden Längswänden (unterhalb der Platine)
    for (y = [12 : 4 : L - 10], x = [-1, W - wall - 1])
      translate([x, y, floor_t + 1.5]) cube([wall + 2, 1.6, pin_below - 3]);
    // Lüftung: Schlitze im Boden (mittig, nicht unter den Stiftreihen)
    for (y = [12 : 4 : L - 10])
      translate([W/2 - 8, y, -1]) cube([16, 1.6, floor_t + 2]);
    // Kerbe zum Aufhebeln des Deckels (Rückseite)
    translate([W/2 - 5, L - wall - 1, Hb - 1.2]) cube([10, wall + 2, 2]);
  }
  // Klemmrippen an den Längswänden (halten die Platine)
  for (y = [14.8, 34.8, 54.8], side = [0, 1])  // zwischen den Lüftungsschlitzen
    translate([side ? W - wall + (0.8 - rib) : wall - (0.8 - rib), y, floor_t])
      cylinder(r = 0.8, h = Hb - floor_t - lip_h - 0.5, $fn = 24);  // 1,6 mm breit, ragt nur "rib" heraus
}

module lid_assembled() {
  difference() {
    union() {
      translate([0, 0, Hb]) linear_extrude(lid_t) rrect(W, L, r_out);
      // Rand, der ins Unterteil greift
      translate([0, 0, Hb - lip_h]) linear_extrude(lip_h + 0.01) difference() {
        inner2d(lip_gap);
        inner2d(lip_gap + lip_t);
      }
      // Schnappnasen
      for (side = [0, 1])
        translate([side ? W - wall - lip_gap : wall + lip_gap, L/2 - snap_len/2, snap_z])
          mirror([side ? 0 : 1, 0, 0]) wedge(snap_len, snap, lip_h * 0.5);
    }
    // LED-Fenster
    translate([pcb_x0 + led_x, pcb_y0 + led_y, Hb + led_membrane - 0.01])
      cylinder(d = led_d, h = lid_t + 1);
    // Lüftungsschlitze im Deckel (über dem Funkmodul, weg von LED und USB)
    for (y = [24 : 4 : L - 8])
      translate([W/2 - 10, y, Hb - 1]) cube([20, 1.6, lid_t + 2]);
  }
}

// Deckel zum Drucken: umgedreht, flache Seite auf dem Druckbett, neben dem Unterteil
module lid_print() { translate([W + 8, L, Hb + lid_t]) rotate([180, 0, 0]) lid_assembled(); }

// Steckergriff-Attrappe (nur zur Kontrolle): sitzt an der Buchsenfront (Buchse ~1 mm vor der Platine)
module plug_dummy(i) {
  translate([pcb_x0 + usb_x[i] - 13.5/2, pcb_y0 - 1 - 20, pcb_top + usb_zc - 8.5/2]) cube([13.5, 20, 8.5]);
}

// Platzhalter-Board (nur zur Kontrolle, wird nicht gedruckt)
module board_dummy() {
  translate([pcb_x0, pcb_y0, pcb_z0]) cube([pcb_w, pcb_l, pcb_t]);
  for (ux = usb_x) translate([pcb_x0 + ux - 4.5, pcb_y0 - 1, pcb_top]) cube([9, 7.5, 3.3]);
  for (px = [1.27, pcb_w - 1.27], i = [0 : 21])
    translate([pcb_x0 + px - 0.32, pcb_y0 + 3 + i*2.54, floor_t + 0.001]) cube([0.64, 0.64, pin_below + pcb_t + 3]);
  translate([pcb_x0 + pcb_w/2 - 9, pcb_y0 + pcb_l - 25.5, pcb_top]) cube([18, 25.5, 3.2]);  // Funkmodul
}
