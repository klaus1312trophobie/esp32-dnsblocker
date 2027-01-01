// Case for the ESP32-S3 DNS blocker (N16R8 board, 63.2 x 28 mm, pin headers pointing down)
// Base + snap-on lid, printable without supports. All dimensions in mm.
$fn = 48;

// ---- Board (measured) ----
pcb_l = 63.2;      // length
pcb_w = 28.0;      // width
pcb_t = 1.6;       // PCB thickness
pin_below = 8.4;   // pins below the PCB (10 mm from the top side minus 1.6 mm PCB)
top_clear = 6.0;   // space above the PCB (parts ~3.3 mm, pin ends ~3 mm)
usb_x = [8, 20];   // USB-C centres from the left PCB edge
usb_zc = 1.65;     // USB-C centre above the PCB top side
led_x = 7;         // RGB LED from the left edge
led_y = 11.5;      // RGB LED from the PCB edge (measured: 12 mm from the front of the USB-C port)

// ---- Case ----
clr = 0.3;         // clearance around the PCB
wall = 2.0;        // wall thickness
wall_usb = 1.2;    // thinner front wall so USB plugs click in fully
floor_t = 1.6;     // floor
lid_t = 1.6;       // lid
r_out = 3;         // outer corner radius
lip_h = 2.5;       // lip of the lid that goes into the base
lip_t = 1.2;       // thickness of that lip
lip_gap = 0.2;     // clearance between lip and wall
snap = 0.7;        // how far the snap hook sticks out
snap_len = 16;     // length of the snap hook
rib = 0.35;        // crush ribs hold the PCB sideways
plug = [14, 9];    // room for the plug grip (large USB-C plugs are about 13.5 x 8.5 mm)
corner_stop = 1.0; // wall left at each PCB corner (stops the board from sliding forward)
led_d = 5;         // LED window (a bit larger: covers both readings of the 12 mm)
led_membrane = 0;  // 0 = hole; e.g. 0.6 = lid stays 0.6 mm thin there (light shines through bright filament)

// ---- derived dimensions ----
W = 2*wall + pcb_w + 2*clr;
L = wall_usb + 0.2 + pcb_l + 0.5 + wall;
pcb_x0 = wall + clr;
pcb_y0 = wall_usb + 0.2;
pcb_z0 = floor_t + pin_below;       // PCB underside (pins rest on the floor)
pcb_top = pcb_z0 + pcb_t;
Hb = pcb_top + top_clear;           // height of the base
snap_z = Hb - lip_h/2;              // height of the snap joint

module rrect(w, l, r) {             // rounded rectangle, corner at 0,0
  hull() for (x = [r, w - r], y = [r, l - r]) translate([x, y]) circle(r = r);
}
module inner2d(off = 0) {           // inside of the base (2D), off = inset
  translate([wall + off, wall_usb + off]) rrect(W - 2*wall - 2*off, L - wall - wall_usb - 2*off, max(0.25, 0.5 - off));
}
// wedge: snap hook profile (sticks out in +x), centred at z = 0
module wedge(len, depth, h) {
  hull() {
    translate([0, 0, -h/2]) cube([0.01, len, h]);
    translate([depth - 0.01, 0, -0.1]) cube([0.01, len, 0.2]);
  }
}

// opening in the front wall (2D, x = width, -y = height because of the rotation)
module usb_opening2d() {
  x0 = max(pcb_x0 + corner_stop, pcb_x0 + min(usb_x) - plug[0]/2);
  x1 = min(pcb_x0 + pcb_w - corner_stop, pcb_x0 + max(usb_x) + plug[0]/2);
  z0 = pcb_top + usb_zc - plug[1]/2;
  mirror([0, 1, 0]) translate([x0, z0]) union() {
    rrect(x1 - x0, Hb + 5 - z0, 0.5);
    translate([0, 3]) square([x1 - x0, Hb + 2 - z0]);  // square and open at the top
  }
}

module base() {
  difference() {
    linear_extrude(Hb) rrect(W, L, r_out);
    // inside
    translate([0, 0, floor_t]) linear_extrude(Hb) inner2d();
    // one large USB opening across both ports, open to the top (the lid closes it)
    translate([0, -1, 0]) rotate([-90, 0, 0]) linear_extrude(wall_usb + 2)
      usb_opening2d();
    // grooves for the snap hooks (both long sides)
    for (side = [0, 1])
      translate([side ? W - wall : wall, L/2 - (snap_len + 2)/2, snap_z])
        mirror([side ? 0 : 1, 0, 0]) wedge(snap_len + 2, snap + 0.15, lip_h * 0.6);
    // ventilation: vertical slots in both long walls (below the PCB)
    for (y = [12 : 4 : L - 10], x = [-1, W - wall - 1])
      translate([x, y, floor_t + 1.5]) cube([wall + 2, 1.6, pin_below - 3]);
    // ventilation: slots in the floor (middle, not under the pin rows)
    for (y = [12 : 4 : L - 10])
      translate([W/2 - 8, y, -1]) cube([16, 1.6, floor_t + 2]);
    // notch to pry the lid open (back)
    translate([W/2 - 5, L - wall - 1, Hb - 1.2]) cube([10, wall + 2, 2]);
  }
  // crush ribs on the long walls (hold the PCB)
  for (y = [14.8, 34.8, 54.8], side = [0, 1])  // between the ventilation slots
    translate([side ? W - wall + (0.8 - rib) : wall - (0.8 - rib), y, floor_t])
      cylinder(r = 0.8, h = Hb - floor_t - lip_h - 0.5, $fn = 24);  // 1.6 mm wide, sticks out only by "rib"
}

module lid_assembled() {
  difference() {
    union() {
      translate([0, 0, Hb]) linear_extrude(lid_t) rrect(W, L, r_out);
      // lip that goes into the base
      translate([0, 0, Hb - lip_h]) linear_extrude(lip_h + 0.01) difference() {
        inner2d(lip_gap);
        inner2d(lip_gap + lip_t);
      }
      // snap hooks
      for (side = [0, 1])
        translate([side ? W - wall - lip_gap : wall + lip_gap, L/2 - snap_len/2, snap_z])
          mirror([side ? 0 : 1, 0, 0]) wedge(snap_len, snap, lip_h * 0.5);
    }
    // LED window
    translate([pcb_x0 + led_x, pcb_y0 + led_y, Hb + led_membrane - 0.01])
      cylinder(d = led_d, h = lid_t + 1);
    // ventilation slots in the lid (above the radio module, away from LED and USB)
    for (y = [24 : 4 : L - 8])
      translate([W/2 - 10, y, Hb - 1]) cube([20, 1.6, lid_t + 2]);
  }
}

// lid for printing: flipped, flat side on the bed, next to the base
module lid_print() { translate([W + 8, L, Hb + lid_t]) rotate([180, 0, 0]) lid_assembled(); }

// dummy plug grip (for checks only): sits at the front of the port (port ~1 mm past the PCB)
module plug_dummy(i) {
  translate([pcb_x0 + usb_x[i] - 13.5/2, pcb_y0 - 1 - 20, pcb_top + usb_zc - 8.5/2]) cube([13.5, 20, 8.5]);
}

// dummy board (for checks only, not printed)
module board_dummy() {
  translate([pcb_x0, pcb_y0, pcb_z0]) cube([pcb_w, pcb_l, pcb_t]);
  for (ux = usb_x) translate([pcb_x0 + ux - 4.5, pcb_y0 - 1, pcb_top]) cube([9, 7.5, 3.3]);
  for (px = [1.27, pcb_w - 1.27], i = [0 : 21])
    translate([pcb_x0 + px - 0.32, pcb_y0 + 3 + i*2.54, floor_t + 0.001]) cube([0.64, 0.64, pin_below + pcb_t + 3]);
  translate([pcb_x0 + pcb_w/2 - 9, pcb_y0 + pcb_l - 25.5, pcb_top]) cube([18, 25.5, 3.2]);  // radio module
}

// ---- what gets rendered ----
base();
lid_print();
