#!/usr/bin/env python3
"""Packt web/index.html als C++-Text in lib/dnsblock/web_ui.h (liegt dann im Flash).

Läuft automatisch: vor jedem PlatformIO-Build (tools/pio_embed_web.py) und im PC-Makefile.
Von Hand: python3 tools/embed_web_ui.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "web", "index.html")
DST = os.path.join(ROOT, "lib", "dnsblock", "web_ui.h")


def build():
    with open(SRC, encoding="utf-8") as f:
        html = f.read()
    # Verkleinern ohne Risiko: nur Einrückung, Leerzeilen und den Kommentar am Anfang weglassen.
    # Zeilenumbrüche bleiben, damit JavaScript sich genauso verhält wie in der Datei.
    lines = []
    in_comment = False
    for line in html.splitlines():
        s = line.strip()
        if s.startswith("<!--") and not s.endswith("-->"):  # mehrzeiliger HTML-Kommentar
            in_comment = True
            continue
        if in_comment:
            if s.endswith("-->"):
                in_comment = False
            continue
        if s:
            lines.append(s)
    mini = "\n".join(lines)
    if ')HTML"' in mini:
        sys.exit("web/index.html enthält die Endmarke )HTML\" – bitte umformulieren")
    out = ("// Automatisch erzeugt aus web/index.html von tools/embed_web_ui.py – nicht von Hand ändern.\n"
           "#pragma once\n\nnamespace dnsb {\n\n"
           "static const char kWebUi[] = R\"HTML(" + mini + ")HTML\";\n\n"
           "}  // namespace dnsb\n")
    old = None
    if os.path.exists(DST):
        with open(DST, encoding="utf-8") as f:
            old = f.read()
    if old != out:
        with open(DST, "w", encoding="utf-8") as f:
            f.write(out)
        print(f"web_ui.h aktualisiert: {len(html)} -> {len(mini)} Byte")
    return len(mini)


if __name__ == "__main__":
    build()
