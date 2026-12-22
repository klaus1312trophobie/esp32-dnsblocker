#!/usr/bin/env python3
"""Erzeugt include/ca_roots.h aus dem Zertifikatsspeicher des PCs.
Diese Stammzertifikate nutzt der ESP, um beim Download der Sperrlisten zu prüfen,
dass er wirklich mit GitHub / jsDelivr / ... spricht (und nicht mit einem Angreifer)."""
import os
import sys

CERT_DIR = "/etc/ssl/certs"
ROOTS = [
    "ISRG_Root_X1", "ISRG_Root_X2",                        # Let's Encrypt (raw.githubusercontent.com)
    "GlobalSign_Root_CA_-_R3", "GlobalSign_Root_R46", "GlobalSign_Root_E46",  # jsDelivr
    "DigiCert_Global_Root_G2", "DigiCert_Global_Root_G3",
    "USERTrust_RSA_Certification_Authority", "USERTrust_ECC_Certification_Authority",
    "GTS_Root_R1", "GTS_Root_R4", "Amazon_Root_CA_1",
]
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "include", "ca_roots.h")
parts = []
for name in ROOTS:
    path = os.path.join(CERT_DIR, name + ".pem")
    with open(path) as f:
        pem = f.read().strip()
    if "BEGIN CERTIFICATE" not in pem:
        sys.exit(f"{path} ist kein Zertifikat")
    parts.append(f"// {name}\n" + "\n".join(f'"{line}\\n"' for line in pem.splitlines()))
with open(out, "w") as f:
    f.write("// Automatisch erzeugt von tools/make_ca_bundle.py – nicht von Hand ändern.\n")
    f.write("#pragma once\n\nstatic const char kCaRoots[] =\n")
    f.write("\n".join(parts))
    f.write(";\n")
print(f"{len(ROOTS)} Stammzertifikate -> {os.path.normpath(out)}")
