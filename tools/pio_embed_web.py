# PlatformIO-Vorab-Skript: packt web/index.html vor jedem Build in die Firmware.
Import("env")  # noqa: F821  (von PlatformIO bereitgestellt)
import os
import subprocess
import sys

subprocess.check_call([sys.executable, os.path.join(env.subst("$PROJECT_DIR"), "tools", "embed_web_ui.py")])  # noqa: F821
