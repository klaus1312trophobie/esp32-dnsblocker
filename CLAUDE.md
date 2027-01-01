# DNS blocker (ESP32-S3): notes for Claude

**This device provides DNS for the whole home network.** If it fails, nobody has internet.

- IP 192.168.178.253, plugged into the FRITZ!Box (no USB access from the PC).
- Before every upload: `make test` and `make tsan` in `test_pc/`, build the firmware without warnings,
  check stack usage (`PLATFORMIO_BUILD_FLAGS=-fstack-usage`), on the device `stack_free` in `/api/status`.
- Upload only with `pio run -e ota -t upload` (it waits for the probation and reports a rollback).
  Do not remove `verifyRollbackLater()` in `src/main.cpp`: it is the safety net.
- No deliberate crash or hang tests on the running device (`test_device.py --destruktiv` only when the ESP is not
  serving the network and the user agrees).
- Emergency way back for the user: FRITZ!Box, DNS servers (IPv4 and IPv6) back to "from the internet provider".
- The GitHub repository is public: never commit `include/config.h`, `ota_secret.ini`, real device addresses
  (MAC, IPv6) or personal data. Commit with an address that is not private.
