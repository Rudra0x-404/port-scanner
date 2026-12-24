# Port Scanner Project — Build Journey

This document tracks how I built the two port scanner prototypes, what changed between them, and the issues that came up along the way.

## Prototype 1 — `port-scanner-prototype-1.py`

### What it does
- Scans a **hardcoded target IP** (`27.34.65.226`) against a **hardcoded list of ports**: 21, 22, 80, 443, 8000.
- For each open port, it tries to grab a service banner (sending an HTTP `HEAD` request on ports 80/8000 first).
- Compares the banner against a local dictionary of known vulnerable service versions and their CVEs.
- Prints whether each port is open or closed, plus any banner/CVE matches.

### How I built it
1. Created a TCP socket with `socket.AF_INET` (IPv4) and `socket.SOCK_STREAM` (TCP).
2. Used `connect_ex()` instead of `connect()` so it returns an error code rather than raising an exception — 0 means the port is open.
3. Set a 1-second timeout so the scanner doesn't hang forever on filtered ports.
4. On open ports, attempted banner grabbing by sending an HTTP request and reading up to 1024 bytes.
5. Matched banner substrings against the `known_vulns` dictionary to flag potential CVEs.

### Issues that came up
- **Hardcoded target and ports:** You can't scan a different host or port range without editing the source code.
- **Sequential scanning:** One port at a time, so scanning many ports is slow.
- **No input validation:** If the target is unreachable, `connect_ex()` just returns a non-zero code for every port — no distinction between "host down" and "all ports closed."
- **Banner grabbing is fragile:** Some services don't send a banner until you speak their protocol; others close the connection immediately. The `try/except` catches errors but the scan keeps going.
- **No `flush=True` on prints:** Output can appear delayed or buffered when running in some terminals.

---

## Prototype 2 — `port-scanner-prototype-2.py`

### What it does
- Prompts the user for **target IP**, **start port**, and **end port**, then scans the full range.
- Same banner grabbing and CVE matching logic as prototype 1, plus port 8080 for HTTP probing.
- Uses `flush=True` on all prints so output appears in real time.
- Uses `try/finally` so each socket is closed even if banner grabbing throws.

### What changed from prototype 1
| Area | Prototype 1 | Prototype 2 |
|------|-------------|-------------|
| Target | Hardcoded IP | User input (`input()`) |
| Ports | Fixed list `[21, 22, 80, 443, 8000]` | User-defined range (`start`–`end`) |
| Timeout | 1 second | 0.5 second (faster) |
| HTTP probe ports | 80, 8000 | 80, 8000, 8080 |
| Output buffering | Default | `flush=True` for live output |
| Socket cleanup | `s.close()` at end of loop | `try/finally` guarantees close |

### Issues that came up
- **Still sequential:** No threading or async, so a full 1–1024 scan takes a while (mitigated slightly by the shorter 0.5s timeout).
- **No error handling on invalid input:** Entering a non-numeric port or an invalid IP crashes the script with a traceback.
- **No concurrency control:** Scanning a very large range opens many sockets in quick succession (one at a time, but rapidly), which can look noisy on the network.
- **Banner matching is naive:** It does a simple substring check (`if vuln_sig in banner`), so version differences (e.g. `Apache/2.4.49` vs `Apache/2.4.49-ubuntu`) might not match reliably.
- **No results export:** Everything is printed to the terminal; there's no way to save a scan report.

---

## Common issues across both versions

1. **No concurrency** — scanning port ranges one-by-one is slow.
2. **No input validation** — bad user input crashes the script.
3. **No report output** — results are printed only, not saved.
4. **Banner grabbing is best-effort** — depends on the service sending something back.
5. **Educational only** — these are learning tools, not production security scanners. Use only on systems you own or have explicit permission to test.

---

## Next steps (ideas for a prototype 3)

- Add `threading` or `asyncio` to scan many ports in parallel.
- Add input validation (IP format, port range 1–65535, `start <= end`).
- Add an option to save results to a text/JSON file.
- Add common-service default port lists (top 100, top 1000).
- Improve banner matching with regex/version parsing instead of substring matching.

---

## How to run

```bash
# Prototype 1 (no arguments needed)
python port-scanner-prototype-1.py

# Prototype 2 (you'll be prompted for target and port range)
python port-scanner-prototype-2.py
```

> ⚠️ **Only scan systems you own or have written permission to test.** Unauthorized port scanning may violate laws and network policies.

---

## Security fixes applied

After an automated security review, the following changes were made to both prototypes:

1. **Terminal/log injection via untrusted banner** — Added a `sanitize_banner()` function that replaces any non-printable control character (outside `32 <= ord(c) < 127`) with `?` before printing. Remote banners can no longer inject ANSI escape sequences or forge log lines via CR/LF.

2. **Hardcoded third-party target removed (prototype 1)** — The hardcoded `27.34.65.226` target IP was removed. Prototype 1 now prompts for a target IP, defaulting to `127.0.0.1` if you press Enter. Both scripts print a warning banner before scanning: "Only scan systems you own or have explicit written permission to test."

3. **Unverified banner-match labeling** — CVE matches are now labeled as "POSSIBLE (unverified banner hint)" rather than definitive "ALERT" determinations. Banner substring matching is explicitly noted as a hint only, not a vulnerability confirmation.

