# Port Scanner

Two beginner-friendly TCP/IP port scanner prototypes using only the Python standard library (`socket`).

## Files

| File | What it does |
|---|---|
| `port-scanner-prototype-1.py` | Scans a fixed list of common ports (21, 22, 80, 443, 8000) on a target you enter (defaults to `127.0.0.1`), grabs service banners, and matches them against a local list of known vulnerable versions. |
| `port-scanner-prototype-2.py` | Lets you enter a target IP and a start/end port range, then scans the full range with banner grabbing, faster timeouts, `flush=True` output, and `try/finally` socket cleanup. |
| `port-scanner-journey.md` | Build notes tracking what changed between prototypes and the issues that came up. |

## How to run

```bash
# Prototype 1 (target defaults to 127.0.0.1)
python port-scanner-prototype-1.py

# Prototype 2 (enter target IP and port range when prompted)
python port-scanner-prototype-2.py
```

## Example output

```
Enter target IP (default 127.0.0.1):
WARNING: Only scan systems you own or have explicit written permission to test.
Scanning target: 127.0.0.1...
[+] Port 22 is OPEN!
    Banner: SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1
    [i] No matching CVE in local list (banner-based match only).
[-] Port 80 is closed.
```

Output varies depending on which ports are open on the target.

## Limitations

- Educational prototype only — not a replacement for a real network-security scanner (Nmap, Masscan, etc.).
- Scans one port at a time (sequential), so large port ranges are slow.
- Banner grabbing is best-effort: some services send no banner, or close the connection immediately.
- CVE matching is a naive substring check against a hardcoded list — matches are labeled as unverified hints, not confirmed vulnerabilities.
- No input validation: a non-numeric port or invalid IP crashes the script with a traceback.
- No results export — output is printed to the terminal only.
- **Only scan systems you own or have explicit written permission to test.** Unauthorized port scanning may violate laws and network policies.

## AI & workflow transparency

AI was used to learn the `socket` API, structure banner grabbing and sanitization, and debug edge cases. Every line was reviewed and can be explained by the author. The hardcoded third-party target was removed after review; both prototypes now default to `127.0.0.1` and print an ethical warning before scanning.
