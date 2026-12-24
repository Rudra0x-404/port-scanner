import socket

def sanitize_banner(raw):
    """Strip control characters from remote banner data so it cannot inject
    terminal escape sequences or forge log lines when printed."""
    return ''.join(c if 32 <= ord(c) < 127 else '?' for c in raw)

target_ip = input("Enter target IP (default 127.0.0.1): ").strip() or "127.0.0.1"
start_port = int(input("Enter start port (e.g. 1): ").strip())
end_port = int(input("Enter end port (e.g. 1024): ").strip())
print(f"WARNING: Only scan systems you own or have explicit written permission to test.")
known_vulns = {
    "Apache/2.4.49": "CVE-2021-41773 (Path Traversal / RCE)",
    "vsftpd 2.3.4": "CVE-2011-2523 (Backdoor Command Execution)",
    "OpenSSH_7.2p2": "CVE-2016-6210 (User Enumeration)",
    "ProFTPD 1.3.5": "CVE-2015-3306 (Arbitrary File Copy / Code Execution)",
    "Apache/2.4.7": "CVE-2022-22720 (HTTP Request Smuggling)",
    "OpenSSH_9.2p1": "CVE-2024-6387 (regreSSHion Remote Code Execution)",
    "nginx/1.15.8": "CVE-2019-9511 (HTTP/2 Data/Ping Flood DoS)",
    "nginx/1.30.0": "CVE-2026-42945 (HTTP Rewrite Heap Buffer Overflow)",
    "Exim 4.92.2": "CVE-2019-16928 (EHLO Command Heap Buffer Overflow)",
    "Pure-FTPd": "CVE-2024-48208 (Buffer Overflow in ls.c)"
}

print(f"Scanning {target_ip} (ports {start_port}-{end_port})...", flush=True)
for port in range(start_port, end_port + 1):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        result = s.connect_ex((target_ip, port))
        if result == 0:
            print(f"[+] Port {port} is OPEN!", flush=True)
            try:
                if port in (80, 8000, 8080):
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
                safe_banner = sanitize_banner(banner)
                if banner:
                    print(f"    Banner: {safe_banner}", flush=True)
                    found_vuln = False
                    for vuln_sig, cve_info in known_vulns.items():
                        if vuln_sig in banner:
                            print(f"    [!] POSSIBLE (unverified banner hint): {cve_info}", flush=True)
                            found_vuln = True
                    if not found_vuln:
                        print("    [i] No matching CVE in local list (banner-based match only).", flush=True)
                else:
                    print("    Banner: (No banner returned)", flush=True)
            except Exception as e:
                print(f"    Banner: (Could not grab - {e})", flush=True)
    finally:
        s.close()
