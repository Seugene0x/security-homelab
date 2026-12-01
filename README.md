# Security Homelab

A documented collection of hands-on cybersecurity labs conducted in an isolated virtual environment. This repo covers offensive techniques, vulnerability exploitation, credential analysis, and detection — built as a practical learning resource and portfolio artifact.

---

## Lab Environment

| Component | Details |
|---|---|
| Host Machine | Intel i5-12400F, 16GB DDR4, Windows 11 |
| Hypervisor | VMware Workstation Pro 26H1 |
| Network | VMware VMnet1 — Host-only, isolated (192.168.226.0/24) |
| Attacker VM | Kali Linux 2026.2 — 192.168.226.128 |
| Target VM | Metasploitable2 (Ubuntu 8.04) — 192.168.226.129 |

All labs are conducted on an isolated host-only virtual network with no internet access. No external systems are targeted.

---

## Labs

| # | Title | Techniques | CVE |
|---|---|---|---|
| 01 | [VSFTPd 2.3.4 Backdoor](labs/01-vsftpd-backdoor.md) | Exploitation, Post-Exploitation, Credential Cracking | CVE-2011-2523 |
| 02 | [UnrealIRCd 3.2.8.1 Backdoor](labs/02-unrealircd-backdoor.md) | Manual Exploitation, Reverse Shell, Netcat | CVE-2010-2075 |
| 03 | [Samba usermap_script Command Injection](labs/03-samba-usermap.md) | Command Injection, Misconfiguration Analysis | CVE-2007-2447 |

*More labs in progress.*

---

## Traffic Dashboard

[`dashboard/`](dashboard/) is an offline analyst dashboard for packet captures taken during the labs. Open `dashboard/index.html` in any browser (Firefox on Kali works with no internet), then drop in a `.pcap` or `.pcapng` file. The file is parsed in the browser and never uploaded.

It shows traffic over time, protocol mix, top services and talkers, and every conversation with a stream viewer. It also raises alerts for the techniques in these labs: port scans, the vsftpd, UnrealIRCd and Samba exploits, reverse shells, and root shell output or password hashes sent in cleartext.

For captures from your own network (Wi-Fi, Tailscale, a phone), a Domains panel lists which services each device contacted, read from DNS lookups and the server name each HTTPS connection announces. Real captures reveal a lot about you, so keep them in a private repository; this repo's `.gitignore` blocks capture and alert files.

Capture on Kali while running a lab:

```bash
sudo tcpdump -i eth0 -w lab.pcap host 192.168.226.129
```

Drop Suricata's `eve.json` in with the capture (together, or after it) and Suricata's alerts join the list, each labeled by source, so you can see where the two agree.

`dashboard/sample-lab.pcap` is a synthetic capture of labs 01–03 to try it with, and `dashboard/sample-lab.eve.json` holds Suricata's alerts for it. `node dashboard/test.js` runs the parser and detection checks.

---

## Detection Rules

[`detections/suricata/lab.rules`](detections/suricata/lab.rules) holds Suricata IDS rules for each lab: the vsftpd, UnrealIRCd and Samba exploits, the netcat reverse shell, and root shell output in cleartext. Load them next to the ET Open ruleset by adding the file to `rule-files` in `suricata.yaml`, with `HOME_NET` set to the target only (`[192.168.226.129/32]`).

Run them against a capture:

```bash
detections/suricata/test.sh lab.pcap
```

This prints the alerts and saves them as `lab.eve.json` next to the capture, ready to drop into the dashboard with it. With no argument, the script checks that every rule fires exactly once per attack on the sample capture.

---

## Tools Used

- **nmap** — Network reconnaissance and service version detection
- **Metasploit Framework** — Exploitation and post-exploitation
- **John the Ripper** — Offline password hash cracking
- **Wireshark** — Network traffic analysis *(planned)*
- **Wazuh** — SIEM and log analysis *(planned)*

---

## Structure

```
security-homelab/
├── README.md
├── labs/
│   ├── 01-vsftpd-backdoor.md
│   └── ...
├── dashboard/
│   ├── index.html        # traffic dashboard (open in a browser)
│   ├── analyze.js        # pcap/pcapng parser and detections
│   ├── test.js           # self-check: node dashboard/test.js
│   ├── sample-lab.pcap   # synthetic capture of labs 01–03
│   └── sample-lab.eve.json  # Suricata's alerts for the sample
├── detections/
│   └── suricata/
│       ├── lab.rules     # Suricata rules for labs 01–03
│       └── test.sh       # runs the rules against a capture
├── screenshots/
│   └── ...
└── notes/
    └── metasploitable2-services.md
```

---

## Goals

- Build practical offensive and defensive security skills
- Document methodology in a format readable by both technical and non-technical audiences
- Develop a verifiable portfolio of hands-on security work
- Practice the full attack chain: reconnaissance → exploitation → post-exploitation → detection

---

## Disclaimer

All activity in this repo is conducted against intentionally vulnerable virtual machines in a fully isolated lab environment. No real systems, networks, or third-party infrastructure are targeted. This work is for educational purposes only.

---

## License

MIT License — see [LICENSE](LICENSE) for details.
