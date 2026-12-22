# CodeAlpha_NetworkSniffer

Task 1 submission for the **CodeAlpha Cyber Security Internship** — a Python 3 packet sniffer built with **Scapy** that captures live network traffic, parses IPv4/IPv6 and TCP/UDP/ICMP headers, prints a printable ASCII payload preview, and exports captures to `.pcap` or JSON.

## Features

- Live packet capture with clean `Ctrl+C` shutdown handling
- Support for IPv4 and IPv6 addresses, TCP flags, UDP/TCP ports, and ICMP traffic
- Optional BPF filtering (`-f`), packet count limits (`-c`), and interface selection (`-i`)
- Export to `.pcap` (for Wireshark analysis) via `-w` and structured metadata to JSON via `--json`
- Truncated printable payload preview (encrypted TLS/HTTPS traffic appears as opaque bytes)

## Project Structure

```text
CodeAlpha_NetworkSniffer/
├── sniffer.py
├── requirements.txt
├── README.md
└── samples/
    └── sample_capture.json
```

## Prerequisites & Setup

### Linux (Ubuntu / Debian)

```bash
sudo apt update && sudo apt install -y python3-scapy
# Or inside a virtual environment:
pip install -r requirements.txt
```

### Windows

1. Install **Npcap** (with WinPcap API-compatible mode if needed).
2. Install dependencies:

```powershell
pip install -r requirements.txt
```

## Usage

Run with elevated privileges (`sudo` on Linux, Administrator PowerShell/CMD on Windows):

```bash
# Capture 20 packets on the default interface
sudo python3 sniffer.py -c 20

# Filter ICMP traffic and save a Wireshark-compatible PCAP
sudo python3 sniffer.py -f "icmp" -w samples/capture.pcap

# Filter HTTP/DNS traffic and export JSON metadata
sudo python3 sniffer.py -i eth0 -f "tcp port 80 or udp port 53" --json samples/sample_capture.json
```

## Sample Output

```text
[2026-12-22 18:15:02] TCP  192.168.1.10:51422 -> 93.184.216.34:443 [S] (74B)
[2026-12-22 18:15:03] UDP  192.168.1.10:53811 -> 192.168.1.1:53 (68B) | payload: ......example.com...
[2026-12-22 18:15:04] ICMP 192.168.1.10 -> 8.8.8.8 (98B)
```

## Authorized Use Only

Packet sniffing requires administrative privileges and should only be run on networks and lab environments you own or have explicit permission to monitor.