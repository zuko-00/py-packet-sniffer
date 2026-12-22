# py-packet-sniffer

A lightweight Python 3 packet sniffer built with **Scapy** for live traffic inspection, header parsing, BPF filtering, and exporting captures to `.pcap` (Wireshark-compatible) or structured JSON.

## Features

- Live packet capture with clean `Ctrl+C` shutdown handling
- Parses **IPv4 / IPv6** addresses, **TCP** ports & flags, **UDP** ports, and **ICMP** traffic
- Optional **BPF filtering** (`-f`), packet count limits (`-c`), and interface selection (`-i`)
- Export raw packets to `.pcap` (`-w`) and parsed metadata to JSON (`--json`)
- Truncated printable ASCII payload preview (encrypted TLS/HTTPS payloads appear as opaque bytes)

## Project Structure

```text
py-packet-sniffer/
├── sniffer.py
├── requirements.txt
├── README.md
└── samples/
    ├── sample_capture.json
    └── capture.pcap        # optional
```

## Prerequisites & Setup

### Linux (Ubuntu / Kali / Debian)

```bash
sudo apt update && sudo apt install -y python3-scapy
# Or inside a virtual environment:
pip install -r requirements.txt
```

### Windows

1. Install **Npcap** (enable WinPcap API-compatible mode if prompted).
2. Install dependencies:

```powershell
pip install -r requirements.txt
```

## Usage

Packet capture requires elevated privileges (`sudo` on Linux, Administrator PowerShell/CMD on Windows).

```bash
# Capture 20 packets on the default interface
sudo python3 sniffer.py -c 20

# Filter ICMP traffic and save a Wireshark-compatible PCAP
sudo python3 sniffer.py -f "icmp" -w samples/capture.pcap

# Capture on a specific interface and export JSON metadata
sudo python3 sniffer.py -i eth0 -f "tcp port 80 or udp port 53" --json samples/sample_capture.json
```

## Example Lab Capture Findings

A sample run on a Kali Linux VM (`samples/sample_capture.json`) recorded 19 packets, illustrating how the parser behaves across layers:

- **ARP (Layer 2):** Logged as `OTHER` with `N/A` IP fields because ARP frames lack an IPv4/IPv6 header (`10.0.2.15` resolving `10.0.2.19`).
- **DNS (`UDP/53`):** `A`, `AAAA`, and `PTR` queries/responses with `1.1.1.1`.
- **ICMP:** Echo request/reply pairs with `142.250.194.238`, showing the standard printable `ping` payload.
- **TCP (`[S]`):** Outbound SYN packet to `172.16.16.42:1514`.

## Authorized Use Only

This tool is intended strictly for learning, troubleshooting, and authorized security testing on networks and lab environments you own or have explicit permission to monitor.