import argparse
import datetime
import json
import signal
import sys
from pathlib import Path

from scapy.all import ICMP, IP, IPv6, Raw, TCP, UDP, sniff, wrpcap

captured_packets = []
log_records = []


def format_payload(packet, max_bytes: int = 80) -> str:
    if not packet.haslayer(Raw):
        return ""
    data = bytes(packet[Raw].load)[:max_bytes]
    printable = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    return printable


def parse_packet(packet, save_json_path: Path | None = None) -> None:
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    src_ip = dst_ip = "N/A"
    proto = "OTHER"
    sport = dport = ""
    flags = ""

    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
    elif packet.haslayer(IPv6):
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst

    if packet.haslayer(TCP):
        proto = "TCP"
        sport = str(packet[TCP].sport)
        dport = str(packet[TCP].dport)
        flags = str(packet[TCP].flags)
    elif packet.haslayer(UDP):
        proto = "UDP"
        sport = str(packet[UDP].sport)
        dport = str(packet[UDP].dport)
    elif packet.haslayer(ICMP):
        proto = "ICMP"

    length = len(packet)
    payload_preview = format_payload(packet)

    endpoints = f"{src_ip}:{sport}" if sport else src_ip
    targets = f"{dst_ip}:{dport}" if dport else dst_ip
    flag_str = f" [{flags}]" if flags else ""

    line = (
        f"[{timestamp}] {proto:<4} {endpoints} -> {targets}{flag_str} "
        f"({length}B)"
    )
    if payload_preview:
        line += f" | payload: {payload_preview}"
    print(line)

    captured_packets.append(packet)
    if save_json_path is not None:
        log_records.append(
            {
                "timestamp": timestamp,
                "protocol": proto,
                "src_ip": src_ip,
                "sport": sport,
                "dst_ip": dst_ip,
                "dport": dport,
                "flags": flags,
                "length": length,
                "payload_preview": payload_preview,
            }
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="CodeAlpha Task 1 - Basic Network Sniffer (Python 3 + Scapy)"
    )
    parser.add_argument("-i", "--iface", help="Network interface to sniff on")
    parser.add_argument(
        "-f",
        "--filter",
        default="",
        help="BPF filter (e.g., 'tcp port 80', 'icmp', 'udp port 53')",
    )
    parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=0,
        help="Number of packets to capture (0 = run until Ctrl+C)",
    )
    parser.add_argument(
        "-w",
        "--pcap",
        type=Path,
        help="Save captured packets to a .pcap file for Wireshark",
    )
    parser.add_argument(
        "--json",
        type=Path,
        dest="json_out",
        help="Save parsed packet metadata to a JSON file",
    )
    return parser


def main() -> None:
    args = build_parser().parse_args()

    def handle_exit(_sig, _frame):
        print("\nStopping capture...")
        if args.pcap and captured_packets:
            wrpcap(str(args.pcap), captured_packets)
            print(f"Saved {len(captured_packets)} packets to {args.pcap}")
        if args.json_out and log_records:
            args.json_out.write_text(json.dumps(log_records, indent=2))
            print(f"Saved {len(log_records)} records to {args.json_out}")
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_exit)

    print(
        f"Sniffing on iface={args.iface or 'default'} "
        f"filter='{args.filter}' count={args.count or 'unlimited'} (Ctrl+C to stop)"
    )
    sniff(
        iface=args.iface,
        filter=args.filter or None,
        count=args.count,
        store=False,
        prn=lambda pkt: parse_packet(pkt, args.json_out),
    )
    handle_exit(None, None)


if __name__ == "__main__":
    main()