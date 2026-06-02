#!/usr/bin/env python3

import sys
from scapy.all import rdpcap, Raw


def extract_ascii(data, min_length=1):
    results = []
    current = ""
    for byte in data:
        if 32 <= byte <= 126:
            current += chr(byte)
        else:
            if len(current) >= min_length:
                results.append(current)
            current = ""
    if len(current) >= min_length:
        results.append(current)
    return results

def parse_pcap(filename):
    packets = rdpcap(filename)
    for frame_num, packet in enumerate(packets, start=1):
        if packet.haslayer(Raw):
            payload = bytes(packet[Raw].load)
            strings = extract_ascii(payload)
            if strings:
                print(f"\n[Frame {frame_num}]")
                for s in strings:
                    print(f"  {s}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: python3 packet_ascii.py  <capture.pcap>")
        sys.exit(1)
    parse_pcap(sys.argv[1])
