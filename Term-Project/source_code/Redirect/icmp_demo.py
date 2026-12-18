#!/usr/bin/env python3
"""Interactive, single-probe ICMP source spoofing demonstration."""
import argparse
import ipaddress
from datetime import datetime
from pathlib import Path
import secrets


def address(prompt, default=None):
    while True:
        value = input(f"{prompt}" + (f" [{default}]" if default else "") + ": ").strip() or default
        try:
            return str(ipaddress.IPv4Address(value))
        except (ValueError, TypeError):
            print("Enter a valid IPv4 address.")


def matches_reply(packet, source, destination):
    from scapy.all import IP, ICMP, Raw
    return (IP in packet and ICMP in packet and Raw in packet
            and packet[IP].src == source and packet[IP].dst == destination
            and packet[ICMP].type == 0 and packet[ICMP].id == 1234
            and packet[ICMP].seq == 30
            and bytes(packet[Raw].load).startswith(b"icmp-class-demo:"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["sender", "receiver"], nargs="?")
    args = parser.parse_args()
    try:
        from scapy.all import IP, ICMP, Raw, get_if_addr, get_if_list, send, sniff, wrpcap
    except ImportError:
        parser.exit(1, "Scapy is required. On Ubuntu: sudo apt install python3-scapy\n")

    mode = args.mode
    while mode not in ("sender", "receiver"):
        mode = input("Choose sender or receiver: ").strip().lower()

    print("\nICMP SPOOFING DEMONSTRATION — one probe per run")
    print("Use the participating devices on your authorized lab network.")
    print("\nAvailable interfaces:")
    for name in get_if_list():
        try:
            print(f"  {name}: {get_if_addr(name)}")
        except Exception:
            print(f"  {name}")
    iface = input("Wi-Fi interface" + (" [wlo1]" if mode == "sender" else "") + ": ").strip()
    iface = iface or ("wlo1" if mode == "sender" else "")
    if iface not in get_if_list():
        parser.exit(1, "Interface not found. Run again and select an interface from the list.\n")
    local = get_if_addr(iface)
    if local == "0.0.0.0" or local.startswith("127."):
        parser.exit(1, "Choose an interface with a non-loopback IPv4 address.\n")
    responder = address("iPad/responder IP", "192.168.1.100")
    directory = Path(__file__).resolve().parent / "demo-results"
    directory.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    output = directory / f"{mode}-{stamp}.pcap"

    if mode == "sender":
        spoofed = address("Second PC IP (the address to impersonate)")
        if len({local, responder, spoofed}) != 3:
            parser.exit(1, "Sender, second PC, and responder must have different IP addresses.\n")
        # Check Scapy's route rather than silently sending through a VPN or other NIC.
        packet = IP(src=spoofed, dst=responder) / ICMP(type=8, code=0, id=1234, seq=30)
        packet /= Raw(load=b"icmp-class-demo:" + secrets.token_hex(4).encode())
        route_iface, _, gateway = packet.route()
        if str(route_iface) != iface or gateway != "0.0.0.0":
            parser.exit(1, "Responder must be directly reachable through the selected interface. Check Wi-Fi addresses and routes.\n")
        print(f"\nActual sender: {local} ({iface})")
        print(f"Packet claims: {spoofed} -> {responder}")
        print("ICMP Echo Request: identifier 1234, sequence 30")
        token = bytes(packet[Raw].load).decode()
        print(f"Payload: {token}")
        input("Start receiver mode on the second PC FIRST, then press Enter to send: ")
        # Save the constructed packet separately; this is not an on-wire capture.
        packet = IP(bytes(packet))
        send(packet, count=1, verbose=False)
        wrpcap(str(output), [packet])
        print("\nOne request sent. Check the receiver for proof of reply delivery.")
        print(f"Constructed request saved (not a live capture): {output}")
    else:
        if local == responder:
            parser.exit(1, "Receiver and responder must have different IP addresses.\n")
        print(f"\nReceiver PC: {local} ({iface}); iPad: {responder}")
        print("LISTENING for 90 seconds. Run sender mode on Ubuntu now.")
        packets = sniff(iface=iface, filter="icmp", timeout=90, count=1,
                        lfilter=lambda p: matches_reply(p, responder, local))
        if not packets:
            print("\nNo matching reply captured. Success is NOT verified.")
            print("Check the IPs, selected interface, iPad connectivity, and Wi-Fi restrictions.")
            return 1
        wrpcap(str(output), packets)
        packet = packets[0]
        print(f"\nREPLY CAPTURED: {packet[IP].src} -> {packet[IP].dst}")
        print("ICMP Echo Reply: identifier 1234, sequence 30")
        print(f"Payload: {bytes(packet[Raw].load).decode(errors='replace')}")
        print("Compare this payload with the sender's displayed payload.")
        print("This receiver script sent no request.")
        print(f"Live capture saved: {output}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nStopped.")
        raise SystemExit(130)
    except (OSError, RuntimeError) as error:
        print(f"Could not complete the demo: {error}")
        print("On Linux, run with sudo and check the interface and capture dependencies.")
        raise SystemExit(1)
