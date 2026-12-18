import argparse
from scapy.all import IP, ICMP, Raw, send

parser = argparse.ArgumentParser(description="Send one lab ICMP spoofing probe.")
parser.add_argument("--source", required=True, help="Spoofed source IPv4 address")
parser.add_argument("--destination", required=True, help="Responder IPv4 address")
parser.add_argument("--seq", type=int, default=3)
args = parser.parse_args()

packet = (
    IP(src=args.source, dst=args.destination)
    / ICMP(type=8, code=0, id=1234, seq=args.seq)
    / Raw(load=b"icmp-spoof-demo")
)

send(packet, count=1, verbose=False)
print(f"Sent one request: claimed source={args.source}, "
      f"destination={args.destination}, id=1234, seq={args.seq}")
