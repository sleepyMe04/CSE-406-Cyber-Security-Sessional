#!/usr/bin/env python3
"""
Same topology as lab_setup_mininet.py, with the Section 6 defences from the
design report applied. Use this to demonstrate that both attacks fail once
the mitigations are in place -- run the exact same attack scripts against
this lab and compare the result to the vulnerable version.

Defences implemented here (see DEFENSES.md for the full mapping):
  1. Victim host (kernel):  accept_redirects=0, secure_redirects=0
     -> the victim ignores Type 5 Redirects outright, regardless of source.
  2. Router (R1):           send_redirects=0
     -> removes the legitimate use case the attack piggybacks on.
  3. Network edge (lan0):   OVS flow rules bind the attacker's switch port
     to its real IP (192.168.1.66) and drop any other source address seen
     on that port -- a minimal, concrete implementation of BCP 38 /
     IP Source Guard. This blocks BOTH attacks at the switch, since neither
     ping spoofing nor the forged redirect can leave the attacker's port
     with a spoofed source address at all.

Run as root:
  sudo python3 lab_setup_mininet_secure.py
"""

import subprocess

from mininet.log import setLogLevel, info
from mininet.cli import CLI

from lab_setup_mininet import build_net


def harden(net):
    victim = net["victim"]
    attacker = net["attacker"]
    r1 = net["r1"]
    lan = net["lan0"]

    info("*** [Defence 1] Victim: disabling ICMP redirect acceptance\n")
    victim.cmd("sysctl -qw net.ipv4.conf.all.accept_redirects=0")
    victim.cmd("sysctl -qw net.ipv4.conf.default.accept_redirects=0")
    victim.cmd("sysctl -qw net.ipv4.conf.victim-eth0.accept_redirects=0")
    victim.cmd("sysctl -qw net.ipv4.conf.all.secure_redirects=0")
    victim.cmd("sysctl -qw net.ipv4.conf.victim-eth0.secure_redirects=0")

    info("*** [Defence 2] R1: disabling redirect generation\n")
    r1.cmd("sysctl -qw net.ipv4.conf.all.send_redirects=0")
    r1.cmd("sysctl -qw net.ipv4.conf.default.send_redirects=0")
    r1.cmd("sysctl -qw net.ipv4.conf.r1-eth0.send_redirects=0")

    info("*** [Defence 3] lan0: binding attacker's port to its real IP "
         "(BCP 38 / IP Source Guard)\n")
    attacker_intf = attacker.intf("attacker-eth0")
    link = attacker_intf.link
    switch_intf = link.intf2 if link.intf1 == attacker_intf else link.intf1
    attacker_port = lan.ports[switch_intf]

    def ofctl(*args):
        subprocess.run(["ovs-ofctl", *args], check=True)

    ofctl("add-flow", "lan0",
          f"priority=200,in_port={attacker_port},ip,nw_src=192.168.1.66,actions=normal")
    ofctl("add-flow", "lan0",
          f"priority=190,in_port={attacker_port},ip,actions=drop")
    ofctl("add-flow", "lan0", "priority=100,actions=normal")
    info(f"    attacker is on lan0 port {attacker_port}: only nw_src=192.168.1.66 "
         "is allowed from that port; every other source IP from it is dropped.\n")


if __name__ == "__main__":
    setLogLevel("info")
    net = build_net()
    harden(net)

    print(
        "\n"
        "[+] Secure lab is up -- Section 6 defences applied.\n\n"
        "[*] Try the same attacks as before; they should now fail:\n"
        "    victim ping -i 0.5 10.0.0.5 > /tmp/victim_ping.log 2>&1 &\n"
        "    attacker python3 icmp_redirect_corrected.py\n"
        "    victim ip route get 10.0.0.5   # should still show via 192.168.1.1\n\n"
        "    attacker python3 ping_spoof_corrected.py 192.168.1.10 192.168.1.2 5\n"
        "    victim tcpdump -ni victim-eth0 -c1 icmp   # should time out, no reply arrives\n"
    )

    CLI(net)
    net.stop()
