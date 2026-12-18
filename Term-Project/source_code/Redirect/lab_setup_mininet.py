#!/usr/bin/env python3
"""
Controlled ICMP ping-spoofing / ICMP-redirect lab topology -- Mininet port
of lab_setup_corrected.sh.

Logical nodes: victim, attacker, r1, r2, remote. Same as the netns version:
  victim   192.168.1.10  (mininet host: victim)
  attacker 192.168.1.66  (mininet host: attacker)
  R1       192.168.1.1   (mininet host: r1)
  R2       192.168.1.2 / 10.0.0.2  (mininet host: r2)
  remote   10.0.0.5      (mininet host: remote)

Mininet hosts are network namespaces and name their interfaces
"<hostname>-eth<N>" by default, so this produces the same interface names
(victim-eth0, attacker-eth0, r1-eth0, r2-eth0/r2-eth1, remote-eth1) that
ping_spoof_corrected.py and icmp_redirect_corrected.py already hardcode --
those scripts run unmodified under Mininet.

The default OVS switch (used here) is a separate kernel datapath from the
Linux bridge, so it does not go through the host's br_netfilter/iptables
FORWARD chain the way "ip link add br0 type bridge" does -- the Docker
FORWARD-DROP workaround needed in lab_setup_corrected.sh should not be
needed here. If your host still drops traffic, check `iptables -L FORWARD`.

Must be run as root on infrastructure you control:
  sudo python3 lab_setup_mininet.py
"""

from mininet.net import Mininet
from mininet.log import setLogLevel, info
from mininet.cli import CLI


def build_net():
    net = Mininet(controller=None)

    info("*** Adding hosts\n")
    victim = net.addHost("victim")
    attacker = net.addHost("attacker")
    r1 = net.addHost("r1")
    r2 = net.addHost("r2")
    remote = net.addHost("remote")

    info("*** Adding switches (LAN + WAN)\n")
    lan = net.addSwitch("lan0", failMode="standalone")
    wan = net.addSwitch("wan0", failMode="standalone")

    info("*** Wiring LAN: victim, attacker, r1, r2 share one broadcast domain\n")
    # Interface names are pinned explicitly (rather than relying on
    # Mininet's port-index-derived defaults) so they match the netns lab's
    # naming exactly -- ping_spoof_corrected.py and icmp_redirect_corrected.py
    # hardcode "attacker-eth0" and run unmodified.
    net.addLink(victim, lan, intfName1="victim-eth0")
    net.addLink(attacker, lan, intfName1="attacker-eth0")
    net.addLink(r1, lan, intfName1="r1-eth0")
    net.addLink(r2, lan, intfName1="r2-eth0")

    info("*** Wiring WAN: r2 and remote\n")
    net.addLink(r2, wan, intfName1="r2-eth1")
    net.addLink(remote, wan, intfName1="remote-eth1")

    net.build()
    lan.start([])
    wan.start([])

    info("*** Addressing interfaces\n")
    victim.setIP("192.168.1.10/24", intf="victim-eth0")
    attacker.setIP("192.168.1.66/24", intf="attacker-eth0")
    r1.setIP("192.168.1.1/24", intf="r1-eth0")
    r2.setIP("192.168.1.2/24", intf="r2-eth0")
    r2.setIP("10.0.0.2/24", intf="r2-eth1")
    remote.setIP("10.0.0.5/24", intf="remote-eth1")

    info("*** Configuring routing\n")
    # Victim uses R1 as its default gateway.
    victim.cmd("ip route add default via 192.168.1.1")

    # R1 routes the remote network through the alternate gateway R2 on the
    # LAN -- the legitimate Redirect scenario: R1 can advise the victim to
    # use R2 directly as the better same-subnet next hop.
    r1.cmd("ip route add 10.0.0.0/24 via 192.168.1.2")

    # Remote returns LAN traffic through R2.
    remote.cmd("ip route add 192.168.1.0/24 via 10.0.0.2")

    # Give the attacker a normal route for later observation/forwarding of
    # traffic sent to 192.168.1.66 after an accepted malicious redirect.
    attacker.cmd("ip route add default via 192.168.1.1")

    info("*** Enabling forwarding on both routers and the attacker\n")
    r1.cmd("sysctl -qw net.ipv4.ip_forward=1")
    r2.cmd("sysctl -qw net.ipv4.ip_forward=1")
    attacker.cmd("sysctl -qw net.ipv4.ip_forward=1")

    info("*** Vulnerable redirect-acceptance configuration for the victim\n")
    victim.cmd("sysctl -qw net.ipv4.conf.all.accept_redirects=1")
    victim.cmd("sysctl -qw net.ipv4.conf.default.accept_redirects=1")
    victim.cmd("sysctl -qw net.ipv4.conf.all.secure_redirects=0")
    victim.cmd("sysctl -qw net.ipv4.conf.default.secure_redirects=0")
    victim.cmd("sysctl -qw net.ipv4.conf.victim-eth0.accept_redirects=1")
    victim.cmd("sysctl -qw net.ipv4.conf.victim-eth0.secure_redirects=0")

    info("*** Keeping R1's legitimate redirect generation enabled\n")
    r1.cmd("sysctl -qw net.ipv4.conf.all.send_redirects=1")
    r1.cmd("sysctl -qw net.ipv4.conf.default.send_redirects=1")
    r1.cmd("sysctl -qw net.ipv4.conf.r1-eth0.send_redirects=1")

    # The "all" knob alone does not suppress redirect generation -- the
    # per-interface value must be disabled too, or the attacker's own kernel
    # forwards hijacked traffic back out to R1 (same subnet, same interface)
    # and "helpfully" sends its own legitimate redirect, undoing the attack.
    info("*** Disabling attacker's own redirect generation\n")
    attacker.cmd("sysctl -qw net.ipv4.conf.all.send_redirects=0")
    attacker.cmd("sysctl -qw net.ipv4.conf.default.send_redirects=0")
    attacker.cmd("sysctl -qw net.ipv4.conf.attacker-eth0.send_redirects=0")

    return net


if __name__ == "__main__":
    setLogLevel("info")
    net = build_net()

    print(
        "\n"
        "[+] Lab is up.\n\n"
        "    victim   192.168.1.10  (mininet host: victim)\n"
        "    attacker 192.168.1.66  (mininet host: attacker)\n"
        "    R1       192.168.1.1   (mininet host: r1)\n"
        "    R2       192.168.1.2 / 10.0.0.2  (mininet host: r2)\n"
        "    remote   10.0.0.5      (mininet host: remote)\n\n"
        "[*] Baseline checks (from the Mininet CLI):\n"
        "    victim ping -c3 10.0.0.5\n"
        "    victim ip route\n"
        "    victim ip route get 10.0.0.5\n\n"
        "[*] Attack scripts (same files as the netns lab, unmodified):\n"
        "    victim ping -i 0.5 10.0.0.5 &\n"
        "    attacker python3 icmp_redirect_corrected.py\n"
        "    attacker python3 ping_spoof_corrected.py 192.168.1.10 192.168.1.2 5\n\n"
        "[*] Namespace packet capture examples:\n"
        "    victim tcpdump -ni victim-eth0 icmp\n"
        "    attacker tcpdump -ni attacker-eth0 icmp\n"
        "    r1 tcpdump -ni r1-eth0 icmp\n"
    )

    CLI(net)
    net.stop()
