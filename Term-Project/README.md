# Term Project: ICMP Redirect and Ping-Spoofing Attacks and Defenses

A network-security study of two ICMP-based attacks on a local lab network, with detection and mitigation. The attacks are run in a Mininet topology (and a real two-device LAN variant), with a host-level IDS and switch/kernel defenses that make them fail.

## Contents

- `Security_Project_Final_Report.pdf` - the full written report. (See note below; not yet in the repo.)
- `source_code/Redirect/` - the ICMP Redirect attack and its lab:
  - `lab_setup_mininet.py` - builds the vulnerable Mininet topology (victim, attacker, R1, R2, remote).
  - `lab_setup_mininet_secure.py` - same topology with the Section 6 defenses applied.
  - `icmp_redirect_corrected.py` - the Redirect attack (forges ICMP Type 5 to reroute the victim).
  - `icmp_redirect_real_lan.py` - the same attack adapted to a real home LAN.
  - `icmp_ids_monitor.py`, `icmp_ids_monitor_mininet.py` - host-level IDS that flags unsolicited Echo Replies and forged Redirects.
  - `icmp_demo.py` - interactive single-probe spoofing demo.
- `source_code/Spoofing/` - the ICMP ping-spoofing attack:
  - `icmp_spoof.py` - sends one spoofed ICMP Echo Request.
  - `icmp_demo.py` - interactive sender/receiver demo.
  - `icmp_defense.py` - victim-side nftables defense that drops/counts unsolicited replies.

## Running

Most scripts need root and Scapy or Mininet on Linux, e.g.:

```bash
pip install scapy
sudo python3 source_code/Redirect/lab_setup_mininet.py   # then run the attack scripts from the Mininet CLI
```

The scripts target only lab hosts you control; see the report and each file's header for the exact sequence.

## Note

This is a group project (shared Drive owner: student 2105098). The final report PDF lives in the project's Google Drive and is not included here yet - it is a binary file that the GitHub web uploader can only take if attached directly. It can be added later.
