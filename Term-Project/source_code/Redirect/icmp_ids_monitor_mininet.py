#!/usr/bin/env python3
"""
Minimal host-level IDS for the two attacks in this lab (Section 6, "Host /
IDS" row): rate-limits and logs

  * unsolicited ICMP Echo Replies -- an Echo Reply whose (id, seq) doesn't
    match an Echo Request this host actually sent recently, and
  * every ICMP Redirect received, flagging whether its embedded ("quoted")
    datagram plausibly matches traffic this host actually sent.

This does not block anything by itself -- it is a detection/alerting layer,
meant to complement (not replace) the redirect-acceptance and switch-level
defences in lab_setup_mininet_secure.py. Run it on the victim so you can see
both attacks being flagged even in the vulnerable lab, before the network
gets hardened.

Run on the victim, before or during an attack:
  victim python3 icmp_ids_monitor.py
"""

from __future__ import annotations

import time

from scapy.all import ICMP, IP, sniff

# How long an Echo Request is remembered as "recently sent" before an
# Echo Reply referencing it is treated as suspicious rather than late.
REQUEST_TTL_SECONDS = 5.0

# The redirect brute force in this lab fires up to 65536 near-identical
# packets in about a second; alerting once per packet would just flood the
# console, so repeats of the same alert within this window are counted and
# collapsed into a single line instead (the report's "rate-limit and log").
RATE_LIMIT_WINDOW_SECONDS = 2.0

_outstanding: dict[tuple[int, int], float] = {}
_alert_state: dict[tuple, dict] = {}
_local_ip: str | None = None


def _prune(now: float) -> None:
    stale = [key for key, ts in _outstanding.items() if now - ts > REQUEST_TTL_SECONDS]
    for key in stale:
        del _outstanding[key]


def _rate_limited(key, now: float) -> tuple[bool, int]:
    """Returns (should_print_now, suppressed_count_since_last_print)."""
    state = _alert_state.get(key)
    if state is None or now - state["last"] >= RATE_LIMIT_WINDOW_SECONDS:
        suppressed = state["count"] if state else 0
        _alert_state[key] = {"last": now, "count": 0}
        return True, suppressed
    state["count"] += 1
    return False, 0


def handle(pkt) -> None:
    if IP not in pkt or ICMP not in pkt:
        return

    ip, icmp = pkt[IP], pkt[ICMP]
    now = time.time()
    _prune(now)

    if icmp.type == 8 and ip.src == _local_ip:
        # An Echo Request this host itself sent -- remember it so a later
        # matching reply isn't flagged as unsolicited.
        _outstanding[(icmp.id, icmp.seq)] = now
        return

    if icmp.type == 0:
        key = (icmp.id, icmp.seq)
        if key in _outstanding:
            del _outstanding[key]
            return

        should_print, suppressed = _rate_limited(("echo_reply", ip.src, icmp.id), now)
        if should_print:
            suffix = (f" ({suppressed} more from this source suppressed in the "
                      f"last {RATE_LIMIT_WINDOW_SECONDS:.0f}s)" if suppressed else "")
            print(f"[ALERT] Unsolicited Echo Reply from {ip.src} "
                  f"(id={icmp.id}, seq={icmp.seq}) -- no matching request was "
                  f"sent by this host. Possible ICMP ping-spoofing reflection.{suffix}")
        return

    if icmp.type == 5:
        quoted = icmp.payload
        quoted_src = getattr(quoted, "src", "?")
        quoted_dst = getattr(quoted, "dst", "?")
        plausible = quoted_src == _local_ip

        should_print, suppressed = _rate_limited(("redirect", ip.src, icmp.gw), now)
        if not should_print:
            return

        suffix = (f" ({suppressed} more identical redirects (differing only in "
                  f"the guessed id) suppressed in the last "
                  f"{RATE_LIMIT_WINDOW_SECONDS:.0f}s -- looks like a brute-force)"
                  if suppressed else "")
        print(f"[ALERT] ICMP Redirect received: outer src={ip.src} "
              f"(claims to be current gateway), proposed new gateway={icmp.gw}, "
              f"embedded datagram claims {quoted_src} -> {quoted_dst}.{suffix}")
        if not plausible:
            print("        embedded source does NOT match this host's own "
                  "address -- almost certainly forged, not a real prior packet.")


def main() -> None:
    global _local_ip
    import subprocess
    import sys

    # If stdout is redirected to a file (e.g. "> log.txt &" for a background
    # run), Python fully buffers it and a SIGTERM-killed process (e.g. via
    # `timeout`) can lose every alert that hasn't hit the buffer-size
    # threshold yet. Force line buffering so each alert is written as it
    # happens, not only when the buffer eventually fills or the process
    # exits cleanly.
    sys.stdout.reconfigure(line_buffering=True)

    out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, check=True)
    _local_ip = out.stdout.split()[0]

    # scapy's default interface auto-detection doesn't always land on the
    # same NIC your real traffic uses, which silently breaks the "did this
    # host send that request" tracking (every one of your own real ping
    # replies then looks "unsolicited"). Pass the interface name explicitly:
    #   victim python3 icmp_ids_monitor.py victim-eth0
    iface = sys.argv[1] if len(sys.argv) > 1 else None

    print(f"[*] monitoring for spoofed ICMP Echo Replies and Redirects "
          f"(this host = {_local_ip}, iface = {iface or 'scapy default -- pass one explicitly if alerts look wrong'})...")
    sniff(filter="icmp", prn=handle, store=False, iface=iface)


if __name__ == "__main__":
    main()
