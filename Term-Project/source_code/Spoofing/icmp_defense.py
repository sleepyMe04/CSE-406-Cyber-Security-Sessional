#!/usr/bin/env python3
"""Victim-side IPv4 Echo Reply defense demo (Linux/nftables)."""
import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import time

TABLE = 'icmp_spoof_defense_demo'
MARKER = 'icmp-defense.py-owned-v1'


def rules(interface, mode):
    verdict = 'drop' if mode == 'protect' else 'return'
    # Explicit commands: a create-table block can create just the table
    # without installing its nested objects on affected nft versions.
    return f'''create table inet {TABLE} {{ comment "{MARKER}"; }}
add counter inet {TABLE} legitimate
add counter inet {TABLE} unsolicited
add chain inet {TABLE} suspect
add chain inet {TABLE} input {{ type filter hook input priority -10; policy accept; }}
add rule inet {TABLE} suspect counter name unsolicited
add rule inet {TABLE} suspect limit rate 5/minute burst 5 packets log prefix "ICMP-DEMO-{mode.upper()} "
add rule inet {TABLE} suspect {verdict}
add rule inet {TABLE} input iifname {json.dumps(interface)} ip protocol icmp icmp type echo-reply ct state established ct direction reply counter name legitimate return
add rule inet {TABLE} input iifname {json.dumps(interface)} ip protocol icmp icmp type echo-reply jump suspect
'''


def nft(*args, text=None):
    result = subprocess.run(['nft', *args], input=text, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr.strip())
    return result.stdout


def existing():
    data = json.loads(nft('-j', 'list', 'tables'))
    found = any(x.get('table', {}).get('name') == TABLE and
                x.get('table', {}).get('family') == 'inet' for x in data['nftables'])
    if not found:
        return False
    data = json.loads(nft('-j', 'list', 'table', 'inet', TABLE))
    if not any(x.get('table', {}).get('comment') == MARKER for x in data['nftables']):
        raise RuntimeError('A table with the demo name already exists but is not owned by this script.')
    return True


def remove():
    if existing():
        nft('delete', 'table', 'inet', TABLE)
        print('Removed only the demo firewall table.')
    else:
        print('No demo firewall table is installed.')


def totals():
    data = json.loads(nft('-j', 'list', 'table', 'inet', TABLE))
    counters = {x['counter']['name']: x['counter']['packets']
                for x in data['nftables'] if 'counter' in x}
    chains = {x['chain']['name'] for x in data['nftables'] if 'chain' in x}
    rule_count = sum('rule' in x for x in data['nftables'])
    if not {'legitimate', 'unsolicited'} <= counters.keys() or not {'input', 'suspect'} <= chains or rule_count != 5:
        raise RuntimeError('Demo rules/counters are missing or changed. Stop this run and reinstall; zero is not a valid reading.')
    return counters


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', nargs='?', choices=['observe', 'protect', 'status', 'off'])
    parser.add_argument('--interface', help='Victim Wi-Fi interface (otherwise prompted)')
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('Run on the VICTIM PC with sudo python3 icmp_defense.py')
    if not shutil.which('nft'):
        parser.error('Install once: sudo apt install nftables')
    action = args.action
    while action not in ('observe', 'protect', 'status', 'off'):
        action = input('Choose observe / protect / status / off: ').strip().lower()
    if action == 'off':
        remove()
        return
    if action == 'status':
        print(nft('list', 'table', 'inet', TABLE) if existing() else 'Defense is OFF.')
        return
    if existing():
        raise RuntimeError('A demo table is already installed. Stop the other demo or run the off action first.')
    names = [name for _, name in socket.if_nameindex()]
    print('Interfaces: ' + ', '.join(names))
    interface = args.interface or input('Victim Wi-Fi interface [wlo1]: ').strip() or 'wlo1'
    if interface not in names or interface == 'lo':
        raise RuntimeError('Select an existing non-loopback interface.')
    script = rules(interface, action)
    nft('--check', '-f', '-', text=script)
    records = []
    outdir = Path(__file__).resolve().parent / 'defense-results'
    outdir.mkdir(exist_ok=True)
    output = outdir / f'{action}-{time.time_ns()}.json'
    installed = False
    try:
        nft('-f', '-', text=script)
        installed = True
        totals()  # Verify the installed objects before announcing protection.
        print(f'\n{action.upper()} active on {interface}. Run the sender script on the OTHER PC.')
        print('Unsolicited replies: ' + ('DROP + rate-limited logging.' if action == 'protect'
                                          else 'count + rate-limited logging; this demo does not block.'))
        print('Wireshark can still see dropped incoming packets. Use these counters as evidence.')
        print('Press Ctrl+C to stop and remove the demo rules. Other firewall rules remain in place.')
        previous = None
        while True:
            values = totals()
            if values != previous:
                records.append({'time': time.strftime('%Y-%m-%d %H:%M:%S'), **values})
                print(f"Normal tracked replies: {values.get('legitimate', 0)} | "
                      f"Unsolicited replies {'DROPPED' if action == 'protect' else 'OBSERVED'}: "
                      f"{values.get('unsolicited', 0)}", flush=True)
                previous = values
            time.sleep(0.5)
    except KeyboardInterrupt:
        print('\nStopping demonstration.')
    finally:
        if installed:
            try:
                records.append({'final': True, **totals()})
            finally:
                remove()
            output.write_text(json.dumps({'mode': action, 'interface': interface,
                                          'rules': script, 'samples': records}, indent=2) + '\n')
            print(f'Counter evidence saved: {output}')


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, OSError, ValueError) as error:
        raise SystemExit(f'Error: {error}')
