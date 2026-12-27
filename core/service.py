#!/usr/bin/python3
"""amoc-guard procd watchdog: re-asserts owned firewall objects whenever one drifts."""
import json
import pathlib
import subprocess
import time

import amoc_config

C = amoc_config.cfg()
ROOT = pathlib.Path(C['root'])
PREFIX = C['chain_prefix']
NFT_TABLE = C['nft_table']
MARK = C['mark']
INTERVAL = C['watch_interval']

pending = ROOT / 'pending.json'
boot_id = pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
if pending.exists() and json.loads(pending.read_text()).get('boot_id', boot_id) != boot_id:
    subprocess.run(['python3', C['entry_rollback']])
    raise SystemExit(0)


def jumped(binary, table, parent, child):
    argv = [binary, '-w', '3', '-t', table, '-C', parent, '-j', child]
    return subprocess.run(argv, capture_output=True).returncode == 0


def healthy():
    if subprocess.run(['nft', 'list', 'table', 'inet', NFT_TABLE], capture_output=True).returncode != 0:
        return False
    ipv6_ok = bool(C.get('ipv6_supported', True))
    binaries = ('iptables', 'ip6tables') if ipv6_ok else ('iptables',)
    families = ('-4', '-6') if ipv6_ok else ('-4',)
    for binary in binaries:
        suffix = '6' if binary.startswith('ip6') else '4'
        for table, parent, ch in (('filter', 'FORWARD', PREFIX + 'FWD' + suffix),
                                  ('mangle', 'PREROUTING', PREFIX + 'PRE' + suffix)):
            if not jumped(binary, table, parent, ch):
                return False
    for family in families:
        text = subprocess.run(['ip', family, 'rule'], capture_output=True, text=True).stdout
        if 'fwmark ' + MARK not in text:
            return False
    return True


while True:
    if (ROOT / 'enabled').exists() and not healthy():
        with open(C['log_file'], 'a') as log:
            subprocess.run(['python3', C['entry_firewall']], stdout=log, stderr=log)
    time.sleep(INTERVAL)
