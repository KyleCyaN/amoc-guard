#!/usr/bin/python3
"""Atomic rollback helper for amoc-guard: removes owned hooks/tables and restores backup snapshot."""
import pathlib
import shutil
import subprocess
import sys

import amoc_config

C = amoc_config.cfg()
ROOT = pathlib.Path(C['root'])
PREFIX = C['chain_prefix']
TABLE = C['nft_table']
MARK = C['mark']


def run(argv):
    return subprocess.run(argv, capture_output=True, text=True)


def flush_owned_rules():
    run(['nft', 'delete', 'table', 'inet', TABLE])
    ipv6_ok = bool(C.get('ipv6_supported', True))
    binaries = ('iptables', 'ip6tables') if ipv6_ok else ('iptables',)
    families = ('-4', '-6') if ipv6_ok else ('-4',)
    for binary in binaries:
        suf = '6' if binary.startswith('ip6') else '4'
        hooks = [
            ('filter', 'FORWARD', PREFIX + 'FWD' + suf),
            ('filter', 'OUTPUT', PREFIX + 'OUT' + suf),
            ('filter', 'INPUT', PREFIX + 'IN' + suf),
            ('mangle', 'PREROUTING', PREFIX + 'PRE' + suf),
            ('mangle', 'OUTPUT', PREFIX + 'MOUT' + suf),
            ('nat', 'PREROUTING', PREFIX + 'DNSP' + suf),
            ('nat', 'OUTPUT', PREFIX + 'DNSO' + suf),
        ]
        for tbl, parent, ch in hooks:
            while run([binary, '-w', '5', '-t', tbl, '-D', parent, '-j', ch]).returncode == 0:
                pass
            run([binary, '-w', '5', '-t', tbl, '-F', ch])
            run([binary, '-w', '5', '-t', tbl, '-X', ch])
        core_ch = PREFIX + 'CORE' + suf
        run([binary, '-w', '5', '-t', 'filter', '-F', core_ch])
        run([binary, '-w', '5', '-t', 'filter', '-X', core_ch])
    for fam in families:
        for line in run(['ip', fam, 'rule']).stdout.splitlines():
            if 'fwmark ' + MARK in line:
                pref = line.split(':', 1)[0].strip()
                run(['ip', fam, 'rule', 'del', 'pref', pref])


def restore_backup(backup_dir):
    bk = pathlib.Path(backup_dir)
    if not bk.is_dir():
        print('No backup directory found at', bk, file=sys.stderr)
        return False
    for name in ('openclash', 'mosdns', 'firewall', 'turboacc', 'network', 'dhcp'):
        src = bk / 'config' / name
        if src.is_file():
            shutil.copy2(src, pathlib.Path('/etc/config') / name)
    agh_src = bk / 'AdGuardHome.yaml'
    if agh_src.is_file():
        shutil.copy2(agh_src, pathlib.Path(C['agh_config']))
    for src_dir, dst_dir in [
        (bk / 'mosdns-rule', pathlib.Path('/etc/mosdns/rule')),
        (bk / 'openclash-custom', pathlib.Path('/etc/openclash/custom')),
    ]:
        if src_dir.is_dir() and dst_dir.is_dir():
            for f in src_dir.iterdir():
                if f.is_file():
                    shutil.copy2(f, dst_dir / f.name)
    return True


def main():
    backup_dir = sys.argv[1] if len(sys.argv) > 1 else ''
    if not backup_dir:
        link = ROOT / 'latest-backup'
        if link.exists():
            backup_dir = str(link.resolve())
    enabled = ROOT / 'enabled'
    if enabled.exists():
        enabled.unlink()
    flush_owned_rules()
    restored = restore_backup(backup_dir) if backup_dir else False
    for svc in ('firewall', 'mosdns', 'openclash', C.get('agh_service', 'AdGuardHome')):
        if pathlib.Path('/etc/init.d/' + svc).exists():
            run(['/etc/init.d/' + svc, 'restart'])
    print('AMOC_GUARD_ROLLBACK_DONE restored_backup=%s' % str(restored).lower())


if __name__ == '__main__':
    main()
