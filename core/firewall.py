#!/usr/bin/python3
"""Independent iptables/ip6tables TPROXY and strict fail-closed owner for amoc-guard.

All policy values (ports, mark, routing table, GID, ipsets, proxy endpoints,
DNS upstreams, QUIC switch, LAN CIDRs, paths) come dynamically from amoc_config
and policy.json; this module only owns rule structure.
"""
import fcntl
import ipaddress
import json
import pathlib
import shlex
import subprocess
import sys

import amoc_config

C = amoc_config.cfg()
ROOT = pathlib.Path(C['root'])
MARK = C['mark_spec']
TABLE = str(C['table_id'])
PORT = str(C['tproxy_port'])
FAKE4 = C['fake4']
FAKE6 = C['fake6']
PREFIX = C['chain_prefix']
DNS_PORTS = C['dns_query_ports']
DOT_PORTS = C['dot_ports']
QUIC_PORT = int(C['quic_port'])
DISABLE_QUIC = bool(C.get('disable_udp_quic', False))
BLOCK_CLIENT_DOH = bool(C.get('block_client_doh', True))
GID = str(C['clash_gid'])
SET_CN4, SET_CN6 = C['set_cn4'], C['set_cn6']
SET_NODES = C['set_nodes4']
SET_EP4, SET_EP6 = C['set_endpoints4'], C['set_endpoints6']
SET_DNS_UP4, SET_DNS_UP6 = C['set_dns_up4'], C['set_dns_up6']
SET_DOH_BLK4, SET_DOH_BLK6 = C['set_doh_block4'], C['set_doh_block6']
DRY = '--dry-run' in sys.argv


class _Result:
    def __init__(self, argv, returncode=0, stdout='', stderr=''):
        self.argv, self.returncode, self.stdout, self.stderr = argv, returncode, stdout, stderr


def run(a, check=True):
    if DRY:
        print('[dry-run] ' + ' '.join(str(x) for x in a), file=sys.stderr)
        return _Result(a)
    p = subprocess.run(a, capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(' '.join(a) + ': ' + p.stderr)
    return p


def ipt(binary, *a):
    return run([binary, '-w', '10', *a])


def chain(binary, table, name, lines):
    run([binary, '-w', '10', '-t', table, '-N', name], False)
    payload = ('*' + table + '\n:' + name + ' - [0:0]\n-F ' + name + '\n'
               + '\n'.join('-A ' + name + ' ' + x for x in lines) + '\nCOMMIT\n')
    if DRY:
        print(payload, file=sys.stderr)
        return
    p = subprocess.run([binary + '-restore', '-w', '10', '--noflush'], input=payload,
                       capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError(p.stderr)


def hook(binary, table, parent, child, extra=()):
    args = ['-t', table, '-C', parent, *extra, '-j', child]
    if run([binary, '-w', '10', *args], False).returncode:
        ipt(binary, '-t', table, '-I', parent, '1', *extra, '-j', child)


def _dns_pairs():
    return [(p, proto) for p in DNS_PORTS for proto in ('udp', 'tcp')]


def _dot_pairs():
    return [(p, proto) for p in DOT_PORTS for proto in ('tcp', 'udp')]


def _swap_ipset(dst, typ, family, entries):
    tmp = dst + '_new'
    run(['ipset', 'create', dst, typ, 'family', family, 'maxelem', '200000', '-exist'])
    run(['ipset', 'create', tmp, typ, 'family', family, 'maxelem', '200000', '-exist'])
    run(['ipset', 'flush', tmp])
    if entries and not DRY:
        payload = '\n'.join('add ' + tmp + ' ' + e for e in sorted(set(entries))) + '\n'
        p = subprocess.run(['ipset', 'restore', '-exist'], input=payload, text=True, capture_output=True)
        if p.returncode:
            raise RuntimeError(p.stderr)
    run(['ipset', 'swap', tmp, dst])
    run(['ipset', 'destroy', tmp])


def _policy_endpoints():
    p = pathlib.Path(C['policy_file'])
    if not p.exists():
        return []
    return json.loads(p.read_text()).get('endpoints', [])


def _parse_cidr_lines(text, plugin_set_name, v6=False):
    """Extract valid IPv4/IPv6 CIDRs from ipset save format OR plain line-per-CIDR files."""
    out = []
    for raw in text.splitlines():
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        if line.startswith('add ' + plugin_set_name + ' '):
            tok = line.split()[2]
        elif line.startswith(('create ', 'add ', 'flush ', 'destroy ', 'swap ')):
            continue
        else:
            tok = line.split()[0]
        try:
            net = ipaddress.ip_network(tok, strict=False)
            if (net.version == 6) == v6:
                out.append(str(net))
        except ValueError:
            continue
    return out


def sets():
    for name, typ, family in [
        (SET_CN4, 'hash:net', 'inet'),
        (SET_CN6, 'hash:net', 'inet6'),
        (SET_NODES, 'hash:ip', 'inet'),
        (SET_EP4, 'hash:ip,port', 'inet'),
        (SET_EP6, 'hash:ip,port', 'inet6'),
        (SET_DNS_UP4, 'hash:ip,port', 'inet'),
        (SET_DNS_UP6, 'hash:ip,port', 'inet6'),
        (SET_DOH_BLK4, 'hash:ip', 'inet'),
        (SET_DOH_BLK6, 'hash:ip', 'inet6'),
    ]:
        run(['ipset', 'create', name, typ, 'family', family, 'maxelem', '200000', '-exist'])

    oc_dir = pathlib.Path(C['openclash_dir'])
    cn_sources = [
        (SET_CN4, C['plugin_cn4_set'], False, [
            pathlib.Path(C['setup_cn4']),
            oc_dir / 'china_ip_route.list',
            ROOT / 'cn4-fallback.txt',
        ]),
        (SET_CN6, C['plugin_cn6_set'], True, [
            pathlib.Path(C['setup_cn6']),
            oc_dir / 'china_ip6_route.list',
            ROOT / 'cn4-fallback.txt',
        ]),
    ]
    for dst, plugin, is_v6, candidates in cn_sources:
        entries = []
        for cand in candidates:
            if cand.is_file():
                entries = _parse_cidr_lines(cand.read_text(), plugin, is_v6)
                if len(entries) > 100:
                    break
        if len(entries) <= 100:
            saved = run(['ipset', 'save', plugin], False).stdout
            entries = _parse_cidr_lines(saved, plugin, is_v6)
        if len(entries) > 100:
            _swap_ipset(dst, 'hash:net', 'inet6' if is_v6 else 'inet', entries)

    nodes4, ep4, ep6 = [], [], []
    for e in _policy_endpoints():
        ip = str(e['ip'])
        proto = str(e.get('protocol', 'tcp')).lower()
        lo = int(e['port'])
        hi = int(e.get('port_end', lo))
        if ':' not in ip:
            nodes4.append(ip)
        if lo == hi:
            entry = '%s,%s:%d' % (ip, proto, lo)
            (ep6 if ':' in ip else ep4).append(entry)

    dns_up4, dns_up6 = [], []
    for u in C.get('dns_upstreams', []):
        entry = '%s,%s:%d' % (u['ip'], u['proto'], int(u['port']))
        (dns_up6 if u['family'] == 6 else dns_up4).append(entry)

    doh_blk4 = list(C.get('client_doh_block_v4', [])) if BLOCK_CLIENT_DOH else []
    doh_blk6 = list(C.get('client_doh_block_v6', [])) if BLOCK_CLIENT_DOH else []

    _swap_ipset(SET_NODES, 'hash:ip', 'inet', nodes4)
    _swap_ipset(SET_EP4, 'hash:ip,port', 'inet', ep4)
    _swap_ipset(SET_EP6, 'hash:ip,port', 'inet6', ep6)
    _swap_ipset(SET_DNS_UP4, 'hash:ip,port', 'inet', dns_up4)
    _swap_ipset(SET_DNS_UP6, 'hash:ip,port', 'inet6', dns_up6)
    _swap_ipset(SET_DOH_BLK4, 'hash:ip', 'inet', doh_blk4)
    _swap_ipset(SET_DOH_BLK6, 'hash:ip', 'inet6', doh_blk6)

    for name in (SET_CN4, SET_CN6, SET_NODES, SET_EP4, SET_EP6,
                 SET_DNS_UP4, SET_DNS_UP6, SET_DOH_BLK4, SET_DOH_BLK6):
        snapshot = run(['ipset', 'save', name]).stdout
        if not DRY:
            (ROOT / (name + '.ipset')).write_text(snapshot)


def load_saved_sets():
    for name in (SET_CN4, SET_CN6, SET_NODES, SET_EP4, SET_EP6,
                 SET_DNS_UP4, SET_DNS_UP6, SET_DOH_BLK4, SET_DOH_BLK6):
        path = ROOT / (name + '.ipset')
        if not path.exists():
            continue
        if DRY:
            print('[dry-run] ipset restore < ' + str(path), file=sys.stderr)
            continue
        r = subprocess.run(['ipset', 'restore', '-exist'], input=path.read_text(), text=True,
                           capture_output=True)
        if r.returncode:
            raise RuntimeError(r.stderr)


def _as_list(value):
    if not value:
        return []
    return [value] if isinstance(value, str) else list(value)


def _range_endpoint_rules(v6=False):
    rules = []
    for e in _policy_endpoints():
        ip = str(e['ip'])
        if (':' in ip) != v6:
            continue
        lo = int(e['port'])
        hi = int(e.get('port_end', lo))
        if lo < hi:
            proto = str(e.get('protocol', 'tcp')).lower()
            rules.append('-p %s -d %s --dport %d:%d -j ACCEPT' % (proto, ip, lo, hi))
    return rules


def owned(binary, v6=False):
    fake = FAKE6 if v6 else FAKE4
    cn = SET_CN6 if v6 else SET_CN4
    ep = SET_EP6 if v6 else SET_EP4
    dns_up = SET_DNS_UP6 if v6 else SET_DNS_UP4
    doh_blk = SET_DOH_BLK6 if v6 else SET_DOH_BLK4
    suf = '6' if v6 else '4'
    local = C['locals6'] if v6 else C['locals4']
    lans = _as_list(C.get('lan_cidr6' if v6 else 'lan_cidr4'))

    # 1. FORWARD fail-closed guard
    forward = ['-d ' + fake + ' -j REJECT']
    forward += ['-p %s --dport %d -j REJECT' % (proto, p) for p, proto in _dns_pairs() + _dot_pairs()]
    if BLOCK_CLIENT_DOH:
        forward += [
            '-p tcp --dport %d -m set --match-set %s dst -j REJECT' % (QUIC_PORT, doh_blk),
            '-p udp --dport %d -m set --match-set %s dst -j REJECT' % (QUIC_PORT, doh_blk),
        ]
    forward += ['-d ' + p + ' -j RETURN' for p in local]
    forward += ['-d ' + p + ' -j RETURN' for p in lans]
    forward += ['-m set --match-set ' + cn + ' dst -j RETURN', '-j REJECT']
    chain(binary, 'filter', PREFIX + 'FWD' + suf, forward)
    hook(binary, 'filter', 'FORWARD', PREFIX + 'FWD' + suf)

    # 2. CORE guard for Clash (gid=GID): strict allowlist only
    core = ['-o lo -j RETURN']
    core += ['-d ' + p + ' -j ACCEPT' for p in local]
    core += ['-d ' + p + ' -j ACCEPT' for p in lans]
    core += ['-m set --match-set ' + dns_up + ' dst,dst -j ACCEPT']
    core += ['-p %s --dport %d -j REJECT' % (proto, p) for p, proto in _dns_pairs() + _dot_pairs()]
    core += ['-m set --match-set ' + ep + ' dst,dst -j ACCEPT']
    core += _range_endpoint_rules(v6)
    core += ['-m set --match-set ' + cn + ' dst -j ACCEPT']
    core += ['-j REJECT']
    chain(binary, 'filter', PREFIX + 'CORE' + suf, core)

    # 3. OUTPUT fail-closed guard (router self traffic)
    output = [
        '-o lo -j RETURN',
        '-m conntrack --ctdir REPLY -j RETURN',
        '-m owner --gid-owner ' + GID + ' -j ' + PREFIX + 'CORE' + suf,
        '-m mark --mark ' + MARK + ' -p tcp -j RETURN',
        '-m mark --mark ' + MARK + ' -p udp -j RETURN',
        '-m set --match-set ' + dns_up + ' dst,dst -j RETURN',
    ]
    output += ['-p ' + proto + ' --dport ' + str(p) + ' -j REJECT'
               for p, proto in _dns_pairs() + _dot_pairs()]
    output += ['-d ' + p + ' -j RETURN' for p in local]
    output += ['-d ' + p + ' -j RETURN' for p in lans]
    output += ['-m set --match-set ' + cn + ' dst -j RETURN', '-j REJECT']
    chain(binary, 'filter', PREFIX + 'OUT' + suf, output)
    hook(binary, 'filter', 'OUTPUT', PREFIX + 'OUT' + suf)

    # 4. INPUT guard: IPv6 default-DROP for public inbound; IPv4 restricts mgmt to LAN
    inp = [
        '-i lo -j RETURN',
        '-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT',
        '-m mark --mark ' + MARK + ' -j ACCEPT',
    ]
    if v6:
        inp += ['-s fe80::/10 -j RETURN', '-s fc00::/7 -j RETURN']
        for net in lans:
            inp += ['-s ' + net + ' -j RETURN']
        for ndp_type in (133, 134, 135, 136, 130, 131, 143):
            inp += ['-p ipv6-icmp --icmpv6-type %d -j ACCEPT' % ndp_type]
        inp += ['-j DROP']
    else:
        for p in local:
            inp += ['-s ' + p + ' -j RETURN']
        for net in lans:
            inp += ['-s ' + net + ' -j RETURN']
        inp += [
            '-p tcp -m multiport --dports ' + ','.join(str(p) for p in C['mgmt_tcp_ports']) + ' -j REJECT',
            '-p udp -m multiport --dports ' + ','.join(str(p) for p in C['mgmt_udp_ports']) + ' -j REJECT',
        ]
    chain(binary, 'filter', PREFIX + 'IN' + suf, inp)
    hook(binary, 'filter', 'INPUT', PREFIX + 'IN' + suf)

    # 5. Mangle PREROUTING (TPROXY + native QUIC drop)
    pre = ['-m conntrack --ctdir REPLY -j RETURN']
    pre += ['-p ' + proto + ' --dport ' + str(p) + ' -j RETURN'
            for p, proto in _dns_pairs() + _dot_pairs()]
    if DISABLE_QUIC:
        pre += ['-d ' + fake + ' -p udp --dport %d -j DROP' % QUIC_PORT]
    pre += [
        '-d ' + fake + ' -p tcp -j TPROXY --on-port ' + PORT + ' --tproxy-mark ' + MARK,
        '-d ' + fake + ' -p udp -j TPROXY --on-port ' + PORT + ' --tproxy-mark ' + MARK,
    ]
    pre += ['-d ' + p + ' -j RETURN' for p in local]
    pre += ['-d ' + p + ' -j RETURN' for p in lans]
    pre += ['-m set --match-set ' + cn + ' dst -j RETURN']
    if DISABLE_QUIC:
        pre += ['-p udp --dport %d -j DROP' % QUIC_PORT]
    pre += [
        '-p tcp -j TPROXY --on-port ' + PORT + ' --tproxy-mark ' + MARK,
        '-p udp -j TPROXY --on-port ' + PORT + ' --tproxy-mark ' + MARK,
    ]
    chain(binary, 'mangle', PREFIX + 'PRE' + suf, pre)
    hook(binary, 'mangle', 'PREROUTING', PREFIX + 'PRE' + suf)

    # 6. Mangle OUTPUT (router self TPROXY mark)
    mangle = [
        '-m owner --gid-owner ' + GID + ' -j RETURN',
        '-m conntrack --ctdir REPLY -j RETURN',
        '-m set --match-set ' + dns_up + ' dst,dst -j RETURN',
    ]
    mangle += ['-p ' + proto + ' --dport ' + str(p) + ' -j RETURN'
               for p, proto in _dns_pairs() + _dot_pairs()]
    mangle += ['-d ' + fake + ' -j MARK --set-xmark ' + MARK]
    mangle += ['-d ' + p + ' -j RETURN' for p in local]
    mangle += ['-d ' + p + ' -j RETURN' for p in lans]
    mangle += [
        '-m set --match-set ' + cn + ' dst -j RETURN',
        '-p tcp -j MARK --set-xmark ' + MARK,
        '-p udp -j MARK --set-xmark ' + MARK,
    ]
    chain(binary, 'mangle', PREFIX + 'MOUT' + suf, mangle)
    hook(binary, 'mangle', 'OUTPUT', PREFIX + 'MOUT' + suf)

    # 7. NAT DNS hijack (all LAN & non-loopback router UDP/TCP 53 -> local AGH)
    for table, parent, name in [('nat', 'PREROUTING', PREFIX + 'DNSP' + suf),
                                ('nat', 'OUTPUT', PREFIX + 'DNSO' + suf)]:
        lines = []
        if parent == 'OUTPUT':
            lines += ['-d ::1/128 -j RETURN'] if v6 else ['-d 127.0.0.0/8 -j RETURN']
            lines += ['-m owner --gid-owner ' + GID + ' -j RETURN']
        lines += ['-p ' + proto + ' --dport %d -j REDIRECT --to-ports ' % p + str(C['agh_port'])
                  for p, proto in _dns_pairs()]
        chain(binary, table, name, lines)
        hook(binary, table, parent, name)


def local_addresses():
    out = []
    for family in ('-4', '-6'):
        text = run(['ip', family, '-o', 'addr', 'show', 'scope', 'global'], False).stdout
        for line in text.splitlines():
            try:
                out.append(str(ipaddress.ip_interface(line.split()[3]).ip))
            except (ValueError, IndexError):
                continue
    return out


def remove_plugin_hooks():
    self_ips = local_addresses()
    ipv6_ok = bool(C.get('ipv6_supported', True))
    binaries = ('iptables', 'ip6tables') if ipv6_ok else ('iptables',)
    families = ('-4', '-6') if ipv6_ok else ('-4',)
    for binary in binaries:
        data = run([binary + '-save']).stdout
        table = None
        for line in data.splitlines():
            if line.startswith('*'):
                table = line[1:]
            if not line.startswith('-A '):
                continue
            a = shlex.split(line)
            if a[1] not in ('PREROUTING', 'OUTPUT', 'INPUT', 'FORWARD', 'POSTROUTING'):
                continue
            target = a[a.index('-j') + 1] if '-j' in a else ''
            self_bypass = any(('-s %s -d %s' % (ip, ip)) in line for ip in self_ips)
            if target.startswith('openclash') or 'OpenClash' in line or self_bypass:
                run([binary, '-w', '10', '-t', table, '-D', a[1], *a[2:]], False)

    target_pref = str(C['rule_pref'])
    for family in families:
        default_dst = '::/0' if family == '-6' else '0.0.0.0/0'
        run(['ip', family, 'route', 'replace', 'local', default_dst,
             'dev', 'lo', 'table', TABLE])
        rules = run(['ip', family, 'rule']).stdout.splitlines()
        has_exact = False
        stale_prefs = []
        for line in rules:
            if 'fwmark ' + C['mark'] not in line:
                continue
            pref = line.split(':', 1)[0].strip()
            parts = line.split()
            lookup_ok = ('lookup' in parts and parts[parts.index('lookup') + 1] == TABLE)
            if pref == target_pref and lookup_ok and not has_exact:
                has_exact = True
            else:
                stale_prefs.append(pref)
        if not has_exact:
            run(['ip', family, 'rule', 'add', 'fwmark', MARK, 'table', TABLE,
                 'pref', target_pref])
        for pref in stale_prefs:
            run(['ip', family, 'rule', 'del', 'pref', pref], False)


def main():
    if not DRY:
        ROOT.mkdir(mode=0o700, exist_ok=True)
    with open(C['lock_file'], 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if '--refresh-sets' in sys.argv:
            sets()
        else:
            load_saved_sets()
        run(['python3', C['entry_nft_guard']])
        owned('iptables')
        if C.get('ipv6_supported', True):
            owned('ip6tables', True)
        remove_plugin_hooks()
        mode = 'ipv4+ipv6' if C.get('ipv6_supported', True) else 'ipv4-only'
        print('AMOC_GUARD_FIREWALL_PASS pure_tproxy=%s fail_closed=strict dns_hijack=true quic_drop=%s'
              % (mode, str(DISABLE_QUIC).lower()))


if __name__ == '__main__':
    main()
