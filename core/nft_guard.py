#!/usr/bin/python3
"""Independent fail-closed nftables guard for amoc-guard.

All policy values (table name, set names, mark, GID, fake-ip ranges, ports,
proxy endpoints, encrypted DNS upstreams, LAN CIDRs, paths) come dynamically
from amoc_config and policy.json. Zero hardcoded IPs or profile names live here.
"""
import json
import pathlib
import subprocess
import sys

import amoc_config

C = amoc_config.cfg()
ROOT = pathlib.Path(C['root'])
TABLE = C['nft_table']
GID = str(C['clash_gid'])
MARK = C['mark']
FAKE4, FAKE6 = C['fake4'], C['fake6']
DNS_PORTS = C['dns_query_ports'] + C['dot_ports']
DNS_SET = '{ ' + ','.join(str(p) for p in DNS_PORTS) + ' }'
QUIC_PORT = str(C['quic_port'])
SET_CN4, SET_CN6 = C['nft_cn4_set'], C['nft_cn6_set']
SET_LOCAL4, SET_LOCAL6 = C['nft_local4_set'], C['nft_local6_set']
SET_LAN4, SET_LAN6 = C['nft_lan4_set'], C['nft_lan6_set']
SET_EP4_TCP, SET_EP4_UDP = C['nft_ep4_tcp_set'], C['nft_ep4_udp_set']
SET_EP6_TCP, SET_EP6_UDP = C['nft_ep6_tcp_set'], C['nft_ep6_udp_set']
SET_DNS_UP4_TCP, SET_DNS_UP4_UDP = C['nft_dns_up4_tcp_set'], C['nft_dns_up4_udp_set']
SET_DNS_UP6_TCP, SET_DNS_UP6_UDP = C['nft_dns_up6_tcp_set'], C['nft_dns_up6_udp_set']
SET_DOH_BLK4, SET_DOH_BLK6 = C['nft_doh_block4_set'], C['nft_doh_block6_set']
CHECK = '--check' in sys.argv


def cmd(argv):
    return subprocess.run(argv, capture_output=True, text=True)


def members(name):
    text = cmd(['ipset', 'save', name])
    if text.returncode != 0:
        return []
    return [line.split()[2] for line in text.stdout.splitlines() if line.startswith('add ' + name + ' ')]


def setdef(name, typ, values, interval=True, auto_merge=True):
    flag_str = ''
    if interval:
        flag_str += 'flags interval; '
        if auto_merge:
            flag_str += 'auto-merge; '
    elem_str = ('elements = { ' + ', '.join(values) + ' }; ') if values else ''
    return ' set ' + name + ' { type ' + typ + '; ' + flag_str + elem_str + '}\n'


def fmt_ep(ip, lo, hi):
    if lo == hi:
        return '%s . %d' % (ip, lo)
    return '%s . %d-%d' % (ip, lo, hi)


def _as_list(v):
    if not v:
        return []
    return [v] if isinstance(v, str) else list(v)


def _core_chain(name, final_verdict):
    return (
        ' chain ' + name + ' {\n'
        '  oifname "lo" counter accept\n'
        '  ip daddr @' + SET_LOCAL4 + ' counter accept\n'
        '  ip6 daddr @' + SET_LOCAL6 + ' counter accept\n'
        '  ip daddr @' + SET_LAN4 + ' counter accept\n'
        '  ip6 daddr @' + SET_LAN6 + ' counter accept\n'
        '  ip daddr . tcp dport @' + SET_DNS_UP4_TCP + ' counter accept\n'
        '  ip daddr . udp dport @' + SET_DNS_UP4_UDP + ' counter accept\n'
        '  ip6 daddr . tcp dport @' + SET_DNS_UP6_TCP + ' counter accept\n'
        '  ip6 daddr . udp dport @' + SET_DNS_UP6_UDP + ' counter accept\n'
        '  meta l4proto { tcp, udp } th dport ' + DNS_SET + ' counter ' + final_verdict + '\n'
        '  ip daddr . tcp dport @' + SET_EP4_TCP + ' counter accept\n'
        '  ip daddr . udp dport @' + SET_EP4_UDP + ' counter accept\n'
        '  ip6 daddr . tcp dport @' + SET_EP6_TCP + ' counter accept\n'
        '  ip6 daddr . udp dport @' + SET_EP6_UDP + ' counter accept\n'
        '  ip daddr @' + SET_CN4 + ' counter accept\n'
        '  ip6 daddr @' + SET_CN6 + ' counter accept\n'
        '  counter ' + final_verdict + '\n'
        ' }\n'
    )


def build():
    cn4 = members(C['set_cn4'])
    cn6 = members(C['set_cn6'])
    policy_path = pathlib.Path(C['policy_file'])
    policy = json.loads(policy_path.read_text()) if policy_path.exists() else {}
    endpoints = policy.get('endpoints', [])

    ep4_tcp, ep4_udp, ep6_tcp, ep6_udp = [], [], [], []
    for e in endpoints:
        ip = str(e['ip'])
        proto = str(e.get('protocol', 'tcp')).lower()
        lo = int(e['port'])
        hi = int(e.get('port_end', lo))
        item = fmt_ep(ip, lo, hi)
        if ':' in ip:
            (ep6_udp if proto == 'udp' else ep6_tcp).append(item)
        else:
            (ep4_udp if proto == 'udp' else ep4_tcp).append(item)

    dns_up4_tcp, dns_up4_udp, dns_up6_tcp, dns_up6_udp = [], [], [], []
    for u in C.get('dns_upstreams', []):
        item = '%s . %d' % (u['ip'], int(u['port']))
        if u['family'] == 6:
            (dns_up6_udp if u['proto'] == 'udp' else dns_up6_tcp).append(item)
        else:
            (dns_up4_udp if u['proto'] == 'udp' else dns_up4_tcp).append(item)

    lan4 = _as_list(C.get('lan_cidr4'))
    lan6 = _as_list(C.get('lan_cidr6'))
    doh_blk4 = list(C.get('client_doh_block_v4', [])) if C.get('block_client_doh', True) else []
    doh_blk6 = list(C.get('client_doh_block_v6', [])) if C.get('block_client_doh', True) else []

    s = 'table inet ' + TABLE + ' {\n'
    s += setdef(SET_CN4, 'ipv4_addr', cn4)
    s += setdef(SET_CN6, 'ipv6_addr', cn6)
    s += setdef(SET_LOCAL4, 'ipv4_addr', C['locals4'])
    s += setdef(SET_LOCAL6, 'ipv6_addr', C['locals6'])
    s += setdef(SET_LAN4, 'ipv4_addr', lan4)
    s += setdef(SET_LAN6, 'ipv6_addr', lan6)
    s += setdef(SET_EP4_TCP, 'ipv4_addr . inet_service', sorted(set(ep4_tcp)), True, False)
    s += setdef(SET_EP4_UDP, 'ipv4_addr . inet_service', sorted(set(ep4_udp)), True, False)
    s += setdef(SET_EP6_TCP, 'ipv6_addr . inet_service', sorted(set(ep6_tcp)), True, False)
    s += setdef(SET_EP6_UDP, 'ipv6_addr . inet_service', sorted(set(ep6_udp)), True, False)
    s += setdef(SET_DNS_UP4_TCP, 'ipv4_addr . inet_service', sorted(set(dns_up4_tcp)), False)
    s += setdef(SET_DNS_UP4_UDP, 'ipv4_addr . inet_service', sorted(set(dns_up4_udp)), False)
    s += setdef(SET_DNS_UP6_TCP, 'ipv6_addr . inet_service', sorted(set(dns_up6_tcp)), False)
    s += setdef(SET_DNS_UP6_UDP, 'ipv6_addr . inet_service', sorted(set(dns_up6_udp)), False)
    s += setdef(SET_DOH_BLK4, 'ipv4_addr', sorted(set(doh_blk4)), False)
    s += setdef(SET_DOH_BLK6, 'ipv6_addr', sorted(set(doh_blk6)), False)

    s += ''' chain route_output {
  type route hook output priority -160; policy accept;
  meta skgid ''' + GID + ''' return
  ct direction reply return
  ip daddr . tcp dport @''' + SET_DNS_UP4_TCP + ''' return
  ip daddr . udp dport @''' + SET_DNS_UP4_UDP + ''' return
  ip6 daddr . tcp dport @''' + SET_DNS_UP6_TCP + ''' return
  ip6 daddr . udp dport @''' + SET_DNS_UP6_UDP + ''' return
  meta l4proto { tcp, udp } th dport ''' + DNS_SET + ''' return
  ip daddr ''' + FAKE4 + ''' meta mark set ''' + MARK + ''' return
  ip6 daddr ''' + FAKE6 + ''' meta mark set ''' + MARK + ''' return
  ip daddr @''' + SET_LOCAL4 + ''' return
  ip6 daddr @''' + SET_LOCAL6 + ''' return
  ip daddr @''' + SET_LAN4 + ''' return
  ip6 daddr @''' + SET_LAN6 + ''' return
  ip daddr @''' + SET_CN4 + ''' return
  ip6 daddr @''' + SET_CN6 + ''' return
  meta l4proto { tcp, udp } meta mark set ''' + MARK + '''
 }
'''
    s += _core_chain('core', 'reject')
    s += _core_chain('core_post', 'drop')

    s += ''' chain output_guard {
  type filter hook output priority -10; policy accept;
  oifname "lo" counter accept
  ct direction reply counter accept
  meta skgid ''' + GID + ''' jump core
  meta mark ''' + MARK + ''' meta l4proto { tcp, udp } counter accept
  ip daddr . tcp dport @''' + SET_DNS_UP4_TCP + ''' counter accept
  ip daddr . udp dport @''' + SET_DNS_UP4_UDP + ''' counter accept
  ip6 daddr . tcp dport @''' + SET_DNS_UP6_TCP + ''' counter accept
  ip6 daddr . udp dport @''' + SET_DNS_UP6_UDP + ''' counter accept
  meta l4proto { tcp, udp } th dport ''' + DNS_SET + ''' counter reject
  ip daddr ''' + FAKE4 + ''' counter reject
  ip6 daddr ''' + FAKE6 + ''' counter reject
  ip daddr @''' + SET_LOCAL4 + ''' counter accept
  ip6 daddr @''' + SET_LOCAL6 + ''' counter accept
  ip daddr @''' + SET_LAN4 + ''' counter accept
  ip6 daddr @''' + SET_LAN6 + ''' counter accept
  ip daddr @''' + SET_CN4 + ''' counter accept
  ip6 daddr @''' + SET_CN6 + ''' counter accept
  counter reject
 }
 chain postrouting_guard {
  type filter hook postrouting priority 300; policy accept;
  oifname "lo" counter accept
  ct direction reply counter accept
  meta skgid ''' + GID + ''' jump core_post
  ip daddr . tcp dport @''' + SET_DNS_UP4_TCP + ''' counter accept
  ip daddr . udp dport @''' + SET_DNS_UP4_UDP + ''' counter accept
  ip6 daddr . tcp dport @''' + SET_DNS_UP6_TCP + ''' counter accept
  ip6 daddr . udp dport @''' + SET_DNS_UP6_UDP + ''' counter accept
  meta l4proto { tcp, udp } th dport ''' + DNS_SET + ''' counter drop
  ip daddr ''' + FAKE4 + ''' counter drop
  ip6 daddr ''' + FAKE6 + ''' counter drop
  ip daddr @''' + SET_LOCAL4 + ''' counter accept
  ip6 daddr @''' + SET_LOCAL6 + ''' counter accept
  ip daddr @''' + SET_LAN4 + ''' counter accept
  ip6 daddr @''' + SET_LAN6 + ''' counter accept
  ip daddr @''' + SET_CN4 + ''' counter accept
  ip6 daddr @''' + SET_CN6 + ''' counter accept
  counter drop
 }
 chain forward_guard {
  type filter hook forward priority -10; policy accept;
  ip daddr ''' + FAKE4 + ''' counter reject
  ip6 daddr ''' + FAKE6 + ''' counter reject
  meta l4proto { tcp, udp } th dport ''' + DNS_SET + ''' counter reject
  ip daddr @''' + SET_DOH_BLK4 + ''' meta l4proto { tcp, udp } th dport ''' + QUIC_PORT + ''' counter reject
  ip6 daddr @''' + SET_DOH_BLK6 + ''' meta l4proto { tcp, udp } th dport ''' + QUIC_PORT + ''' counter reject
  ip daddr @''' + SET_LOCAL4 + ''' counter accept
  ip6 daddr @''' + SET_LOCAL6 + ''' counter accept
  ip daddr @''' + SET_LAN4 + ''' counter accept
  ip6 daddr @''' + SET_LAN6 + ''' counter accept
  ip daddr @''' + SET_CN4 + ''' counter accept
  ip6 daddr @''' + SET_CN6 + ''' counter accept
  counter reject
 }
 chain input_guard {
  type filter hook input priority -10; policy accept;
  iifname "lo" counter accept
  ct state established,related counter accept
  meta mark ''' + MARK + ''' counter accept
  ip saddr @''' + SET_LOCAL4 + ''' counter accept
  ip saddr @''' + SET_LAN4 + ''' counter accept
  ip6 saddr @''' + SET_LOCAL6 + ''' counter accept
  ip6 saddr @''' + SET_LAN6 + ''' counter accept
  meta nfproto ipv6 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-query, mld-listener-report, mld2-listener-report } counter accept
  meta nfproto ipv6 counter drop
 }
}
'''
    return s


def main():
    text = build()
    if cmd(['nft', 'list', 'table', 'inet', TABLE]).returncode == 0:
        text = 'delete table inet ' + TABLE + '\n' + text
    path = ROOT / (TABLE + '.nft')
    path.write_text(text)
    path.chmod(0o600)
    argv = ['nft'] + (['-c'] if CHECK else []) + ['-f', str(path)]
    result = cmd(argv)
    assert result.returncode == 0, result.stderr
    print('NFT_GUARD_SYNTAX_PASS' if CHECK else 'NFT_INDEPENDENT_GUARD_PASS')


if __name__ == '__main__':
    main()
