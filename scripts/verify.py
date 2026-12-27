#!/usr/bin/python3
"""Comprehensive post-deployment anti-leak & split-routing verifier for amoc-guard."""
import argparse
import ipaddress
import pathlib
import socket
import struct
import subprocess
import sys

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import amoc_config  # noqa: E402

C = amoc_config.cfg()


def run(argv, timeout=15):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


def skip_dns(d, n):
    while d[n]:
        if d[n] & 192 == 192:
            return n + 2
        n += d[n] + 1
    return n + 1


def dns_query(name, typ, port):
    pkt = struct.pack('!6H', 0x5678, 0x0100, 1, 0, 0, 0)
    for part in name.split('.'):
        b = part.encode()
        pkt += bytes([len(b)]) + b
    pkt += b'\x00' + struct.pack('!HH', typ, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5)
    try:
        s.sendto(pkt, ('127.0.0.1', port))
        d, _ = s.recvfrom(4096)
    finally:
        s.close()
    h = struct.unpack('!6H', d[:12])
    n = 12
    for _ in range(h[2]):
        n = skip_dns(d, n) + 4
    ips = []
    for _ in range(h[3]):
        n = skip_dns(d, n)
        t, _cl, _ttl, l = struct.unpack('!HHIH', d[n:n + 10])
        n += 10
        if t in (1, 28):
            ips.append(str(ipaddress.ip_address(d[n:n + l])))
        n += l
    return h[1] & 15, ips


def main():
    ap = argparse.ArgumentParser(description='Verify amoc-guard anti-leak enforcement.')
    ap.add_argument('--pcap-check', action='store_true', help='Run 6s tcpdump check for outbound plaintext DNS')
    args = ap.parse_args()

    failures = []

    def report(name, ok, detail=''):
        status = 'PASS' if ok else 'FAIL'
        print(f'[{status}] {name}: {detail}')
        if not ok:
            failures.append(name)

    # 1. Config & decoupling audit
    p = run(['python3', str(pathlib.Path(C['root']) / 'amoc_config.py'), '--audit'])
    report('config-audit', p.returncode == 0, 'all hooks & zero-hardcode discovery')

    # 2. Firewall structures
    tbl = C['nft_table']
    pre = C['chain_prefix']
    nft_ok = run(['nft', 'list', 'table', 'inet', tbl]).returncode == 0
    report('nft-table', nft_ok, f'table inet {tbl}')
    ipt4_ok = run(['iptables', '-t', 'mangle', '-C', 'PREROUTING', '-j', pre + 'PRE4']).returncode == 0
    ipt6_ok = run(['ip6tables', '-t', 'mangle', '-C', 'PREROUTING', '-j', pre + 'PRE6']).returncode == 0
    report('tproxy-hooks', ipt4_ok and ipt6_ok, f'{pre}PRE4 + {pre}PRE6')

    # 3. No FLOWOFFLOAD & no stray utun
    fo_cnt = run(['iptables', '-S', 'FORWARD']).stdout.count('FLOWOFFLOAD')
    report('no-flow-offload', fo_cnt == 0, f'FLOWOFFLOAD rules={fo_cnt}')
    utun_gone = run(['ip', 'link', 'show', 'utun']).returncode != 0
    report('no-utun-conflict', utun_gone, 'pure TPROXY mode')

    # 4. DNS split & IPv6 mode check
    fake4 = ipaddress.ip_network(C['fake4'])
    agh_port = C['agh_port']
    rc_g, ips_g4 = dns_query('www.google.com', 1, agh_port)
    rc_g6, ips_g6 = dns_query('www.google.com', 28, agh_port)
    is_fake_g4 = bool(ips_g4) and all(ipaddress.ip_address(x) in fake4 for x in ips_g4)
    report('dns-foreign-v4-fakeip', rc_g == 0 and is_fake_g4, f'A={ips_g4}')
    if not C.get('ipv6_dns', False):
        report('dns-foreign-v6-filtered', rc_g6 == 0 and len(ips_g6) == 0, f'AAAA={ips_g6}')

    rc_cn, ips_cn4 = dns_query('www.baidu.com', 1, agh_port)
    is_real_cn4 = bool(ips_cn4) and all(ipaddress.ip_address(x) not in fake4 for x in ips_cn4)
    report('dns-domestic-v4-real', rc_cn == 0 and is_real_cn4, f'A={ips_cn4}')

    # 5. Live egress & foreign ICMP block
    c4 = run(['curl', '-4', '-sS', '--max-time', '10', 'https://api.ipify.org'])
    report('egress-foreign-v4', c4.returncode == 0 and bool(c4.stdout.strip()), f'ip={c4.stdout.strip()}')

    p_for4 = run(['ping', '-c', '1', '-W', '2', '1.1.1.1'])
    report('icmp-foreign-v4-blocked', p_for4.returncode != 0, '1.1.1.1 ping rejected')
    p_for6 = run(['ping6', '-c', '1', '-W', '2', '2606:4700:4700::1111'])
    report('icmp-foreign-v6-blocked', p_for6.returncode != 0, '2606:4700:4700::1111 ping6 rejected')
    p_cn4 = run(['ping', '-c', '1', '-W', '2', '223.5.5.5'])
    report('icmp-domestic-v4-pass', p_cn4.returncode == 0, '223.5.5.5 ping ok')

    # 6. Optional tcpdump check for zero outbound plaintext 53/853
    if args.pcap_check:
        lan_if = C['lan_if']
        lan4 = C['lan_cidr4'][0] if C.get('lan_cidr4') else '192.168.0.0/16'
        flt = f'(port 53 or port 853) and not (net {lan4}) and not (ip6 and net fe80::/10)'
        for net6 in C.get('lan_cidr6', []):
            flt += f' and not (ip6 and net {net6})'
        cap = run(['timeout', '6', 'tcpdump', '-i', lan_if, '-n', '-c', '5', flt], timeout=12)
        leaked_lines = [l for l in cap.stdout.splitlines() if l.strip()]
        report('pcap-zero-plaintext-dns', len(leaked_lines) == 0,
               '0 external 53/853 packets' if not leaked_lines else f'{len(leaked_lines)} packets captured')

    if failures:
        print(f'\nVERIFICATION FAILED ({len(failures)}): ' + ', '.join(failures), file=sys.stderr)
        return 1
    print('\nAMOC_GUARD_VERIFY_ALL_PASS')
    return 0


if __name__ == '__main__':
    sys.exit(main())
