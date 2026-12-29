#!/usr/bin/python3
"""Comprehensive post-deployment anti-leak & split-routing verifier for amoc-guard."""
import argparse
import ipaddress
import pathlib
import re
import shutil
import socket
import struct
import subprocess
import sys
import urllib.request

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


def dns_query(name, typ, port, host='127.0.0.1'):
    pkt = struct.pack('!6H', 0x5678, 0x0100, 1, 0, 0, 0)
    for part in name.split('.'):
        b = part.encode()
        pkt += bytes([len(b)]) + b
    pkt += b'\x00' + struct.pack('!HH', typ, 1)
    family = socket.AF_INET6 if ':' in host else socket.AF_INET
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.settimeout(5)
    try:
        s.sendto(pkt, (host, port))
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
    ipv6_ok = bool(C.get('ipv6_supported', True))
    nft_ok = run(['nft', 'list', 'table', 'inet', tbl]).returncode == 0
    report('nft-table', nft_ok, f'table inet {tbl}')
    ipt4_ok = run(['iptables', '-t', 'mangle', '-C', 'PREROUTING', '-j', pre + 'PRE4']).returncode == 0
    ipt6_ok = (run(['ip6tables', '-t', 'mangle', '-C', 'PREROUTING', '-j', pre + 'PRE6']).returncode == 0) if ipv6_ok else True
    report('tproxy-hooks', ipt4_ok and ipt6_ok, f'{pre}PRE4' + (f' + {pre}PRE6' if ipv6_ok else ' (ipv4-only)'))

    # 3. No FLOWOFFLOAD (iptables, fw4 nftables, UCI firewall & turboacc) & no stray utun
    fo_ipt = run(['iptables', '-S', 'FORWARD']).stdout.count('FLOWOFFLOAD')
    fo_nft = run(['nft', 'list', 'flowtables']).stdout.count('flowtable ')
    fo_uci = run(['uci', '-q', 'get', 'firewall.@defaults[0].flow_offloading']).stdout.strip()
    ta_sw = run(['uci', '-q', 'get', 'turboacc.config.sw_flow']).stdout.strip()
    ta_hw = run(['uci', '-q', 'get', 'turboacc.config.hw_flow']).stdout.strip()
    ta_sfe = run(['uci', '-q', 'get', 'turboacc.config.sfe_flow']).stdout.strip()
    ta_ok = (ta_sw != '1' and ta_hw != '1' and ta_sfe != '1')
    report('no-flow-offload', fo_ipt == 0 and fo_nft == 0 and fo_uci != '1' and ta_ok,
           f'iptables={fo_ipt} nft_flowtables={fo_nft} uci={fo_uci or "0"} turboacc={ta_sw or "0"}/{ta_hw or "0"}/{ta_sfe or "0"}')
    utun_gone = run(['ip', 'link', 'show', 'utun']).returncode != 0
    report('no-utun-conflict', utun_gone, 'pure TPROXY mode')

    # 3b. Bypass-gateway hygiene: prevent dual IPv6 RA storms and PPPoE PMTU blackholes
    lan_gw = run(['uci', '-q', 'get', 'network.lan.gateway']).stdout.strip()
    if lan_gw:
        lan_ra = run(['uci', '-q', 'get', 'dhcp.lan.ra']).stdout.strip()
        report('no-dual-ra-conflict', lan_ra in ('', 'disabled'),
               f'bypass-gw={lan_gw} dhcp.lan.ra={lan_ra or "unset"}')
        fw_show = run(['uci', '-q', 'show', 'firewall']).stdout
        lan_zone = ''
        for line in fw_show.splitlines():
            m = re.match(r"^firewall\.([^.]+)\.name='lan'$", line)
            if m:
                lan_zone = m.group(1)
                break
        if lan_zone:
            mtu_fix = run(['uci', '-q', 'get', f'firewall.{lan_zone}.mtu_fix']).stdout.strip()
            report('lan-mtu-fix', mtu_fix == '1', f'firewall.{lan_zone}.mtu_fix={mtu_fix or "0"}')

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

    if ipv6_ok and C.get('ipv6_enable', True):
        try:
            rc_v6_listen, ips_v6_listen = dns_query('www.baidu.com', 1, agh_port, host='::1')
            report('dns-agh-ipv6-listen', rc_v6_listen == 0 and bool(ips_v6_listen),
                   f'[::1]:{agh_port} A={ips_v6_listen}')
        except Exception as exc:
            report('dns-agh-ipv6-listen', False, f'[::1]:{agh_port} unreachable ({exc})')

    # 5. Live egress & foreign ICMP block (works with or without curl/ping6)
    egress_ip = ''
    if shutil.which('curl'):
        c4 = run(['curl', '-4', '-sS', '--max-time', '10', 'https://api.ipify.org'])
        if c4.returncode == 0:
            egress_ip = c4.stdout.strip()
    if not egress_ip:
        try:
            with urllib.request.urlopen('https://api.ipify.org', timeout=10) as r:
                egress_ip = r.read().decode().strip()
        except Exception:
            egress_ip = ''
    report('egress-foreign-v4', bool(egress_ip), f'ip={egress_ip or "(failed)"}')

    p_for4 = run(['ping', '-c', '1', '-W', '2', '1.1.1.1'])
    report('icmp-foreign-v4-blocked', p_for4.returncode != 0, '1.1.1.1 ping rejected')
    if ipv6_ok:
        ping6_cmd = ['ping6', '-c', '1', '-W', '2', '2606:4700:4700::1111'] if shutil.which('ping6') \
            else ['ping', '-6', '-c', '1', '-W', '2', '2606:4700:4700::1111']
        p_for6 = run(ping6_cmd)
        report('icmp-foreign-v6-blocked', p_for6.returncode != 0, '2606:4700:4700::1111 ping6 rejected')
    p_cn4 = run(['ping', '-c', '1', '-W', '2', '223.5.5.5'])
    report('icmp-domestic-v4-pass', p_cn4.returncode == 0, '223.5.5.5 ping ok')

    # 6. Optional tcpdump check for zero outbound plaintext 53/853 (Python-native timeout)
    if args.pcap_check:
        if not shutil.which('tcpdump'):
            report('pcap-zero-plaintext-dns', False, 'tcpdump not installed')
        else:
            lan_if = C['lan_if']
            lan4 = C['lan_cidr4'][0] if C.get('lan_cidr4') else '192.168.0.0/16'
            flt = f'(port 53 or port 853) and not (net {lan4}) and not (ip6 and net fe80::/10)'
            for net6 in C.get('lan_cidr6', []):
                flt += f' and not (ip6 and net {net6})'
            try:
                cap = subprocess.run(['tcpdump', '-i', lan_if, '-n', '-c', '5', flt],
                                     capture_output=True, text=True, timeout=6)
                out_text = cap.stdout
            except subprocess.TimeoutExpired as exc:
                out_text = (exc.stdout.decode(errors='replace') if isinstance(exc.stdout, bytes) else (exc.stdout or ''))
            leaked_lines = [l for l in out_text.splitlines() if l.strip()]
            report('pcap-zero-plaintext-dns', len(leaked_lines) == 0,
                   '0 external 53/853 packets' if not leaked_lines else f'{len(leaked_lines)} packets captured')

    if failures:
        print(f'\nVERIFICATION FAILED ({len(failures)}): ' + ', '.join(failures), file=sys.stderr)
        return 1
    print('\nAMOC_GUARD_VERIFY_ALL_PASS')
    return 0


if __name__ == '__main__':
    sys.exit(main())
