#!/usr/bin/python3
"""Resolve proxy node endpoints exclusively via encrypted DoH and publish policy.json + /etc/hosts.

Zero hardcoded resolvers: DoH URLs are discovered dynamically by amoc_config from
MosDNS / OpenClash native UCI configuration.
"""
import argparse
import concurrent.futures
import fcntl
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import ssl
import struct
import subprocess
import time
import urllib.request

import amoc_config
from adaptive_common import R, addresses, extract, runtime, selected

C = amoc_config.cfg()


def atomic(p, data, mode=0o600):
    p = pathlib.Path(p)
    tmp = p.with_name(p.name + '.adapt-new')
    tmp.write_text(data)
    tmp.chmod(mode)
    os.replace(tmp, p)


def port_ranges(node):
    text = str(node['port']) + (',' + str(node['ports']) if node.get('ports') else '')
    ranges = []
    for p in re.split(r'[,;\s]+', text):
        if not p:
            continue
        a = p.split('-', 1)
        lo, hi = int(a[0]), int(a[-1])
        assert 1 <= lo <= hi <= 65535
        if (lo, hi) not in ranges:
            ranges.append((lo, hi))
    return ranges


def build_dns_wire(name, typ):
    return (struct.pack('!6H', 1873, 256, 1, 0, 0, 0)
            + b''.join(bytes([len(x)]) + x for x in name.encode('idna').split(b'.'))
            + bytes([0]) + struct.pack('!HH', typ, 1))


def query_doh(name, typ, doh_url):
    """RFC 8484 encrypted DNS-over-HTTPS query returning globally routable answers."""
    wire = build_dns_wire(name, typ)
    req = urllib.request.Request(
        doh_url,
        data=wire,
        headers={
            'Content-Type': 'application/dns-message',
            'Accept': 'application/dns-message',
        },
        method='POST',
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:
        data = resp.read()
    return addresses(data)


def main():
    parser = argparse.ArgumentParser(description='Sync OpenClash node endpoints into amoc-guard policy.')
    parser.add_argument('--source', help='Override profile YAML path')
    parser.add_argument('--stage', help='Write outputs to staging directory instead of live root')
    parser.add_argument('--refresh', action='store_true', help='Force firewall set refresh on --apply')
    parser.add_argument('--apply', action='store_true', help='Reapply firewall if policy or hooks drifted')
    args = parser.parse_args()

    R.mkdir(mode=0o700, exist_ok=True)
    with open(R / 'adaptive-sync.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        source = pathlib.Path(args.source).resolve() if args.source else selected()
        assert amoc_config.is_relative_to(source, C['openclash_config_dir']), \
            'source must live under ' + C['openclash_config_dir']
        input_hash = hashlib.sha256(source.read_bytes()).hexdigest()
        meta = extract(source)
        nodes = meta['nodes']
        assert nodes, 'no proxy definitions found in selected OpenClash profile'
        cache_path = R / C['cache_name']
        cache = json.loads(cache_path.read_text()) if cache_path.exists() else {}
        hosts = sorted(set(n['server'] for n in nodes if n.get('server')))
        doh_urls = list(C.get('doh_urls', []))
        assert doh_urls, 'no encrypted DoH upstreams discovered in MosDNS/OpenClash UCI'

        def resolve(host):
            try:
                return host, [str(ipaddress.ip_address(host))]
            except ValueError:
                pass
            old = cache.get(host, {})
            ips = []
            for url in doh_urls:
                for typ in (1, 28):
                    try:
                        ips += query_doh(host, typ, url)
                    except Exception:
                        pass
                if ips:
                    break
            if not ips:
                ips = old.get('ips', [])
            return host, sorted(set(ips), key=lambda s: (ipaddress.ip_address(s).version, s))

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            resolved = dict(pool.map(resolve, hosts))
        for host, ips in resolved.items():
            if ips:
                cache[host] = {'ips': ips, 'expires': time.time() + 900}

        endpoints = {}
        policy_nodes = []
        bootstrap = {}
        old_policy_path = R / C['policy_name']
        old_policy = json.loads(old_policy_path.read_text()) if old_policy_path.exists() else {}
        for n in old_policy.get('nodes', []):
            if n.get('name') and n.get('ip'):
                bootstrap[n['name']] = n['ip']
        for n in nodes:
            if not n.get('server') or not n.get('port'):
                continue
            ips = list(resolved.get(n['server'], []))
            old_ip = bootstrap.get(n['name'])
            if old_ip and old_ip not in ips:
                ips.append(old_ip)
            typ = str(n.get('type', '')).lower()
            net = str(n.get('network', '')).lower()
            udp_flag = str(n.get('udp', '')).lower()
            if typ in ('hysteria', 'hysteria2', 'tuic', 'wireguard', 'masque') or net in ('quic', 'kcp'):
                protocols = ['udp']
            elif typ == 'mieru':
                protocols = ['tcp', 'udp']
            else:
                protocols = ['tcp']
                if typ in ('ss', 'ssr') and udp_flag != 'false':
                    protocols.append('udp')
                elif typ == 'socks5' and udp_flag == 'true':
                    protocols.append('udp')
            ports = port_ranges(n)
            for ip in ips:
                parsed = ipaddress.ip_address(ip)
                assert not parsed.is_unspecified and not parsed.is_multicast and not parsed.is_loopback, \
                    'invalid node endpoint'
                for proto in protocols:
                    for lo, hi in ports:
                        endpoints[(ip, proto, lo, hi)] = {
                            'ip': ip, 'protocol': proto, 'port': lo, 'port_end': hi,
                        }
            policy_nodes.append({
                'name': n['name'], 'index': n['index'], 'type': typ,
                'server': n['server'], 'ip': ips[0] if ips else None,
                'ips': ips, 'port': int(n['port']), 'protocols': protocols,
            })

        active_runtime = runtime(source)
        rm = {}
        if active_runtime.is_file():
            rm = extract(active_runtime)
            assert int(rm['tproxy_port'] or 0) > 0 and int(rm['socks_port'] or rm['mixed_port'] or 0) > 0, \
                'selected runtime has no TPROXY/SOCKS listener'
            assert rm['system_hosts'] != 'false', 'selected runtime disables system hosts bootstrap'
            rm = {k: v for k, v in rm.items() if k not in ('nodes', 'auth', 'secret')}
            rm['fake4'] = str(ipaddress.ip_network(rm['fake4'], strict=False))
            rm['fake6'] = str(ipaddress.ip_network(rm['fake6'], strict=False))

        policy = {
            'source': str(source), 'source_sha256': input_hash,
            'nodes': policy_nodes, 'endpoints': list(endpoints.values()),
            'updated': time.time(),
            'unresolved_nodes': sum(not n['ips'] for n in policy_nodes),
        }

        hosts_path = pathlib.Path(C['hosts_file'])
        begin, end = C['bootstrap_begin'], C['bootstrap_end']
        original = hosts_path.read_text() if hosts_path.exists() else ''
        pattern = r'\n?' + re.escape(begin) + r'\n.*?' + re.escape(end) + r'\n?'
        base = re.sub(pattern, '\n', original, flags=re.S).rstrip() + '\n'
        existing = set()
        for line in base.splitlines():
            parts = line.split('#', 1)[0].split()
            if len(parts) > 1:
                existing.update(parts[1:])
        entries = []
        for host in hosts:
            try:
                ipaddress.ip_address(host)
                continue
            except ValueError:
                pass
            if host in existing:
                continue
            ips = resolved[host]
            use = list(dict.fromkeys(ip for ip in ips if ipaddress.ip_address(ip).version == 4))
            if not use:
                use = ips
            for ip in use:
                entries.append(ip + ' ' + host)
        hosts_text = base + begin + '\n' + '\n'.join(entries) + '\n' + end + '\n'

        old_rm_path = R / C['runtime_meta_name']
        old_rm = json.loads(old_rm_path.read_text()) if old_rm_path.exists() else None
        policy_changed = (
            old_policy.get('nodes') != policy_nodes
            or old_policy.get('endpoints') != policy['endpoints']
            or old_rm != rm
            or original != hosts_text
        )

        target = pathlib.Path(args.stage) if args.stage else R
        target.mkdir(exist_ok=True)
        atomic(target / C['cache_name'], json.dumps(cache))
        atomic(target / C['runtime_meta_name'], json.dumps(rm))
        atomic(target / C['policy_name'], json.dumps(policy))
        if args.stage:
            atomic(target / 'hosts.staged', hosts_text)
        elif original != hosts_text:
            atomic(hosts_path, hosts_text, 0o644)

        assert hashlib.sha256(source.read_bytes()).hexdigest() == input_hash, 'source YAML changed'
        firewall_reapplied = False
        if args.apply:
            need_fw = args.refresh or policy_changed
            if not need_fw:
                prefix = C['chain_prefix']
                checks = [
                    ['nft', 'list', 'table', 'inet', C['nft_table']],
                    ['iptables', '-w', '3', '-t', 'mangle', '-C', 'PREROUTING', '-j', prefix + 'PRE4'],
                ]
                fams = ['-4']
                if C.get('ipv6_supported', True):
                    checks.append(['ip6tables', '-w', '3', '-t', 'mangle', '-C', 'PREROUTING', '-j', prefix + 'PRE6'])
                    fams.append('-6')
                for cmd_args in checks:
                    if subprocess.run(cmd_args, capture_output=True).returncode != 0:
                        need_fw = True
                        break
                if not need_fw:
                    for fam in fams:
                        rtxt = subprocess.run(['ip', fam, 'rule'], capture_output=True, text=True).stdout
                        if 'fwmark ' + C['mark'] not in rtxt:
                            need_fw = True
                            break
            if need_fw:
                subprocess.run(['python3', C['entry_firewall'], '--refresh-sets'], check=True,
                               capture_output=True)
                firewall_reapplied = True
        print(json.dumps({
            'result': 'NODE_POLICY_STAGED' if args.stage else 'NODE_POLICY_SYNCED',
            'nodes': len(policy_nodes), 'endpoints': len(endpoints),
            'unresolved_nodes': policy['unresolved_nodes'],
            'doh_upstreams': len(doh_urls),
            'source_yaml_changed': False, 'runtime_yaml_changed': False,
            'policy_changed': policy_changed,
            'firewall_reapplied': firewall_reapplied,
            'udp_endpoints': sum(e['protocol'] == 'udp' for e in endpoints.values()),
            'ipv6_endpoints': sum(':' in e['ip'] for e in endpoints.values()),
        }))


if __name__ == '__main__':
    main()
