#!/usr/bin/python3
"""amoc-guard single source of truth configuration resolver.

Every path, port, mark, routing table, GID, set name, DNS upstream endpoint,
feature switch and CIDR used by amoc-guard is resolved here.
Resolution order per key:

    1. uci       /etc/config/amoc-guard   (explicit operator override)
    2. discover  live system state (OpenClash UCI, MosDNS UCI, network/dhcp UCI,
                 running Clash/Mihomo process, `ip addr` / `ip rule`, AdGuardHome.yaml)
    3. default   DEFAULTS below (structural defaults only — no personal/static IPs)

No other module in amoc-guard may hardcode policy literals: always import
`amoc_config` and read `cfg()[key]`.
"""
import functools
import ipaddress
import json
import pathlib
import re
import shutil
import subprocess
import sys
import urllib.parse

DEFAULTS = {
    # layout
    'root': '/etc/amoc-guard',
    'uci_pkg': 'amoc-guard',
    'lock_name': 'firewall.lock',
    'log_name': 'service.log',
    'policy_name': 'policy.json',
    'cache_name': 'adaptive-cache.json',
    'runtime_meta_name': 'adaptive_runtime.json',
    'nft_guard_name': 'nft_guard.py',
    'firewall_name': 'firewall.py',
    'rollback_name': 'rollback.py',
    'hosts_file': '/etc/hosts',
    'bootstrap_begin': '# BEGIN AMOC-GUARD NODE BOOTSTRAP',
    'bootstrap_end': '# END AMOC-GUARD NODE BOOTSTRAP',
    # policy constants (overridable via UCI)
    'mark': '0x162',
    'mask': '0xffffffff',
    'table_id': 354,
    'rule_pref': 10000,
    'tproxy_listen': '0.0.0.0',
    'default_proxy_port': 443,
    'dns_query_ports': [53],
    'dot_ports': [853],
    'quic_port': 443,
    'ntp_port': 123,
    'watch_interval': 5,
    'chain_prefix': 'AMOC_',
    'set_prefix': 'amoc_',
    'nft_table': 'amoc_guard',
    # nftables set names
    'nft_cn4_set': 'cn4',
    'nft_cn6_set': 'cn6',
    'nft_local4_set': 'local4',
    'nft_local6_set': 'local6',
    'nft_lan4_set': 'lan4',
    'nft_lan6_set': 'lan6',
    'nft_ep4_tcp_set': 'ep4_tcp',
    'nft_ep4_udp_set': 'ep4_udp',
    'nft_ep6_tcp_set': 'ep6_tcp',
    'nft_ep6_udp_set': 'ep6_udp',
    'nft_dns_up4_tcp_set': 'dns_up4_tcp',
    'nft_dns_up4_udp_set': 'dns_up4_udp',
    'nft_dns_up6_tcp_set': 'dns_up6_tcp',
    'nft_dns_up6_udp_set': 'dns_up6_udp',
    'nft_doh_block4_set': 'doh_block4',
    'nft_doh_block6_set': 'doh_block6',
    # RFC-defined non-public ranges
    'locals4': [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
        '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
        '224.0.0.0/4', '240.0.0.0/4',
    ],
    'locals6': ['::/128', '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8'],
    # Feature switches (discovered from OpenClash UCI unless overridden)
    'disable_udp_quic': False,
    'ipv6_enable': True,
    'ipv6_dns': False,
    'block_client_doh': True,
    'client_doh_block_ips': [],
    # Component structural defaults (used only when live discovery finds nothing)
    'openclash_dir': '/etc/openclash',
    'openclash_config_dir': '/etc/openclash/config',
    'proxy_port': 7892,
    'tproxy_port': 7895,
    'mixed_port': 7893,
    'socks_port': 7891,
    'http_port': 7890,
    'dns_port': 7874,
    'ctl_port': 9090,
    'fake4': '198.18.0.0/16',
    'fake6': 'fdfe:dcba:9876::/64',
    'clash_gid': 65534,
    'clash_bin': 'clash',
    'clash_bins': ['clash', 'clash_meta', 'mihomo'],
    'lan_if': 'br-lan',
    'lan_cidr4': [],
    'lan_cidr6': [],
    'agh_service': 'AdGuardHome',
    'agh_port': 53,
    'agh_web_port': 3000,
    'mosdns_port': 5335,
    'mosdns_api_port': 9091,
    'dnsmasq_port': 5337,
    'agh_config': '/etc/AdGuardHome.yaml',
    'ipv6_supported': True,
}

_uci_cache = {}


def _run(argv):
    return subprocess.run(argv, capture_output=True, text=True)


def uci_get(key):
    if key not in _uci_cache:
        p = _run(['uci', '-q', 'get', key])
        _uci_cache[key] = p.stdout.strip() if p.returncode == 0 else ''
    return _uci_cache[key]


def uci_list(key):
    raw = uci_get(key)
    if not raw:
        return []
    return [x.strip() for x in raw.split() if x.strip()]


def oc(key):
    return uci_get('openclash.config.' + key)


def ag_override(key):
    pkg = DEFAULTS['uci_pkg']
    return uci_get(f'{pkg}.@amoc-guard[0].{key}') or uci_get(f'{pkg}.main.{key}') or uci_get(f'{pkg}.{key}')


def _int(value, fallback):
    try:
        n = int(value)
        return n if n > 0 else fallback
    except (TypeError, ValueError):
        return fallback


def _bool(value, fallback):
    if value in ('1', 'true', 'True', True):
        return True
    if value in ('0', 'false', 'False', False):
        return False
    return fallback


def _net(value, fallback):
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except (TypeError, ValueError):
        return fallback


def is_relative_to(path, base):
    """Python 3.6+ compatible, symlink-safe path containment check."""
    try:
        pathlib.Path(path).resolve().relative_to(pathlib.Path(base).resolve())
        return True
    except ValueError:
        return False


def has_ipv6():
    """Return True only when kernel IPv6 stack and ip6tables are available."""
    return pathlib.Path('/proc/net/if_inet6').exists() and bool(shutil.which('ip6tables'))


def clash_pids():
    bins = list(DEFAULTS['clash_bins'])
    custom = ag_override('clash_bin')
    if custom and custom not in bins:
        bins.insert(0, custom)
    pids = []
    if shutil.which('pidof'):
        for b in bins:
            p = _run(['pidof', b])
            for pid in p.stdout.split():
                if pid.isdigit() and pid not in pids:
                    pids.append(pid)
    if pids:
        return pids
    # Fallback: scan /proc/*/comm when pidof is absent or binary was renamed
    proc = pathlib.Path('/proc')
    if proc.is_dir():
        for entry in proc.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                comm = (entry / 'comm').read_text().strip()
                if comm in bins or comm.startswith('clash') or comm.startswith('mihomo'):
                    pids.append(entry.name)
            except OSError:
                continue
    return pids


def clash_runtime_config():
    for pid in clash_pids():
        try:
            argv = pathlib.Path('/proc/' + pid + '/cmdline').read_bytes().split(b'\0')
            if b'-f' in argv:
                return argv[argv.index(b'-f') + 1].decode()
        except (OSError, ValueError):
            continue
    return ''


def clash_gid():
    for pid in clash_pids():
        try:
            for line in pathlib.Path('/proc/' + pid + '/status').read_text().splitlines():
                if line.startswith('Gid:'):
                    return int(line.split()[1])
        except (OSError, ValueError):
            continue
    return DEFAULTS['clash_gid']


def lan_ifname():
    explicit = uci_get('network.lan.device')
    if explicit:
        return explicit
    addr = uci_get('network.lan.ipaddr')
    if addr:
        for line in _run(['ip', '-o', '-4', 'addr', 'show', 'scope', 'global']).stdout.splitlines():
            fields = line.split()
            if len(fields) > 3 and fields[3].split('/')[0] == addr:
                return fields[1]
    if uci_get('network.lan.type') == 'bridge':
        return 'br-lan'
    return uci_get('network.lan.ifname') or DEFAULTS['lan_if']


def lan_networks(family):
    flag = '-6' if family == 6 else '-4'
    out = _run(['ip', flag, '-o', 'addr', 'show', 'dev', lan_ifname(), 'scope', 'global']).stdout
    nets = []
    for line in out.splitlines():
        try:
            iface = ipaddress.ip_interface(line.split()[3])
        except (ValueError, IndexError):
            continue
        if iface.ip.is_loopback:
            continue
        if family == 6 and iface.ip.is_link_local:
            continue
        net = str(iface.network)
        if net not in nets:
            nets.append(net)
    return nets


def lan_static():
    addr = uci_get('network.lan.ipaddr')
    mask = uci_get('network.lan.netmask')
    if not addr:
        return []
    if not mask:
        try:
            return [str(ipaddress.ip_network(addr + '/24', strict=False))]
        except ValueError:
            return []
    try:
        return [str(ipaddress.ip_interface(addr + '/' + mask).network)]
    except ValueError:
        return []


def mark_table_from_rules():
    mark = ag_override('mark') or DEFAULTS['mark']
    for line in _run(['ip', 'rule']).stdout.splitlines():
        m = re.search(r'fwmark ' + re.escape(mark) + r'\S* lookup (\d+)', line)
        if m:
            return int(m.group(1))
    return None


def agh_service_name():
    for name in ('AdGuardHome', 'adguardhome'):
        if pathlib.Path('/etc/init.d/' + name).exists():
            return name
    return DEFAULTS['agh_service']


def agh_config_path():
    for key in ('AdGuardHome.AdGuardHome.configpath', 'adguardhome.config.config_file'):
        val = uci_get(key)
        if val:
            return val
    for candidate in ('/etc/AdGuardHome.yaml', '/etc/adguardhome.yaml', '/etc/adguardhome/adguardhome.yaml'):
        if pathlib.Path(candidate).is_file():
            return candidate
    return DEFAULTS['agh_config']


def agh_listen_ports(cfg_path):
    try:
        text = pathlib.Path(cfg_path).read_text()
    except OSError:
        return []
    # Prefer the port inside the top-level `dns:` section so `http:`/`tls:` ports never shadow it
    m_dns = re.search(r'^dns:\s*\n((?:[ \t]+.*\n|\n)*)', text, re.M)
    if m_dns:
        ports = [int(m.group(1)) for m in re.finditer(r'^[ \t]+port:\s*(\d+)', m_dns.group(1), re.M)]
        if ports:
            return ports
    return [int(m.group(1)) for m in re.finditer(r'^  port:\s*(\d+)', text, re.M)]


def parse_dns_endpoint(spec, default_scheme=''):
    """Parse a DNS upstream URI/spec into structured IP-literal endpoint dicts."""
    spec = (spec or '').strip().split('#', 1)[0].strip()
    if not spec:
        return []
    if '://' not in spec and default_scheme:
        spec = default_scheme + '://' + spec
    scheme = ''
    host = spec
    port = None
    url = None
    if '://' in spec:
        u = urllib.parse.urlsplit(spec)
        scheme = u.scheme.lower()
        host = u.hostname or ''
        port = u.port
        if scheme == 'https':
            url = spec
    else:
        if host.startswith('[') and ']' in host:
            h, _, rest = host[1:].partition(']')
            host = h
            if rest.startswith(':') and rest[1:].isdigit():
                port = int(rest[1:])
        elif host.count(':') == 1:
            h, p = host.rsplit(':', 1)
            if p.isdigit():
                host, port = h, int(p)
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return []
    if ip_obj.is_loopback or ip_obj.is_unspecified:
        return []
    ip_str = str(ip_obj)
    fam = ip_obj.version
    if scheme == 'https':
        return [{'ip': ip_str, 'family': fam, 'proto': 'tcp', 'port': port or 443, 'url': url}]
    if scheme == 'h3':
        return [{'ip': ip_str, 'family': fam, 'proto': 'udp', 'port': port or 443, 'url': None}]
    if scheme == 'tls':
        return [{'ip': ip_str, 'family': fam, 'proto': 'tcp', 'port': port or 853, 'url': None}]
    if scheme == 'quic':
        return [{'ip': ip_str, 'family': fam, 'proto': 'udp', 'port': port or 853, 'url': None}]
    if scheme == 'tcp':
        return [{'ip': ip_str, 'family': fam, 'proto': 'tcp', 'port': port or 53, 'url': None}]
    return [{'ip': ip_str, 'family': fam, 'proto': 'udp', 'port': port or 53, 'url': None}]


def discover_dns_upstreams():
    """Dynamically discover domestic/bootstrap DNS upstreams from MosDNS + OpenClash UCI."""
    entries = []
    if uci_get('mosdns.config.custom_local_dns') == '1':
        for spec in uci_list('mosdns.config.local_dns'):
            entries.extend(parse_dns_endpoint(spec))

    raw = _run(['uci', '-q', 'show', 'openclash']).stdout
    sections = {}
    for line in raw.splitlines():
        m = re.match(r"^openclash\.@dns_servers\[(\d+)\]\.([^=]+)='(.*)'$", line)
        if m:
            idx, key, val = int(m.group(1)), m.group(2), m.group(3)
            sections.setdefault(idx, {})[key] = val
    scheme_map = {'https': 'https', 'tls': 'tls', 'quic': 'quic', 'tcp': 'tcp', 'udp': 'udp'}
    for sec in sections.values():
        if sec.get('enabled') != '1':
            continue
        is_direct = (sec.get('group') == 'default'
                     or sec.get('node_resolve') == '1'
                     or sec.get('direct_nameserver') == '1')
        if not is_direct:
            continue
        typ = sec.get('type', 'udp')
        ip_val = sec.get('ip', '')
        port_val = sec.get('port', '')
        if port_val and '/' in ip_val:
            h, path = ip_val.split('/', 1)
            ip_val = f'{h}:{port_val}/{path}'
        elif port_val:
            ip_val = f'{ip_val}:{port_val}'
        parsed = parse_dns_endpoint(ip_val, scheme_map.get(typ, ''))
        entries.extend(parsed)
        if typ == 'https' and sec.get('http3') == '1':
            for item in parsed:
                entries.append({**item, 'proto': 'udp', 'url': None})

    seen = set()
    uniq = []
    for e in entries:
        key = (e['ip'], e['proto'], e['port'])
        if key not in seen:
            seen.add(key)
            uniq.append(e)
    return uniq


def resolve():
    d = dict(DEFAULTS)
    src = {}

    def take(key, value, origin):
        if value in (None, '', [], ()):
            return
        d[key] = value
        src[key] = origin

    def take_bool(key, value, origin):
        if value is None:
            return
        d[key] = bool(value)
        src[key] = origin

    # --- 1. operator overrides first ---------------------------------------
    explicit_root = ag_override('root')
    root = explicit_root or d['root']
    d['root'] = root
    src['root'] = 'uci' if explicit_root else 'default'
    for key in ('mark', 'mask', 'table_id', 'rule_pref', 'tproxy_listen',
                'default_proxy_port', 'watch_interval', 'chain_prefix',
                'set_prefix', 'nft_table', 'hosts_file', 'bootstrap_begin',
                'bootstrap_end', 'clash_gid', 'clash_bin', 'lan_if',
                'locals4', 'locals6', 'client_doh_block_ips',
                'disable_udp_quic', 'ipv6_enable', 'block_client_doh'):
        value = ag_override(key)
        if value:
            coerced = _coerce(key, value)
            if isinstance(coerced, bool):
                take_bool(key, coerced, 'override')
            else:
                take(key, coerced, 'override')

    # --- 2. live discovery -------------------------------------------------
    oc_cfg = uci_get('openclash.config.config_path')
    if oc_cfg:
        cfg_path = pathlib.Path(oc_cfg)
        take('proxy_source', str(cfg_path), 'discover')
        take('openclash_config_dir', str(cfg_path.parent), 'discover')
        take('openclash_dir', str(cfg_path.parent.parent), 'discover')
    runtime = clash_runtime_config()
    if runtime:
        take('openclash_runtime', runtime, 'discover')
    take('proxy_port', _int(oc('proxy_port'), None), 'discover')
    take('tproxy_port', _int(oc('tproxy_port'), None), 'discover')
    take('mixed_port', _int(oc('mixed_port'), None), 'discover')
    take('socks_port', _int(oc('socks_port'), None), 'discover')
    take('http_port', _int(oc('http_port'), None), 'discover')
    take('dns_port', _int(oc('dns_port'), None), 'discover')
    take('ctl_port', _int(oc('cn_port'), None), 'discover')
    take('fake4', _net(oc('fakeip_range'), None), 'discover')
    take('fake6', _net(oc('fakeip_range6'), None), 'discover')
    if src.get('disable_udp_quic') != 'override' and oc('disable_udp_quic') != '':
        take_bool('disable_udp_quic', _bool(oc('disable_udp_quic'), False), 'discover')
    if src.get('ipv6_enable') != 'override' and oc('ipv6_enable') != '':
        take_bool('ipv6_enable', _bool(oc('ipv6_enable'), True), 'discover')
    if oc('ipv6_dns') != '':
        take_bool('ipv6_dns', _bool(oc('ipv6_dns'), False), 'discover')

    take('clash_gid', clash_gid(), 'discover')
    take('lan_if', lan_ifname(), 'discover')
    take_bool('ipv6_supported', has_ipv6(), 'discover')
    nets4 = lan_networks(4) or lan_static()
    nets6 = lan_networks(6) if d['ipv6_supported'] else []
    take('lan_cidr4', nets4, 'discover')
    d['lan_cidr6'] = nets6
    src['lan_cidr6'] = 'discover'

    take('mosdns_port', _int(uci_get('mosdns.config.listen_port'), None), 'discover')
    take('mosdns_api_port', _int(uci_get('mosdns.config.listen_port_api'), None), 'discover')
    take('dnsmasq_port', _int(uci_get('dhcp.@dnsmasq[0].port'), None), 'discover')

    take('agh_service', agh_service_name(), 'discover')
    agh_cfg = agh_config_path()
    take('agh_config', agh_cfg, 'discover')
    agh_ports = agh_listen_ports(agh_cfg)
    if agh_ports:
        take('agh_port', agh_ports[0], 'discover')
    agh_web = re.search(r'^\s*address:\s*\S+:(\d+)', _read(agh_cfg), re.M)
    if agh_web:
        take('agh_web_port', int(agh_web.group(1)), 'discover')
    table = mark_table_from_rules()
    if table:
        take('table_id', table, 'discover')

    dns_ups = discover_dns_upstreams()
    d['dns_upstreams'] = dns_ups
    src['dns_upstreams'] = 'discover'
    d['doh_urls'] = _uniq([e['url'] for e in dns_ups if e.get('url')])
    src['doh_urls'] = 'discover'

    doh_block_raw = _uniq(
        [e['ip'] for e in dns_ups if e['port'] == d['quic_port']]
        + list(d.get('client_doh_block_ips', []))
    )
    d['client_doh_block_v4'] = [x for x in doh_block_raw if ':' not in x]
    d['client_doh_block_v6'] = [x for x in doh_block_raw if ':' in x]
    src['client_doh_block_v4'] = 'discover'
    src['client_doh_block_v6'] = 'discover'

    # --- 3. derived names / paths ------------------------------------------
    rootp = pathlib.Path(d['root'])
    pre = d['set_prefix']
    d['set_cn4'] = pre + 'cn4'
    d['set_cn6'] = pre + 'cn6'
    d['set_nodes4'] = pre + 'nodes4'
    d['set_endpoints4'] = pre + 'endpoints4'
    d['set_endpoints6'] = pre + 'endpoints6'
    d['set_dns_up4'] = pre + 'dns_up4'
    d['set_dns_up6'] = pre + 'dns_up6'
    d['set_doh_block4'] = pre + 'doh_block4'
    d['set_doh_block6'] = pre + 'doh_block6'
    d['lock_file'] = str(rootp / d['lock_name'])
    d['log_file'] = str(rootp / d['log_name'])
    d['policy_file'] = str(rootp / d['policy_name'])
    d['cache_file'] = str(rootp / d['cache_name'])
    d['runtime_meta_file'] = str(rootp / d['runtime_meta_name'])
    d['entry_nft_guard'] = str(rootp / d['nft_guard_name'])
    d['entry_firewall'] = str(rootp / d['firewall_name'])
    d['entry_rollback'] = str(rootp / d['rollback_name'])
    d['mark_spec'] = '%s/%s' % (d['mark'], d['mask'])
    d['setup_cn4'] = str(pathlib.Path(d['openclash_dir']) / 'china_ip_route.ipset')
    d['setup_cn6'] = str(pathlib.Path(d['openclash_dir']) / 'china_ip6_route.ipset')
    d['plugin_cn4_set'] = 'china_ip_route'
    d['plugin_cn6_set'] = 'china_ip6_route'
    d['mgmt_tcp_ports'] = _uniq([
        d['agh_port'], d['mosdns_port'], d['dnsmasq_port'], d['dns_port'],
        d['http_port'], d['socks_port'], d['proxy_port'], d['mixed_port'],
        d['tproxy_port'], d['ctl_port'], d['mosdns_api_port'], d['agh_web_port'],
    ])
    d['mgmt_udp_ports'] = _uniq([
        d['agh_port'], d['mosdns_port'], d['dnsmasq_port'], d['dns_port'],
        d['socks_port'], d['mixed_port'], d['tproxy_port'],
    ])
    d['_source'] = src
    return d


def _uniq(seq):
    out = []
    for item in seq:
        if item and item not in out:
            out.append(item)
    return out


def _read(path):
    try:
        return pathlib.Path(path).read_text()
    except OSError:
        return ''


def _coerce(key, value):
    if key in ('table_id', 'rule_pref', 'default_proxy_port', 'watch_interval', 'clash_gid'):
        return _int(value, DEFAULTS[key])
    if key in ('disable_udp_quic', 'ipv6_enable', 'block_client_doh'):
        return _bool(value, DEFAULTS[key])
    if key in ('locals4', 'locals6', 'client_doh_block_ips'):
        return [x.strip() for x in value.split(',') if x.strip()]
    return value


@functools.lru_cache(maxsize=1)
def cfg():
    return resolve()


def audit():
    c = cfg()
    root = pathlib.Path(c['root'])
    checks = []

    def check(name, ok, detail=''):
        checks.append((name, bool(ok), detail))

    check('root-present', root.is_dir(), str(root))
    check('enabled-flag', (root / 'enabled').exists(), str(root / 'enabled'))
    check('hook-executable', (root / 'firewall-hook.sh').exists(), str(root / 'firewall-hook.sh'))

    fw_include = uci_get('firewall.amoc_guard.path')
    check('firewall-include', fw_include == str(root / 'firewall-hook.sh'),
          fw_include or '(not registered)')

    hook = pathlib.Path('/etc/openclash/custom/openclash_custom_firewall_rules.sh')
    if hook.exists():
        body = hook.read_text()
        resolves = 'amoc-guard' in body
        points_here = str(root / 'firewall-hook.sh') in body
        check('openclash-hook', resolves or points_here,
              'resolves-from-uci' if resolves else ('absolute' if points_here else 'unbound'))
    else:
        check('openclash-hook', False, 'missing')

    check('hotplug', pathlib.Path('/etc/hotplug.d/iface/99-amoc-guard').exists(), '')
    check('boot-link', any(pathlib.Path('/etc/rc.d').glob('S*amoc-guard')), '')
    check('doh-upstreams', len(c.get('doh_urls', [])) > 0, ','.join(c.get('doh_urls', [])))
    check('lan-cidr4', len(c.get('lan_cidr4', [])) > 0, ','.join(c.get('lan_cidr4', [])))

    for name, ok, detail in checks:
        print('%-18s %-4s %s' % (name, 'OK' if ok else 'FAIL', detail))

    fallback = sorted(k for k, v in c.get('_source', {}).items() if v == 'default')
    print('keys=%d fallback-to-default=%s' % (len(c), ','.join(fallback) if fallback else 'none'))
    return 0 if all(ok for _, ok, _ in checks) else 1


def main(argv):
    c = cfg()
    if '--audit' in argv:
        return audit()
    if '--get' in argv:
        key = argv[argv.index('--get') + 1]
        print(c[key])
        return 0
    if '--json' in argv:
        print(json.dumps({k: v for k, v in c.items()}, ensure_ascii=False, indent=1, sort_keys=True))
        return 0
    for key in sorted(c):
        print('%s=%s' % (key, c[key]))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
