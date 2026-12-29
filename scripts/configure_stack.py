#!/usr/bin/python3
"""Native UCI/YAML configurator for AdGuardHome + MosDNS + OpenClash + OpenWrt firewall.

Strictly honors decoupling:
  - OpenClash: native UCI (`openclash.config.*`, `openclash.@dns_servers[]`,
    `openclash.@authentication[]`) + native custom rule/sniffer templates.
    Never modifies user subscription YAMLs or injects overwrite script hacks.
  - MosDNS: native UCI (`/etc/config/mosdns`) + `/etc/mosdns/rule/{whitelist,greylist}.txt`.
  - AdGuardHome: native `/etc/AdGuardHome.yaml` (via Ruby YAML to avoid extra Python deps).
  - OpenWrt firewall/network: native UCI (`firewall.@defaults[0].flow_offloading`,
    `turboacc.config.{sw_flow,hw_flow,sfe_flow}`, LAN zone `mtu_fix`, and bypass-gateway
    `dhcp.lan.{ra,dhcpv6,ndp}`).
"""
import argparse
import pathlib
import re
import secrets
import shutil
import string
import subprocess
import sys
import urllib.parse


def run(argv, check=True, dry=False):
    if dry:
        print('[dry-run]', ' '.join(argv))
        return subprocess.CompletedProcess(argv, 0, '', '')
    p = subprocess.run(argv, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"Command failed ({' '.join(argv)}): {p.stderr.strip()}")
    return p


def uci_get(key):
    p = subprocess.run(['uci', '-q', 'get', key], capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else ''


def rand_secret(length=20):
    alphabet = string.ascii_letters + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(length))


def parse_doh_for_openclash(url):
    """Convert https://223.5.5.5/dns-query -> (type, ip_and_path, port)."""
    u = urllib.parse.urlsplit(url.strip())
    scheme = (u.scheme or 'https').lower()
    host = u.hostname or ''
    if ':' in host and not host.startswith('['):
        host = f'[{host}]'
    path = u.path.lstrip('/')
    ip_field = f'{host}/{path}' if path else host
    port = str(u.port) if u.port else ''
    return scheme, ip_field, port


def configure_mosdns(cn_dohs, ipv6_mode, templates_dir, dry=False):
    run(['uci', 'set', 'mosdns.config.custom_local_dns=1'], dry=dry)
    run(['uci', '-q', 'delete', 'mosdns.config.local_dns'], check=False, dry=dry)
    for url in cn_dohs:
        run(['uci', 'add_list', f'mosdns.config.local_dns={url}'], dry=dry)
    # Use first domestic DoH IP as bootstrap fallback
    first_host = urllib.parse.urlsplit(cn_dohs[0]).hostname or ''
    if first_host:
        run(['uci', 'set', f'mosdns.config.bootstrap_dns={first_host}'], dry=dry)
    prefer_v4 = '1' if ipv6_mode in ('cn-only', 'disable') else '0'
    run(['uci', 'set', f'mosdns.config.prefer_ipv4={prefer_v4}'], dry=dry)
    run(['uci', 'commit', 'mosdns'], dry=dry)

    # Sync MosDNS whitelist (clean, zero proxy node domains) and merge greylist
    wl_src = templates_dir / 'mosdns_whitelist.txt'
    gl_src = templates_dir / 'mosdns_greylist.txt'
    rule_dir = pathlib.Path('/etc/mosdns/rule')
    if not dry and rule_dir.is_dir():
        if wl_src.is_file():
            shutil.copy2(wl_src, rule_dir / 'whitelist.txt')
        if gl_src.is_file():
            gl_dst = rule_dir / 'greylist.txt'
            existing = [l.strip() for l in gl_dst.read_text().splitlines() if l.strip()] if gl_dst.exists() else []
            for line in gl_src.read_text().splitlines():
                line = line.strip()
                if line and not line.startswith('#') and line not in existing:
                    existing.append(line)
            gl_dst.write_text('\n'.join(existing) + '\n')


def configure_openclash(cn_dohs, remote_dohs, ipv6_mode, disable_quic, enable_proxy_auth,
                        rotate_dash_pass, templates_dir, dry=False):
    creds = {}
    run(['uci', 'set', 'openclash.config.en_mode=fake-ip'], dry=dry)
    run(['uci', 'set', 'openclash.config.enable_udp_proxy=1'], dry=dry)
    run(['uci', 'set', 'openclash.config.enable_custom_dns=1'], dry=dry)
    run(['uci', 'set', 'openclash.config.enable_respect_rules=1'], dry=dry)
    run(['uci', 'set', 'openclash.config.enable_custom_clash_rules=1'], dry=dry)
    run(['uci', 'set', 'openclash.config.enable_meta_sniffer=1'], dry=dry)
    run(['uci', 'set', 'openclash.config.enable_meta_sniffer_pure_ip=1'], dry=dry)
    run(['uci', 'set', 'openclash.config.enable_meta_sniffer_custom=1'], dry=dry)
    run(['uci', 'set', 'openclash.config.china_ip_route=1'], dry=dry)
    run(['uci', 'set', f"openclash.config.china_ip6_route={'0' if ipv6_mode == 'disable' else '1'}"], dry=dry)
    run(['uci', 'set', f"openclash.config.disable_udp_quic={'1' if disable_quic else '0'}"], dry=dry)

    if ipv6_mode == 'disable':
        run(['uci', 'set', 'openclash.config.ipv6_enable=0'], dry=dry)
        run(['uci', 'set', 'openclash.config.ipv6_dns=0'], dry=dry)
    elif ipv6_mode == 'cn-only':
        run(['uci', 'set', 'openclash.config.ipv6_enable=1'], dry=dry)
        run(['uci', 'set', 'openclash.config.ipv6_mode=0'], dry=dry)
        run(['uci', 'set', 'openclash.config.ipv6_dns=0'], dry=dry)
    else:
        run(['uci', 'set', 'openclash.config.ipv6_enable=1'], dry=dry)
        run(['uci', 'set', 'openclash.config.ipv6_mode=0'], dry=dry)
        run(['uci', 'set', 'openclash.config.ipv6_dns=1'], dry=dry)

    if rotate_dash_pass:
        dash_pass = rand_secret(20)
        creds['dashboard_password'] = dash_pass
        run(['uci', 'set', f'openclash.config.dashboard_password={dash_pass}'], dry=dry)

    if enable_proxy_auth:
        user = 'ocproxy'
        pw = rand_secret(20)
        creds['proxy_auth'] = f'{user}:{pw}'
        if not dry:
            if subprocess.run(['uci', '-q', 'get', 'openclash.@authentication[0]'],
                              capture_output=True).returncode != 0:
                run(['uci', 'add', 'openclash', 'authentication'])
        run(['uci', 'set', 'openclash.@authentication[0].enabled=1'], dry=dry)
        run(['uci', 'set', f'openclash.@authentication[0].username={user}'], dry=dry)
        run(['uci', 'set', f'openclash.@authentication[0].password={pw}'], dry=dry)

    # Rebuild dns_servers cleanly via OpenClash native UCI
    if not dry:
        while subprocess.run(['uci', '-q', 'delete', 'openclash.@dns_servers[0]'],
                             capture_output=True).returncode == 0:
            pass

    def add_dns(group, url, node_resolve='0', direct_ns='0'):
        typ, ip_field, port = parse_doh_for_openclash(url)
        if dry:
            print(f'[dry-run] openclash dns_servers group={group} type={typ} ip={ip_field} node={node_resolve} direct={direct_ns}')
            return
        sec = run(['uci', 'add', 'openclash', 'dns_servers']).stdout.strip()
        opts = {
            'enabled': '1',
            'group': group,
            'type': typ,
            'ip': ip_field,
            'interface': 'Disable',
            'specific_group': 'Disable',
            'node_resolve': node_resolve,
            'direct_nameserver': direct_ns,
            'http3': '0',
            'skip_cert_verify': '0',
            'ecs_override': '0',
            'disable_ipv4': '0',
            'disable_ipv6': '0',
        }
        if port:
            opts['port'] = port
        for k, v in opts.items():
            run(['uci', 'set', f'openclash.{sec}.{k}={v}'])

    for url in cn_dohs:
        add_dns('default', url, node_resolve='1', direct_ns='1')
    for url in remote_dohs:
        add_dns('nameserver', url, node_resolve='0', direct_ns='0')

    run(['uci', 'commit', 'openclash'], dry=dry)

    # Deploy universal subscription-agnostic custom rules & sniffer templates
    custom_dir = pathlib.Path('/etc/openclash/custom')
    if not dry and custom_dir.is_dir():
        shutil.copy2(templates_dir / 'openclash_custom_rules.list', custom_dir / 'openclash_custom_rules.list')
        shutil.copy2(templates_dir / 'openclash_custom_sniffer.yaml', custom_dir / 'openclash_custom_sniffer.yaml')
    return creds


def discover_agh_config():
    for key in ('AdGuardHome.AdGuardHome.configpath', 'adguardhome.config.config_file'):
        val = uci_get(key)
        if val:
            return val
    for candidate in ('/etc/AdGuardHome.yaml', '/etc/adguardhome.yaml', '/etc/adguardhome/adguardhome.yaml'):
        if pathlib.Path(candidate).is_file():
            return candidate
    return '/etc/AdGuardHome.yaml'


def desired_agh_bind_hosts(current, ipv6_mode='cn-only'):
    """Return updated AdGuardHome dns.bind_hosts enabling IPv6 dual-stack when IPv6 is active.

    Preserves custom user-pinned addresses; upgrades default ['0.0.0.0'] or unset bind_hosts
    to ['0.0.0.0', '::'] when ipv6_mode != 'disable' so LAN clients can reach AdGuardHome via
    the bypass router's permanent link-local IPv6 address (fe80::...) advertised in RA RDNSS.
    """
    hosts = [str(x).strip() for x in (current or []) if str(x).strip()]
    if ipv6_mode != 'disable':
        if not hosts:
            return ['0.0.0.0', '::']
        if '0.0.0.0' in hosts and '::' not in hosts:
            hosts.append('::')
    return hosts


def configure_adguardhome(ipv6_mode='cn-only', dry=False):
    agh_cfg = discover_agh_config()
    mosdns_port = uci_get('mosdns.config.listen_port') or '5335'
    if dry:
        bind_note = ', bind_hosts+=["::"]' if ipv6_mode != 'disable' else ''
        print(f'[dry-run] update {agh_cfg}: upstream/bootstrap=127.0.0.1:{mosdns_port}{bind_note}, handle_ddr=false, whois=false, add bypass-signal blocks')
        return
    if not pathlib.Path(agh_cfg).is_file():
        print(f'WARNING: AdGuardHome config not found at {agh_cfg}, skipping', file=sys.stderr)
        return
    ruby_code = r"""
require 'yaml'
path, mport, ipv6_mode = ARGV[0], ARGV[1], ARGV[2]
c = YAML.load_file(path)
c['dns'] ||= {}
if ipv6_mode != 'disable'
  bh = Array(c['dns']['bind_hosts']).map(&:to_s).map(&:strip).reject(&:empty?)
  bh = ['0.0.0.0', '::'] if bh.empty?
  bh << '::' if bh.include?('0.0.0.0') && !bh.include?('::')
  c['dns']['bind_hosts'] = bh
end
c['dns']['upstream_dns'] = ["127.0.0.1:#{mport}"]
c['dns']['local_ptr_upstreams'] = ["127.0.0.1:#{mport}"]
c['dns']['bootstrap_dns'] = ["127.0.0.1:#{mport}"]
c['dns']['handle_ddr'] = false
c['clients'] ||= {}
c['clients']['runtime_sources'] ||= {}
c['clients']['runtime_sources']['whois'] = false
ur = c['user_rules'] ||= []
[
  '||mask.icloud.com^$important',
  '||mask-h2.icloud.com^$important',
  '||use-application-dns.net^$important',
  '||_dns.resolver.arpa^$important',
].each { |r| ur << r unless ur.include?(r) }
File.write(path, c.to_yaml)
"""
    run(['ruby', '-e', ruby_code, agh_cfg, mosdns_port, ipv6_mode])


def find_lan_firewall_zone():
    """Return the UCI section identifier for the 'lan' firewall zone (e.g. '@zone[0]')."""
    p = subprocess.run(['uci', '-q', 'show', 'firewall'], capture_output=True, text=True)
    if p.returncode == 0:
        for line in p.stdout.splitlines():
            m = re.match(r"^firewall\.([^.]+)\.name='lan'$", line)
            if m:
                return m.group(1)
    if uci_get('firewall.@zone[0].name') == 'lan':
        return '@zone[0]'
    return ''


def configure_openclash_keepalive(keep_alive_idle=30, keep_alive_interval=10,
                                  yml_change_path='/usr/share/openclash/yml_change.sh', dry=False):
    """Tune OpenClash's default keep-alive-idle (600s -> 30s) & interval (15s -> 10s).

    Never touches user subscription YAMLs; only updates OpenClash's default fallback
    values in yml_change.sh (creating a one-time .bak.amoc-guard backup).
    """
    p = pathlib.Path(yml_change_path)
    if not p.is_file():
        return False
    orig = p.read_text(encoding='utf-8', errors='replace')
    updated = re.sub(
        r"Value\['keep-alive-interval'\]\s*=\s*\d+",
        f"Value['keep-alive-interval'] = {int(keep_alive_interval)}",
        orig,
    )
    updated = re.sub(
        r"Value\['keep-alive-idle'\]\s*=\s*\d+",
        f"Value['keep-alive-idle'] = {int(keep_alive_idle)}",
        updated,
    )
    if updated == orig:
        return False
    if dry:
        print(f'[dry-run] tune {p}: keep-alive-interval={keep_alive_interval}, keep-alive-idle={keep_alive_idle}')
        return True
    bak = p.with_name(p.name + '.bak.amoc-guard')
    if not bak.exists():
        shutil.copy2(p, bak)
    p.write_text(updated, encoding='utf-8')
    return True


def configure_system_firewall(disable_flow_offload, ipv6_mode, keep_lan_ra=False,
                              enable_mtu_fix=True, dry=False):
    fw_changed = False
    if disable_flow_offload:
        run(['uci', 'set', 'firewall.@defaults[0].flow_offloading=0'], dry=dry)
        run(['uci', '-q', 'set', 'firewall.@defaults[0].flow_offloading_hw=0'], check=False, dry=dry)
        fw_changed = True
        if uci_get('turboacc.config'):
            run(['uci', '-q', 'set', 'turboacc.config.sw_flow=0'], check=False, dry=dry)
            run(['uci', '-q', 'set', 'turboacc.config.hw_flow=0'], check=False, dry=dry)
            run(['uci', '-q', 'set', 'turboacc.config.sfe_flow=0'], check=False, dry=dry)
            run(['uci', 'commit', 'turboacc'], check=False, dry=dry)

    if enable_mtu_fix:
        lan_zone = find_lan_firewall_zone()
        if lan_zone:
            run(['uci', 'set', f'firewall.{lan_zone}.mtu_fix=1'], dry=dry)
            fw_changed = True

    if fw_changed:
        run(['uci', 'commit', 'firewall'], dry=dry)

    # Disable LAN IPv6 RA/DHCPv6 when IPv6 is disabled OR when running as a bypass gateway
    # (network.lan.gateway is set, meaning the upstream main router already advertises RA).
    is_bypass_gw = bool(uci_get('network.lan.gateway'))
    if ipv6_mode == 'disable' or (is_bypass_gw and not keep_lan_ra):
        run(['uci', '-q', 'set', 'dhcp.lan.ra=disabled'], check=False, dry=dry)
        run(['uci', '-q', 'set', 'dhcp.lan.dhcpv6=disabled'], check=False, dry=dry)
        run(['uci', '-q', 'set', 'dhcp.lan.ndp=disabled'], check=False, dry=dry)
        run(['uci', 'commit', 'dhcp'], check=False, dry=dry)


def main():
    p = argparse.ArgumentParser(description='Configure AdGuardHome + MosDNS + OpenClash natively for amoc-guard.')
    p.add_argument('--ipv6-mode', choices=('cn-only', 'disable', 'dual-stack'), default='cn-only')
    p.add_argument('--cn-doh', default='https://223.5.5.5/dns-query,https://223.6.6.6/dns-query')
    p.add_argument('--remote-doh', default='https://1.1.1.1/dns-query,https://8.8.8.8/dns-query,https://9.9.9.9/dns-query')
    p.add_argument('--disable-quic', action='store_true', default=True)
    p.add_argument('--keep-quic', dest='disable_quic', action='store_false')
    p.add_argument('--disable-flow-offload', action='store_true', default=True)
    p.add_argument('--keep-flow-offload', dest='disable_flow_offload', action='store_false')
    p.add_argument('--keep-lan-ra', action='store_true', default=False)
    p.add_argument('--no-mtu-fix', dest='enable_mtu_fix', action='store_false', default=True)
    p.add_argument('--keep-oc-keepalive', dest='tune_oc_keepalive', action='store_false', default=True)
    p.add_argument('--enable-proxy-auth', action='store_true', default=False)
    p.add_argument('--rotate-dashboard-pass', action='store_true', default=False)
    p.add_argument('--templates-dir', required=True)
    p.add_argument('--dry-run', action='store_true')
    args = p.parse_args()

    cn_dohs = [x.strip() for x in args.cn_doh.split(',') if x.strip()]
    remote_dohs = [x.strip() for x in args.remote_doh.split(',') if x.strip()]
    tpl = pathlib.Path(args.templates_dir)

    configure_mosdns(cn_dohs, args.ipv6_mode, tpl, args.dry_run)
    creds = configure_openclash(
        cn_dohs, remote_dohs, args.ipv6_mode, args.disable_quic,
        args.enable_proxy_auth, args.rotate_dashboard_pass, tpl, args.dry_run,
    )
    configure_adguardhome(args.ipv6_mode, args.dry_run)
    if args.tune_oc_keepalive:
        configure_openclash_keepalive(dry=args.dry_run)
    configure_system_firewall(
        args.disable_flow_offload, args.ipv6_mode,
        keep_lan_ra=args.keep_lan_ra, enable_mtu_fix=args.enable_mtu_fix, dry=args.dry_run,
    )

    for k, v in creds.items():
        print(f'CREDENTIAL_{k.upper()}={v}')
    print('CONFIGURE_STACK_PASS')


if __name__ == '__main__':
    main()
