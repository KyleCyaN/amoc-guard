#!/usr/bin/python3
"""Generic offline unit tests for amoc-guard core logic and zero-hardcode invariants.

Runs on any platform (Linux/OpenWrt/macOS/Windows) using mocked UCI/system state,
with zero environment-specific or personal literals anywhere in the test suite.
"""
import importlib
import ipaddress
import json
import pathlib
import re
import struct
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / 'core'))
sys.path.insert(0, str(REPO_ROOT / 'scripts'))

import amoc_config  # noqa: E402
import configure_stack  # noqa: E402


class TestDnsAndUriParsing(unittest.TestCase):
    def test_parse_dns_endpoint_schemes(self):
        self.assertEqual(
            amoc_config.parse_dns_endpoint('https://203.0.113.10/dns-query'),
            [{'ip': '203.0.113.10', 'family': 4, 'proto': 'tcp', 'port': 443,
              'url': 'https://203.0.113.10/dns-query'}],
        )
        self.assertEqual(
            amoc_config.parse_dns_endpoint('https://203.0.113.10:8443/dns-query#TAG'),
            [{'ip': '203.0.113.10', 'family': 4, 'proto': 'tcp', 'port': 8443,
              'url': 'https://203.0.113.10:8443/dns-query'}],
        )
        self.assertEqual(
            amoc_config.parse_dns_endpoint('h3://203.0.113.10/dns-query'),
            [{'ip': '203.0.113.10', 'family': 4, 'proto': 'udp', 'port': 443, 'url': None}],
        )
        self.assertEqual(
            amoc_config.parse_dns_endpoint('tls://203.0.113.10:8853'),
            [{'ip': '203.0.113.10', 'family': 4, 'proto': 'tcp', 'port': 8853, 'url': None}],
        )
        self.assertEqual(
            amoc_config.parse_dns_endpoint('quic://203.0.113.10'),
            [{'ip': '203.0.113.10', 'family': 4, 'proto': 'udp', 'port': 853, 'url': None}],
        )
        self.assertEqual(
            amoc_config.parse_dns_endpoint('https://[2001:db8::53]/dns-query'),
            [{'ip': '2001:db8::53', 'family': 6, 'proto': 'tcp', 'port': 443,
              'url': 'https://[2001:db8::53]/dns-query'}],
        )

    def test_parse_dns_endpoint_filters_domains_and_loopback(self):
        self.assertEqual(amoc_config.parse_dns_endpoint('https://dns.example.test/dns-query'), [])
        self.assertEqual(amoc_config.parse_dns_endpoint('127.0.0.1:5335'), [])
        self.assertEqual(amoc_config.parse_dns_endpoint('::1'), [])
        self.assertEqual(amoc_config.parse_dns_endpoint('0.0.0.0'), [])

    def test_parse_doh_for_openclash(self):
        self.assertEqual(
            configure_stack.parse_doh_for_openclash('https://203.0.113.10/dns-query'),
            ('https', '203.0.113.10/dns-query', ''),
        )
        self.assertEqual(
            configure_stack.parse_doh_for_openclash('https://203.0.113.10:8443/dns-query'),
            ('https', '203.0.113.10/dns-query', '8443'),
        )
        self.assertEqual(
            configure_stack.parse_doh_for_openclash('https://[2001:db8::53]/dns-query'),
            ('https', '[2001:db8::53]/dns-query', ''),
        )


class TestDynamicDiscovery(unittest.TestCase):
    def test_discover_dns_upstreams_from_mocked_uci(self):
        fake_uci = {
            'mosdns.config.custom_local_dns': '1',
            'mosdns.config.local_dns': 'https://203.0.113.10/dns-query https://198.51.100.20/dns-query',
        }
        fake_oc_show = '\n'.join([
            "openclash.@dns_servers[0].enabled='1'",
            "openclash.@dns_servers[0].group='default'",
            "openclash.@dns_servers[0].type='https'",
            "openclash.@dns_servers[0].ip='203.0.113.10/dns-query'",
            "openclash.@dns_servers[0].http3='1'",
            "openclash.@dns_servers[1].enabled='0'",
            "openclash.@dns_servers[1].group='default'",
            "openclash.@dns_servers[1].type='udp'",
            "openclash.@dns_servers[1].ip='198.51.100.99'",
            "openclash.@dns_servers[2].enabled='1'",
            "openclash.@dns_servers[2].group='nameserver'",
            "openclash.@dns_servers[2].type='https'",
            "openclash.@dns_servers[2].ip='192.0.2.53/dns-query'",
        ])
        with mock.patch.object(amoc_config, 'uci_get', side_effect=lambda k: fake_uci.get(k, '')), \
             mock.patch.object(amoc_config, '_run', return_value=mock.Mock(stdout=fake_oc_show, returncode=0)):
            ups = amoc_config.discover_dns_upstreams()

        # Deduplicated domestic TCP 443 + http3 UDP 443; disabled & overseas nameserver excluded
        keys = [(u['ip'], u['proto'], u['port']) for u in ups]
        self.assertEqual(keys, [
            ('203.0.113.10', 'tcp', 443),
            ('198.51.100.20', 'tcp', 443),
            ('203.0.113.10', 'udp', 443),
        ])


class TestDnsWireAndPortRanges(unittest.TestCase):
    def _load_module_with_mock_cfg(self, mod_name, cfg_dict):
        extra = {} if 'fcntl' in sys.modules else {'fcntl': mock.MagicMock()}
        with mock.patch.dict(sys.modules, extra), \
             mock.patch.object(amoc_config, 'cfg', return_value=cfg_dict):
            if mod_name in sys.modules:
                return importlib.reload(sys.modules[mod_name])
            return importlib.import_module(mod_name)

    def test_port_ranges_and_dns_wire(self):
        fake_cfg = dict(amoc_config.DEFAULTS)
        sync_mod = self._load_module_with_mock_cfg('adaptive_sync', fake_cfg)
        common_mod = self._load_module_with_mock_cfg('adaptive_common', fake_cfg)

        self.assertEqual(
            sync_mod.port_ranges({'port': 443, 'ports': '50000-60000,443,8443'}),
            [(443, 443), (50000, 60000), (8443, 8443)],
        )

        # Build a mock DNS response containing one fake-ip (198.18.0.5) and one global IP (93.184.216.34)
        q = sync_mod.build_dns_wire('example.com', 1)
        header = struct.pack('!6H', 1873, 0x8180, 1, 2, 0, 0)
        question = q[12:]
        ans_fake = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 1, 4) + bytes([198, 18, 0, 5])
        ans_real = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + bytes([93, 184, 216, 34])
        ips = common_mod.addresses(header + question + ans_fake + ans_real)
        self.assertEqual(ips, ['93.184.216.34'])


class TestNftGuardGeneration(unittest.TestCase):
    def test_nft_guard_strict_allowlist_and_syntax(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            policy_file = tmp_path / 'policy.json'
            policy_file.write_text(json.dumps({
                'endpoints': [
                    {'ip': '203.0.113.1', 'protocol': 'tcp', 'port': 443, 'port_end': 443},
                    {'ip': '203.0.113.2', 'protocol': 'udp', 'port': 50000, 'port_end': 60000},
                    {'ip': '2001:db8::9', 'protocol': 'tcp', 'port': 8443, 'port_end': 8443},
                ]
            }), encoding='utf-8')
            fake_cfg = dict(amoc_config.DEFAULTS)
            fake_cfg.update({
                'root': str(tmp_path),
                'policy_file': str(policy_file),
                'set_cn4': 'amoc_cn4',
                'set_cn6': 'amoc_cn6',
                'lan_cidr4': ['192.0.2.0/24'],
                'lan_cidr6': ['2001:db8:1::/64'],
                'dns_upstreams': [
                    {'ip': '198.51.100.1', 'family': 4, 'proto': 'tcp', 'port': 443, 'url': 'https://198.51.100.1/dns-query'},
                ],
                'client_doh_block_v4': ['198.51.100.1'],
                'client_doh_block_v6': [],
            })
            with mock.patch.object(amoc_config, 'cfg', return_value=fake_cfg):
                nft_mod = importlib.reload(sys.modules['nft_guard']) if 'nft_guard' in sys.modules else importlib.import_module('nft_guard')
                with mock.patch.object(nft_mod, 'members', side_effect=lambda name: ['198.51.100.0/24'] if name == 'amoc_cn4' else ['2001:db8:2::/48']):
                    rules = nft_mod.build()

            # Valid nftables interval syntax (separate auto-merge statement)
            self.assertIn('flags interval; auto-merge;', rules)
            self.assertNotIn('flags interval, auto-merge', rules)
            # Dynamic TCP/UDP/IPv6 + port range endpoints present
            self.assertIn('203.0.113.1 . 443', rules)
            self.assertIn('203.0.113.2 . 50000-60000', rules)
            self.assertIn('2001:db8::9 . 8443', rules)
            # Strict core chain: NO unconditional skgid accept bypass
            self.assertNotRegex(rules, r'meta skgid \d+ counter accept')
            # Public IPv6 inbound default-DROP & LAN DoH bypass block present
            self.assertIn('chain input_guard {', rules)
            self.assertIn('meta nfproto ipv6 counter drop', rules)
            self.assertIn('ip daddr @doh_block4 meta l4proto { tcp, udp } th dport 443 counter reject', rules)
            # Bootstrap DoH upstreams exempted in route_output BEFORE TPROXY mark (prevents deadlock)
            route_section = rules.split('chain route_output {')[1].split('chain core {')[0]
            self.assertIn('ip daddr . tcp dport @dns_up4_tcp return', route_section)
            self.assertIn('ip6 daddr . tcp dport @dns_up6_tcp return', route_section)
            self.assertLess(route_section.index('@dns_up4_tcp return'), route_section.index('meta mark set'))


class TestGenericZeroHardcodeInvariants(unittest.TestCase):
    def test_no_mac_addresses_in_repo(self):
        mac_re = re.compile(r'\b[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}\b')
        for sub in ('core', 'scripts', 'hooks', 'templates', 'extras'):
            for path in (REPO_ROOT / sub).rglob('*'):
                if not path.is_file() or '__pycache__' in path.parts or path.suffix == '.pyc':
                    continue
                txt = path.read_text(encoding='utf-8')
                self.assertIsNone(mac_re.search(txt), f'Found hardcoded MAC address in {path}')

    def test_no_private_host_ips_or_global_ipv6_in_core_hooks_templates(self):
        # Match RFC1918 host IPs (non-zero last octet) and global unicast IPv6 (2xxx:/3xxx:)
        rfc1918_host_re = re.compile(r'\b(?:192\.168\.\d+\.(?:[1-9]\d{0,2})|10\.\d+\.\d+\.(?:[1-9]\d{0,2}))\b')
        global_v6_re = re.compile(r'\b[23][0-9a-fA-F]{3}:[0-9a-fA-F:]+\b')
        for sub in ('core', 'hooks', 'templates', 'extras'):
            for path in (REPO_ROOT / sub).rglob('*'):
                if not path.is_file() or '__pycache__' in path.parts or path.suffix in ('.pyc', '.md'):
                    continue
                txt = path.read_text(encoding='utf-8')
                self.assertIsNone(rfc1918_host_re.search(txt), f'Found hardcoded LAN host IP in {path}')
                self.assertIsNone(global_v6_re.search(txt), f'Found hardcoded global IPv6 in {path}')

    def test_core_modules_do_not_embed_ipv4_literals_outside_config(self):
        ip_re = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
        allowed_loopback = {'127.0.0.1', '127.0.0.0', '0.0.0.0'}
        for name in ('adaptive_common.py', 'adaptive_sync.py', 'conn_reaper.py', 'nft_guard.py', 'firewall.py', 'service.py', 'rollback.py'):
            txt = (REPO_ROOT / 'core' / name).read_text(encoding='utf-8')
            found = set(ip_re.findall(txt)) - allowed_loopback
            self.assertEqual(found, set(), f'Unexpected IP literal(s) {found} in core/{name}')

    def test_custom_rules_template_uses_builtin_targets_only(self):
        builtin_targets = {'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE'}
        tpl = (REPO_ROOT / 'templates' / 'openclash_custom_rules.list').read_text(encoding='utf-8')
        for line in tpl.splitlines():
            s = line.strip()
            if not s.startswith('- '):
                continue
            target = s[2:].split(',')[-1].strip()
            self.assertIn(target, builtin_targets, f'Subscription-specific group target {target!r} in template')

    def test_all_shell_and_python_files_use_lf_only(self):
        for path in REPO_ROOT.rglob('*'):
            if not path.is_file() or '__pycache__' in path.parts or '.git' in path.parts or '.idea' in path.parts:
                continue
            if path.suffix not in ('.py', '.sh', '.init', '.hotplug', '.conf', '.postconf', '.snippet', '.list', '.yaml', '.txt', ''):
                continue
            if path.name in ('LICENSE', 'README.md'):
                continue
            raw = path.read_bytes()
            self.assertNotIn(b'\r\n', raw, f'CRLF found in {path} (OpenWrt requires LF)')


class TestBundledClashRules(unittest.TestCase):
    VALID_PREFIXES = {
        'DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'DOMAIN-REGEX', 'DOMAIN-WILDCARD',
        'IP-CIDR', 'IP-CIDR6', 'SRC-IP-CIDR', 'IP-ASN', 'GEOSITE', 'GEOIP',
        'PROCESS-NAME', 'PROCESS-NAME-REGEX', 'PROCESS-PATH', 'PROCESS-PATH-REGEX',
        'DST-PORT', 'SRC-PORT', 'NETWORK', 'AND', 'OR', 'NOT', 'UID', 'DSCP',
        'IN-TYPE', 'IN-USER', 'IN-NAME', 'IN-PORT', 'RULE-SET',
    }

    def test_clash_rules_are_yaml_and_well_formed(self):
        clash_dir = REPO_ROOT / 'rules' / 'clash'
        self.assertEqual(list(clash_dir.glob('*.txt')), [], 'No legacy .txt files should remain in rules/clash/')
        self.assertFalse((clash_dir / 'STUN.yaml').exists(), 'STUN.yaml is redundant with openclash_custom_rules.list')
        yaml_files = sorted(clash_dir.glob('*.yaml'))
        self.assertGreaterEqual(len(yaml_files), 20)

        for path in yaml_files:
            lines = path.read_text(encoding='utf-8').splitlines()
            self.assertTrue(lines and lines[0].strip() == 'payload:', f'{path.name} must start with payload:')
            seen = set()
            for idx, line in enumerate(lines[1:], 2):
                s = line.strip()
                if not s or s.startswith('#'):
                    continue
                self.assertTrue(s.startswith('- '), f'{path.name}:{idx} invalid YAML list item: {s}')
                item = s[2:].strip()
                self.assertNotIn(item, seen, f'{path.name}:{idx} duplicate rule: {item}')
                seen.add(item)
                parts = [p.strip() for p in item.split(',')]
                self.assertGreaterEqual(len(parts), 2, f'{path.name}:{idx} incomplete rule: {s}')
                self.assertIn(parts[0], self.VALID_PREFIXES, f'{path.name}:{idx} unknown rule type: {parts[0]}')
                if parts[0] in ('IP-CIDR', 'IP-CIDR6'):
                    self.assertIn('/', parts[1], f'{path.name}:{idx} IP rule missing CIDR mask: {s}')
                    ipaddress.ip_network(parts[1], strict=False)
                    self.assertEqual(parts[-1], 'no-resolve', f'{path.name}:{idx} missing no-resolve: {s}')
                elif parts[0] == 'IP-ASN':
                    self.assertEqual(parts[-1], 'no-resolve', f'{path.name}:{idx} missing no-resolve: {s}')

    def test_unified_ai_yaml_covers_five_providers_without_duplicates(self):
        ai_path = REPO_ROOT / 'rules' / 'clash' / 'AI.yaml'
        self.assertTrue(ai_path.is_file(), 'rules/clash/AI.yaml must exist')
        rules = []
        for line in ai_path.read_text(encoding='utf-8').splitlines():
            s = line.strip()
            if s.startswith('- '):
                rules.append(s[2:].strip())
        # No duplicate rules
        self.assertEqual(len(rules), len(set(rules)), 'Duplicate rules found in AI.yaml')
        # Spot-check all 5 AI providers are represented
        rule_set = set(rules)
        for required in (
            'DOMAIN-SUFFIX,openai.com',
            'DOMAIN-SUFFIX,chatgpt.com',
            'DOMAIN-SUFFIX,sora.com',
            'DOMAIN-SUFFIX,anthropic.com',
            'DOMAIN-SUFFIX,claude.ai',
            'DOMAIN-SUFFIX,claude.com',
            'DOMAIN-SUFFIX,claudeusercontent.com',
            'DOMAIN-SUFFIX,claudemcpclient.com',
            'DOMAIN-SUFFIX,modelcontextprotocol.io',
            'DOMAIN-KEYWORD,anthropic',
            'DOMAIN-KEYWORD,claude',
            'IP-CIDR,153.61.0.0/16,no-resolve',
            'IP-CIDR,160.79.104.0/21,no-resolve',
            'IP-CIDR,216.73.216.0/22,no-resolve',
            'IP-CIDR6,2607:6bc0::/32,no-resolve',
            'IP-ASN,399358,no-resolve',
            'IP-ASN,400243,no-resolve',
            'IP-ASN,401551,no-resolve',
            'IP-ASN,4167,no-resolve',
            'IP-ASN,60808,no-resolve',
            'DOMAIN-SUFFIX,gemini.google.com',
            'DOMAIN-SUFFIX,aistudio.google.com',
            'DOMAIN-SUFFIX,antigravity.google',
            'DOMAIN-SUFFIX,meta.ai',
            'DOMAIN-SUFFIX,metaaiusercontent.com',
            'DOMAIN-SUFFIX,metaaivm.com',
            'DOMAIN-SUFFIX,muse.ai',
            'DOMAIN-SUFFIX,x.ai',
            'DOMAIN-SUFFIX,grok.com',
        ):
            self.assertIn(required, rule_set, f'Missing expected AI rule: {required}')

    def test_google_yaml_decoupled_from_ai_and_youtube(self):
        def load_base(name):
            p = REPO_ROOT / 'rules' / 'clash' / name
            items = [l.strip()[2:].strip() for l in p.read_text(encoding='utf-8').splitlines() if l.strip().startswith('- ')]
            return items, {x.rsplit(',no-resolve', 1)[0] for x in items}

        g_items, g_base = load_base('Google.yaml')
        yt_items, yt_base = load_base('YouTube.yaml')
        _, ai_base = load_base('AI.yaml')

        self.assertEqual(len(yt_items), len(set(yt_items)), 'Duplicate rules found in YouTube.yaml')
        self.assertEqual(g_base & ai_base, set(), f'Google.yaml overlaps AI.yaml: {g_base & ai_base}')
        self.assertEqual(g_base & yt_base, set(), f'Google.yaml overlaps YouTube.yaml: {g_base & yt_base}')
        self.assertNotIn('DOMAIN-SUFFIX,ai.ytimg.com', g_base)
        for required_yt in (
            'DOMAIN-SUFFIX,youtube.com',
            'DOMAIN-SUFFIX,googlevideo.com',
            'DOMAIN,yt3.googleusercontent.com',
            'IP-CIDR,172.110.32.0/21',
            'IP-CIDR,216.73.80.0/20',
            'IP-CIDR6,2620:120:e000::/40',
            'IP-ASN,36040',
            'IP-ASN,43515',
        ):
            self.assertIn(required_yt, yt_base, f'Missing expected YouTube rule: {required_yt}')

    def test_microsoft_yaml_merges_bing_without_duplicates_or_misplaced_rules(self):
        clash_dir = REPO_ROOT / 'rules' / 'clash'
        self.assertFalse((clash_dir / 'Bing.yaml').exists(), 'Bing.yaml should be merged into Microsoft.yaml')
        ms_items = [
            l.strip()[2:].strip()
            for l in (clash_dir / 'Microsoft.yaml').read_text(encoding='utf-8').splitlines()
            if l.strip().startswith('- ')
        ]
        self.assertEqual(len(ms_items), len(set(ms_items)), 'Duplicate rules found in Microsoft.yaml')
        ms_set = set(ms_items)
        for required in (
            'DOMAIN-SUFFIX,microsoft.com',
            'DOMAIN-SUFFIX,bing.com',
            'DOMAIN-SUFFIX,copilot.com',
            'DOMAIN-SUFFIX,msn.com',
            'DOMAIN-SUFFIX,onedrive.com',
            'DOMAIN-SUFFIX,office.com',
            'DOMAIN-SUFFIX,outlook.com',
            'DOMAIN-SUFFIX,windowsupdate.com',
            'DOMAIN-SUFFIX,microsoftonline.com',
            'DOMAIN-SUFFIX,vscode.dev',
            'DOMAIN-SUFFIX,azure.com',
            'DOMAIN-KEYWORD,microsoft',
            'GEOSITE,bing',
        ):
            self.assertIn(required, ms_set, f'Missing expected Microsoft/Bing rule: {required}')
        # Legacy misplaced ChatGPT/Cloudflare rules from old Bing.txt must not remain
        for forbidden in (
            'DOMAIN-SUFFIX,static.cloudflareinsights.com',
            'IP-CIDR,24.199.123.28/32',
            'IP-CIDR,64.23.132.171/32',
        ):
            self.assertNotIn(forbidden, ms_set, f'Misplaced rule found in Microsoft.yaml: {forbidden}')


class TestCrossArchPortability(unittest.TestCase):
    def test_agh_listen_ports_prefers_dns_section(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / 'AdGuardHome.yaml'
            p.write_text('http:\n  address: 0.0.0.0:3000\n  port: 3000\ndns:\n  bind_hosts:\n    - 0.0.0.0\n  port: 5353\n', encoding='utf-8')
            self.assertEqual(amoc_config.agh_listen_ports(str(p)), [5353])

    def test_is_relative_to_helper(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp) / 'cfg'
            base.mkdir()
            child = base / 'sub.yaml'
            child.write_text('proxies: []\n', encoding='utf-8')
            outside = pathlib.Path(tmp) / 'outside.yaml'
            outside.write_text('proxies: []\n', encoding='utf-8')
            self.assertTrue(amoc_config.is_relative_to(child, base))
            self.assertFalse(amoc_config.is_relative_to(outside, base))

    def test_firewall_parse_cidr_lines_supports_ipset_and_plain_text(self):
        extra = {} if 'fcntl' in sys.modules else {'fcntl': mock.MagicMock()}
        with mock.patch.object(amoc_config, '_run', return_value=mock.Mock(stdout='', returncode=1)), \
             mock.patch.object(amoc_config, 'uci_get', return_value=''):
            resolved = amoc_config.resolve()
        with mock.patch.dict(sys.modules, extra), \
             mock.patch.object(amoc_config, 'cfg', return_value=resolved):
            fw = importlib.reload(sys.modules['firewall']) if 'firewall' in sys.modules else importlib.import_module('firewall')
        sample = '\n'.join([
            'create china_ip_route hash:net family inet',
            'add china_ip_route 203.0.113.0/24',
            '198.51.100.0/24',
            '# comment line',
            '2001:db8::/32',
            'not-a-cidr',
        ])
        self.assertEqual(fw._parse_cidr_lines(sample, 'china_ip_route', v6=False), ['203.0.113.0/24', '198.51.100.0/24'])
        self.assertEqual(fw._parse_cidr_lines(sample, 'china_ip_route', v6=True), ['2001:db8::/32'])

    def test_sysctl_template_uses_dynamic_lan_if_placeholder(self):
        tpl = (REPO_ROOT / 'templates' / 'sysctl-99-amoc-guard.conf').read_text(encoding='utf-8')
        self.assertIn('__LAN_IF__', tpl)
        self.assertNotIn('br-lan', tpl)
        for udp_key in (
            'net.core.rmem_max=8388608',
            'net.core.wmem_max=8388608',
            'net.netfilter.nf_conntrack_udp_timeout=60',
            'net.netfilter.nf_conntrack_udp_timeout_stream=180',
            'net.ipv4.tcp_keepalive_time=30',
            'net.ipv4.tcp_keepalive_intvl=10',
            'net.ipv4.tcp_keepalive_probes=3',
            'net.ipv4.tcp_fin_timeout=15',
            'net.netfilter.nf_conntrack_tcp_timeout_established=900',
        ):
            self.assertIn(udp_key, tpl)

    def test_fps_yaml_includes_gameloft_mc5_cidrs_and_asn(self):
        fps = {
            l.strip()[2:].strip()
            for l in (REPO_ROOT / 'rules' / 'clash' / 'FPS.yaml').read_text(encoding='utf-8').splitlines()
            if l.strip().startswith('- ')
        }
        for req in (
            'DOMAIN-SUFFIX,gameloft.com',
            'DOMAIN-KEYWORD,gameloft',
            'IP-CIDR,162.244.88.0/22,no-resolve',
            'IP-CIDR,198.136.44.0/22,no-resolve',
            'IP-CIDR,208.71.184.0/22,no-resolve',
            'IP-CIDR6,2620:10b:b000::/44,no-resolve',
            'IP-ASN,11807,no-resolve',
        ):
            self.assertIn(req, fps)

    def test_configure_openclash_locks_pure_tproxy_and_udp_proxy(self):
        calls = []
        def fake_run(argv, check=True, dry=False):
            calls.append(argv)
            return mock.Mock(returncode=0, stdout='', stderr='')
        with mock.patch.object(configure_stack, 'run', side_effect=fake_run):
            configure_stack.configure_openclash(
                ['https://203.0.113.10/dns-query'],
                ['https://198.51.100.10/dns-query'],
                'cn-only', True, False, False, REPO_ROOT / 'templates', dry=True,
            )
        uci_sets = [c[2] for c in calls if len(c) >= 3 and c[:2] == ['uci', 'set']]
        for expected in (
            'openclash.config.en_mode=fake-ip',
            'openclash.config.enable_udp_proxy=1',
            'openclash.config.ipv6_enable=1',
            'openclash.config.ipv6_mode=0',
            'openclash.config.ipv6_dns=0',
            'openclash.config.disable_udp_quic=1',
        ):
            self.assertIn(expected, uci_sets)

    def test_default_cn_doh_uses_alidns_dual_ip_without_dnspod_429(self):
        install_sh = (REPO_ROOT / 'install.sh').read_text(encoding='utf-8')
        cfg_py = (REPO_ROOT / 'scripts' / 'configure_stack.py').read_text(encoding='utf-8')
        expected = 'https://223.5.5.5/dns-query,https://223.6.6.6/dns-query'
        self.assertIn(f'CN_DOH="{expected}"', install_sh)
        self.assertIn(f"default='{expected}'", cfg_py)
        self.assertNotIn('1.12.12.12', install_sh)
        self.assertNotIn('1.12.12.12', cfg_py)

    def test_configure_system_firewall_disables_turboacc_and_enables_lan_mtu_fix(self):
        calls = []
        def fake_run(argv, check=True, dry=False):
            calls.append(argv)
            return mock.Mock(returncode=0, stdout='', stderr='')
        fake_uci = {
            'turboacc.config': 'turboacc',
            'network.lan.gateway': '192.0.2.1',
        }
        with mock.patch.object(configure_stack, 'run', side_effect=fake_run), \
             mock.patch.object(configure_stack, 'uci_get', side_effect=lambda k: fake_uci.get(k, '')), \
             mock.patch.object(configure_stack, 'find_lan_firewall_zone', return_value='@zone[0]'):
            configure_stack.configure_system_firewall(True, 'cn-only', dry=False)

        uci_sets = [c[-1] for c in calls if 'set' in c]
        for expected in (
            'firewall.@defaults[0].flow_offloading=0',
            'firewall.@defaults[0].flow_offloading_hw=0',
            'turboacc.config.sw_flow=0',
            'turboacc.config.hw_flow=0',
            'turboacc.config.sfe_flow=0',
            'firewall.@zone[0].mtu_fix=1',
            'dhcp.lan.ra=disabled',
            'dhcp.lan.dhcpv6=disabled',
            'dhcp.lan.ndp=disabled',
        ):
            self.assertIn(expected, uci_sets)

    def test_configure_system_firewall_preserves_lan_ra_on_main_router_or_keep_flag(self):
        calls_main = []
        with mock.patch.object(configure_stack, 'run', side_effect=lambda argv, check=True, dry=False: calls_main.append(argv)), \
             mock.patch.object(configure_stack, 'uci_get', return_value=''), \
             mock.patch.object(configure_stack, 'find_lan_firewall_zone', return_value='@zone[0]'):
            configure_stack.configure_system_firewall(True, 'cn-only', dry=False)
        self.assertFalse(any('dhcp.lan.ra=disabled' in c for c in calls_main))

        calls_keep = []
        with mock.patch.object(configure_stack, 'run', side_effect=lambda argv, check=True, dry=False: calls_keep.append(argv)), \
             mock.patch.object(configure_stack, 'uci_get', side_effect=lambda k: '192.0.2.1' if k == 'network.lan.gateway' else ''), \
             mock.patch.object(configure_stack, 'find_lan_firewall_zone', return_value='@zone[0]'):
            configure_stack.configure_system_firewall(True, 'cn-only', keep_lan_ra=True, dry=False)
        self.assertFalse(any('dhcp.lan.ra=disabled' in c for c in calls_keep))

    def test_find_lan_firewall_zone_discovers_named_or_anonymous_zone(self):
        fw_out = "firewall.@zone[0]=zone\nfirewall.@zone[0].name='wan'\nfirewall.lan_zone=zone\nfirewall.lan_zone.name='lan'\n"
        with mock.patch.object(configure_stack.subprocess, 'run', return_value=mock.Mock(returncode=0, stdout=fw_out)):
            self.assertEqual(configure_stack.find_lan_firewall_zone(), 'lan_zone')

    def test_configure_openclash_keepalive_tunes_defaults_and_creates_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            yml_sh = pathlib.Path(tmp) / 'yml_change.sh'
            yml_sh.write_text(
                "if !Value.key?('keep-alive-interval') && !Value.key?('keep-alive-idle')\n"
                "   Value['keep-alive-interval'] = 15\n"
                "   Value['keep-alive-idle'] = 600\n"
                "end\n",
                encoding='utf-8',
            )
            changed = configure_stack.configure_openclash_keepalive(30, 10, str(yml_sh), dry=False)
            self.assertTrue(changed)
            self.assertTrue((pathlib.Path(tmp) / 'yml_change.sh.bak.amoc-guard').is_file())
            txt = yml_sh.read_text(encoding='utf-8')
            self.assertIn("Value['keep-alive-interval'] = 10", txt)
            self.assertIn("Value['keep-alive-idle'] = 30", txt)
            # Second run is idempotent
            self.assertFalse(configure_stack.configure_openclash_keepalive(30, 10, str(yml_sh), dry=False))

    def test_conn_reaper_classify_ttl_and_conf_override(self):
        import conn_reaper  # noqa: E402
        self.assertEqual(conn_reaper.DEFAULTS['UDP_IDLE_TTL'], 180)
        self.assertEqual(conn_reaper.DEFAULTS['GAME_IDLE_TTL'], 600)
        with tempfile.TemporaryDirectory() as tmp:
            cf = pathlib.Path(tmp) / 'oc-conn-reaper.conf'
            cf.write_text("# custom\nTCP_IDLE_TTL=45\nUDP_IDLE_TTL=120\nZERO_BYTE_TTL=2\n", encoding='utf-8')
            cfg = conn_reaper.load_conf(cf)
            self.assertEqual(cfg['TCP_IDLE_TTL'], 45)
            self.assertEqual(cfg['UDP_IDLE_TTL'], 120)
            # Below minimum guard (5s) ignored
            self.assertEqual(cfg['ZERO_BYTE_TTL'], 20)

        self.assertEqual(
            conn_reaper.classify_ttl({'upload': 0, 'download': 0, 'chains': ['FPS'], 'metadata': {'network': 'tcp', 'sourceIP': '192.0.2.2', 'sourcePort': '1234', 'destinationPort': '443'}}, cfg),
            (20, 'zero_byte'),
        )
        self.assertEqual(
            conn_reaper.classify_ttl({'upload': 10, 'download': 20, 'metadata': {'network': 'tcp', 'sourceIP': '', 'sourcePort': '0', 'destinationPort': '443'}}, cfg),
            (300, 'internal_doh'),
        )
        self.assertEqual(
            conn_reaper.classify_ttl({'upload': 10, 'download': 20, 'chains': ['Hong Kong', 'FPS'], 'rulePayload': 'fps', 'metadata': {'network': 'udp', 'sourceIP': '192.0.2.2', 'sourcePort': '5555', 'destinationPort': '27015'}}, cfg),
            (600, 'game_idle'),
        )
        self.assertEqual(
            conn_reaper.classify_ttl({'upload': 10, 'download': 20, 'chains': ['PROXY', 'Discord'], 'metadata': {'network': 'tcp', 'host': 'discord.com', 'sourceIP': '192.0.2.2', 'sourcePort': '5555', 'destinationPort': '443'}}, cfg),
            (600, 'game_idle'),
        )
        self.assertEqual(
            conn_reaper.classify_ttl({'upload': 10, 'download': 20, 'metadata': {'network': 'udp', 'sourceIP': '192.0.2.2', 'sourcePort': '5555', 'destinationPort': '12345'}}, cfg),
            (120, 'udp_idle'),
        )
        self.assertEqual(
            conn_reaper.classify_ttl({'upload': 10, 'download': 20, 'metadata': {'network': 'tcp', 'sourceIP': '192.0.2.2', 'sourcePort': '5555', 'destinationPort': '22'}}, cfg),
            (600, 'ssh_idle'),
        )
        self.assertEqual(
            conn_reaper.classify_ttl({'upload': 10, 'download': 20, 'metadata': {'network': 'tcp', 'host': 'example.com', 'sourceIP': '192.0.2.2', 'sourcePort': '5555', 'destinationPort': '443'}}, cfg),
            (45, 'tcp_idle'),
        )

    def test_desired_agh_bind_hosts_enables_dual_stack_when_ipv6_active(self):
        self.assertEqual(configure_stack.desired_agh_bind_hosts([], 'cn-only'), ['0.0.0.0', '::'])
        self.assertEqual(configure_stack.desired_agh_bind_hosts(['0.0.0.0'], 'cn-only'), ['0.0.0.0', '::'])
        self.assertEqual(configure_stack.desired_agh_bind_hosts(['0.0.0.0', '::'], 'dual-stack'), ['0.0.0.0', '::'])
        # Preserve custom user-pinned addresses and IPv4-only when IPv6 is disabled
        self.assertEqual(configure_stack.desired_agh_bind_hosts(['127.0.0.1'], 'cn-only'), ['127.0.0.1'])
        self.assertEqual(configure_stack.desired_agh_bind_hosts(['0.0.0.0'], 'disable'), ['0.0.0.0'])

    def test_configure_adguardhome_passes_ipv6_mode_to_ruby_updater(self):
        with tempfile.TemporaryDirectory() as tmp:
            agh_yaml = pathlib.Path(tmp) / 'AdGuardHome.yaml'
            agh_yaml.write_text('dns:\n  bind_hosts:\n    - 0.0.0.0\n', encoding='utf-8')
            calls = []
            with mock.patch.object(configure_stack, 'discover_agh_config', return_value=str(agh_yaml)), \
                 mock.patch.object(configure_stack, 'uci_get', return_value='5335'), \
                 mock.patch.object(configure_stack, 'run', side_effect=lambda argv, **kw: calls.append(argv)):
                configure_stack.configure_adguardhome('cn-only', dry=False)
            self.assertEqual(len(calls), 1)
            cmd = calls[0]
            self.assertEqual(cmd[:2], ['ruby', '-e'])
            self.assertIn("bh << '::'", cmd[2])
            self.assertEqual(cmd[3:], [str(agh_yaml), '5335', 'cn-only'])

    def test_verify_dns_query_selects_af_inet6_for_ipv6_host(self):
        import socket
        with mock.patch.object(amoc_config, 'cfg', return_value=dict(amoc_config.DEFAULTS)):
            verify_mod = importlib.reload(sys.modules['verify']) if 'verify' in sys.modules else importlib.import_module('verify')
        # Minimal valid DNS response for www.baidu.com -> 203.0.113.5
        q = struct.pack('!6H', 0x5678, 0x8180, 1, 1, 0, 0) + b'\x03www\x05baidu\x03com\x00' + struct.pack('!HH', 1, 1)
        ans = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + bytes([203, 0, 113, 5])
        fake_sock = mock.MagicMock()
        fake_sock.recvfrom.return_value = (q + ans, ('::1', 53))
        with mock.patch.object(verify_mod.socket, 'socket', return_value=fake_sock) as sock_cls:
            rc, ips = verify_mod.dns_query('www.baidu.com', 1, 53, host='::1')
        sock_cls.assert_called_once_with(socket.AF_INET6, socket.SOCK_DGRAM)
        self.assertEqual((rc, ips), (0, ['203.0.113.5']))

    def test_merlin_companion_templates_exist_and_use_placeholders(self):
        merlin_dir = REPO_ROOT / 'extras' / 'asuswrt-merlin'
        for name in ('dnsmasq.postconf', 'amoc-v6-lan-guard.sh', 'firewall-start.snippet', 'README.md', 'README_ZH.md'):
            p = merlin_dir / name
            self.assertTrue(p.is_file(), f'Missing companion file {p}')
            self.assertNotIn(b'\r\n', p.read_bytes(), f'CRLF found in {p}')

        postconf = (merlin_dir / 'dnsmasq.postconf').read_text(encoding='utf-8')
        self.assertIn('BYPASS_V6_RDNSS="<BYPASS_LINK_LOCAL_V6>"', postconf)
        self.assertIn('pc_replace "dhcp-option=lan,option6:23,[::]"', postconf)
        self.assertNotIn('pc_delete "dhcp-option=lan,option6:23', postconf)
        self.assertIn(',0\\.0\\.0\\.0$', postconf)

        guard = (merlin_dir / 'amoc-v6-lan-guard.sh').read_text(encoding='utf-8')
        self.assertIn('AMOC_V6_BLOCK', guard)
        self.assertIn('3478,5349,19302', guard)
        self.assertIn('53,853', guard)
        self.assertIn('icmp6-adm-prohibited', guard)
        self.assertIn('--status', guard)
        self.assertIn('--remove', guard)


class TestBundledMosdnsRules(unittest.TestCase):
    def test_mosdns_rules_cleaned_and_valid(self):
        md_dir = REPO_ROOT / 'rules' / 'mosdns'
        self.assertFalse((md_dir / 'Netflix.txt').exists())
        self.assertFalse((md_dir / 'Telegram.txt').exists())

        # LANCIDR must be valid CIDRs and must not collide with OpenClash Fake-IP 198.18.0.0/16
        lan_lines = [l.strip() for l in (md_dir / 'LANCIDR.txt').read_text(encoding='utf-8').splitlines() if l.strip()]
        self.assertEqual(len(lan_lines), len(set(lan_lines)))
        fake_ip = ipaddress.ip_address('198.18.0.1')
        for cidr in lan_lines:
            net = ipaddress.ip_network(cidr, strict=False)
            self.assertNotIn(fake_ip, net, f'LANCIDR {cidr} overlaps OpenClash Fake-IP range')

        # Private.txt must exclude stray Steam domain and include standard private TLDs
        priv = [l.strip() for l in (md_dir / 'Private.txt').read_text(encoding='utf-8').splitlines() if l.strip()]
        self.assertEqual(len(priv), len(set(priv)))
        self.assertNotIn('test.steampowered.com', priv)
        for req in ('local', 'lan', 'internal', 'home.arpa'):
            self.assertIn(req, priv)

        # Direct.txt must be deduplicated and exclude known DNS leak test traps
        direct_lines = [l.strip().lower() for l in (md_dir / 'Direct.txt').read_text(encoding='utf-8').splitlines() if l.strip()]
        self.assertEqual(len(direct_lines), len(set(direct_lines)))
        direct_set = set(direct_lines)
        for trap in ('whoami.akamai.net', 'akamai.com', 'doh.pub'):
            self.assertNotIn(trap, direct_set)

        # Greylist template must cover all 5 AI providers + leak test domains with zero duplicates
        gl = [
            l.strip() for l in (REPO_ROOT / 'templates' / 'mosdns_greylist.txt').read_text(encoding='utf-8').splitlines()
            if l.strip() and not l.strip().startswith('#')
        ]
        self.assertEqual(len(gl), len(set(gl)))
        for req in ('domain:whoami.akamai.net', 'domain:dnsleaktest.com', 'domain:chatgpt.com',
                    'domain:claude.ai', 'domain:deepmind.google', 'domain:meta.ai', 'domain:grok.com'):
            self.assertIn(req, gl)


if __name__ == '__main__':
    unittest.main()
