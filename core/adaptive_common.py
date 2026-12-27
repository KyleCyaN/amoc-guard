#!/usr/bin/python3
"""Shared helpers for amoc-guard: runtime discovery, YAML metadata extraction, DNS wire parsing.

Zero hardcoded policy literals: everything is resolved via amoc_config.
"""
import ipaddress
import pathlib
import struct
import subprocess

import amoc_config

CFG = amoc_config.cfg()
R = pathlib.Path(CFG['root'])


def uci(key):
    return subprocess.check_output(['uci', '-q', 'get', key], text=True).strip()


def selected():
    """The subscription/profile currently selected in OpenClash."""
    path = pathlib.Path(uci('openclash.config.config_path')).resolve()
    assert amoc_config.is_relative_to(path, CFG['openclash_config_dir']) and path.is_file(), \
        'selected profile is outside ' + CFG['openclash_config_dir']
    return path


def runtime(source=None):
    """The processed runtime YAML OpenClash generates for a profile."""
    return pathlib.Path(CFG['openclash_dir']) / (source or selected()).name


def running_runtime():
    """The -f path of the live Clash/Mihomo core, falling back to generated runtime."""
    path = CFG.get('openclash_runtime')
    if path:
        return pathlib.Path(path)
    return runtime()


def extract(path):
    """Read inline proxies, proxy-provider files, and listener/DNS metadata via Ruby."""
    code = r"""require 'yaml'
c = YAML.load_file(ARGV[0]) || {}
def emit(x)
  s = x.to_s.encode('UTF-8')
  STDOUT.write([s.bytesize].pack('N'))
  STDOUT.write(s)
end
ns = Array(c['proxies'])
# Also collect nodes from cached proxy-providers if present (resolve against openclash_dir first, then profile dir)
(c['proxy-providers'] || {}).each_value do |prov|
  next unless prov.is_a?(Hash) && prov['path']
  candidates = [
    File.expand_path(prov['path'], ARGV[1]),
    File.expand_path(prov['path'], File.dirname(ARGV[0])),
  ]
  pfile = candidates.find { |f| File.file?(f) }
  if pfile
    pd = YAML.load_file(pfile) rescue nil
    ns.concat(Array(pd['proxies'])) if pd.is_a?(Hash)
  end
end
emit(ns.length)
ns.each { |n| %w[name type server port ports network udp].each { |k| emit(n[k]) } }
%w[port socks-port mixed-port tproxy-port secret].each { |k| emit(c[k]) }
emit(Array(c['authentication']).first)
emit(c.fetch('dns', {}).fetch('fake-ip-range', '__F4__'))
emit(c.fetch('dns', {}).fetch('fake-ip-range6', '__F6__'))
emit(c.fetch('tun', {}).fetch('enable', false))
emit(c.fetch('ipv6', false))
emit(c.fetch('dns', {}).fetch('use-system-hosts', true))
"""
    code = code.replace('__F4__', CFG['fake4']).replace('__F6__', CFG['fake6'])
    p = subprocess.run(['ruby', '-ryaml', '-e', code, str(path), CFG['openclash_dir']], capture_output=True)
    assert p.returncode == 0, 'YAML metadata read failed: ' + p.stderr.decode(errors='replace')
    data = p.stdout
    pos = 0

    def get():
        nonlocal pos
        n = struct.unpack('!I', data[pos:pos + 4])[0]
        pos += 4
        s = data[pos:pos + n].decode()
        pos += n
        return s

    nodes = []
    for i in range(int(get())):
        nodes.append(dict(zip(['name', 'type', 'server', 'port', 'ports', 'network', 'udp'],
                              [get() for _ in range(7)]), index=i))
    keys = ['http_port', 'socks_port', 'mixed_port', 'tproxy_port', 'secret', 'auth',
            'fake4', 'fake6', 'tun', 'ipv6', 'system_hosts']
    meta = dict(zip(keys, [get() for _ in range(len(keys))]))
    meta['nodes'] = nodes
    meta['runtime'] = str(path)
    return meta


def skip(d, n):
    while d[n]:
        if d[n] & 192 == 192:
            return n + 2
        n += d[n] + 1
    return n + 1


def addresses(d):
    """Extract globally routable A/AAAA answers from a DNS wire message (drops fake-ip)."""
    h = struct.unpack('!6H', d[:12])
    assert h[1] & 15 == 0
    n = 12
    for _ in range(h[2]):
        n = skip(d, n) + 4
    out = []
    for _ in range(h[3]):
        n = skip(d, n)
        typ, _cls, _ttl, size = struct.unpack('!HHIH', d[n:n + 10])
        n += 10
        if typ in (1, 28):
            ip = ipaddress.ip_address(d[n:n + size])
            if ip.is_global:
                out.append(str(ip))
        n += size
    return out
