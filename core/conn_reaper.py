#!/usr/bin/python3
"""Lightweight idle-connection reaper for OpenClash (Mihomo).

Dynamically discovers the active Mihomo REST controller & secret from the
running process (/proc/<pid>/cmdline -f <yaml>), tracks per-connection byte
deltas, and closes truly idle or zero-byte hung connections via
DELETE /connections/{id}. Zero hardcoded secrets, ports, or profile names.
"""
import json
import os
import pathlib
import re
import signal
import sys
import time
import urllib.error
import urllib.request

STATUS_FILE = pathlib.Path('/tmp/oc-conn-reaper.status.json')
CONF_FILE = pathlib.Path('/etc/oc-conn-reaper.conf')

DEFAULTS = {
    'POLL_INTERVAL': 10,
    'ZERO_BYTE_TTL': 20,      # 0 B / 0 B hung connections killed after 20s
    'UDP_IDLE_TTL': 180,      # silent UDP sessions aligned with kernel nf_conntrack_udp_timeout_stream
    'TCP_IDLE_TTL': 90,       # silent regular TCP connections closed after 90s
    'INTERNAL_DOH_TTL': 300,  # Mihomo self-originated DoH sockets (srcPort=0)
    'GAME_IDLE_TTL': 600,     # FPS/game lobby, matchmaking, anti-cheat & voice protection
    'SSH_IDLE_TTL': 600,      # SSH (:22) terminal protection
}

GAME_TOKENS = (
    'fps', 'steam', 'xbox', 'discord', 'epic', 'riot', 'blizzard', 'battlenet',
    'minecraft', 'playstation', 'nintendo', 'flight-simulator', 'flight simulator',
    'gameloft', 'game',
)


def load_conf(conf_path=CONF_FILE):
    cfg = dict(DEFAULTS)
    p = pathlib.Path(conf_path)
    if p.is_file():
        for raw in p.read_text(encoding='utf-8', errors='replace').splitlines():
            line = raw.split('#', 1)[0].strip()
            if '=' not in line:
                continue
            k, v = [x.strip() for x in line.split('=', 1)]
            if k in cfg:
                try:
                    n = int(v)
                    if n >= 5:
                        cfg[k] = n
                except ValueError:
                    pass
    return cfg


def discover_mihomo_api():
    """Find external-controller and secret from the live Mihomo/Clash process."""
    cfg_path = None
    proc = pathlib.Path('/proc')
    if not proc.is_dir():
        return None, None
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            comm = (entry / 'comm').read_text().strip()
            if not (comm in ('clash', 'clash_meta', 'mihomo') or comm.startswith(('clash', 'mihomo'))):
                continue
            argv = (entry / 'cmdline').read_bytes().split(b'\0')
            if b'-f' in argv:
                idx = argv.index(b'-f') + 1
                if idx < len(argv):
                    cfg_path = argv[idx].decode('utf-8', errors='replace')
                    break
        except OSError:
            continue

    if not cfg_path or not pathlib.Path(cfg_path).is_file():
        return None, None

    txt = pathlib.Path(cfg_path).read_text(encoding='utf-8', errors='replace')
    m_ctl = re.search(r'^external-controller:\s*["\']?([^"\'\r\n]+)', txt, re.M)
    m_sec = re.search(r'^secret:\s*["\']?([^"\'\r\n]+)', txt, re.M)
    ctl = m_ctl.group(1).strip() if m_ctl else '127.0.0.1:9090'
    if ctl.startswith('0.0.0.0:'):
        ctl = '127.0.0.1:' + ctl.split(':', 1)[1]
    elif ctl.startswith(':'):
        ctl = '127.0.0.1' + ctl
    secret = m_sec.group(1).strip() if m_sec else ''
    return f'http://{ctl}', secret


def api_request(base, secret, path, method='GET'):
    hdr = {'Authorization': f'Bearer {secret}'} if secret else {}
    req = urllib.request.Request(base + path, headers=hdr, method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        body = resp.read()
        return json.loads(body.decode('utf-8')) if body else {}


def is_game_or_voice(conn):
    meta = conn.get('metadata') or {}
    parts = [
        str(conn.get('rulePayload') or ''),
        str(meta.get('host') or ''),
        ' '.join(str(x) for x in (conn.get('chains') or [])),
    ]
    haystack = ' '.join(parts).lower()
    return any(tok in haystack for tok in GAME_TOKENS)


def classify_ttl(conn, cfg):
    meta = conn.get('metadata') or {}
    net = (meta.get('network') or 'tcp').lower()
    src_ip = str(meta.get('sourceIP') or '')
    src_port = str(meta.get('sourcePort') or '')
    dst_port = str(meta.get('destinationPort') or '')
    up = int(conn.get('upload') or 0)
    dn = int(conn.get('download') or 0)

    if up == 0 and dn == 0:
        return cfg['ZERO_BYTE_TTL'], 'zero_byte'
    if not src_ip or src_port == '0':
        return cfg['INTERNAL_DOH_TTL'], 'internal_doh'
    if is_game_or_voice(conn):
        return cfg['GAME_IDLE_TTL'], 'game_idle'
    if net == 'udp':
        return cfg['UDP_IDLE_TTL'], 'udp_idle'
    if dst_port == '22':
        return cfg['SSH_IDLE_TTL'], 'ssh_idle'
    return cfg['TCP_IDLE_TTL'], 'tcp_idle'


def write_status(payload):
    tmp = STATUS_FILE.with_name(STATUS_FILE.name + '.tmp')
    tmp.write_text(json.dumps(payload, indent=2) + '\n', encoding='utf-8')
    os.replace(tmp, STATUS_FILE)


def run_daemon():
    stop = False

    def _sig(_s, _f):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)

    cfg = load_conf()
    base, secret = None, None
    tracked = {}
    stats = {'zero_byte': 0, 'udp_idle': 0, 'tcp_idle': 0, 'game_idle': 0, 'internal_doh': 0, 'ssh_idle': 0}
    started_at = time.time()
    recent_kills = []

    while not stop:
        now = time.time()
        try:
            if not base:
                base, secret = discover_mihomo_api()
            if base:
                try:
                    data = api_request(base, secret, '/connections')
                except urllib.error.HTTPError as e:
                    if e.code == 401:
                        base, secret = discover_mihomo_api()
                        data = api_request(base, secret, '/connections') if base else None
                    else:
                        raise
                if data is not None:
                    conns = data.get('connections') or []
                    live_ids = set()
                    reaped_this_tick = 0
                    for c in conns:
                        cid = c.get('id')
                        if not cid:
                            continue
                        live_ids.add(cid)
                        total_bytes = int(c.get('upload') or 0) + int(c.get('download') or 0)
                        rec = tracked.get(cid)
                        if rec is None:
                            tracked[cid] = {'bytes': total_bytes, 'last_active': now}
                            continue
                        if total_bytes != rec['bytes']:
                            rec['bytes'] = total_bytes
                            rec['last_active'] = now
                            continue

                        idle_for = now - rec['last_active']
                        ttl, reason = classify_ttl(c, cfg)
                        if idle_for >= ttl:
                            try:
                                api_request(base, secret, f'/connections/{cid}', method='DELETE')
                                stats[reason] = stats.get(reason, 0) + 1
                                reaped_this_tick += 1
                                meta = c.get('metadata') or {}
                                host = meta.get('host') or meta.get('destinationIP') or '?'
                                port = meta.get('destinationPort') or '?'
                                recent_kills.append({
                                    'ts': int(now),
                                    'reason': reason,
                                    'idle_s': int(idle_for),
                                    'net': meta.get('network', '?'),
                                    'target': f'{host}:{port}',
                                })
                                if len(recent_kills) > 20:
                                    recent_kills = recent_kills[-20:]
                                tracked.pop(cid, None)
                                live_ids.discard(cid)
                            except Exception:
                                pass

                    for stale_id in list(tracked.keys()):
                        if stale_id not in live_ids:
                            tracked.pop(stale_id, None)

                    write_status({
                        'pid': os.getpid(),
                        'uptime_s': int(now - started_at),
                        'api': base,
                        'active_tracked': len(tracked),
                        'reaped_total': sum(stats.values()),
                        'reaped_by_reason': stats,
                        'last_tick_reaped': reaped_this_tick,
                        'last_tick': int(now),
                        'thresholds': cfg,
                        'recent_kills': recent_kills[-10:],
                    })
        except Exception:
            base, secret = None, None

        for _ in range(cfg['POLL_INTERVAL']):
            if stop:
                break
            time.sleep(1)


def show_status():
    if not STATUS_FILE.is_file():
        print('oc-conn-reaper: no status snapshot yet (is service running?)')
        return 1
    st = json.loads(STATUS_FILE.read_text(encoding='utf-8'))
    print(f"oc-conn-reaper  PID={st['pid']}  uptime={st['uptime_s']}s  api={st['api']}")
    print(f"tracked_conns={st['active_tracked']}  reaped_total={st['reaped_total']}  by_reason={st['reaped_by_reason']}")
    print(f"thresholds={st['thresholds']}")
    kills = st.get('recent_kills') or []
    if kills:
        print('recent_kills:')
        for k in kills:
            print(f"  [{k['reason']}] idle={k['idle_s']}s {k['net']} -> {k['target']}")
    return 0


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'status'
    if cmd == 'run':
        run_daemon()
        return 0
    if cmd == 'status':
        return show_status()
    print('Usage: oc-conn-reaper [run|status]', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
