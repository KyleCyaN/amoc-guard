# amoc-guard

**Zero-hardcode, fail-closed anti-leak deployment & guard suite tailor-made for OpenWrt `AdGuardHome + MosDNS + OpenClash (Mihomo)`.**

`amoc-guard` turns an OpenWrt gateway (single-arm bypass router or main router) running **AdGuardHome + MosDNS + OpenClash** into a strictly fail-closed, encrypted-DNS, zero-leak transparent proxy stack — **without hardcoding any IP address, subscription filename, proxy group name, port, or ISP IPv6 prefix**.

---

## Core Design Principles

1. **Single Source of Truth & Zero Hardcoding (`core/amoc_config.py`)**
   - Every runtime parameter resolves in strict priority:
     1. `/etc/config/amoc-guard` (explicit operator UCI override)
     2. Live system discovery (OpenClash UCI, MosDNS UCI, AdGuardHome YAML, `ip addr`, `ip rule`, live Clash process GID & `-f` runtime)
     3. Structural defaults only (RFC private CIDRs and standard port numbers)
   - Switching OpenClash subscriptions, changing MosDNS domestic DoH servers, toggling OpenClash `disable_udp_quic`, or experiencing ISP IPv6 `/64` prefix rotation all sync **automatically** with zero manual script edits.
2. **Native Configuration Surfaces Only (Complete Decoupling)**
   - **OpenClash**: configured strictly via native UCI (`openclash.config.*`, `openclash.@dns_servers[]`, `openclash.@authentication[]`) and native `/etc/openclash/custom/` rules — **never modifies user subscription YAML files** and **never hacks `openclash_custom_overwrite.sh`**.
   - **MosDNS**: configured strictly via native UCI (`/etc/config/mosdns`) and `/etc/mosdns/rule/{whitelist,greylist}.txt` — never hand-edits `/var/etc/mosdns.json`.
   - **AdGuardHome**: configured strictly via native `/etc/AdGuardHome.yaml`.
3. **Dual-Layer Strict Fail-Closed Guard (`nftables` + `iptables/ip6tables`)**
   - **No Clash GID Bypass**: Clash/Mihomo (`gid=65534`) is restricted to a strict allowlist of dynamically synced proxy node endpoints (TCP + UDP + IPv4/IPv6 + port ranges), discovered domestic encrypted DNS upstreams, LAN/local ranges, and CN CIDRs (`@cn4`/`@cn6`). Accidental `DIRECT` rules or misconfigured subscriptions **cannot leak your real IP to overseas hosts**.
   - **Zero Outbound Plaintext DNS**: All LAN/router port 53 is hijacked to AdGuardHome → MosDNS → encrypted domestic DoH / OpenClash pure-IP overseas DoH (via proxy). `adaptive_sync.py` resolves proxy server hostnames exclusively via RFC 8484 encrypted DoH.
   - **Client Bypass Lockdown**: Blocks LAN clients from bypassing DNS via port 53, DoT/DoQ (853), domestic DoH (:443), and Apple Private Relay / Firefox DoH canary signals.
   - **STUN / WebRTC / ICMP / QUIC**: Universal built-in `REJECT` rules block STUN/WebRTC IP discovery across all subscriptions; overseas ICMP/ICMPv6 is blocked while domestic CN ping remains functional; QUIC (UDP/443) drop is natively driven by OpenClash's `disable_udp_quic` switch and placed ahead of Fake-IP TPROXY.
   - **Public IPv6 Inbound Default-DROP**: `input_guard` / `AMOC_IN6` dynamically tracks ISP IPv6 prefix rotations via `hotplug` and drops all non-LAN public IPv6 inbound connections by default.

---

## Architecture

```text
LAN Client (IPv4 / IPv6)
  │
  ├─ DNS (:53 hijacked) ──► AdGuardHome (:53) ──► MosDNS (:5335)
  │                                                ├─ CN domains ──► Domestic IP-literal DoH (HTTPS :443, A + AAAA)
  │                                                └─ Foreign/Grey ──► OpenClash (:7874, Fake-IP, AAAA filtered in cn-only mode)
  │                                                                      └─ Overseas IP-literal DoH (1.1.1.1 / 8.8.8.8 / 9.9.9.9 via Proxy)
  │
  └─ Data Traffic ──► AMOC_PRE4/6 (mangle PREROUTING)
                        ├─ Foreign/Fake-IP UDP/443 (QUIC) ──► DROP (when disable_udp_quic=1)
                        ├─ Local / LAN / CN (@cn4, @cn6) ──► DIRECT (with LAN DoH :443 blocked in FORWARD)
                        └─ Fake-IP / Non-CN TCP+UDP ──► TPROXY (:7895, mark 0x162, table 354) ──► Clash/Mihomo
                                                                                                   │
                                                                               nftables amoc_guard + AMOC_CORE4/6
                                                                               (Strict allowlist: proxy TCP/UDP endpoints + CN + local + DoH only)
```

---

## Prerequisites & Architecture Support

`amoc-guard` is written in pure POSIX `/bin/sh` + Python 3 (3.6+) standard library with zero precompiled binaries — it is **fully architecture-agnostic**:

- **Supported Architectures**: `x86_64`, `aarch64` / ARM64 (NanoPi R2S/R4S/R5S/R6S, MediaTek Filogic MT7981/MT7986/MT7988, Qualcomm IPQ60xx/IPQ807x, Raspberry Pi 4/5), `armv7`, `mips` / `mipsel`, `riscv64`.
- **Supported OpenWrt Versions**: OpenWrt / ImmortalWrt / iStoreOS 22.03, 23.05, 24.10, and 25.x (`opkg` and `apk` both supported).
- **Supported Topologies**: Both single-arm bypass gateway (旁路由) and main router (主路由), IPv4-only or dual-stack IPv4+IPv6 kernels.
- **Required Stack & Packages**:
  - `AdGuardHome` (both `/etc/init.d/AdGuardHome` and official lowercase `/etc/init.d/adguardhome` auto-detected), `mosdns`, `luci-app-openclash` (Mihomo/Meta core: `clash`, `clash_meta`, or `mihomo` auto-detected)
  - `python3`, `ruby`, `ruby-yaml`, `ipset`, `iptables-nft` (or `iptables`), `ip6tables-nft` (on IPv6 kernels), `iptables-mod-tproxy`, `kmod-nft-tproxy`, `nftables` (`nft`), `ip-full`
  - Optional: `curl`, `tcpdump` (for `amoc-guard verify --pcap-check`)
  - Recommended minimum hardware: ≥ 256 MB RAM & ≥ 64 MB free overlay/storage (due to Python 3 + AdGuardHome + MosDNS + Mihomo running concurrently).

---

## Quick Start

Copy this repository to your OpenWrt router (e.g. `/tmp/amoc-guard`) and run:

```sh
cd /tmp/amoc-guard
chmod +x install.sh uninstall.sh

# Preview planned changes without modifying the router
./install.sh --dry-run

# Recommended one-click install (Option 2: keep domestic IPv6, filter overseas AAAA)
./install.sh \
  --ipv6-mode cn-only \
  --enable-proxy-auth \
  --rotate-dashboard-pass \
  --yes
```

### Migrating from legacy `net-hardening` or `quicblock`

```sh
./install.sh --ipv6-mode cn-only --migrate-legacy --yes
```

### IPv6 Modes (`--ipv6-mode`)

| Mode | Behavior | When to Use |
| :--- | :--- | :--- |
| `cn-only` *(default)* | Keeps native IPv6 for domestic CN domains via MosDNS; OpenClash sets `ipv6_dns=0` so overseas domains return IPv4 Fake-IP only; fail-closed IPv6 guard remains active | Best balance when your ISP provides native IPv6 but proxy nodes are IPv4-only |
| `disable` | Disables OpenClash IPv6 and LAN RA/DHCPv6 on OpenWrt (also disable LAN IPv6 on main router) | Maximum simplicity & zero IPv6 attack surface |
| `dual-stack` | Enables full IPv4 + IPv6 Fake-IP and proxy egress | Only when your active proxy nodes have verified IPv6 egress |

---

## CLI Reference (`amoc-guard`)

After installation, `/usr/bin/amoc-guard` is available system-wide:

```sh
amoc-guard audit                 # Verify UCI hooks, hotplug, cron, and zero-hardcode discovery
amoc-guard status                # Inspect active nftables/iptables chains & packet counters
amoc-guard sync [--refresh]      # Resolve proxy nodes via encrypted DoH and sync policy/firewall
amoc-guard apply                 # Atomically re-apply nftables + iptables/ip6tables guards
amoc-guard verify                # Run live DNS, egress, ICMP, QUIC, and anti-leak checks
amoc-guard verify --pcap-check   # Also capture 6s on LAN to prove 0 outbound plaintext 53/853
amoc-guard dump [--json]         # Dump all dynamically resolved configuration keys
amoc-guard rollback [backup_dir] # Flush owned rules and restore timestamped config backup
```

---

## Single-Arm Bypass Router + Main Router (e.g. ASUS) Notes

When running OpenWrt as a single-arm bypass gateway behind a main router (such as ASUS RT-AX86U Pro) with `--ipv6-mode cn-only`:

1. Keep the main router's **IPv6 Router Advertisement = Enabled** if OpenWrt learns the dynamic ISP prefix via SLAAC from the main router (disabling it without DHCPv6-PD delegation will cause OpenWrt to lose its IPv6 prefix).
2. Set **Auto-connect to DNS Server = Disabled** on the main router's IPv6 page and point LAN DHCPv4 Gateway + DNS to your OpenWrt IP.
3. Ensure **IPv6 Firewall = Enabled** on the main router so LAN hosts' global IPv6 addresses are protected from unsolicited inbound scans.
4. On Windows clients using `cn-only` mode, `IPv6 Connectivity: No Internet access` in the adapter status dialog is **expected** (Windows NCSI probes overseas `ipv6.msftconnecttest.com`, whose AAAA record is intentionally filtered), while domestic IPv6 works at full speed.

---

## Uninstall & Rollback

Every install writes a complete timestamped backup under `/etc/amoc-guard/backups/<timestamp>` and updates `/etc/amoc-guard/latest-backup`.

```sh
# Restore previous OpenClash/MosDNS/AdGuardHome/firewall configs and remove amoc-guard
./uninstall.sh

# Remove amoc-guard rules only, keeping current stack configs
./uninstall.sh --no-restore

# Full cleanup including /etc/amoc-guard directory and UCI config
./uninstall.sh --purge
```

---

## Project Layout

```text
amoc-guard/
├── install.sh                       # One-click idempotent OpenWrt installer
├── uninstall.sh                     # Safe uninstaller & automatic backup rollback
├── core/
│   ├── amoc_config.py               # Single source of truth (UCI -> live discovery -> defaults)
│   ├── adaptive_common.py           # Profile/runtime discovery & Ruby YAML metadata extractor
│   ├── adaptive_sync.py             # Encrypted RFC 8484 DoH node resolver -> policy.json & /etc/hosts
│   ├── nft_guard.py                 # Independent fail-closed nftables table generator
│   ├── firewall.py                  # Independent iptables/ip6tables TPROXY & fail-closed owner
│   ├── service.py                   # Procd self-healing watchdog
│   └── rollback.py                  # Atomic flush & backup restoration helper
├── scripts/
│   ├── amoc-guard                   # Unified CLI installed to /usr/bin/amoc-guard
│   ├── configure_stack.py           # Native UCI/YAML configurator for AGH + MosDNS + OpenClash
│   ├── sync_rules.sh                # Refresh bundled Clash & MosDNS rules from upstream
│   └── verify.py                    # End-to-end live anti-leak verification suite
├── rules/                           # Bundled rules (Clash .yaml + MosDNS plain-text .txt)
│   ├── clash/                       # 21 Clash classical .yaml rule-provider lists (incl. unified AI.yaml & Microsoft.yaml)
│   └── mosdns/                      # 4 MosDNS domain/CIDR plain-text lists (CNCIDR, Direct, LANCIDR, Private)
├── hooks/
│   ├── firewall-hook.sh             # Firewall & OpenClash custom firewall hook entrypoint
│   ├── 99-amoc-guard.hotplug        # Dynamic LAN IPv4/IPv6 prefix refresh on interface events
│   └── amoc-guard.init              # /etc/init.d/amoc-guard procd service
├── templates/                       # Subscription-agnostic rule, sniffer, sysctl & UCI templates
└── tests/
    └── test_amoc_config.py          # Offline unit tests (URI parsing, ranges, nft formatting, zero-hardcode check)
```

---

## Bundled Rule Providers

`rules/clash/*.yaml` bundles 21 Clash/Mihomo classical YAML rule-provider sets (synced, deduplicated, and enriched from [KyleCyaN/clash-rule-providers](https://github.com/KyleCyaN/clash-rule-providers) & upstream registries), including unified `rules/clash/AI.yaml` (ChatGPT, Claude, Gemini, Muse, Grok) and `rules/clash/Microsoft.yaml` (Microsoft + Bing + Copilot + OneDrive + Office + Azure), with `Google.yaml` cleanly decoupled from AI and YouTube. STUN blocking is enforced universally via `templates/openclash_custom_rules.list` (`DOMAIN-KEYWORD,stun` + ports 3478/5349/19302) rather than a static `STUN.yaml`.

`rules/mosdns/*.txt` bundles 4 clean plain-text lists (`CNCIDR.txt`, `Direct.txt`, `LANCIDR.txt`, `Private.txt`) kept as `.txt` because MosDNS `domain_set`/`ip_set` requires line-delimited plain text rather than YAML (`Netflix` and `Telegram` are handled natively by OpenClash Fake-IP).

To refresh upstream rules (while preserving `rules/clash/AI.yaml`):

```sh
./scripts/sync_rules.sh
# Or override upstream repo URL:
RULES_REPO_URL="https://github.com/<owner>/<repo>.git" ./scripts/sync_rules.sh
```

---

## License

MIT
