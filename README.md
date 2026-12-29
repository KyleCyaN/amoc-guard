# amoc-guard

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-22.03%20%7C%2023.05%20%7C%2024.10%20%7C%2025.x-00B5E2.svg)](https://openwrt.org/)
[![Architecture](https://img.shields.io/badge/Arch-x86__64%20%7C%20ARM64%20%7C%20ARMv7%20%7C%20MIPS%20%7C%20RISC--V-brightgreen.svg)](#compatibility--prerequisites)

**English** | [简体中文](README_ZH.md)

**Zero-hardcode, completely decoupled, fail-closed anti-leak deployment & guard suite tailor-made for OpenWrt `AdGuardHome + MosDNS + OpenClash (Mihomo)`.**

`amoc-guard` transforms any OpenWrt gateway (single-arm bypass router or main router) running **AdGuardHome + MosDNS + OpenClash** into a strictly fail-closed, encrypted-DNS, zero-leak transparent proxy stack — **without hardcoding any IP address, subscription filename, proxy group name, LAN interface name, port, or ISP IPv6 prefix**.

---

## Table of Contents

- [Core Design Principles](#core-design-principles)
- [Traffic & Security Architecture](#traffic--security-architecture)
- [Compatibility & Prerequisites](#compatibility--prerequisites)
- [Step-by-Step Deployment Guide](#step-by-step-deployment-guide)
  - [Step 1: Install Required Packages](#step-1-install-required-packages)
  - [Step 2: Download amoc-guard to OpenWrt](#step-2-download-amoc-guard-to-openwrt)
  - [Step 3: Preview Changes (Dry Run)](#step-3-preview-changes-dry-run)
  - [Step 4: One-Click Installation](#step-4-one-click-installation)
  - [Step 5: Main Router & LAN Client Setup (Single-Arm Bypass Gateway)](#step-5-main-router--lan-client-setup-single-arm-bypass-gateway)
  - [Step 6: Anti-Leak Verification](#step-6-anti-leak-verification)
- [Using Bundled Rule Providers](#using-bundled-rule-providers)
- [CLI Reference (`amoc-guard`)](#cli-reference-amoc-guard)
- [Day-2 Operations & Customization](#day-2-operations--customization)
- [Troubleshooting & FAQ](#troubleshooting--faq)
- [Rollback & Uninstall](#rollback--uninstall)
- [Project Structure & Testing](#project-structure--testing)
- [Author & License](#author--license)

---

## Core Design Principles

1. **Single Source of Truth & Zero Hardcoding (`core/amoc_config.py`)**
   - Every runtime parameter resolves dynamically in strict priority:
     1. `/etc/config/amoc-guard` (explicit operator UCI override)
     2. Live system discovery (OpenClash UCI, MosDNS UCI, AdGuardHome YAML, `ip addr`, `ip rule`, live `clash`/`clash_meta`/`mihomo` process GID & `-f` runtime)
     3. Structural defaults only (RFC private CIDRs and standard port numbers)
   - Switching OpenClash subscriptions, changing domestic DoH servers, toggling `disable_udp_quic`, renaming your LAN bridge, or ISP IPv6 `/64` prefix rotation all sync **automatically** with zero manual edits.
2. **Native Configuration Surfaces Only (Complete Decoupling)**
   - **OpenClash**: configured strictly via native UCI (`openclash.config.*`, `openclash.@dns_servers[]`, `openclash.@authentication[]`) and native `/etc/openclash/custom/` rules — **never modifies your subscription YAML** and **never hacks `openclash_custom_overwrite.sh`**.
   - **MosDNS**: configured strictly via native UCI (`/etc/config/mosdns`) and `/etc/mosdns/rule/{whitelist,greylist}.txt` — never hand-edits `/var/etc/mosdns.json`.
   - **AdGuardHome**: configured strictly via native `AdGuardHome.yaml` (auto-detecting both `AdGuardHome` and official lowercase `adguardhome`, and enabling dual-stack `["0.0.0.0", "::"]:53` whenever IPv6 is active so LAN clients can use OpenWrt's permanent `fe80::...` link-local RDNSS).
   - **Optional Main-Router Companion Kit (`extras/asuswrt-merlin/`)**: decoupled, zero-hardcode Asuswrt-Merlin `dnsmasq.postconf` + `firewall-start` IPv6 STUN/DNS guard templates to eliminate main-router RDNSS leaks and LAN IPv6 bypasses without touching OpenWrt's core.
3. **Dual-Layer Strict Fail-Closed Guard (`nftables` + `iptables/ip6tables`)**
   - **No Clash GID Bypass**: Clash/Mihomo (`gid=65534` or dynamically discovered GID) is locked to a strict allowlist of dynamically synced proxy endpoints (TCP + UDP + IPv4/IPv6 + port ranges), discovered encrypted DNS upstreams, LAN/local ranges, and CN CIDRs (`@cn4`/`@cn6`). Accidental `DIRECT` rules or broken subscriptions **cannot leak your real IP to overseas hosts**.
   - **Zero Outbound Plaintext DNS**: All LAN and router port 53 traffic is hijacked to AdGuardHome → MosDNS → domestic IP-literal DoH / OpenClash overseas IP-literal DoH (via proxy). `adaptive_sync.py` resolves proxy server domains exclusively via RFC 8484 encrypted DoH, and bootstrap DoH endpoints are exempted from TPROXY marking to prevent startup deadlocks.
   - **Client Bypass Lockdown**: Blocks LAN clients from bypassing DNS via UDP/TCP 53, DoT/DoQ 853, domestic DoH `:443`, Apple Private Relay (`mask.icloud.com`), and Firefox DoH canary (`use-application-dns.net`).
   - **STUN / WebRTC / ICMP / QUIC Hardening**: Built-in `REJECT` rules in `openclash_custom_rules.list` block STUN/WebRTC globally (`DOMAIN-KEYWORD,stun` + ports `3478/5349/19302`); overseas ICMP/ICMPv6 is blocked while domestic CN ping remains normal; QUIC (UDP/443) drop is natively driven by OpenClash's `disable_udp_quic` switch and placed ahead of Fake-IP TPROXY.
   - **Public IPv6 Inbound Default-DROP**: `input_guard` / `AMOC_IN6` dynamically tracks ISP IPv6 prefix changes via `hotplug` and drops all unsolicited non-LAN IPv6 inbound packets.

---

## Traffic & Security Architecture

```text
LAN Client (IPv4 / IPv6)
  │
  ├─ DNS (:53 hijacked; :853 & LAN DoH :443 blocked)
  │    └─► AdGuardHome (:53, DDR/WHOIS disabled, canary blocked)
  │          └─► MosDNS (:5335)
  │                ├─ CN domains ────────► Domestic IP-literal DoH (HTTPS :443, A + AAAA)
  │                └─ Foreign / Greylist ► OpenClash (:7874, Fake-IP, AAAA filtered in cn-only)
  │                                          └─► Overseas IP-literal DoH (1.1.1.1/8.8.8.8/9.9.9.9 via Proxy)
  │
  └─ Data Traffic ──► AMOC_PRE4/6 (mangle PREROUTING)
                        ├─ Foreign / Fake-IP UDP/443 (QUIC) ──► DROP (when disable_udp_quic=1)
                        ├─ Local / LAN / CN (@cn4, @cn6) ─────► DIRECT (LAN DoH :443 blocked in FORWARD)
                        └─ Fake-IP / Non-CN TCP + UDP ────────► TPROXY (:7895, mark 0x162, table 354)
                                                                  │
                                                                  ▼
                                                          Clash / Mihomo Core
                                                                  │
                                                nftables amoc_guard + AMOC_CORE4/6
                                        (Strict allowlist: synced proxy TCP/UDP endpoints
                                         + CN CIDRs + Local/LAN + Domestic DoH ONLY)
```

---

## Compatibility & Prerequisites

`amoc-guard` is written in pure POSIX `/bin/sh` + Python 3 (3.6+) standard library with zero compiled binaries — it is **100% architecture-agnostic**:

| Dimension | Supported Targets |
| :--- | :--- |
| **CPU Architectures** | `x86_64`, `aarch64` / ARM64 (NanoPi R2S/R4S/R5S/R6S, MediaTek Filogic MT7981/MT7986/MT7988, Qualcomm IPQ60xx/IPQ807x, Raspberry Pi 4/5), `armv7`, `mips` / `mipsel`, `riscv64` |
| **OpenWrt Distributions** | OpenWrt, ImmortalWrt, iStoreOS (`22.03`, `23.05`, `24.10`, `25.x` — both `opkg` and `apk`) |
| **Network Topologies** | Single-arm bypass gateway (旁路由) & Main router (主路由) |
| **IP Stack Modes** | Dual-stack IPv4 + IPv6, or IPv4-only kernels (auto-detected) |
| **Hardware Recommendation** | ≥ 256 MB RAM and ≥ 64 MB free overlay storage |

### Required Services & Packages
- **Core Stack** (installed & configured with a valid OpenClash subscription):
  - `AdGuardHome` (both `/etc/init.d/AdGuardHome` and official lowercase `/etc/init.d/adguardhome` auto-detected)
  - `mosdns` (v5)
  - `luci-app-openclash` (Mihomo/Meta core: `clash`, `clash_meta`, or `mihomo` auto-detected)
- **System Dependencies**:
  - `python3`, `ruby`, `ruby-yaml`, `ipset`, `iptables-nft` (or `iptables`), `ip6tables-nft` (on IPv6 kernels), `iptables-mod-tproxy`, `kmod-nft-tproxy`, `nftables`, `ip-full`
  - Optional: `curl`, `tcpdump` (for `amoc-guard verify --pcap-check`)

---

## Step-by-Step Deployment Guide

### Step 1: Install Required Packages

SSH into your OpenWrt router as `root` and install any missing dependencies:

```sh
# OpenWrt 22.03 / 23.05 / 24.10 (opkg)
opkg update
opkg install python3 ruby ruby-yaml ipset iptables-nft ip6tables-nft \
  iptables-mod-tproxy kmod-nft-tproxy nftables ip-full curl tcpdump

# OpenWrt 25.x+ (apk)
apk update
apk add python3 ruby ruby-yaml ipset iptables-nft ip6tables-nft \
  iptables-mod-tproxy kmod-nft-tproxy nftables ip-full curl tcpdump
```

> Verify that **AdGuardHome**, **MosDNS**, and **OpenClash** (with a working subscription selected under `openclash.config.config_path`) are installed before continuing.

### Step 2: Download `amoc-guard` to OpenWrt

```sh
# Option A: Clone directly on OpenWrt (if git is installed)
git clone https://github.com/KyleCyaN/amoc-guard.git /tmp/amoc-guard
cd /tmp/amoc-guard

# Option B: Upload from your PC via scp
# scp -r amoc-guard root@<openwrt-lan-ip>:/tmp/
```

Make the installer scripts executable:

```sh
chmod +x /tmp/amoc-guard/install.sh /tmp/amoc-guard/uninstall.sh
```

### Step 3: Preview Changes (Dry Run)

Run `--dry-run` first to inspect all planned UCI and native configuration updates without touching the router:

```sh
cd /tmp/amoc-guard
./install.sh --ipv6-mode cn-only --dry-run
```

### Step 4: One-Click Installation

Run the recommended installation command:

```sh
cd /tmp/amoc-guard
./install.sh \
  --ipv6-mode cn-only \
  --enable-proxy-auth \
  --rotate-dashboard-pass \
  --yes
```

> **Note**: When `--enable-proxy-auth` or `--rotate-dashboard-pass` is passed, newly generated 20-character credentials are printed once at the end of installation (`CREDENTIAL_PROXY_AUTH=...`, `CREDENTIAL_DASHBOARD_PASSWORD=...`). Save them if you access the OpenClash dashboard or mixed proxy port directly.

#### Migrating from legacy `net-hardening` or `quicblock`

```sh
./install.sh --ipv6-mode cn-only --migrate-legacy --yes
```

#### Installer CLI Options

| Option | Default | Description |
| :--- | :--- | :--- |
| `--install-dir <path>` | `/etc/amoc-guard` | Target runtime install directory |
| `--ipv6-mode <mode>` | `cn-only` | IPv6 strategy: `cn-only`, `disable`, or `dual-stack` |
| `--cn-doh <urls>` | `https://223.5.5.5/dns-query,https://223.6.6.6/dns-query` | Comma-separated domestic IP-literal DoH URLs (AliDNS dual-IP default avoids DNSPod `1.12.12.12` HTTP 429 rate-limiting) |
| `--remote-doh <urls>` | `https://1.1.1.1/dns-query,https://8.8.8.8/dns-query,https://9.9.9.9/dns-query` | Comma-separated overseas IP-literal DoH URLs |
| `--keep-quic` | off (`disable_udp_quic=1`) | Do not force-drop foreign QUIC UDP/443 |
| `--keep-flow-offload` | off (`flow_offloading=0` + `turboacc`) | Do not disable firewall / TurboACC flow offloading |
| `--keep-lan-ra` | off (auto-disabled on bypass gateways) | Do not auto-disable `dhcp.lan.{ra,dhcpv6,ndp}` when `network.lan.gateway` is set |
| `--no-mtu-fix` | off (`mtu_fix=1` on LAN zone) | Do not enable LAN zone `mtu_fix=1` (TCPMSS clamping for PPPoE MTU 1492) |
| `--no-conn-reaper` | off (`oc-conn-reaper` enabled) | Do not install/enable the active idle-connection reaper daemon |
| `--keep-oc-keepalive` | off (`keep-alive-idle=30`, `interval=10`) | Do not shorten OpenClash default `keep-alive-idle` (`600s` -> `30s`) |
| `--no-block-client-doh` | off (blocked) | Allow LAN clients to reach domestic DoH `:443` directly |
| `--enable-proxy-auth` | off | Enable random 20-char auth on OpenClash HTTP/SOCKS/Mixed ports |
| `--rotate-dashboard-pass` | off | Rotate OpenClash dashboard secret to a random 20-char password |
| `--no-stack-config` | off | Deploy firewall/sync guard only; skip MosDNS/OpenClash/AGH changes |
| `--migrate-legacy` | off | Cleanly stop & disable legacy `/etc/net-hardening` and `quicblock` |
| `--skip-verify` | off | Skip post-install live verification |
| `--dry-run` | off | Preview changes without modifying the router |
| `-y`, `--yes` | off | Non-interactive mode |

#### Choosing an IPv6 Mode (`--ipv6-mode`)

| Mode | Behavior | Recommended When |
| :--- | :--- | :--- |
| `cn-only` *(default)* | Keeps native IPv6 for domestic CN domains via MosDNS; sets `openclash.config.ipv6_dns=0` so overseas domains return IPv4 Fake-IP only; full fail-closed IPv6 guard active | Your ISP provides native IPv6, while your proxy nodes are IPv4-only |
| `disable` | Disables OpenClash IPv6 and OpenWrt LAN RA/DHCPv6 (also disable IPv6 on main router) | Maximum simplicity and zero IPv6 surface |
| `dual-stack` | Enables full IPv4 + IPv6 Fake-IP and proxy egress | Your active proxy nodes have verified IPv6 egress |

### Step 5: Main Router & LAN Client Setup (Single-Arm Bypass Gateway)

When deploying OpenWrt as a **single-arm bypass gateway** behind a physical main router (PPPoE dialer + IPv4 NAT + IPv6 RA advertiser) in `cn-only` mode, the main router sits on the IPv6 default route (`::/0`) and controls LAN DHCP/RA. Follow the three rules below carefully to ensure clean split-routing without **IPv6 RDNSS leaks** or **IPv6 STUN/DNS bypasses**.

#### Rule 1: Main Router WAN DNS vs. LAN DNS
- **WAN DNS**: Keep set to **ISP DNS** (`Connect to DNS Server automatically = Yes`).
- **LAN DHCPv4**: Set **Default Gateway** and **LAN DNS Server** to your OpenWrt bypass router IP (`<openwrt-lan-ip>`).

#### Rule 2: Eliminate Main Router IPv6 RDNSS (`option6:23,[::]`) & Secondary IPv4 DNS (`,0.0.0.0`) Leaks
- **Why "leave IPv6 DNS blank" is NOT enough on ASUS / Asuswrt-Merlin**:
  - Live `tcpdump` RA captures prove that even when **Auto-connect to DNS Server = Disabled** and all IPv6 DNS fields are blank in the ASUS WebUI, `dnsmasq` still emits:
    - `dhcp-option=lan,option6:23,[::]` — advertising the **main router itself** as LAN IPv6 RDNSS (and deleting this line via `pc_delete` still makes `dnsmasq` fall back to advertising its own `fe80::...` link-local IPv6 in Router Advertisements);
    - `dhcp-option=lan,6,<openwrt-lan-ip>,0.0.0.0` — appending the **main router's own IPv4** as a secondary LAN DNS server.
  - Because WAN DNS is kept on ISP DNS (Rule 1), any client querying those main-router addresses bypasses AdGuardHome/MosDNS/OpenClash and hits ISP DNS directly (causing instant DNS leaks and GFW poisoning such as `2001::1`).
- **Permanent fix (zero-hardcode, survives dynamic ISP IPv6 prefix rotation)**:
  1. On OpenWrt, `amoc-guard` (`configure_stack.py`) automatically configures AdGuardHome to listen dual-stack on `:53` (`dns.bind_hosts: ["0.0.0.0", "::"]`) whenever `--ipv6-mode` is not `disable`, and `install.sh` prints your OpenWrt LAN interface's **permanent IPv6 link-local address (`fe80::...`)** at the end of installation (or run `ip -6 -o addr show dev br-lan scope link`). Because `fe80::...` is derived from the interface MAC, it **never changes** when your ISP rotates your global `/64` prefix.
  2. On **Asuswrt-Merlin**, deploy the companion [`extras/asuswrt-merlin/dnsmasq.postconf`](extras/asuswrt-merlin/dnsmasq.postconf) script to replace `dhcp-option=lan,option6:23,[::]` with `dhcp-option=lan,option6:23,[<BYPASS_LINK_LOCAL_V6>]` and strip `,0.0.0.0` from `dhcp-option=lan,6,...`.
  3. On **other main routers** (OpenWrt main router, iKuai, RouterOS, etc.): set LAN DHCPv4 Gateway & DNS to `<openwrt-lan-ip>` (no secondary DNS), keep **IPv6 RA = Enabled** (so OpenWrt receives SLAAC prefix) and **IPv6 Firewall = Enabled**, and explicitly advertise OpenWrt's permanent `fe80::...` as the sole LAN IPv6 RDNSS (or disable RDNSS advertisement completely if your firmware allows omitting RDNSS without self-fallback).

#### Rule 3: Block LAN → WAN IPv6 STUN & External IPv6 DNS/DoT Bypass on the Main Router
- **Why**: In `cn-only` mode, LAN clients use the **main router** as their IPv6 default gateway (`::/0`) so domestic IPv6 traffic flies at full line speed without hair-pinning through OpenWrt. However, if a client (especially mobile phones/apps) sends IPv6 STUN (`UDP/TCP 3478, 5349, 19302`) or hardcoded external IPv6 DNS/DoT (`UDP/TCP 53, 853`, e.g. `2400:3200::1` or `2606:4700:4700::1111`), those packets exit straight through the main router's IPv6 WAN and completely bypass OpenWrt's firewall.
- **Permanent fix**: On the main router's IPv6 `FORWARD` chain (`LAN -> WAN`), `REJECT` (`icmp6-adm-prohibited`) UDP & TCP destination ports `3478, 5349, 19302, 53, 853`. Using `REJECT` instead of silent `DROP` ensures immediate fail-fast fallback without freezing apps, while leaving all domestic native IPv6 HTTPS/HTTP traffic (`443`, `80`, etc.) completely untouched at full speed.

#### Ready-to-Use Asuswrt-Merlin Companion Kit (`extras/asuswrt-merlin/`)
For Asuswrt-Merlin main routers (RT-AX86U Pro, RT-AX88U, GT-AX6000, etc.), this repository ships complete, zero-hardcode companion scripts and a step-by-step guide in [`extras/asuswrt-merlin/README.md`](extras/asuswrt-merlin/README.md):
- [`extras/asuswrt-merlin/dnsmasq.postconf`](extras/asuswrt-merlin/dnsmasq.postconf) — rewrites LAN IPv6 RDNSS to OpenWrt's permanent `fe80::...` and strips `,0.0.0.0` secondary IPv4 DNS.
- [`extras/asuswrt-merlin/amoc-v6-lan-guard.sh`](extras/asuswrt-merlin/amoc-v6-lan-guard.sh) + [`firewall-start.snippet`](extras/asuswrt-merlin/firewall-start.snippet) — installs the idempotent `AMOC_V6_BLOCK` `ip6tables` `FORWARD` chain blocking LAN → WAN IPv6 STUN (`3478/5349/19302`) and external IPv6 DNS/DoT (`53/853`).

#### LAN Client Expectations & Verification
1. **Learned DNS servers**: After reconnecting Wi-Fi or renewing Ethernet DHCP, clients should list **only** `<openwrt-lan-ip>` and `<openwrt-lan-fe80>` — never the main router IP or ISP `240x:...` DNS.
2. **Verify IPv6 DNS split**: `nslookup www.google.com <openwrt-lan-fe80>` must return OpenClash Fake-IP (`198.18.x.x`), while `nslookup www.baidu.com <openwrt-lan-fe80>` returns real domestic IPv4/IPv6.
3. **Verify main-router IPv6 bypass guard**: `nslookup www.baidu.com 2400:3200::1` must be rejected immediately, incrementing the `AMOC_V6_BLOCK` packet counter on the main router.
4. **Windows `cn-only` status note**: Seeing `IPv6 Connectivity: No Internet access` in the Windows adapter dialog is **expected and healthy** — Windows NCSI probes overseas `ipv6.msftconnecttest.com`, whose AAAA record is intentionally filtered to prevent overseas IPv6 leaks, while domestic IPv6 works at full native speed.

### Step 6: Anti-Leak Verification

Run the built-in end-to-end verification suite anytime:

```sh
# Standard live anti-leak check (DNS split, Fake-IP, AAAA filtering, egress, foreign ICMP block, flow offload)
amoc-guard verify

# Full verification + 6-second tcpdump capture proving 0 outbound plaintext DNS (port 53/853)
amoc-guard verify --pcap-check

# Audit all UCI hooks, hotplug, cron, and dynamic discovery
amoc-guard audit
```

Expected final output: `AMOC_GUARD_VERIFY_ALL_PASS`.

---

## Using Bundled Rule Providers

`amoc-guard` ships **21 audited, deduplicated Clash/Mihomo classical `.yaml` rule sets** (3,769 rules total, 100% valid CIDRs with `,no-resolve`) under [`rules/clash/`](rules/clash/) and **4 clean MosDNS plain-text `.txt` lists** under [`rules/mosdns/`](rules/mosdns/).

### Clash Classical Rule Providers (`rules/clash/*.yaml`)

| File | Rules | Coverage Highlights |
| :--- | :---: | :--- |
| [`AI.yaml`](rules/clash/AI.yaml) | 206 | Unified 5-provider AI set: **ChatGPT/OpenAI** (incl. Sora/LiveKit), **Claude/Anthropic** (all domains, keywords, ARIN `AP-2440` IPv4/IPv6 CIDRs, official static IPs, and all 5 official ASNs `399358`/`400243`/`401551`/`4167`/`60808`), **Gemini/Google AI** (DeepMind, AI Studio, NotebookLM, Antigravity, Jules, Labs), **Muse/Meta AI** (`meta.ai`, `metaaiusercontent.com`, `metaaivm.com`, `muse.ai`, Llama), **Grok/xAI** (`x.ai`, `grok.com`, `grokipedia.com`) |
| [`Google.yaml`](rules/clash/Google.yaml) | 714 | Core Google services (cleanly decoupled from AI and YouTube — zero overlap) |
| [`YouTube.yaml`](rules/clash/YouTube.yaml) | 188 | Standalone YouTube domains, `yt3.googleusercontent.com`, IPv4/IPv6 CIDRs, and ASNs (`36040`, `43515`) |
| [`Microsoft.yaml`](rules/clash/Microsoft.yaml) | 199 | Unified Microsoft + Bing + Copilot + MSN + Edge + OneDrive + Office/M365 + Outlook + Windows + VS/VSCode + core Azure |
| [`MicrosoftFlightSimulator.yaml`](rules/clash/MicrosoftFlightSimulator.yaml) | 35 | MSFS 2020 (`Kittyhawk`) & MSFS 2024 (`Sunrise/Limitless`) streaming CDNs, PlayFab, Meteoblue/FlightAware, SimBrief, Navigraph, VATSIM/IVAO & addon stores |
| [`GitHub.yaml`](rules/clash/GitHub.yaml) | 45 | GitHub, `ghcr.io`, `npmjs`, Release S3 buckets, Copilot, `AS36459` |
| [`Steam.yaml`](rules/clash/Steam.yaml) | 60 | Steam Store/Community/Deck/OS, CDNs, `AS32590` |
| [`Telegram.yaml`](rules/clash/Telegram.yaml) | 47 | Telegram domains, TON/Fragment, IPv4/IPv6 CIDRs, all 5 official ASNs (`62041`/`62014`/`59930`/`44907`/`211157`) |
| [`Netflix.yaml`](rules/clash/Netflix.yaml) | 1,157 | Netflix domains, Open Connect CIDRs, `AS2906` |
| [`Facebook.yaml`](rules/clash/Facebook.yaml) | 573 | Facebook, Instagram, Threads (`threads.net`/`threads.com`), WhatsApp, Oculus, `AS32934` |
| [`Twitter.yaml`](rules/clash/Twitter.yaml) | 35 | X/Twitter domains, CIDRs, `AS13414` |
| [`Twitch.yaml`](rules/clash/Twitch.yaml) | 52 | Twitch domains, CloudFront video CDNs, CIDRs, `AS46489` |
| [`Discord.yaml`](rules/clash/Discord.yaml) | 31 | Discord app, voice/media, attachment storage |
| [`Spotify.yaml`](rules/clash/Spotify.yaml) | 34 | Spotify app, Akamai/Fastly audio CDNs |
| [`Bilibili.yaml`](rules/clash/Bilibili.yaml) | 135 | Bilibili domestic & international domains, CDNs, IP-CIDRs |
| [`Minecraft.yaml`](rules/clash/Minecraft.yaml) | 181 | Mojang/Minecraft domains & server CIDRs |
| [`XboxLive.yaml`](rules/clash/XboxLive.yaml) | 26 | Xbox Live, Game Pass, PlayFab |
| [`FPS.yaml`](rules/clash/FPS.yaml) | 24 | Gameloft / Modern Combat 5 (ARIN `GAMEL-2` CIDRs + `AS11807`), EFT/Tarkov, PUBG/Krafton, Valve UDP game ports |
| [`Kaspersky.yaml`](rules/clash/Kaspersky.yaml) | 31 | Kaspersky update/activation/KSN domains & IPs |
| [`SpeedTest.yaml`](rules/clash/SpeedTest.yaml) | 19 | Ookla Speedtest, Cloudflare Speed, Fast.com, LibreSpeed, nPerf |
| [`Pixiv.yaml`](rules/clash/Pixiv.yaml) | 13 | Pixiv, Fanbox, Booth, `pximg.net` |

> **Note on STUN**: `STUN.yaml` is intentionally omitted because [`templates/openclash_custom_rules.list`](templates/openclash_custom_rules.list) blocks STUN/WebRTC globally via `DOMAIN-KEYWORD,stun,REJECT` and `DST-PORT,3478/5349/19302,REJECT`.

### MosDNS Plain-Text Lists (`rules/mosdns/*.txt`)

Kept as plain line-delimited `.txt` because MosDNS v5 `domain_set`/`ip_set` does not accept YAML:
- [`CNCIDR.txt`](rules/mosdns/CNCIDR.txt) (20,249 CN IPv4 + IPv6 CIDRs; also seeded as `amoc-guard` fallback)
- [`Direct.txt`](rules/mosdns/Direct.txt) (121,135 CN direct domains, scrubbed of DNS leak probes like `whoami.akamai.net` and deduplicated)
- [`LANCIDR.txt`](rules/mosdns/LANCIDR.txt) (19 RFC private/reserved CIDRs, excluding `198.18.0.0/15` so OpenClash Fake-IP is never misclassified)
- [`Private.txt`](rules/mosdns/Private.txt) (31 local router & RFC private TLDs: `local`, `lan`, `internal`, `home.arpa`, etc.)

### Example OpenClash `rule-providers` & Priority Order

```yaml
rule-providers:
  AI:
    type: http
    behavior: classical
    format: yaml
    url: "https://raw.githubusercontent.com/KyleCyaN/amoc-guard/main/rules/clash/AI.yaml"
    path: ./rule_provider/AI.yaml
    interval: 86400
  YouTube:
    type: http
    behavior: classical
    format: yaml
    url: "https://raw.githubusercontent.com/KyleCyaN/amoc-guard/main/rules/clash/YouTube.yaml"
    path: ./rule_provider/YouTube.yaml
    interval: 86400
  Google:
    type: http
    behavior: classical
    format: yaml
    url: "https://raw.githubusercontent.com/KyleCyaN/amoc-guard/main/rules/clash/Google.yaml"
    path: ./rule_provider/Google.yaml
    interval: 86400

rules:
  # Always place specific rules ABOVE broad parent rules:
  # AI > YouTube > Google; AI > MicrosoftFlightSimulator > Microsoft; GitHub/XboxLive > Microsoft
  - RULE-SET,AI,AI-Group
  - RULE-SET,YouTube,YouTube-Group
  - RULE-SET,Google,Google-Group
```

---

## CLI Reference (`amoc-guard`)

After installation, `/usr/bin/amoc-guard` is available system-wide:

```sh
amoc-guard audit                 # Verify UCI hooks, hotplug, cron, and dynamic discovery
amoc-guard status                # Inspect active nftables/iptables chains & packet counters
amoc-guard sync [--refresh]      # Resolve proxy nodes via encrypted DoH and sync firewall
amoc-guard apply                 # Atomically re-apply nftables + iptables/ip6tables guards
amoc-guard verify                # Run live DNS, egress, ICMP, QUIC, and anti-leak checks
amoc-guard verify --pcap-check   # Also capture 6s on LAN to prove 0 outbound plaintext 53/853
amoc-guard dump [--json]         # Dump all dynamically discovered configuration keys
amoc-guard rollback [backup_dir] # Flush owned rules and restore timestamped config backup
```

---

## Day-2 Operations & Customization

### Switching OpenClash Subscriptions
Simply switch your subscription in OpenClash LuCI and restart OpenClash. The `openclash_custom_firewall_rules.sh` hook and 15-minute cron job (`adaptive_sync.py --apply`) automatically re-extract all node hostnames/ports (including `proxy-providers`), resolve them via encrypted DoH, update `/etc/hosts` bootstrap entries, and refresh the strict nftables/ipset allowlists. To sync immediately:

```sh
amoc-guard sync --refresh
```

### Explicit UCI Overrides (`/etc/config/amoc-guard`)
Most routers need **zero manual configuration**. If you want to pin or override any parameter (such as extra domestic DoH IPs to block from LAN clients, custom TPROXY mark/table, or watchdog interval), edit `/etc/config/amoc-guard` (see [`templates/uci-amoc-guard.example`](templates/uci-amoc-guard.example)) and run `amoc-guard apply`.

### Refreshing Upstream Rules
```sh
./scripts/sync_rules.sh
# Or point to a custom upstream repository:
RULES_REPO_URL="https://github.com/<owner>/<repo>.git" ./scripts/sync_rules.sh
```

---

## Troubleshooting & FAQ

- **Q: `install.sh` reports missing commands (`ruby-yaml`, `ipset`, `kmod-nft-tproxy`, etc.).**
  - Run the exact `opkg install ...` or `apk add ...` hint printed by `install.sh`. On fresh OpenWrt `fw4` images, `iptables-nft`, `ip6tables-nft`, `ipset`, `iptables-mod-tproxy`, and `ruby-yaml` are not preinstalled.
- **Q: Overseas websites fail to connect right after switching subscriptions.**
  - Run `amoc-guard sync --refresh` to immediately resolve the new subscription's node endpoints into `policy.json` and reload the strict `core` allowlist.
- **Q: Can I inspect why a packet was dropped by the fail-closed guard?**
  - Run `amoc-guard status` to view live packet counters on `inet amoc_guard` (`core`, `input_guard`) and `AMOC_PRE4`. Run `amoc-guard dump --json` to verify discovered `dns_upstreams`, `lan_cidr4`, `lan_cidr6`, and `clash_gid`.
- **Q: Why does Windows show `IPv6 Connectivity: No Internet access` in `cn-only` mode?**
  - Windows checks overseas `ipv6.msftconnecttest.com`, whose AAAA record is intentionally filtered in `cn-only` mode so overseas traffic stays on IPv4 Fake-IP while domestic IPv6 works normally.
- **Q: Domestic websites load slowly, stall, or throw `ERR_NETWORK_CHANGED` on a bypass gateway.**
  - Check three common causes (all handled automatically by current `install.sh` / `amoc-guard verify`):
    1. **Dual IPv6 RA conflict**: When the main router already advertises IPv6 RA, OpenWrt `dhcp.lan.ra` must be `disabled` so the two routers do not fight over RA and trigger Windows `Event 4004` / browser `ERR_NETWORK_CHANGED`.
    2. **PPPoE MTU 1492 PMTU blackhole**: Ensure `mtu_fix=1` is enabled on the OpenWrt `lan` firewall zone for TCPMSS clamping.
    3. **Domestic DoH HTTP 429 throttling**: Avoid `1.12.12.12` (DNSPod DoH rate-limits bursty traffic with HTTP 429); use AliDNS `223.5.5.5` + `223.6.6.6`.
    4. **Client-side HTTPS MITM antivirus**: Tools such as Kaspersky "Scan encrypted connections" re-sign every TLS session and inject scripts (`main.js` / `longpooling`), adding seconds to both domestic and overseas page loads.
- **Q: Browsers pause briefly on YouTube/Google when `disable_udp_quic=1` is enabled.**
  - Because `mangle` chains drop UDP/443 silently, Chromium/Edge may wait briefly for HTTP/3 before falling back to TCP/HTTP2. Setting `edge://flags/#enable-quic` (or `chrome://flags/#enable-quic`) to `Disabled` eliminates the QUIC fallback delay.
- **Q: DNS leaks or GFW poisoning (`2001::1`) appear even though Main Router LAN DNS points to OpenWrt and IPv6 DNS is blank in the ASUS WebUI!**
  - Leaving ASUS/Merlin IPv6 DNS blank still generates `dhcp-option=lan,option6:23,[::]` (advertising the main router itself as IPv6 RDNSS) and `dhcp-option=lan,6,<openwrt>,0.0.0.0` (advertising the main router as secondary IPv4 DNS). Clients hitting either address forward queries straight to ISP WAN DNS. Deploy [`extras/asuswrt-merlin/dnsmasq.postconf`](extras/asuswrt-merlin/dnsmasq.postconf) pointing `option6:23` to OpenWrt's permanent `fe80::...` link-local address (where AdGuardHome listens dual-stack on `["0.0.0.0", "::"]:53`) and stripping `,0.0.0.0`.
- **Q: Why does a mobile browser (e.g., Edge Mobile on Wi-Fi) still show my ISP's domestic IPv6 (`240e:...` / `2409:...` / `2408:...`) on `ipleak.net` WebRTC test even after blocking STUN?**
  - WebRTC exposes IPs through **two distinct layers**:
    1. **Layer 1 — Network STUN (`srflx` reflexive candidates)**: blocked 100% by OpenWrt `openclash_custom_rules.list` (IPv4) + main router [`amoc-v6-lan-guard.sh`](extras/asuswrt-merlin/amoc-v6-lan-guard.sh) (IPv6 `3478/5349/19302`).
    2. **Layer 2 — Local NIC enumeration (`host` candidates)**: the browser reads its own Wi-Fi interface's global IPv6 address **directly in local memory** without sending a single packet, so no router firewall can intercept it. Desktop Edge/Chrome/Firefox mask local NIC IPs automatically via mDNS (`*.local`), whereas some mobile browsers expose raw global IPv6 addresses.
  - **Fixes (pick one)**:
    - Enable mDNS local-IP hiding in the mobile browser (`edge://flags/#enable-webrtc-hide-local-ips-with-mdns` or `chrome://flags/#enable-webrtc-hide-local-ips-with-mdns` → `Enabled`), or use **Brave** / **Firefox** (`about:config` → `media.peerconnection.enabled = false`).
    - Or, if you require zero global IPv6 addresses on mobile NICs at all, disable LAN IPv6 on the main router and reinstall `amoc-guard` with `--ipv6-mode disable`.

---

## Rollback & Uninstall

Every installation saves a complete timestamped backup under `/etc/amoc-guard/backups/<timestamp>` and updates `/etc/amoc-guard/latest-backup`.

```sh
# Roll back firewall rules and restore the latest backup without removing scripts
amoc-guard rollback

# Full uninstall + restore previous OpenClash/MosDNS/AdGuardHome/firewall configs
./uninstall.sh

# Uninstall amoc-guard rules only, keeping current stack configs
./uninstall.sh --no-restore

# Complete purge including /etc/amoc-guard, backups, and /etc/config/amoc-guard
./uninstall.sh --purge
```

---

## Project Structure & Testing

```text
amoc-guard/
├── install.sh                       # One-click idempotent multi-arch OpenWrt installer
├── uninstall.sh                     # Safe uninstaller & automatic backup rollback
├── LICENSE                          # GNU General Public License v3.0 (GPL-3.0)
├── README.md / README_ZH.md         # Full English & Chinese documentation
├── core/
│   ├── amoc_config.py               # Single source of truth (UCI -> live discovery -> defaults)
│   ├── adaptive_common.py           # Profile/runtime discovery & Ruby YAML metadata extractor
│   ├── adaptive_sync.py             # Encrypted RFC 8484 DoH node resolver -> policy.json & /etc/hosts
│   ├── nft_guard.py                 # Independent fail-closed nftables table generator
│   ├── firewall.py                  # Independent iptables/ip6tables TPROXY & fail-closed owner
│   ├── service.py                   # Procd self-healing watchdog
│   ├── conn_reaper.py               # Active zero-traffic/idle OpenClash connection reaper
│   └── rollback.py                  # Atomic flush & backup restoration helper
├── scripts/
│   ├── amoc-guard                   # Unified CLI installed to /usr/bin/amoc-guard
│   ├── configure_stack.py           # Native UCI/YAML configurator for AGH + MosDNS + OpenClash
│   ├── sync_rules.sh                # Refresh bundled Clash & MosDNS rules from upstream
│   └── verify.py                    # End-to-end live anti-leak verification suite
├── rules/
│   ├── clash/                       # 21 audited Clash classical .yaml rule sets
│   └── mosdns/                      # 4 clean MosDNS plain-text .txt domain/CIDR lists
├── hooks/
│   ├── firewall-hook.sh             # OpenWrt firewall & OpenClash custom hook entrypoint
│   ├── 99-amoc-guard.hotplug        # Dynamic LAN IPv4/IPv6 prefix & sysctl refresh
│   ├── amoc-guard.init              # /etc/init.d/amoc-guard procd service
│   └── oc-conn-reaper.init          # /etc/init.d/oc-conn-reaper procd idle-reaper service
├── templates/                       # Subscription-agnostic rules, sniffer, sysctl & UCI templates
├── extras/
│   └── asuswrt-merlin/              # Optional Asuswrt-Merlin main-router RDNSS & IPv6 STUN/DNS guard kit
└── tests/
    └── test_amoc_config.py          # Cross-platform offline unit test suite (32 tests)
```

Run the cross-platform offline unit tests on Linux, macOS, Windows, or OpenWrt:

```sh
python3 -B -m unittest discover -s tests -v
```

---

## Author & License

- **Author & Maintainer**: [KyleCyaN](https://github.com/KyleCyaN)
- **License**: This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see the [LICENSE](LICENSE) file for full details.
