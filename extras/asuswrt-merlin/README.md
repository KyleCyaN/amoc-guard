# Asuswrt-Merlin Main Router Companion Kit (`amoc-guard`)

[English](README.md) | [简体中文](README_ZH.md)

This directory contains optional, zero-hardcode companion scripts for **Asuswrt-Merlin** main routers (such as RT-AX86U Pro, RT-AX88U, GT-AX6000, etc.) paired with an **OpenWrt single-arm bypass gateway** running `amoc-guard` in `--ipv6-mode cn-only` mode.

> **Important**: These scripts run on the **Asuswrt-Merlin main router** under `/jffs/scripts/`, **NOT** on OpenWrt. `amoc-guard`'s OpenWrt `install.sh` never touches your main router automatically.

---

## Why These Companion Scripts Are Needed

In a single-arm bypass-gateway + `cn-only` IPv6 topology, the main router performs PPPoE dialing, IPv4 NAT, and IPv6 Router Advertisement (`::/0` default IPv6 gateway + `/64` prefix). With Main Router **WAN DNS set to ISP DNS** and **LAN DNS set to your bypass router IP**, two main-router gaps still occur if only OpenWrt is hardened:

### Gap 1: ASUS / Merlin `dnsmasq` Silently Leaks IPv6 RDNSS & Secondary IPv4 DNS
- **What happens**: Leaving ASUS WebUI's IPv6 DNS fields empty does **NOT** stop ASUS from advertising IPv6 DNS.
- **Root cause** (verified via live `tcpdump` RA capture and `/etc/dnsmasq.conf` inspection):
  1. Asuswrt-Merlin writes `dhcp-option=lan,option6:23,[::]` into `/etc/dnsmasq.conf`, advertising the **main router itself** as LAN IPv6 RDNSS. Even deleting that line (`pc_delete`) causes `dnsmasq` to fall back to advertising its own `fe80::...` link-local address in Router Advertisements!
  2. Asuswrt-Merlin also writes `dhcp-option=lan,6,<BYPASS_IPV4>,0.0.0.0`, where `,0.0.0.0` tells `dnsmasq` to append **the main router's own IPv4 IP** as a secondary LAN DNS server.
  3. Any client querying either address hits the main router's `dnsmasq` -> ISP WAN DNS -> immediate DNS leak and GFW DNS poisoning (e.g., `2001::1`).
- **Permanent fix (`dnsmasq.postconf`)**:
  1. OpenWrt `amoc-guard` automatically enables AdGuardHome dual-stack `:53` listening (`bind_hosts: ["0.0.0.0", "::"]`).
  2. `dnsmasq.postconf` rewrites `dhcp-option=lan,option6:23,[::]` to `dhcp-option=lan,option6:23,[<BYPASS_LINK_LOCAL_V6>]` (OpenWrt's permanent `fe80::...` LAN address, which **never changes** even when ISP dynamic `/64` prefixes rotate).
  3. `dnsmasq.postconf` strips `,0.0.0.0` from `dhcp-option=lan,6,...` so LAN clients only receive `<BYPASS_IPV4>` for IPv4 DNS.

### Gap 2: LAN IPv6 STUN & Hardcoded IPv6 DNS/DoT Bypass the Bypass Router
- **What happens**: In `cn-only` mode, LAN clients use the **main router** as their IPv6 default gateway (`::/0`) so domestic IPv6 stays at full line speed without hair-pinning through OpenWrt. However, if a client (especially Android/iOS apps or browsers) sends UDP/TCP IPv6 packets to external STUN ports (`3478`, `5349`, `19302`) or external IPv6 DNS/DoT (`53`, `853`), those packets go straight out the main router's WAN and never touch OpenWrt's firewall!
- **Permanent fix (`amoc-v6-lan-guard.sh` via `firewall-start`)**:
  - Inserts a dedicated `AMOC_V6_BLOCK` chain at the top of the main router's `ip6tables` `FORWARD` chain (`-i br0 ! -o br0`).
  - Immediately `REJECT`s (`icmp6-adm-prohibited`) LAN-to-WAN IPv6 UDP/TCP packets on `3478,5349,19302` (STUN/WebRTC) and `53,853` (external IPv6 DNS/DoT).
  - Domestic IPv6 HTTPS/HTTP/streaming traffic (`443`, `80`, etc.) is completely untouched and stays at full native speed.

---

## Step 1: Required Asuswrt-Merlin WebUI Settings

1. **WAN → Internet Connection → WAN DNS Setting**:
   - **Connect to DNS Server automatically**: `Yes` *(keep WAN DNS on ISP DNS)*
2. **LAN → DHCP Server**:
   - **Default Gateway**: `<BYPASS_IPV4>` (your OpenWrt bypass router's LAN IPv4)
   - **DNS Server 1**: `<BYPASS_IPV4>`
   - **DNS Server 2**: *(leave blank)*
   - **Advertise router's IP in addition to user-specified DNS**: `No` *(if present in your firmware build; `dnsmasq.postconf` also strips `,0.0.0.0` automatically)*
3. **IPv6**:
   - **Connection type**: `Native` (or your ISP's native IPv6 mode)
   - **Enable Router Advertisement**: `Enable`
   - **Connect to DNS Server automatically**: `Disable`
   - **IPv6 DNS Server 1 / 2 / 3**: *(leave blank; `dnsmasq.postconf` injects `[<BYPASS_LINK_LOCAL_V6>]` cleanly)*
   - **Enable IPv6 Firewall**: `Enable`
4. **Administration → System**:
   - **Enable JFFS custom scripts and configs**: `Yes`
   - **Enable SSH**: `LAN only`

---

## Step 2: Find Your OpenWrt Bypass Router's Permanent Link-Local IPv6

`amoc-guard`'s `install.sh` prints this address automatically at the end of installation. You can also query it anytime on OpenWrt:

```sh
ip -6 -o addr show dev br-lan scope link | awk '{print $4}' | cut -d/ -f1 | head -n1
```

It looks like `fe80::xxxx:xxxx:xxxx:xxxx` (derived from the LAN interface MAC — it does **not** change when your ISP rotates your global `/64` prefix).

Verify AdGuardHome on OpenWrt is listening dual-stack on `:53`:

```sh
amoc-guard verify
# Confirm [PASS] dns-agh-ipv6-listen: [::1]:53 ...
```

---

## Step 3: Deploy the Companion Scripts on Asuswrt-Merlin

SSH into your Asuswrt-Merlin main router (`ssh admin@<MAIN_ROUTER_IPV4>`), copy `dnsmasq.postconf` and `amoc-v6-lan-guard.sh` into `/jffs/scripts/`, replace `<BYPASS_LINK_LOCAL_V6>` with your OpenWrt `fe80::...` address, and hook `firewall-start`:

```sh
# 1. Install scripts (after uploading or copying from extras/asuswrt-merlin/)
chmod 755 /jffs/scripts/dnsmasq.postconf /jffs/scripts/amoc-v6-lan-guard.sh

# 2. Replace placeholder with your OpenWrt LAN fe80::... address
sed -i 's|<BYPASS_LINK_LOCAL_V6>|fe80::your:openwrt:link:local|' /jffs/scripts/dnsmasq.postconf

# 3. Hook amoc-v6-lan-guard.sh into /jffs/scripts/firewall-start (preserve existing lines)
if [ ! -f /jffs/scripts/firewall-start ]; then
    printf '#!/bin/sh\n' > /jffs/scripts/firewall-start
fi
grep -q 'amoc-v6-lan-guard.sh' /jffs/scripts/firewall-start || \
    printf '\n[ -x /jffs/scripts/amoc-v6-lan-guard.sh ] && /jffs/scripts/amoc-v6-lan-guard.sh\n' >> /jffs/scripts/firewall-start
chmod 755 /jffs/scripts/firewall-start

# 4. Apply immediately (no reboot required)
service restart_dnsmasq
/jffs/scripts/amoc-v6-lan-guard.sh
```

---

## Step 4: Verification

### On Asuswrt-Merlin
```sh
# 1. Confirm generated dnsmasq.conf advertises ONLY OpenWrt IPv4 & fe80::... IPv6 DNS
grep -E 'dhcp-option=lan,(6|option6:23)' /etc/dnsmasq.conf
# Expected:
#   dhcp-option=lan,6,<BYPASS_IPV4>
#   dhcp-option=lan,option6:23,[fe80::...]

# 2. Confirm IPv6 STUN & DNS/DoT guard chain is active
/jffs/scripts/amoc-v6-lan-guard.sh --status
```

### On a LAN Client (Windows / macOS / Linux / Phone)
1. Reconnect Wi-Fi or renew Ethernet DHCP/SLAAC.
2. Confirm learned DNS servers contain **only** `<BYPASS_IPV4>` and `<BYPASS_LINK_LOCAL_V6>` (no `<MAIN_ROUTER_IPV4>` and no ISP `240x:...` DNS).
3. Query an overseas domain directly over the IPv6 DNS server — it must return OpenClash Fake-IP (`198.18.x.x`):
   ```sh
   nslookup www.google.com <BYPASS_LINK_LOCAL_V6>
   ```
4. Test external IPv6 DNS bypass — it must be rejected immediately (and increment `AMOC_V6_BLOCK` counters on the main router):
   ```sh
   nslookup www.baidu.com 2400:3200::1
   ```
5. Confirm domestic IPv6 websites still load natively at full speed (`curl -6 -I https://www.baidu.com`).

---

## Note on Mobile Browser WebRTC Local IPv6 Host Candidates

Blocking IPv6 STUN (`3478/5349/19302`) on the main router stops **all network-level STUN/WebRTC reflex leaks (`srflx`)**. However, on some **mobile browsers** (e.g., Edge Mobile / older Android WebViews), WebRTC test sites (`ipleak.net`) can still display the phone's own LAN global IPv6 address (`240e:...` / `2409:...` / `2408:...`) as a **local `host` candidate**:
- This happens **purely inside browser memory** by enumerating the phone's local Wi-Fi network interface — zero packets are sent to any STUN server, so no router firewall can intercept it.
- Desktop Chromium/Edge/Firefox hide local interface IPs automatically via **mDNS (`*.local`)**.
- On mobile devices, you have three clean choices:
  1. Enable mDNS local-IP hiding in your mobile browser (e.g., `edge://flags/#enable-webrtc-hide-local-ips-with-mdns` or `chrome://flags/#enable-webrtc-hide-local-ips-with-mdns` → `Enabled`), or use **Brave** / **Firefox** (`about:config` → `media.peerconnection.enabled = false`).
  2. Keep `cn-only` for full-speed domestic IPv6 (with network-level STUN/DNS leaks already 100% blocked).
  3. Disable LAN IPv6 entirely on the main router + switch OpenWrt to `--ipv6-mode disable` if you need zero global IPv6 addresses assigned to mobile NICs.

---

## Rollback / Uninstall on Asuswrt-Merlin

```sh
/jffs/scripts/amoc-v6-lan-guard.sh --remove
rm -f /jffs/scripts/amoc-v6-lan-guard.sh /jffs/scripts/dnsmasq.postconf
sed -i '/amoc-v6-lan-guard\.sh/d' /jffs/scripts/firewall-start 2>/dev/null || true
service restart_dnsmasq
```
