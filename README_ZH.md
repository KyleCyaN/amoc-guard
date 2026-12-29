# amoc-guard

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-22.03%20%7C%2023.05%20%7C%2024.10%20%7C%2025.x-00B5E2.svg)](https://openwrt.org/)
[![Architecture](https://img.shields.io/badge/Arch-x86__64%20%7C%20ARM64%20%7C%20ARMv7%20%7C%20MIPS%20%7C%20RISC--V-brightgreen.svg)](#兼容性与前置要求)

[English](README.md) | **简体中文**

**专为 OpenWrt `AdGuardHome + MosDNS + OpenClash (Mihomo)` 打造的零硬编码、完全解耦、默认拒绝（Fail-Closed）防泄露一键部署与守护套件。**

`amoc-guard` 可将运行 **AdGuardHome + MosDNS + OpenClash** 的任意 OpenWrt 网关（单臂旁路由或主路由）加固为严格防泄露、全加密 DNS、零裸奔的透明代理架构——**全仓库不写死任何 IP 地址、订阅文件名、策略组名、LAN 网卡名、端口号或运营商 IPv6 前缀**。

---

## 目录

- [核心设计原则](#核心设计原则)
- [流量与安全架构](#流量与安全架构)
- [兼容性与前置要求](#兼容性与前置要求)
- [详细部署教程](#详细部署教程)
  - [第一步：安装系统依赖](#第一步安装系统依赖)
  - [第二步：获取 amoc-guard 到软路由](#第二步获取-amoc-guard-到软路由)
  - [第三步：安全预览变更（Dry-Run）](#第三步安全预览变更dry-run)
  - [第四步：一键安装部署](#第四步一键安装部署)
  - [第五步：主路由与终端网络配置（单臂旁路由架构）](#第五步主路由与终端网络配置单臂旁路由架构)
  - [第六步：端到端防泄露验证](#第六步端到端防泄露验证)
- [内置分流规则集使用指南](#内置分流规则集使用指南)
- [命令行工具说明（`amoc-guard`）](#命令行工具说明amoc-guard)
- [日常运维与自定义](#日常运维与自定义)
- [常见问题排查（FAQ）](#常见问题排查faq)
- [回滚与安全卸载](#回滚与安全卸载)
- [项目结构与单元测试](#项目结构与单元测试)
- [作者与开源协议](#作者与开源协议)

---

## 核心设计原则

1. **单一事实来源与零硬编码（`core/amoc_config.py`）**
   - 所有运行时参数按严格优先级动态解析：
     1. `/etc/config/amoc-guard`（管理员显式 UCI 覆写项）
     2. 实时系统探测（OpenClash UCI、MosDNS UCI、AdGuardHome YAML、`ip addr`、`ip rule`、运行中 `clash`/`clash_meta`/`mihomo` 进程的 GID 与 `-f` 运行时配置）
     3. 仅结构性兜底默认值（RFC 私有保留段与标准协议端口）
   - 切换 OpenClash 订阅、更换国内 DoH 上游、开关 `disable_udp_quic`、使用自定义 LAN 网桥名或运营商动态轮换 IPv6 `/64` 前缀时，全部**自动同步**，无需手改任何脚本。
2. **仅操作各组件原生配置面（完全解耦）**
   - **OpenClash**：仅通过原生 UCI（`openclash.config.*`、`openclash.@dns_servers[]`、`openclash.@authentication[]`）及原生 `/etc/openclash/custom/` 规则配置——**绝不修改你的订阅 YAML 文件**，也**不入侵 `openclash_custom_overwrite.sh`**。
   - **MosDNS**：仅通过原生 UCI（`/etc/config/mosdns`）与 `/etc/mosdns/rule/{whitelist,greylist}.txt` 配置，不手改 `/var/etc/mosdns.json`。
   - **AdGuardHome**：仅通过原生 `AdGuardHome.yaml` 配置（自动兼容 `AdGuardHome` 与官方小写 `adguardhome`，且在非 `disable` IPv6 模式下自动开启双栈 `["0.0.0.0", "::"]:53` 监听，配合主路由下发旁路由永久 `fe80::...` 链路本地 RDNSS）。
   - **可选主路由配套包（`extras/asuswrt-merlin/`）**：与 OpenWrt 核心完全解耦、零硬编码的华硕梅林 `dnsmasq.postconf` + `firewall-start` IPv6 STUN/DNS 防绕过模板，彻底封堵主路由侧 RDNSS 泄露与终端 IPv6 直连绕过。
3. **双层严格 Fail-Closed 守护（`nftables` + `iptables/ip6tables`）**
   - **禁止 Clash GID 无条件放行**：Clash/Mihomo 核心进程（自动探测 GID）仅被允许访问动态同步的代理节点白名单（含 TCP + UDP + IPv4/IPv6 + 端口段）、自动发现的国内加密 DNS 上游、LAN/本地网段及国内 CN CIDR（`@cn4`/`@cn6`）。即使订阅写错或误配 `DIRECT`，也**绝不会将你的真实 IP 泄露给海外目标**。
   - **零明文 DNS 出站**：局域网与路由器自身所有 53 端口流量全部劫持至 AdGuardHome → MosDNS → 国内纯 IP DoH / OpenClash 海外纯 IP DoH（走代理）。`adaptive_sync.py` 全程通过 RFC 8484 加密 DoH 解析节点域名，并在 `route_output` / `MOUT` 中对加密 DNS 上游优先豁免 TPROXY 标记，彻底杜绝启动死锁。
   - **封堵客户端 DNS 绕过**：阻断局域网设备直连外部 53、DoT/DoQ 853、国内 DoH `:443`，以及 Apple 专用代理（`mask.icloud.com`）与 Firefox DoH 探测域（`use-application-dns.net`）。
   - **STUN / WebRTC / ICMP / QUIC 全链路封堵**：在 `openclash_custom_rules.list` 中使用内置目标 `REJECT` 全局拦截 STUN/WebRTC（`DOMAIN-KEYWORD,stun` + `3478/5349/19302`）；海外 ICMP/ICMPv6 默认阻断，国内 CN Ping 保持畅通；QUIC（UDP/443）拦截由 OpenClash 原生 `disable_udp_quic` 开关驱动并置于 Fake-IP TPROXY 之前。
   - **公网 IPv6 入站默认 DROP**：`input_guard` / `AMOC_IN6` 通过 `hotplug` 实时跟踪运营商 IPv6 前缀变化，默认丢弃一切非 LAN 来源的公网 IPv6 主动入站连接。

---

## 流量与安全架构

```text
局域网终端（IPv4 / IPv6）
  │
  ├─ DNS 流量（:53 透明劫持；:853 与客户端直连 DoH :443 拦截）
  │    └─► AdGuardHome (:53，关闭 DDR/WHOIS，拦截绕过探测域)
  │          └─► MosDNS (:5335)
  │                ├─ 国内域名 ────────► 国内纯 IP DoH (HTTPS :443，A + AAAA)
  │                └─ 海外 / 灰名单 ───► OpenClash (:7874，Fake-IP；cn-only 模式过滤 AAAA)
  │                                        └─► 海外纯 IP DoH (1.1.1.1/8.8.8.8/9.9.9.9 走代理)
  │
  └─ 数据流量 ──► AMOC_PRE4/6 (mangle PREROUTING)
                    ├─ 海外 / Fake-IP UDP/443 (QUIC) ──► DROP（开启 disable_udp_quic 时）
                    ├─ 本地 / LAN / 国内 (@cn4, @cn6) ──► DIRECT（FORWARD 拦截客户端直连 DoH :443）
                    └─ Fake-IP / 非 CN TCP + UDP ──────► TPROXY (:7895, mark 0x162, table 354)
                                                           │
                                                           ▼
                                                   Clash / Mihomo 核心
                                                           │
                                         nftables amoc_guard + AMOC_CORE4/6
                                    （严格白名单：仅放行已同步节点 TCP/UDP 端点
                                      + 国内 CN CIDR + 本地/LAN + 国内 DoH）
```

---

## 兼容性与前置要求

`amoc-guard` 采用纯 POSIX `/bin/sh` + Python 3（3.6+）标准库编写，不含任何预编译二进制，**全架构原生通用**：

| 维度 | 支持范围 |
| :--- | :--- |
| **CPU 架构** | `x86_64`、`aarch64` / ARM64（NanoPi R2S/R4S/R5S/R6S、联发科 Filogic MT7981/MT7986/MT7988、高通 IPQ60xx/IPQ807x、树莓派 4/5）、`armv7`、`mips` / `mipsel`、`riscv64` |
| **OpenWrt 发行版** | OpenWrt、ImmortalWrt、iStoreOS（`22.03`、`23.05`、`24.10`、`25.x`，同时支持 `opkg` 与 `apk`） |
| **网络拓扑** | 单臂旁路由 & 主路由均支持 |
| **IP 协议栈** | 双栈 IPv4 + IPv6 或纯 IPv4 内核（自动检测并优雅适配） |
| **建议最低硬件** | ≥ 256 MB 内存、≥ 64 MB 可用 Overlay 空间 |

### 必需组件与软件包
- **核心三件套**（需已安装，且 OpenClash 已选中有效订阅）：
  - `AdGuardHome`（自动识别 `/etc/init.d/AdGuardHome` 与官方小写 `/etc/init.d/adguardhome`）
  - `mosdns`（v5）
  - `luci-app-openclash`（Mihomo/Meta 内核，自动识别 `clash` / `clash_meta` / `mihomo`）
- **系统依赖**：
  - `python3`、`ruby`、`ruby-yaml`、`ipset`、`iptables-nft`（或 `iptables`）、`ip6tables-nft`（IPv6 内核）、`iptables-mod-tproxy`、`kmod-nft-tproxy`、`nftables`、`ip-full`
  - 可选：`curl`、`tcpdump`（用于 `amoc-guard verify --pcap-check` 抓包审计）

---

## 详细部署教程

### 第一步：安装系统依赖

以 `root` 身份 SSH 登录 OpenWrt，安装缺失依赖：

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

> 请先确认 **AdGuardHome**、**MosDNS**、**OpenClash** 均已安装，且 OpenClash 已选中至少一个可用的订阅配置文件（`uci get openclash.config.config_path` 有值）。

### 第二步：获取 `amoc-guard` 到软路由

```sh
# 方式 A：直接在 OpenWrt 上克隆（需已安装 git）
git clone https://github.com/KyleCyaN/amoc-guard.git /tmp/amoc-guard
cd /tmp/amoc-guard

# 方式 B：从电脑通过 scp 上传
# scp -r amoc-guard root@<openwrt-lan-ip>:/tmp/
```

赋予脚本执行权限：

```sh
chmod +x /tmp/amoc-guard/install.sh /tmp/amoc-guard/uninstall.sh
```

### 第三步：安全预览变更（Dry-Run）

正式执行前强烈建议先运行 `--dry-run` 预览所有即将写入的原生 UCI 与 YAML 改动（不会修改系统任何文件）：

```sh
cd /tmp/amoc-guard
./install.sh --ipv6-mode cn-only --dry-run
```

### 第四步：一键安装部署

推荐使用以下参数一键安装（自动备份全部原配置、配置三件套、开启代理认证与强随机面板密码、部署守护并自动执行端到端防泄露测试）：

```sh
cd /tmp/amoc-guard
./install.sh \
  --ipv6-mode cn-only \
  --enable-proxy-auth \
  --rotate-dashboard-pass \
  --yes
```

> **提示**：开启 `--enable-proxy-auth` 或 `--rotate-dashboard-pass` 时，安装日志末尾会打印一次新生成的 20 位随机凭据（`CREDENTIAL_PROXY_AUTH=...`、`CREDENTIAL_DASHBOARD_PASSWORD=...`），如需直接访问 OpenClash 面板或混合代理端口请妥善保存。

#### 从旧版 `net-hardening` 或 `quicblock` 平滑迁移

```sh
./install.sh --ipv6-mode cn-only --migrate-legacy --yes
```

#### 安装参数完整说明

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--install-dir <路径>` | `/etc/amoc-guard` | 运行时安装目录 |
| `--ipv6-mode <模式>` | `cn-only` | IPv6 策略：`cn-only` / `disable` / `dual-stack` |
| `--cn-doh <URLs>` | `https://223.5.5.5/dns-query,https://223.6.6.6/dns-query` | 逗号分隔的国内纯 IP DoH 地址（默认阿里双 IP DoH，规避 DNSPod `1.12.12.12` HTTP 429 限流） |
| `--remote-doh <URLs>` | `https://1.1.1.1/dns-query,https://8.8.8.8/dns-query,https://9.9.9.9/dns-query` | 逗号分隔的海外纯 IP DoH 地址 |
| `--keep-quic` | 关闭（默认拦截 QUIC） | 不设置 OpenClash `disable_udp_quic=1` |
| `--keep-flow-offload` | 关闭（默认关闭防火墙与 TurboACC 流卸载） | 不关闭防火墙及 `turboacc` 流卸载 |
| `--keep-lan-ra` | 关闭（旁路由默认自动禁用） | 旁路由检测到 `network.lan.gateway` 时不自动禁用 `dhcp.lan.{ra,dhcpv6,ndp}` |
| `--no-mtu-fix` | 关闭（默认开启 LAN 区域 `mtu_fix=1`） | 不自动为 LAN 防火墙区域开启 `mtu_fix=1`（PPPoE MTU 1492 TCPMSS 钳制） |
| `--no-conn-reaper` | 关闭（默认启用 `oc-conn-reaper`） | 不安装/启用空闲连接主动收割守护进程 |
| `--keep-oc-keepalive` | 关闭（默认 `keep-alive-idle=30`、`interval=10`） | 不缩短 OpenClash 默认 `keep-alive-idle`（`600s` -> `30s`） |
| `--no-block-client-doh` | 关闭（默认拦截） | 允许局域网终端直连国内 DoH `:443` |
| `--enable-proxy-auth` | 关闭 | 为 OpenClash HTTP/SOCKS/Mixed 端口开启 20 位强随机认证 |
| `--rotate-dashboard-pass` | 关闭 | 轮换 OpenClash 面板密钥为 20 位强随机密码 |
| `--no-stack-config` | 关闭 | 仅部署防火墙与节点同步守护，不修改三件套现有配置 |
| `--migrate-legacy` | 关闭 | 自动停止并禁用旧版 `/etc/net-hardening` 与 `quicblock` |
| `--skip-verify` | 关闭 | 跳过安装后的在线防泄露自检 |
| `--dry-run` | 关闭 | 仅预览变更，不写入路由器 |
| `-y`, `--yes` | 关闭 | 非交互模式，直接执行 |

#### IPv6 模式选择建议（`--ipv6-mode`）

| 模式 | 行为说明 | 适用场景 |
| :--- | :--- | :--- |
| `cn-only` *（默认推荐）* | 国内域名经 MosDNS 保留原生 IPv6；OpenClash 设置 `ipv6_dns=0` 仅对海外域名下发 IPv4 Fake-IP；同时启用严格 IPv6 防火墙 | 运营商有公网 IPv6，但机场/自建代理节点为纯 IPv4 时（最均衡、零泄露） |
| `disable` | 关闭 OpenClash IPv6 与 OpenWrt LAN RA/DHCPv6（需同步在主路由关闭 LAN IPv6） | 追求最简网络模型、完全不需要 IPv6 |
| `dual-stack` | 开启完整 IPv4 + IPv6 Fake-IP 与代理出站 | 仅当当前代理节点确认支持稳定 IPv6 出口时 |

### 第五步：主路由与终端网络配置（单臂旁路由架构）

在「物理主路由（PPPoE 拨号 + IPv4 NAT + IPv6 RA）+ OpenWrt 单臂旁路由 + `cn-only`」架构下，主路由同时掌管局域网的 DHCP/RA 下发以及 IPv6 默认网关（`::/0`）。请按以下三条规则配置主路由，确保分流干净且无 **IPv6 RDNSS 泄露**与 **IPv6 STUN/DNS 绕过**。

#### 规则 1：正确区分主路由的 WAN DNS 与 LAN DNS
- **WAN DNS**：保持为**运营商 DNS**（`自动连接 DNS 服务器 = 是`）。
- **LAN DHCPv4**：将**默认网关**和 **LAN DNS 服务器**设置为 OpenWrt 旁路由 IP 地址（`<openwrt-lan-ip>`）。

#### 规则 2：彻底封堵主路由隐式 IPv6 RDNSS（`option6:23,[::]`）与 IPv4 第二 DNS（`,0.0.0.0`）
- **为什么华硕 / 梅林固件“关闭自动获取 IPv6 DNS 且留空”依然会泄露 DNS？**
  - 经实机 `tcpdump` 抓取 ICMPv6 RA 包与检查 `/etc/dnsmasq.conf` 证实，即使 WebUI 已关闭自动获取 IPv6 DNS 且将 IPv6 DNS 栏留空，华硕 `dnsmasq` 仍会自动写入：
    - `dhcp-option=lan,option6:23,[::]`：主动把**主路由自己**通过 RA/DHCPv6 广播为局域网 IPv6 RDNSS（注意：即使用 `pc_delete` 删掉该行，`dnsmasq` 仍会自动回退广播它自己的 `fe80::...` 链路本地地址！）；
    - `dhcp-option=lan,6,<openwrt-lan-ip>,0.0.0.0`：末尾的 `,0.0.0.0` 会把**主路由自己**追加为局域网 IPv4 第二 DNS。
  - 当主路由 WAN DNS 为运营商 DNS 时，终端一旦向这两个主路由地址发起解析，查询就会直接发给运营商 DNS，瞬间绕过 AdGuardHome + MosDNS + OpenClash，引发 DNS 泄露甚至 GFW 污染（如返回 `2001::1`）。
- **一劳永逸的永久解决方案（零硬编码，不受运营商动态 `/64` 前缀变更影响）**：
  1. **OpenWrt 旁路由侧**：`amoc-guard`（`configure_stack.py`）在 `--ipv6-mode` 非 `disable` 时会自动配置 AdGuardHome 双栈监听 `:53`（`dns.bind_hosts: ["0.0.0.0", "::"]`）；`install.sh` 末尾会自动探测并打印 OpenWrt LAN 口的**永久链路本地 IPv6 地址（`fe80::...`）**（亦可随时运行 `ip -6 -o addr show dev br-lan scope link` 获取）。该 `fe80::...` 由网卡 MAC 派生，**无论运营商如何更换公网 IPv6 `/64` 前缀都永远不变**。
  2. **华硕梅林主路由侧**：部署仓库内置配套脚本 [`extras/asuswrt-merlin/dnsmasq.postconf`](extras/asuswrt-merlin/dnsmasq.postconf)，将 `dhcp-option=lan,option6:23,[::]` 精准替换为 `dhcp-option=lan,option6:23,[<BYPASS_LINK_LOCAL_V6>]`，同时剔除 `dhcp-option=lan,6,...` 末尾的 `,0.0.0.0`。
  3. **其他品牌/系统主路由（如 OpenWrt 主路由、爱快、RouterOS 等）**：LAN DHCPv4 默认网关与唯一 DNS 设为 `<openwrt-lan-ip>`（不填第二 DNS）；保持 **IPv6 RA = 启用**（确保旁路由能通过 SLAAC 拿到运营商公网 IPv6 前缀）且 **IPv6 防火墙 = 启用**；将 LAN IPv6 RDNSS 显式设为 OpenWrt 旁路由的永久 `fe80::...`（若主路由明确支持彻底关闭 RDNSS 且经抓包验证不回退通告自身地址，也可仅关闭 RDNSS）。

#### 规则 3：在主路由 IPv6 `FORWARD` 链拦截 LAN → WAN 的 IPv6 STUN 与外部 IPv6 DNS/DoT 绕过
- **原因**：在 `cn-only` 模式下，为了保证国内原生 IPv6 满速直连不绕路，终端的 IPv6 默认网关（`::/0`）是物理主路由。但如果局域网终端（尤其是手机 App 或浏览器）直接向公网发送 IPv6 STUN（`UDP/TCP 3478, 5349, 19302`）或硬编码的公共 IPv6 DNS/DoT（`UDP/TCP 53, 853`，如 `2400:3200::1`、`2606:4700:4700::1111`），这些包会直接从主路由 IPv6 WAN 发出，完全不经过 OpenWrt 旁路由防火墙！
- **永久解决方案**：在主路由 IPv6 `FORWARD` 链（`LAN -> WAN`）对目的端口 `3478, 5349, 19302, 53, 853`（UDP/TCP）执行 `REJECT --reject-with icmp6-adm-prohibited`。使用 `REJECT` 而不是静默 `DROP` 可以让客户端毫秒级快速回退，完全不卡顿，且对国内原生 IPv6 HTTPS/HTTP/影音（`443`/`80` 等）零影响、满速直连。

#### 开箱即用的华硕梅林主路由配套包（`extras/asuswrt-merlin/`）
针对华硕梅林（Asuswrt-Merlin，如 RT-AX86U Pro / RT-AX88U / GT-AX6000 等）主路由，仓库已提供完整的零硬编码配套脚本与分步图文说明，详见 [`extras/asuswrt-merlin/README_ZH.md`](extras/asuswrt-merlin/README_ZH.md)：
- [`extras/asuswrt-merlin/dnsmasq.postconf`](extras/asuswrt-merlin/dnsmasq.postconf)：将 LAN IPv6 RDNSS 永久指向 OpenWrt `fe80::...`，并剥离 `,0.0.0.0` 次要 IPv4 DNS。
- [`extras/asuswrt-merlin/amoc-v6-lan-guard.sh`](extras/asuswrt-merlin/amoc-v6-lan-guard.sh) + [`firewall-start.snippet`](extras/asuswrt-merlin/firewall-start.snippet)：在主路由创建幂等 `AMOC_V6_BLOCK` 链，拦截 LAN → WAN 的 IPv6 STUN（`3478/5349/19302`）与外部 IPv6 DNS/DoT（`53/853`）。

#### 局域网终端验收与状态说明
1. **检查终端自动获取到的 DNS**：重连 Wi-Fi 或续租有线网卡后，终端 DNS 列表应**仅包含** `<openwrt-lan-ip>` 与 `<openwrt-lan-fe80>`，绝不出现主路由 IP 或运营商 `240x:...` DNS。
2. **验证 IPv6 DNS 分流**：执行 `nslookup www.google.com <openwrt-lan-fe80>` 必须返回 OpenClash Fake-IP（`198.18.x.x`）；执行 `nslookup www.baidu.com <openwrt-lan-fe80>` 返回真实国内 IPv4/IPv6。
3. **验证主路由 IPv6 绕过拦截**：执行 `nslookup www.baidu.com 2400:3200::1` 应被立刻拒绝，同时主路由 `/jffs/scripts/amoc-v6-lan-guard.sh --status` 中 `AMOC_V6_BLOCK` 命中计数增加。
4. **Windows 终端状态说明**：在 `cn-only` 模式下，网卡状态显示 `IPv6 连接：无 Internet 访问` 属于**完全正常现象**——Windows NCSI 会探测海外的 `ipv6.msftconnecttest.com`，其 AAAA 记录被刻意过滤以杜绝海外 IPv6 泄露，而访问国内 IPv6 网站完全满速正常。

### 第六步：端到端防泄露验证

安装完毕后（或日常任何时候）可执行内置全链路验证：

```sh
# 标准防泄露自检（配置审计、防火墙钩子、无流卸载、DNS 分流、Fake-IP、AAAA 过滤、海外出口、海外 ICMP 拦截）
amoc-guard verify

# 完整验证 + 6 秒网卡 tcpdump 抓包，实证 0 个明文 53/853 外部 DNS 出站包
amoc-guard verify --pcap-check

# 专项审计所有 UCI 钩子、hotplug、cron 与零硬编码动态探测状态
amoc-guard audit
```

全部通过后末尾会输出：`AMOC_GUARD_VERIFY_ALL_PASS`。

---

## 内置分流规则集使用指南

仓库内置经过全面校验、去重与补全的 **21 份 Clash Classical `.yaml` 规则集**（总计 3,769 条，零重复、全部 IP/ASN 规则均带 `,no-resolve`）以及 **4 份纯净 MosDNS 纯文本 `.txt` 规则**。

### Clash Classical 规则集（`rules/clash/*.yaml`）

| 文件 | 条数 | 覆盖说明 |
| :--- | :---: | :--- |
| [`AI.yaml`](rules/clash/AI.yaml) | 206 | 五家 AI 全面合集：**ChatGPT/OpenAI**（含 Sora/LiveKit）、**Claude/Anthropic**（全域名、关键词、ARIN `AP-2440` IPv4/IPv6 CIDR、官方文档静态 IP 及全部 5 个官方 ASN `399358`/`400243`/`401551`/`4167`/`60808`）、**Gemini/Google AI**（DeepMind、AI Studio、NotebookLM、Antigravity、Jules、Labs）、**Muse/Meta AI**（`meta.ai`、`metaaiusercontent.com`、`metaaivm.com`、`muse.ai`、Llama）、**Grok/xAI**（`x.ai`、`grok.com`、`grokipedia.com`） |
| [`Google.yaml`](rules/clash/Google.yaml) | 714 | Google 核心服务（已彻底剥离 AI 与 YouTube 规则，零重叠） |
| [`YouTube.yaml`](rules/clash/YouTube.yaml) | 188 | 独立 YouTube 域名、`yt3.googleusercontent.com`、专属 IPv4/IPv6 CIDR 及官方 ASN（`36040`、`43515`） |
| [`Microsoft.yaml`](rules/clash/Microsoft.yaml) | 199 | 整合 Microsoft + Bing + Copilot + MSN + Edge + OneDrive + Office/M365 + Outlook + Windows + VS/VSCode + Azure 核心 |
| [`MicrosoftFlightSimulator.yaml`](rules/clash/MicrosoftFlightSimulator.yaml) | 35 | MSFS 2020 (`Kittyhawk`) & MSFS 2024 (`Sunrise/Limitless`) 流式 CDN、PlayFab、Meteoblue/FlightAware、SimBrief、Navigraph、VATSIM/IVAO 及主流插件站 |
| [`GitHub.yaml`](rules/clash/GitHub.yaml) | 45 | GitHub、`ghcr.io`、`npmjs`、Release S3 桶、Copilot、`AS36459` |
| [`Steam.yaml`](rules/clash/Steam.yaml) | 60 | Steam 商店/社区/Deck/OS、CDN、`AS32590` |
| [`Telegram.yaml`](rules/clash/Telegram.yaml) | 47 | Telegram 域名、TON/Fragment、IPv4/IPv6 CIDR、全部 5 个官方 ASN（`62041`/`62014`/`59930`/`44907`/`211157`） |
| [`Netflix.yaml`](rules/clash/Netflix.yaml) | 1,157 | Netflix 域名、Open Connect IP 段、`AS2906` |
| [`Facebook.yaml`](rules/clash/Facebook.yaml) | 573 | Facebook、Instagram、Threads（`threads.net`/`threads.com`）、WhatsApp、Oculus、`AS32934` |
| [`Twitter.yaml`](rules/clash/Twitter.yaml) | 35 | X/Twitter 域名、IP 段、`AS13414` |
| [`Twitch.yaml`](rules/clash/Twitch.yaml) | 52 | Twitch 域名、27 个 CloudFront 视频 CDN、IP 段、`AS46489` |
| [`Discord.yaml`](rules/clash/Discord.yaml) | 31 | Discord 主域、语音/媒体、附件存储 |
| [`Spotify.yaml`](rules/clash/Spotify.yaml) | 34 | Spotify 主域、Akamai/Fastly 音频 CDN |
| [`Bilibili.yaml`](rules/clash/Bilibili.yaml) | 135 | 哔哩哔哩国内外域名、CDN、IP 段 |
| [`Minecraft.yaml`](rules/clash/Minecraft.yaml) | 181 | Mojang/Minecraft 域名与服务器 CIDR |
| [`XboxLive.yaml`](rules/clash/XboxLive.yaml) | 26 | Xbox Live、Game Pass、PlayFab |
| [`FPS.yaml`](rules/clash/FPS.yaml) | 24 | Gameloft / Modern Combat 5（ARIN `GAMEL-2` 全量 CIDR + `AS11807`）、逃离塔科夫、PUBG/Krafton、Valve UDP 游戏端口 |
| [`Kaspersky.yaml`](rules/clash/Kaspersky.yaml) | 31 | 卡巴斯基更新、激活与 KSN 域名及 IP |
| [`SpeedTest.yaml`](rules/clash/SpeedTest.yaml) | 19 | Ookla Speedtest、Cloudflare 测速、Fast.com、LibreSpeed、nPerf |
| [`Pixiv.yaml`](rules/clash/Pixiv.yaml) | 13 | Pixiv、Fanbox、Booth、`pximg.net` |

> **说明**：项目刻意不包含静态 `STUN.yaml`，因为 [`templates/openclash_custom_rules.list`](templates/openclash_custom_rules.list) 已通过 `DOMAIN-KEYWORD,stun,REJECT` + `DST-PORT,3478/5349/19302,REJECT` 实现更彻底的全局 STUN/WebRTC 拦截。

### MosDNS 纯文本规则（`rules/mosdns/*.txt`）

因 MosDNS v5 的 `domain_set`/`ip_set` 仅支持逐行纯文本格式，以下 4 份保持 `.txt`：
- [`CNCIDR.txt`](rules/mosdns/CNCIDR.txt)（20,249 条 CN IPv4 + IPv6 CIDR；安装时同步用作 `amoc-guard` 的 CN IP 兜底列表）
- [`Direct.txt`](rules/mosdns/Direct.txt)（121,135 条国内直连域名，已去重并剔除 `whoami.akamai.net`、`akamai.com`、`doh.pub` 等泄露探针）
- [`LANCIDR.txt`](rules/mosdns/LANCIDR.txt)（19 条 RFC 私有/保留网段，已移除 `198.18.0.0/15` 避免误杀 OpenClash Fake-IP）
- [`Private.txt`](rules/mosdns/Private.txt)（31 条路由器与标准私网 TLD：`local`、`lan`、`internal`、`home.arpa` 等）

### OpenClash 引用示例与推荐规则顺序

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
  # 务必遵循“精细规则置顶、宽泛母域靠后”的顺序：
  # AI > YouTube > Google；AI > MicrosoftFlightSimulator > Microsoft；GitHub/XboxLive > Microsoft
  - RULE-SET,AI,AI-Group
  - RULE-SET,YouTube,YouTube-Group
  - RULE-SET,Google,Google-Group
```

---

## 命令行工具说明（`amoc-guard`）

安装完成后，系统全局提供 `/usr/bin/amoc-guard` 命令：

```sh
amoc-guard audit                 # 检查 UCI 注册、防火墙钩子、hotplug、cron 与动态探测
amoc-guard status                # 查看 nftables / iptables 实时规则链与命中包计数
amoc-guard sync [--refresh]      # 通过加密 DoH 重新解析所有代理节点并同步防火墙
amoc-guard apply                 # 原子重载 nftables + iptables/ip6tables 防泄露规则
amoc-guard verify                # 执行实时 DNS、出口、ICMP、QUIC 与防泄露自检
amoc-guard verify --pcap-check   # 额外执行 6 秒抓包审计，证明 0 明文 53/853 外发
amoc-guard dump [--json]         # 导出全部动态发现的运行时配置键值
amoc-guard rollback [备份目录]    # 清理全部守护规则并恢复时间戳配置备份
```

---

## 日常运维与自定义

### 自由切换 OpenClash 订阅
直接在 OpenClash LuCI 界面切换订阅并重启 OpenClash 即可。`openclash_custom_firewall_rules.sh` 钩子与每 15 分钟运行的定时任务（`adaptive_sync.py --apply`）会自动重新提取新订阅及 `proxy-providers` 中的全部节点域名/端口、通过加密 DoH 解析、更新 `/etc/hosts` 引导条目并同步 `nftables`/`ipset` 白名单。如需立刻触发同步：

```sh
amoc-guard sync --refresh
```

### 显式 UCI 覆写（`/etc/config/amoc-guard`）
绝大多数设备**无需任何手动配置**。若需显式指定参数（例如追加禁止局域网终端直连的国内 DoH IP、自定义 TPROXY mark/路由表号、调整守护巡检间隔），可参考 [`templates/uci-amoc-guard.example`](templates/uci-amoc-guard.example) 编辑 `/etc/config/amoc-guard` 后执行 `amoc-guard apply`。

### 同步更新上游规则
```sh
./scripts/sync_rules.sh
# 或指定自定义上游仓库：
RULES_REPO_URL="https://github.com/<owner>/<repo>.git" ./scripts/sync_rules.sh
```

---

## 常见问题排查（FAQ）

- **问：`install.sh` 提示缺少依赖（如 `ruby-yaml`、`ipset`、`kmod-nft-tproxy`）怎么办？**
  - 按脚本输出的 `opkg install ...` 或 `apk add ...` 命令安装即可。全新刷入的 OpenWrt `fw4` 固件默认未预装 `iptables-nft`、`ip6tables-nft`、`ipset`、`iptables-mod-tproxy` 与 `ruby-yaml`。
- **问：刚切换 OpenClash 订阅后海外网站暂时连不上？**
  - 执行 `amoc-guard sync --refresh`，立刻将新订阅的代理节点端点写入 `policy.json` 并刷新严格 `core` 白名单。
- **问：如何排查某条流量是否被防泄露规则拦截？**
  - 执行 `amoc-guard status` 查看 `inet amoc_guard`（`core`、`input_guard`）及 `AMOC_PRE4` 的实时包计数器；执行 `amoc-guard dump --json` 检查动态探测到的 `dns_upstreams`、`lan_cidr4`、`lan_cidr6` 与 `clash_gid`。
- **问：在 `cn-only` 模式下 Windows 显示 `IPv6 连接：无 Internet 访问` 正常吗？**
  - 正常。Windows 联网检测会请求海外域名 `ipv6.msftconnecttest.com`，该域名在 `cn-only` 模式下被刻意屏蔽 AAAA 记录以防止海外 IPv6 泄露，国内 IPv6 访问不受任何影响。
- **问：旁路由模式下国内网页打开缓慢、资源加载失败或偶发 `ERR_NETWORK_CHANGED` 怎么办？**
  - 优先排查以下四项（前三项已集成至新版 `install.sh` 与 `amoc-guard verify` 自动处理）：
    1. **双路由 IPv6 RA 冲突**：主路由已开启 IPv6 RA 时，OpenWrt 旁路由必须关闭 `dhcp.lan.ra`，否则两台路由每数秒抢发 RA 会导致 Windows `Event 4004` 网络抖动及浏览器 `ERR_NETWORK_CHANGED`。
    2. **PPPoE MTU 1492 黑洞**：确保 OpenWrt 防火墙 `lan` 区域开启 `mtu_fix=1` 进行 TCPMSS 钳制。
    3. **国内 DoH 限流（HTTP 429）**：避免使用 DNSPod `1.12.12.12`（并发高时易返回 429），改用阿里双 IP DoH `223.5.5.5` + `223.6.6.6`。
    4. **终端杀软 HTTPS 扫描**：例如卡巴斯基开启「扫描加密连接」会对所有 TLS 连接做本地 MITM 重签并注入 `main.js`/`longpooling`，明显拖慢国内及海外页面加载。
- **问：开启 `disable_udp_quic=1` 后浏览器打开 YouTube/Google 存在短暂卡顿？**
  - `mangle` 链只能对 Fake-IP UDP/443 做静默 `DROP`，Edge/Chrome 默认先尝试 HTTP/3 再回退 TCP/HTTP2。可在浏览器地址栏将 `edge://flags/#enable-quic`（或 `chrome://flags/#enable-quic`）设为 `Disabled` 消除回退等待。
- **问：主路由 LAN DNS 已经指向旁路由、且 IPv6 DNS 栏已留空，为什么还是出现 DNS 泄露或污染（`2001::1`）？**
  - 华硕/梅林固件在 IPv6 DNS 留空时仍会在 `/etc/dnsmasq.conf` 中自动写入 `dhcp-option=lan,option6:23,[::]`（把自己广播为局域网 IPv6 RDNSS）和 `dhcp-option=lan,6,<旁路由>,0.0.0.0`（把自己追加为第二 IPv4 DNS），终端一旦查询主路由就会被转发到运营商 WAN DNS。请部署 [`extras/asuswrt-merlin/dnsmasq.postconf`](extras/asuswrt-merlin/dnsmasq.postconf) 将 `option6:23` 指向 OpenWrt 旁路由永久 `fe80::...`（AdGuardHome 已自动双栈监听 `["0.0.0.0", "::"]:53`）并剥离 `,0.0.0.0`。
- **问：为什么已经封禁了 IPv4/IPv6 STUN，手机连 Wi-Fi 用 Edge 浏览器测 `ipleak.net`，WebRTC 区域还是能看到国内运营商的 IPv6 地址（`240e:...` / `2409:...` / `2408:...`）？**
  - WebRTC 暴露 IP 分**完全不同的两层**：
    1. **第一层（网络侧 STUN `srflx` 反射探测）**：已由 OpenWrt `openclash_custom_rules.list`（IPv4）+ 主路由 [`amoc-v6-lan-guard.sh`](extras/asuswrt-merlin/amoc-v6-lan-guard.sh)（IPv6 `3478/5349/19302`）100% 彻底阻断。
    2. **第二层（浏览器本地网卡枚举 `host` 候选地址）**：部分手机浏览器会直接在**本机内存里读取手机 Wi-Fi 网卡的公网 IPv6 地址**并报给网页 JS，全程**不发任何网络数据包**，因此任何路由器防火墙都拦不到。桌面版 Edge/Chrome/Firefox 默认用 mDNS（`*.local`）隐藏了本地地址，但部分移动端默认未开启。
  - **解决方式（按需求三选一）**：
    - 在手机浏览器开启 mDNS 隐藏（如 `edge://flags/#enable-webrtc-hide-local-ips-with-mdns` 或 `chrome://flags/#enable-webrtc-hide-local-ips-with-mdns` 设为 `Enabled` 并重启浏览器），或使用 **Brave** / **Firefox**（`about:config` 中将 `media.peerconnection.enabled` 设为 `false`）；
    - 仅保留网络层防泄露与国内原生 IPv6 满速体验（当前状态已无 DNS/IPv6/STUN 网络泄露）；
    - 若追求手机网卡彻底不持有公网 IPv6 地址，可在主路由关闭 LAN IPv6 下发，并将 OpenWrt 重新部署为 `--ipv6-mode disable`。

---

## 回滚与安全卸载

每次安装均会在 `/etc/amoc-guard/backups/<时间戳>` 完整备份原配置并更新 `/etc/amoc-guard/latest-backup` 软链接。

```sh
# 仅回滚规则并恢复最近一次备份（保留脚本文件）
amoc-guard rollback

# 完整卸载并自动恢复安装前的 OpenClash / MosDNS / AdGuardHome / 防火墙配置
./uninstall.sh

# 仅移除 amoc-guard 防火墙与钩子，保留当前三件套配置
./uninstall.sh --no-restore

# 彻底清理（含 /etc/amoc-guard 目录、所有备份及 /etc/config/amoc-guard）
./uninstall.sh --purge
```

---

## 项目结构与单元测试

```text
amoc-guard/
├── install.sh                       # 跨架构幂等一键安装脚本
├── uninstall.sh                     # 安全卸载与自动备份回滚脚本
├── LICENSE                          # GNU General Public License v3.0 (GPL-3.0)
├── README.md / README_ZH.md         # 完整英文与简体中文使用文档
├── core/
│   ├── amoc_config.py               # 单一事实来源（UCI -> 实时探测 -> 结构默认值）
│   ├── adaptive_common.py           # 订阅/运行时发现与 Ruby YAML 元数据提取
│   ├── adaptive_sync.py             # RFC 8484 加密 DoH 节点解析 -> policy.json & /etc/hosts
│   ├── nft_guard.py                 # 独立 Fail-Closed nftables 规则表生成器
│   ├── firewall.py                  # 独立 iptables/ip6tables TPROXY 与防泄露守护
│   ├── service.py                   # procd 自愈守护进程
│   ├── conn_reaper.py               # OpenClash 零流量空闲连接主动收割守护
│   └── rollback.py                  # 原子清理与备份恢复工具
├── scripts/
│   ├── amoc-guard                   # 安装至 /usr/bin/amoc-guard 的统一 CLI
│   ├── configure_stack.py           # AGH + MosDNS + OpenClash 原生 UCI/YAML 配置器
│   ├── sync_rules.sh                # 从上游同步 Clash 与 MosDNS 规则
│   └── verify.py                    # 端到端在线防泄露验证套件
├── rules/
│   ├── clash/                       # 21 份全面校验去重的 Clash Classical .yaml 规则集
│   └── mosdns/                      # 4 份纯净 MosDNS 纯文本 .txt 域名/CIDR 列表
├── hooks/
│   ├── firewall-hook.sh             # OpenWrt 防火墙与 OpenClash 自定义钩子入口
│   ├── 99-amoc-guard.hotplug        # 接口事件触发 LAN IPv4/IPv6 前缀与 sysctl 刷新
│   ├── amoc-guard.init              # /etc/init.d/amoc-guard procd 服务脚本
│   └── oc-conn-reaper.init          # /etc/init.d/oc-conn-reaper 空闲连接收割服务脚本
├── templates/                       # 订阅无关的自定义规则、嗅探器、sysctl 与 UCI 模板
├── extras/
│   └── asuswrt-merlin/              # 可选华硕梅林主路由配套包（IPv6 RDNSS 纠偏 + IPv6 STUN/DNS 拦截）
└── tests/
    └── test_amoc_config.py          # 跨平台离线单元测试套件（32 项）
```

可在 Linux、macOS、Windows 或 OpenWrt 上直接运行离线单元测试：

```sh
python3 -B -m unittest discover -s tests -v
```

---

## 作者与开源协议

- **作者与维护者**：[KyleCyaN](https://github.com/KyleCyaN)
- **开源协议**：本项目基于 **GNU General Public License v3.0 (GPL-3.0)** 协议开源，详见 [LICENSE](LICENSE) 文件。
