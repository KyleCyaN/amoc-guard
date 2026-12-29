# 华硕梅林（Asuswrt-Merlin）主路由配套守护包（`amoc-guard`）

[English](README.md) | [简体中文](README_ZH.md)

本目录提供一套**零硬编码、可选安装**的 **Asuswrt-Merlin（梅林 / 官改梅林）主路由配套脚本**，专用于配合运行 `amoc-guard`（`--ipv6-mode cn-only`）的 **OpenWrt 单臂旁路由**，补齐单臂旁路由架构下主路由侧的两个核心盲区。

> **重要说明**：本目录中的脚本部署在**华硕梅林主路由**的 `/jffs/scripts/` 下，**不会**由 OpenWrt 的 `install.sh` 自动安装或修改你的主路由。

---

## 为什么要配合这套主路由脚本？

在「物理主路由拨号 + OpenWrt 单臂旁路由 + `cn-only` 原生国内 IPv6」拓扑中，主路由负责 PPPoE 拨号、IPv4 NAT 以及下发公网 IPv6 `/64` 前缀和 IPv6 默认网关（`::/0`）。在主路由 **WAN DNS 设置为运营商 DNS**、**LAN DNS 设置为旁路由 IP** 的标准配置下，如果只加固 OpenWrt 旁路由而不处理主路由，仍会存在两个核心盲区：

### 盲区 1：华硕/梅林 WebUI 把 IPv6 DNS 留空后，依然偷偷泄露与污染 DNS
- **现象**：即便在华硕 IPv6 页面关闭了“自动获取 DNS”且将 IPv6 DNS 栏留空，局域网设备访问海外域名仍会出现 DNS 泄露甚至 GFW 污染（如解析出 `2001::1`）。
- **根因**（经实机 `tcpdump` 抓取 ICMPv6 RA 包与检查 `/etc/dnsmasq.conf` 证实）：
  1. 华硕梅林会在 `/etc/dnsmasq.conf` 中生成 `dhcp-option=lan,option6:23,[::]`，主动通过 RA/DHCPv6 将**主路由自己**广播为局域网 IPv6 RDNSS；而且即使暴力删掉这一行（`pc_delete`），`dnsmasq` 仍会回退广播自己的 `fe80::...` 链路本地地址！
  2. 同时华硕梅林会在 IPv4 DHCP 中生成 `dhcp-option=lan,6,<旁路由IPv4>,0.0.0.0`，末尾的 `,0.0.0.0` 会让 `dnsmasq` 把**主路由自己**追加为局域网第二 IPv4 DNS。
  3. 终端只要向这两个地址中的任意一个发起 DNS 查询，就会经主路由 `dnsmasq` 直发运营商 WAN DNS，瞬间绕过旁路由的 AdGuardHome + MosDNS + OpenClash！
- **永久修复（`dnsmasq.postconf`）**：
  1. OpenWrt 侧 `amoc-guard` 自动配置 AdGuardHome 双栈监听 `:53`（`bind_hosts: ["0.0.0.0", "::"]`）。
  2. `dnsmasq.postconf` 将 `dhcp-option=lan,option6:23,[::]` 精准替换为 `dhcp-option=lan,option6:23,[<BYPASS_LINK_LOCAL_V6>]`——即 OpenWrt 旁路由 LAN 口的**永久链路本地 IPv6（`fe80::...`）**。它由网卡 MAC 派生，**即使运营商动态更换公网 `/64` 前缀也永远不会变化**。
  3. 同时剥离 `dhcp-option=lan,6,...` 末尾的 `,0.0.0.0`，确保局域网终端的 IPv4 DNS 唯一指向旁路由。

### 盲区 2：终端直走主路由 IPv6 默认网关，绕过旁路由发送 IPv6 STUN / DNS / DoT
- **现象**：在 `cn-only` 模式下，为了保证国内原生 IPv6 满速不绕路，终端的 IPv6 默认网关（`::/0`）是物理主路由。但如果手机或电脑 App/浏览器向公网发起 IPv6 STUN 探测（`3478/5349/19302`）或硬编码 IPv6 DNS/DoT（`53/853`，如 `2400:3200::1`、`2606:4700:4700::1111`），数据包会直接从主路由 IPv6 WAN 发出，完全不经过 OpenWrt！
- **永久修复（`amoc-v6-lan-guard.sh` + `firewall-start`）**：
  - 在主路由 `ip6tables` `filter` 表 `FORWARD` 链顶部插入独立链 `AMOC_V6_BLOCK`（匹配 `-i br0 ! -o br0`）。
  - 对 LAN → WAN 的 IPv6 UDP/TCP `3478,5349,19302`（STUN/WebRTC）与 `53,853`（外部 IPv6 DNS/DoT）立即返回 `REJECT --reject-with icmp6-adm-prohibited`（秒级拒绝不卡死）。
  - 国内原生 IPv6 HTTPS/HTTP/影音流量（`443`/`80` 等）完全不受影响，继续保持满速直连。

---

## 第一步：华硕梅林 WebUI 必要设置

1. **外部网络 (WAN) → 互联网设置 → WAN DNS 设置**：
   - **自动连接 DNS 服务器**：`是` *（保持为运营商 DNS）*
2. **内部网络 (LAN) → DHCP 服务器**：
   - **默认网关**：`<BYPASS_IPV4>`（你的 OpenWrt 旁路由局域网 IPv4）
   - **DNS Server 1**：`<BYPASS_IPV4>`
   - **DNS Server 2**：*留空*
   - **除了用户指定的 DNS 之外，通告路由器的 IP**：`否` *（若固件界面存在该选项则关闭；`dnsmasq.postconf` 也会兜底剥离 `,0.0.0.0`）*
3. **IPv6**：
   - **联机类型**：`Native`（或你的宽带原生 IPv6 模式）
   - **启用路由器通告 (RA)**：`启用`
   - **自动连接 DNS 服务器**：`禁用`
   - **IPv6 DNS 服务器 1 / 2 / 3**：*全部留空*（交由 `dnsmasq.postconf` 精准注入 `[<BYPASS_LINK_LOCAL_V6>]`）
   - **启用 IPv6 防火墙**：`启用`
4. **系统管理 → 系统设置**：
   - **Enable JFFS custom scripts and configs**：`是`
   - **启用 SSH**：`仅 LAN`

---

## 第二步：获取 OpenWrt 旁路由的永久链路本地 IPv6 地址

新版 `amoc-guard` 的 `install.sh` 会在安装完成时自动打印该地址；你也可以随时在 OpenWrt 上执行以下命令获取：

```sh
ip -6 -o addr show dev br-lan scope link | awk '{print $4}' | cut -d/ -f1 | head -n1
```

输出形如 `fe80::xxxx:xxxx:xxxx:xxxx`（永久固定，不受运营商 IPv6 前缀变更影响）。

同时在 OpenWrt 上确认 AdGuardHome 已双栈监听 `:53`：

```sh
amoc-guard verify
# 确认输出包含：[PASS] dns-agh-ipv6-listen: [::1]:53 ...
```

---

## 第三步：在华硕梅林主路由部署脚本

SSH 登录华硕梅林主路由（`ssh admin@<MAIN_ROUTER_IPV4>`），将本目录中的 `dnsmasq.postconf` 与 `amoc-v6-lan-guard.sh` 上传/复制到 `/jffs/scripts/`，替换占位符并挂载到 `firewall-start`：

```sh
# 1. 赋予可执行权限
chmod 755 /jffs/scripts/dnsmasq.postconf /jffs/scripts/amoc-v6-lan-guard.sh

# 2. 将占位符替换为你的 OpenWrt 旁路由 LAN 口 fe80::... 地址
sed -i 's|<BYPASS_LINK_LOCAL_V6>|fe80::your:openwrt:link:local|' /jffs/scripts/dnsmasq.postconf

# 3. 挂载 amoc-v6-lan-guard.sh 到 /jffs/scripts/firewall-start（保留原有脚本内容）
if [ ! -f /jffs/scripts/firewall-start ]; then
    printf '#!/bin/sh\n' > /jffs/scripts/firewall-start
fi
grep -q 'amoc-v6-lan-guard.sh' /jffs/scripts/firewall-start || \
    printf '\n[ -x /jffs/scripts/amoc-v6-lan-guard.sh ] && /jffs/scripts/amoc-v6-lan-guard.sh\n' >> /jffs/scripts/firewall-start
chmod 755 /jffs/scripts/firewall-start

# 4. 立即生效（无需重启主路由）
service restart_dnsmasq
/jffs/scripts/amoc-v6-lan-guard.sh
```

---

## 第四步：端到端验收验证

### 1. 在华硕梅林主路由上检查
```sh
# 确认生成的 dnsmasq.conf 仅下发 OpenWrt IPv4 与 fe80::... IPv6 RDNSS
grep -E 'dhcp-option=lan,(6|option6:23)' /etc/dnsmasq.conf
# 预期输出：
#   dhcp-option=lan,6,<BYPASS_IPV4>
#   dhcp-option=lan,option6:23,[fe80::...]

# 确认 IPv6 STUN / DNS / DoT 拦截链已生效
/jffs/scripts/amoc-v6-lan-guard.sh --status
```

### 2. 在局域网终端（Windows / macOS / 手机）上验证
1. 断开重连 Wi-Fi 或重新获取有线网卡 IP。
2. 检查终端自动获取到的 DNS 服务器：应当**仅包含** `<BYPASS_IPV4>` 与 `<BYPASS_LINK_LOCAL_V6>`，不再出现主路由 IPv4 或运营商 `240x:...` IPv6 DNS。
3. 直接向旁路由的 IPv6 DNS 查询海外域名，应返回 OpenClash Fake-IP（`198.18.x.x`）：
   ```sh
   nslookup www.google.com <BYPASS_LINK_LOCAL_V6>
   ```
4. 尝试直连外部公共 IPv6 DNS，应被主路由立刻拒绝（且主路由 `AMOC_V6_BLOCK` 计数增长）：
   ```sh
   nslookup www.baidu.com 2400:3200::1
   ```
5. 访问国内 IPv6 站点确认满速直连不受影响（`curl -6 -I https://www.baidu.com`）。

---

## 关于手机浏览器 WebRTC 仍显示国内 IPv6 地址的特别说明

部署 `amoc-v6-lan-guard.sh` 后，**所有网络层面的 IPv6 STUN 探测与 `srflx` 反射泄露已被 100% 切断**。但部分**手机端浏览器**（如手机版 Edge、部分 Android WebView）在访问 `ipleak.net` 时，WebRTC 区域仍可能显示手机自身的运营商公网 IPv6（`240e:...` / `2409:...` / `2408:...`）：
- **原因**：这不是 STUN 穿透，而是浏览器在**本地内存直接枚举手机 Wi-Fi 网卡的公网 IPv6 地址**并作为 `host` 候选地址上报给网页 JS。整个过程**不发出任何网络数据包**，因此任何路由器防火墙都无法拦截。
- **桌面端为何不泄露**：桌面版 Chrome / Edge / Firefox 默认启用了 mDNS 隐私隐藏，会把本地网卡地址替换成随机的 `xxxxxxxx.local`。
- **手机端解决思路（三选一）**：
  1. **开启浏览器 mDNS 隐藏（推荐，保留国内 IPv6 满速）**：在手机浏览器地址栏打开 `edge://flags/#enable-webrtc-hide-local-ips-with-mdns`（或 `chrome://flags/#enable-webrtc-hide-local-ips-with-mdns`）设为 `Enabled` 并重启浏览器；或改用 **Brave** / **Firefox**（`about:config` 中设 `media.peerconnection.enabled = false`）。
  2. **仅防网络层泄露**：保持当前 `cn-only` + 主路由防护，普通访问无 DNS/IPv6/STUN 泄露，国内 IPv6 保持满速。
  3. **彻底零公网 IPv6 暴露**：在主路由关闭 LAN IPv6 分配，并将 OpenWrt 切换为 `--ipv6-mode disable`（手机网卡不再获得 `240x:...` 地址，自然无法枚举）。

---

## 回滚与卸载（华硕梅林侧）

```sh
/jffs/scripts/amoc-v6-lan-guard.sh --remove
rm -f /jffs/scripts/amoc-v6-lan-guard.sh /jffs/scripts/dnsmasq.postconf
sed -i '/amoc-v6-lan-guard\.sh/d' /jffs/scripts/firewall-start 2>/dev/null || true
service restart_dnsmasq
```
