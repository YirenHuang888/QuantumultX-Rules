import ipaddress
import json
import socket
import subprocess


# 排除虚拟网卡/隧道接口关键字（Clash/Mihomo/WSL/Hyper-V/Docker/VPN）
_VIRTUAL_IFACE_KEYWORDS = (
    "mihomo",
    "clash",
    "vethernet",
    "wsl",
    "hyper-v",
    "vmware",
    "virtualbox",
    "docker",
    "tailscale",
    "zerotier",
    "wireguard",
    "wintun",
    "loopback",
    "bluetooth",
    "npcap",
)

# RFC 2544 基准测试网段，Clash/Mihomo TUN 常用 198.18.0.0/15
_BENCHMARK_NET = ipaddress.IPv4Network("198.18.0.0/15")
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")


def is_usable_lan_ipv4(ip_str):
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    if addr in _BENCHMARK_NET or addr in _CGNAT_NET:
        return False
    return addr.is_private


def _score_interface(alias, ip_str, prefix_len):
    """优先选择热点和物理 Wi-Fi/以太网，降低虚拟网卡优先级。"""
    low = alias.lower()
    score = 0
    if any(k in low for k in _VIRTUAL_IFACE_KEYWORDS):
        score -= 100
    if "本地连接*" in alias or "local area connection*" in low or ip_str.startswith("192.168.137."):
        # Windows 移动热点
        score += 40
    if ip_str.startswith("172.20.10."):
        # iPhone 个人热点
        score += 45
    if any(k in low for k in ("wlan", "wi-fi", "wifi", "无线")):
        score += 30
    if any(k in low for k in ("ethernet", "以太网")):
        score += 20
    if ip_str.startswith("192.168."):
        score += 10
    if 8 <= prefix_len <= 30:
        score += 5
    return score


def list_lan_interfaces():
    """枚举当前 Windows 可用的局域网/热点 IPv4 网卡信息。"""
    ps = (
        "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Where-Object { $_.AddressState -eq 'Preferred' -or $_.PrefixOrigin -ne 'WellKnown' } | "
        "Select-Object InterfaceAlias, IPAddress, PrefixLength | ConvertTo-Json -Compress"
    )
    candidates = []
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
        raw = proc.stdout.strip()
        if proc.returncode == 0 and raw:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                parsed = [parsed]
            for item in parsed:
                ip_str = str(item.get("IPAddress", "")).strip()
                alias = str(item.get("InterfaceAlias", "")).strip()
                prefix = int(item.get("PrefixLength") or 24)
                if not is_usable_lan_ipv4(ip_str):
                    continue
                net = ipaddress.IPv4Network(f"{ip_str}/{prefix}", strict=False)
                candidates.append({
                    "interface": alias,
                    "ip": ip_str,
                    "prefix": prefix,
                    "subnet": str(net),
                    "score": _score_interface(alias, ip_str, prefix),
                })
    except Exception:
        pass

    if not candidates:
        # 纯标准库兜底（无法获取子网掩码时按 /24 估算）
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(("223.5.5.5", 53))
                ip_str = sock.getsockname()[0]
            if is_usable_lan_ipv4(ip_str):
                prefix = 28 if ip_str.startswith("172.20.10.") else 24
                net = ipaddress.IPv4Network(f"{ip_str}/{prefix}", strict=False)
                candidates.append({
                    "interface": "auto",
                    "ip": ip_str,
                    "prefix": prefix,
                    "subnet": str(net),
                    "score": _score_interface("auto", ip_str, prefix),
                })
        except OSError:
            pass

    candidates.sort(key=lambda c: c["score"], reverse=True)
    return candidates


def detect_lan_interface(preferred_ip=None):
    interfaces = list_lan_interfaces()
    if preferred_ip:
        for item in interfaces:
            if item["ip"] == preferred_ip:
                return item
        prefix = 28 if preferred_ip.startswith("172.20.10.") else 24
        net = ipaddress.IPv4Network(f"{preferred_ip}/{prefix}", strict=False)
        return {
            "interface": "manual",
            "ip": preferred_ip,
            "prefix": prefix,
            "subnet": str(net),
            "score": 0,
        }
    return interfaces[0] if interfaces else None


def tcp_port_open(host, port, timeout=0.4):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False
