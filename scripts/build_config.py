"""Quantumult X 多目标配置构建器。

单一数据源（scripts/sources.json + 仓库外私有凭证 secrets.conf），一键生成三份配置：
  1. me      -> ../fack-ads-private/dist/config.me.conf       自用完整版（含 MITM 证书 + 机场 + PC-Lab + 默认按地区）
  2. partner -> ../fack-ads-private/dist/config.partner.conf  对象专用版（去 MITM 证书 + 留机场 + 删 PC-Lab + 默认全节点最快）
  3. public  -> ./config.example.conf                         公开参考模板（去 MITM 证书 + 去机场 + 完整中文注释）
"""

import argparse
import json
import re
from pathlib import Path
from tempfile import NamedTemporaryFile

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "scripts" / "sources.json"
DEFAULT_PRIVATE_DIR = ROOT.parent / "fack-ads-private"
DEFAULT_SECRETS_PATH = DEFAULT_PRIVATE_DIR / "secrets.conf"
LEGACY_BASE_PATH = DEFAULT_PRIVATE_DIR / "local-first" / "base.private.conf"
DEFAULT_DIST_DIR = DEFAULT_PRIVATE_DIR / "dist"
DEFAULT_PUBLIC_OUTPUT = ROOT / "config.example.conf"

MAIN_POLICY = "节点选择"
FASTEST_POLICY = "⚡ 自动最快"
REGION_POLICIES = (
    ("🇯🇵 日本优选", r"(?i)(日本|东京|大阪|🇯🇵|JP|Japan)"),
    ("🇺🇸 美国优选", r"(?i)(美国|🇺🇸|US|USA|United States)"),
    ("🇸🇬 新加坡优选", r"(?i)(新加坡|狮城|獅城|🇸🇬|SG|Singapore)"),
)
INFO_NODE_EXCLUDE_KEYWORDS = (
    "网易",
    "墨鱼",
    "剩余",
    "流量",
    "到期",
    "过期",
    "套餐",
    "重置",
    "官网",
    "网址",
    "通知",
    "群",
    "频道",
    "维护",
    "客服",
    "提示",
    "更新",
    "订阅",
    "说明",
    "邀请",
    "失联",
    "Traffic",
    "Expire",
    "Reset",
)

EXPECTED_SECTIONS = {
    "general",
    "dns",
    "policy",
    "server_remote",
    "server_local",
    "filter_remote",
    "filter_local",
    "rewrite_remote",
    "rewrite_local",
    "task_local",
    "http_backend",
    "mitm",
}

PUBLIC_LEAK_PATTERNS = (
    ("mitm_p12", re.compile(r"^\s*p12\s*=", re.IGNORECASE | re.MULTILINE)),
    ("mitm_passphrase", re.compile(r"^\s*passphrase\s*=", re.IGNORECASE | re.MULTILINE)),
    ("subscribe_token", re.compile(r"subscribe\?token=[0-9a-f]{16,}", re.IGNORECASE)),
)


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(text.encode("utf-8"))
        tmp_path = Path(tmp.name)
    try:
        tmp_path.replace(path)
    finally:
        tmp_path.unlink(missing_ok=True)


def load_manifest() -> dict:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def parse_secrets(path: Path) -> dict:
    """从仓库外私有文件提取 [server_remote] 订阅行与 [mitm] 的 passphrase / p12。"""
    if not path.is_file():
        raise FileNotFoundError(
            f"未找到私有凭证文件：{path}\n"
            f"请先在仓库外创建 {DEFAULT_SECRETS_PATH}（仅需包含 [server_remote] 与 [mitm] 的 passphrase / p12）。"
        )
    text = path.read_text(encoding="utf-8-sig")
    section = None
    servers: list[str] = []
    cert_passphrase = ""
    cert_p12 = ""

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        m = re.fullmatch(r"\[([a-z_]+)\]", line, re.IGNORECASE)
        if m:
            section = m.group(1).lower()
            continue
        if section == "server_remote":
            servers.append(line)
        elif section == "mitm":
            if re.match(r"^passphrase\s*=", line, re.IGNORECASE):
                cert_passphrase = line.split("=", 1)[1].strip()
            elif re.match(r"^p12\s*=", line, re.IGNORECASE):
                cert_p12 = line.split("=", 1)[1].strip()

    if not servers:
        raise ValueError(f"私有凭证文件 {path} 的 [server_remote] 为空，请补充机场订阅链接。")
    return {"servers": servers, "passphrase": cert_passphrase, "p12": cert_p12}


def resolve_secrets_path(explicit: Path | None) -> Path:
    if explicit is not None:
        return explicit.resolve()
    if DEFAULT_SECRETS_PATH.is_file():
        return DEFAULT_SECRETS_PATH.resolve()
    if LEGACY_BASE_PATH.is_file():
        return LEGACY_BASE_PATH.resolve()
    return DEFAULT_SECRETS_PATH.resolve()


def _format_bool(value: bool) -> str:
    return "true" if value else "false"


def _format_filter_remote(item: dict) -> str:
    parts = [item["url"], f"tag={item['tag']}"]
    if item.get("img_url"):
        parts.append(f"img-url={item['img_url']}")
    parts.append(f"force-policy={item['force_policy']}")
    parts.append(f"update-interval={item['update_interval']}")
    parts.append(f"opt-parser={_format_bool(item['opt_parser'])}")
    parts.append(f"enabled={_format_bool(item['enabled'])}")
    return ", ".join(parts)


def _format_rewrite_remote(item: dict) -> str:
    parts = [item["url"], f"tag={item['tag']}"]
    if item.get("img_url"):
        parts.append(f"img-url={item['img_url']}")
    parts.append(f"update-interval={item['update_interval']}")
    parts.append(f"opt-parser={_format_bool(item['opt_parser'])}")
    parts.append(f"enabled={_format_bool(item['enabled'])}")
    return ", ".join(parts)


def _format_task_local(item: dict) -> str:
    parts = [f"{item['type']} {item['url']}", f"tag={item['tag']}"]
    if item.get("img_url"):
        parts.append(f"img-url={item['img_url']}")
    parts.append(f"enabled={_format_bool(item['enabled'])}")
    return ", ".join(parts)


def _fastest_regex(include_lab: bool) -> str:
    excludes = list(INFO_NODE_EXCLUDE_KEYWORDS)
    if include_lab:
        excludes.insert(0, "PC-Mitmproxy")
    return f"^(?!.*(?:{'|'.join(excludes)})).*$"


def render_profile(
    manifest: dict,
    *,
    target: str,
    secrets: dict | None = None,
    lab_ip: str = "192.168.137.1",
) -> str:
    """按目标类型渲染 Quantumult X 配置文件正文。"""
    if target not in ("me", "partner", "public"):
        raise ValueError(f"不支持的构建目标：{target}")

    is_public = target == "public"
    include_servers = target in ("me", "partner")
    include_mitm_cert = target == "me"
    include_lab = target == "me"
    prefer_fastest = target == "partner"
    annotated = is_public

    if include_servers and not secrets:
        raise ValueError(f"目标 {target} 需要提供私有凭证文件")
    if include_mitm_cert and (not secrets or not secrets["passphrase"] or not secrets["p12"]):
        raise ValueError("目标 me 需要私有凭证文件包含完整的 [mitm] passphrase 与 p12")

    lines: list[str] = []

    # --- 文件头说明 ---
    if target == "me":
        lines.extend(
            [
                "# ==============================================================================",
                "# Quantumult X 自用完整配置（由 scripts/build_config.py 自动生成）",
                "# 特性：含机场订阅 + 本机已信任 MITM 证书 + PC-Lab 抓包调试入口（默认关闭）",
                "# 策略：默认按地区优选（🇯🇵 日本优选），内置「⚡ 自动最快」可一键切换",
                "# ==============================================================================",
                "",
            ]
        )
    elif target == "partner":
        lines.extend(
            [
                "# ==============================================================================",
                "# Quantumult X 分享专用配置（由 scripts/build_config.py 自动生成）",
                "# 特性：已内置机场订阅、已清除 MITM 私钥、已移除本地抓包调试入口",
                "# 策略：默认「⚡ 自动最快」（对全部真实节点测速自动选延迟最低），也可按需切地区",
                "# 首次导入后：更新远程资源 -> 在「MITM」生成并安装信任本机证书 -> 打开「重写」与「MitM」开关",
                "# 提示：远程重写开关已完整保留，不需要的 App 可直接在 QX 内手动关闭",
                "# ==============================================================================",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "# ==============================================================================",
                "# Quantumult X 极简去广告与智能直连配置（公开脱敏模板）",
                "# ==============================================================================",
                "# 架构说明：",
                "# - 网络底座稳定优先：CDN 资源解析器 + 公共 DNS + 精简策略组（无冗余多策略分流）",
                "# - 策略支持双模式：按地区优选（日本/美国/新加坡）+ 「⚡ 自动最快」全节点测速最低延迟",
                "# - 去广告采用「上游精选模块（墨鱼去开屏/应用净化 + AdRules）+ 自研小众补位（nhentai）」",
                "# - [filter_local] 极简，国内 IP 兜底置于 [filter_remote] 最底部，防止抢跑拦截规则",
                "# - 本模板已去除机场订阅与 MITM 私钥；导入后补上 [server_remote] 并生成信任证书即可使用",
                "# ==============================================================================",
                "",
            ]
        )

    # --- [general] ---
    g = manifest["general"]
    if annotated:
        lines.append("# [general] 全局基础设置：测速探针、CDN 解析器、节点归属地与 QUIC/UDP 行为")
    lines.append("[general]")
    if annotated:
        lines.append("# 节点延迟测试探针（国内/代理均稳定返回 HTTP 204）")
    lines.append(f"server_check_url = {g['server_check_url']}")
    lines.append(f"server_check_timeout = {g['server_check_timeout']}")
    if annotated:
        lines.append("# 资源解析器（走 fastly.jsdelivr.net CDN，避免无代理时拉不动 GitHub Raw 导致死锁）")
    lines.append(f"resource_parser_url = {g['resource_parser_url']}")
    if annotated:
        lines.append("# 节点出口 IP 归属地查询脚本")
    lines.append(f"geo_location_checker = {g['geo_location_checker']}")
    if annotated:
        lines.append("# 节点不支持 UDP 转发时回退直连，避免语音/游戏/DNS 断流")
    lines.append(f"fallback_udp_policy = {g['fallback_udp_policy']}")
    lines.append(f"profile_img_url = {g['profile_img_url']}")
    lines.append(f"excluded_routes = {g['excluded_routes']}")
    lines.append(f"dns_exclusion_list = {g['dns_exclusion_list']}")
    if annotated:
        lines.append("# 屏蔽 UDP 443 / STUN / QUIC，避免油管/小红书走 QUIC 绕过去广告重写（如遇淘宝/QQ 异常可注释）")
    lines.append(f"udp_drop_list = {g['udp_drop_list']}")
    lines.append("")

    # --- [dns] ---
    if annotated:
        lines.append("# [dns] 公共 DNS + 微信/iCloud 定向解析（保留系统 DNS 与 IPv6 兼容性）")
    lines.append("[dns]")
    for item in manifest["dns"]:
        if annotated and item.get("comment"):
            lines.append(f"# {item['comment']}")
        lines.append(item["entry"])
    lines.append("")

    # --- [policy] ---
    if annotated:
        lines.append("# [policy] 精简策略组：单一主入口，支持按地区优选或「⚡ 自动最快」全节点测速选最低延迟")
    lines.append("[policy]")
    region_names = [name for name, _ in REGION_POLICIES]
    if prefer_fastest:
        order = [FASTEST_POLICY, *region_names]
    else:
        order = [*region_names, FASTEST_POLICY]
    if annotated:
        lines.append("# 主开关：默认第一项生效；如偏好「哪个快用哪个」，把「⚡ 自动最快」挪到最前面即可")
    lines.append(f"static={MAIN_POLICY}, {', '.join(order)}, img-url=bonjour.system")
    if annotated:
        lines.append("# 全节点自动测速优选：排除机场剩余流量/到期时间等信息假节点，选延迟最低节点（tolerance=50ms 防频繁抖动）")
    lines.append(
        f"url-latency-benchmark={FASTEST_POLICY}, server-tag-regex={_fastest_regex(include_lab)}, "
        "check-interval=600, tolerance=50, alive-checking=false, img-url=bolt.fill.system"
    )
    for region_name, region_regex in REGION_POLICIES:
        lines.append(
            f"url-latency-benchmark={region_name}, server-tag-regex={region_regex}, "
            "check-interval=600, tolerance=50, alive-checking=false, img-url=moonphase.new.moon.system"
        )
    lines.append("")

    # --- [server_remote] ---
    if annotated:
        lines.append("# [server_remote] 远程节点订阅：填入你自己的机场订阅链接（本模板已脱敏留空）")
    lines.append("[server_remote]")
    if include_servers:
        lines.extend(secrets["servers"])
    else:
        lines.append("# 示例（取消注释并替换为自己的机场订阅链接，opt-parser=true 启用上面的 CDN 资源解析器）：")
        lines.append("# https://your-airport.example/subscribe?token=REPLACE_ME, tag=我的机场, update-interval=172800, opt-parser=true, enabled=true")
    lines.append("")

    # --- [server_local] ---
    lines.append("[server_local]")
    if include_lab:
        lines.append(f"http={lab_ip}:18880, fast-open=false, udp-relay=false, tag=PC-Mitmproxy")
    elif annotated:
        lines.append("# 本地节点或电脑抓包代理示例（不需要抓包保持为空即可）：")
        lines.append("# http=192.168.137.1:18880, fast-open=false, udp-relay=false, tag=PC-Mitmproxy")
    lines.append("")

    # --- [filter_remote] ---
    if annotated:
        lines.append("# [filter_remote] 远程分流规则：仅做「广告拦截 + 国内直连」，按从上到下顺序匹配")
    lines.append("[filter_remote]")
    if include_lab:
        lines.append("# ======= 本地抓包调试入口（默认关闭） =======")
        lines.append(
            f"https://{lab_ip}:18881/filter/capture-scope.list, tag=PC-Lab抓包范围, "
            "force-policy=PC-Mitmproxy, update-interval=3600, opt-parser=false, enabled=false"
        )
    last_group = None
    for item in manifest["filters"]:
        group = item.get("group")
        if group and group != last_group:
            lines.append(f"# ======= {group} =======")
            last_group = group
        if annotated and item.get("comment"):
            lines.append(f"# {item['comment']}")
        lines.append(_format_filter_remote(item))
    lines.append("")

    # --- [filter_local] ---
    if annotated:
        lines.append("# [filter_local] 本地极简底座：少量直连修正 + 规则源代理 + 局域网直连 + 统一兜底")
    lines.append("[filter_local]")
    lines.append("host, ad.12306.cn, direct")
    lines.append("host, sdkapp.uve.weibo.com, direct")
    lines.append(f"host-suffix, ddgksf2013.top, {MAIN_POLICY}")
    lines.append("ip-cidr, 10.0.0.0/8, direct")
    lines.append("ip-cidr, 127.0.0.0/8, direct")
    lines.append("ip-cidr, 172.16.0.0/12, direct")
    lines.append("ip-cidr, 192.168.0.0/16, direct")
    lines.append("ip-cidr, 224.0.0.0/24, direct")
    lines.append("ip-cidr, 182.254.116.0/24, direct")
    lines.append(f"final, {MAIN_POLICY}")
    lines.append("")

    # --- [rewrite_remote] ---
    if annotated:
        lines.append("# [rewrite_remote] 远程重写规则：按 App 独立开关，不需要的 App 可在 QX 内直接关闭")
    lines.append("[rewrite_remote]")
    last_group = None
    for item in manifest["rewrites"]:
        group = item.get("group")
        if group and group != last_group:
            lines.append(f"# ======= {group} =======")
            last_group = group
        lines.append(_format_rewrite_remote(item))
    if include_lab:
        lines.append("# ======= 本地抓包候选规则（默认关闭） =======")
        lines.append(
            f"https://{lab_ip}:18881/rewrite/candidates.conf, tag=PC-Lab候选规则, "
            "update-interval=3600, opt-parser=false, enabled=false"
        )
    lines.append("")

    # --- [rewrite_local] ---
    lines.append("[rewrite_local]")
    lines.append("")

    # --- [task_local] ---
    if annotated:
        lines.append("# [task_local] 交互式节点查询工具（仅手动触发，不后台轮询耗电）")
    lines.append("[task_local]")
    for item in manifest["tasks"]:
        if annotated and item.get("comment"):
            lines.append(f"# {item['comment']}")
        lines.append(_format_task_local(item))
    lines.append("")

    # --- [http_backend] ---
    lines.append("[http_backend]")
    lines.append("")

    # --- [mitm] ---
    m_cfg = manifest["mitm"]
    if annotated:
        lines.append("# [mitm] HTTPS 解密设置：新设备导入后请在 QX「MITM」生成并安装信任本机证书")
    lines.append("[mitm]")
    if include_mitm_cert:
        lines.append(f"passphrase = {secrets['passphrase']}")
        lines.append(f"p12 = {secrets['p12']}")
    lines.append(f"skip_validating_cert = {_format_bool(m_cfg['skip_validating_cert'])}")
    lines.append(f"force_sni_domain_name = {_format_bool(m_cfg['force_sni_domain_name'])}")
    if m_cfg.get("exclude_hostnames"):
        lines.append(f"hostname = {', '.join(m_cfg['exclude_hostnames'])}")

    return "\n".join(lines).rstrip() + "\n"


def validate_profile_text(text: str, *, target: str) -> None:
    """校验生成配置的章节完整性、策略引用有效性、正则合法性与公开版防泄密。"""
    sections: dict[str, list[tuple[int, str]]] = {}
    current = None
    for idx, raw_line in enumerate(text.splitlines(), 1):
        s = raw_line.strip()
        if not s or s.startswith(("#", ";", "//")):
            continue
        m = re.fullmatch(r"\[([a-z_]+)\]", s, re.IGNORECASE)
        if m:
            name = m.group(1).lower()
            if name in sections:
                raise ValueError(f"[{target}] 存在重复章节 [{name}]（第 {idx} 行）")
            sections[name] = []
            current = name
        else:
            if current is None:
                raise ValueError(f"[{target}] 第 {idx} 行出现在任何章节之前")
            sections[current].append((idx, s))

    if set(sections.keys()) != EXPECTED_SECTIONS:
        missing = EXPECTED_SECTIONS - set(sections.keys())
        extra = set(sections.keys()) - EXPECTED_SECTIONS
        raise ValueError(f"[{target}] 章节不完整：missing={missing}, extra={extra}")

    server_local_tags = set()
    for _, row in sections["server_local"]:
        m = re.search(r"tag\s*=\s*([^,]+)", row)
        if m:
            server_local_tags.add(m.group(1).strip())

    policy_names: set[str] = set()
    static_edges: dict[str, list[str]] = {}
    for idx, row in sections["policy"]:
        kind, rest = row.split("=", 1)
        kind = kind.strip()
        parts = [p.strip() for p in rest.split(",")]
        pname = parts[0]
        if pname in policy_names:
            raise ValueError(f"[{target}] 重复策略组 {pname}")
        policy_names.add(pname)
        if kind == "static":
            static_edges[pname] = [p for p in parts[1:] if "=" not in p]
        elif kind == "url-latency-benchmark":
            m = re.search(r"server-tag-regex\s*=\s*(.+?),\s*check-interval", rest)
            if not m:
                raise ValueError(f"[{target}] 第 {idx} 行缺少 server-tag-regex")
            re.compile(m.group(1).strip())
        else:
            raise ValueError(f"[{target}] 未知策略类型 {kind}")

    valid_targets = {"direct", "reject", "proxy"} | policy_names | server_local_tags
    for pname, members in static_edges.items():
        for member in members:
            if member not in valid_targets:
                raise ValueError(f"[{target}] 策略 {pname} 引用了不存在的成员 {member}")

    visiting: set[str] = set()
    visited: set[str] = set()

    def dfs(node: str) -> None:
        if node in visited or node not in static_edges:
            return
        if node in visiting:
            raise ValueError(f"[{target}] 策略组存在循环引用：{node}")
        visiting.add(node)
        for nxt in static_edges[node]:
            dfs(nxt)
        visiting.remove(node)
        visited.add(node)

    for pname in static_edges:
        dfs(pname)

    for idx, row in sections["filter_remote"]:
        m = re.search(r"force-policy\s*=\s*([^,]+)", row)
        if not m or m.group(1).strip() not in valid_targets:
            raise ValueError(f"[{target}] 第 {idx} 行 force-policy 无效：{row}")

    for idx, row in sections["filter_local"]:
        target_policy = row.split(",")[-1].strip()
        if target_policy not in valid_targets:
            raise ValueError(f"[{target}] 第 {idx} 行 filter_local 策略无效：{row}")

    if target == "public":
        if sections["server_remote"]:
            raise ValueError("[public] 安全拦截：公开模板 [server_remote] 必须为空，拒绝写入！")
        for name, pat in PUBLIC_LEAK_PATTERNS:
            if pat.search(text):
                raise ValueError(f"[public] 安全拦截：公开模板命中敏感特征 {name}，拒绝写入！")
        if "PC-Mitmproxy" in "\n".join(r for _, r in sections["server_local"]):
            raise ValueError("[public] 安全拦截：公开模板不应包含启用状态的 PC-Mitmproxy")

    if target == "partner":
        active_text = "\n".join(row for rows in sections.values() for _, row in rows)
        if re.search(r"^\s*(?:p12|passphrase)\s*=", active_text, re.IGNORECASE | re.MULTILINE):
            raise ValueError("[partner] 安全拦截：对象版禁止包含 MITM 私钥或口令！")
        if any(tok in active_text for tok in ("PC-Lab", "PC-Mitmproxy", "18880", "18881")):
            raise ValueError("[partner] 校验失败：对象版不应包含任何 PC-Lab 调试入口！")


def build_target(
    manifest: dict,
    *,
    target: str,
    output: Path,
    secrets: dict | None,
    lab_ip: str,
) -> None:
    resolved_output = output.resolve()
    if target in ("me", "partner") and resolved_output.is_relative_to(ROOT):
        raise ValueError(f"安全拦截：含私有凭证的目标 {target} 禁止输出到公开仓库内（{resolved_output}）")

    text = render_profile(manifest, target=target, secrets=secrets, lab_ip=lab_ip)
    validate_profile_text(text, target=target)
    atomic_write(resolved_output, text)
    print(f"[OK] {target:7s} -> {resolved_output}")


def main() -> None:
    parser = argparse.ArgumentParser(description="从统一清单与仓库外私有凭证构建三版 Quantumult X 配置")
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--build-all",
        action="store_true",
        help="一键同时生成 me（自用完整版）、partner（对象版）、public（公开模板 config.example.conf）",
    )
    mode_group.add_argument(
        "--target",
        choices=("me", "partner", "public"),
        help="单独生成某一个目标版本",
    )
    parser.add_argument(
        "--secrets",
        type=Path,
        help=f"仓库外私有凭证文件路径（默认 {DEFAULT_SECRETS_PATH}，兼容旧版 base.private.conf）",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_DIST_DIR,
        help=f"私有配置（me / partner）的输出目录，必须在公开仓库外（默认 {DEFAULT_DIST_DIR}）",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="搭配 --target 使用，自定义单个输出路径",
    )
    parser.add_argument(
        "--lab-ip",
        default="192.168.137.1",
        help="me 版本 PC-Lab 抓包热点/局域网 IP（默认 192.168.137.1）",
    )
    args = parser.parse_args()

    try:
        manifest = load_manifest()
        targets = ("me", "partner", "public") if args.build_all else (args.target,)
        need_secrets = any(t in ("me", "partner") for t in targets)
        secrets = parse_secrets(resolve_secrets_path(args.secrets)) if need_secrets else None

        default_outputs = {
            "me": args.out_dir / "config.me.conf",
            "partner": args.out_dir / "config.partner.conf",
            "public": DEFAULT_PUBLIC_OUTPUT,
        }

        for t in targets:
            out_path = args.output if (args.output and not args.build_all) else default_outputs[t]
            build_target(manifest, target=t, output=out_path, secrets=secrets, lab_ip=args.lab_ip)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"构建失败：{error}\n")


if __name__ == "__main__":
    main()
