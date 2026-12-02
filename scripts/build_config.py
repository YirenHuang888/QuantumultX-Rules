import argparse
import json
import re
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
GITHUB_RAW_BASE = "https://raw.githubusercontent.com/YirenHuang888/QuantumultX-Rules/main"
RULE_SOURCES = (("splash", "reject", "开屏去广告"), ("adlite", "reject", "上游广告拦截"), ("china", "direct", "国内直连"))
MARKER_FILTER = "# @personal-filter"
MARKER_UPSTREAM_FILTER = "# @snapshot-filter"
MARKER_REWRITE = "# @personal-rewrite"
MARKER_UPSTREAM_REWRITE = "# @snapshot-rewrite"
MARKER_HOSTNAME = "# @combined-hostname"
EMPTY_PROFILE_SECTIONS = {
    "filter_local": ("filter_remote", "rewrite_remote", "server_local"),
    "mitm": ("task_local", "http_backend"),
}
LOCAL_ONLY_SECTIONS = {"filter_remote", "rewrite_remote", "task_local"}


def active(lines):
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith(("#", ";", "//"))]


def read_lines(path):
    return path.read_text(encoding="utf-8-sig").splitlines()


def atomic_write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
        temporary.write(data)
        temp_path = Path(temporary.name)
    try:
        temp_path.replace(path)
    finally:
        temp_path.unlink(missing_ok=True)


def snapshot_lines(source, cache):
    path = cache / source["filename"]
    if path.parent != cache or not re.fullmatch(
        r"https://raw\.githubusercontent\.com/[\w.-]+/[\w.-]+/[0-9a-f]{40}/[\w./-]+", source["url"]
    ):
        raise ValueError("快照路径必须指向固定的公开 GitHub 提交")
    if path.exists():
        data = path.read_bytes()
    else:
        request = Request(source["url"], headers={"User-Agent": "QuantumultX-Rules"})
        with urlopen(request, timeout=30) as response:
            data = response.read(8 * 1024 * 1024 + 1)
    if sha256(data).hexdigest() != source["sha256"]:
        raise ValueError(f"快照校验失败，请检查 {path.name}")
    if not path.exists():
        atomic_write(path, data)
    return active(data.decode("utf-8-sig").splitlines())


def with_policy(lines, policy):
    rules = []
    for row in lines:
        fields = row.split(",", 2)
        if len(fields) != 3 or "," in fields[2] or fields[0].strip().lower() == "final":
            raise ValueError("上游分流格式有变化，请先检查该快照")
        rule, target, _ = fields
        rules.append(f"{rule}, {target.strip()}, {policy}")
    return rules


def split_rewrite(lines):
    hosts = []
    rules = []
    for line in lines:
        if re.match(r"^\s*hostname\s*=", line, re.IGNORECASE):
            hosts.extend(host.strip() for host in line.partition("=")[2].split(",") if host.strip())
        else:
            rules.append(line)
    return rules, hosts


def add_rules(base, marker, rules):
    if base.count(marker) != 1:
        raise ValueError(f"私有基础配置需要有一处 {marker}")
    index = base.index(marker)
    base[index:index + 1] = rules


def complete_profile_sections(lines):
    headers = []
    for index, line in enumerate(lines):
        match = re.fullmatch(r"\s*\[([a-z_]+)\]\s*", line, re.IGNORECASE)
        if match:
            headers.append((index, match[1].lower()))
    section_names = {name for _, name in headers}
    if len(section_names) != len(headers):
        raise ValueError("私有基础配置含有重复的章节")

    # 保留导入器要求的空章节，同时拒绝原先禁止的远程规则和任务内容。
    for (start, name), (end, _) in zip(headers, headers[1:] + [(len(lines), "")]):
        if name in LOCAL_ONLY_SECTIONS and active(lines[start + 1:end]):
            raise ValueError(f"基础文件 [{name}] 必须为空")

    for index, name in reversed(headers):
        missing = EMPTY_PROFILE_SECTIONS.get(name, ())
        lines[index:index] = [row for section in missing if section not in section_names
                              for row in (f"[{section}]", "")]


def write_profile(base_path, cache, output, fresh_certificate):
    if any(path.is_relative_to(ROOT) for path in (base_path, cache, output)):
        raise ValueError("私有基础配置、快照缓存和输出必须放在公开仓库外")
    sources = {item["name"]: item for item in json.loads((ROOT / "scripts" / "sources.json").read_text(encoding="utf-8"))}
    base = read_lines(base_path)
    original_hostnames = [line for line in active(base) if re.match(r"^hostname\s*=", line, re.IGNORECASE)]
    if len(original_hostnames) != 1:
        raise ValueError("私有基础配置必须包含一行现有的 MITM hostname")
    _, original_hosts = split_rewrite(original_hostnames)

    # 保留私有域名和现有主机名顺序，再合并个人规则及固定快照的域名。
    base.remove(original_hostnames[0])
    personal_rewrites, personal_hosts = split_rewrite(read_lines(ROOT / "rewrite" / "rewrite.conf"))
    nhentai_path = ROOT / "rewrite" / "nhentai.conf"
    nhentai_rewrites, nhentai_hosts = split_rewrite(read_lines(nhentai_path)) if nhentai_path.is_file() else ([], [])
    extra_rewrites, extra_hosts = split_rewrite(snapshot_lines(sources["adrewrite"], cache))
    hosts = list(dict.fromkeys(original_hosts + personal_hosts + nhentai_hosts + extra_hosts))

    snapshot_filters = []
    for name, policy, _tag in RULE_SOURCES:
        snapshot_filters.extend(with_policy(snapshot_lines(sources[name], cache), policy))

    add_rules(base, MARKER_FILTER, read_lines(ROOT / "filter" / "filter.list"))
    add_rules(base, MARKER_UPSTREAM_FILTER, snapshot_filters)
    add_rules(base, MARKER_REWRITE, personal_rewrites + ([""] + nhentai_rewrites if nhentai_rewrites else []))
    add_rules(base, MARKER_UPSTREAM_REWRITE, extra_rewrites)
    add_rules(base, MARKER_HOSTNAME, ["hostname = " + ", ".join(hosts)])
    if fresh_certificate:
        base = [line for line in base if not re.match(r"^\s*(?:p12|passphrase)\s*=", line, re.IGNORECASE)]

    complete_profile_sections(base)
    text = "\n".join(base).rstrip() + "\n"
    atomic_write(output, text.encode("utf-8"))
    print(f"已生成 {output.name}，加载 {len(snapshot_filters)} 条固定分流、{len(extra_rewrites)} 条固定重写")


def _insert_into_section(lines, section_name, new_rows, at_top=False):
    header_pat = re.compile(rf"^\s*\[{re.escape(section_name)}\]\s*$", re.IGNORECASE)
    any_header = re.compile(r"^\s*\[[a-z_]+\]\s*$", re.IGNORECASE)
    for idx, line in enumerate(lines):
        if header_pat.fullmatch(line):
            if at_top:
                lines[idx + 1:idx + 1] = new_rows
                return
            end = idx + 1
            while end < len(lines) and not any_header.fullmatch(lines[end]):
                end += 1
            while end > idx + 1 and not lines[end - 1].strip():
                end -= 1
            lines[end:end] = new_rows
            return
    raise ValueError(f"未找到章节 [{section_name}]")


def write_clean_remote_profile(base_path, output, fresh_certificate, include_lab=False, lab_ip="192.168.137.1"):
    """生成极简 ~70 行远程订阅版配置：个人分流放本地保优先，上游大列表与重写走固定远程订阅，零本地 JS 依赖。"""
    if any(path.is_relative_to(ROOT) for path in (base_path, output)):
        raise ValueError("私有基础配置和输出必须放在公开仓库外")
    sources = {item["name"]: item for item in json.loads((ROOT / "scripts" / "sources.json").read_text(encoding="utf-8"))}
    base = read_lines(base_path)
    original_hostnames = [line for line in active(base) if re.match(r"^hostname\s*=", line, re.IGNORECASE)]
    if len(original_hostnames) != 1:
        raise ValueError("私有基础配置必须包含一行现有的 MITM hostname")
    _, original_hosts = split_rewrite(original_hostnames)

    base.remove(original_hostnames[0])
    _, personal_hosts = split_rewrite(read_lines(ROOT / "rewrite" / "rewrite.conf"))
    nhentai_path = ROOT / "rewrite" / "nhentai.conf"
    nhentai_rewrites, nhentai_hosts = split_rewrite(read_lines(nhentai_path)) if nhentai_path.is_file() else ([], [])
    hosts = list(dict.fromkeys(original_hosts + personal_hosts + nhentai_hosts))

    personal_filters = active(read_lines(ROOT / "filter" / "filter.list"))
    add_rules(base, MARKER_FILTER, personal_filters)
    add_rules(base, MARKER_UPSTREAM_FILTER, [])
    add_rules(base, MARKER_REWRITE, active(nhentai_rewrites))
    add_rules(base, MARKER_UPSTREAM_REWRITE, [])
    add_rules(base, MARKER_HOSTNAME, ["hostname = " + ", ".join(hosts)])

    if fresh_certificate:
        base = [line for line in base if not re.match(r"^\s*(?:p12|passphrase)\s*=", line, re.IGNORECASE)]

    # 去掉底稿里冗余注释，保持清爽可读
    cleaned = []
    for line in base:
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if not stripped and (not cleaned or not cleaned[-1].strip()):
            continue
        cleaned.append(line)
    base = cleaned

    complete_profile_sections(base)

    filter_remotes = [
        f"{sources[name]['url']}, tag={tag}, force-policy={policy}, update-interval=86400, opt-parser=false, enabled=true"
        for name, policy, tag in RULE_SOURCES
    ]
    rewrite_remotes = [
        f"{GITHUB_RAW_BASE}/rewrite/rewrite.conf, tag=知乎去广告, update-interval=86400, opt-parser=false, enabled=true",
        f"{sources['adrewrite']['url']}, tag=上游去广告重写, update-interval=86400, opt-parser=false, enabled=true",
    ]

    if include_lab:
        _insert_into_section(
            base,
            "server_local",
            [f"http={lab_ip}:18880, fast-open=false, udp-relay=false, tag=PC-Mitmproxy"],
        )
        _insert_into_section(base, "policy", ["static=PC-Lab, direct, PC-Mitmproxy"])
        rewrite_remotes.append(
            f"https://{lab_ip}:18881/rewrite/candidates.conf, tag=PC-Lab-Candidates, update-interval=3600, opt-parser=false, enabled=false"
        )

    _insert_into_section(base, "filter_remote", filter_remotes)
    _insert_into_section(base, "rewrite_remote", rewrite_remotes)

    text = "\n".join(base).rstrip() + "\n"
    atomic_write(output, text.encode("utf-8"))
    print(f"已生成极简订阅版 {output.name}（共 {len(base)} 行，{len(filter_remotes)} 条远程分流、{len(rewrite_remotes)} 条远程重写）")


def main():
    parser = argparse.ArgumentParser(description="从本地规则和固定上游快照生成 Quantumult X 私有配置")
    parser.add_argument("--base", type=Path, required=True, help="仓库外的私有基础配置")
    parser.add_argument("--cache", type=Path, help="仓库外的固定快照目录（--mode local 时必填）")
    parser.add_argument("--output", type=Path, required=True, help="仓库外的配置输出路径")
    parser.add_argument("--mode", choices=("local", "remote"), default="local", help="local=全离线打包版，remote=极简远程订阅版")
    parser.add_argument("--include-lab", action="store_true", help="在 remote 模式下附带 PC-Lab 抓包调试开关")
    parser.add_argument("--lab-ip", default="192.168.137.1", help="配合 --include-lab 的电脑局域网/热点 IP")
    parser.add_argument("--fresh-certificate", action="store_true", help="去掉旧的 MITM 证书和口令")
    args = parser.parse_args()
    try:
        if args.mode == "remote":
            write_clean_remote_profile(
                args.base.resolve(),
                args.output.resolve(),
                args.fresh_certificate,
                include_lab=args.include_lab,
                lab_ip=args.lab_ip,
            )
        else:
            if not args.cache:
                raise ValueError("--mode local 需要提供 --cache 快照目录")
            write_profile(args.base.resolve(), args.cache.resolve(), args.output.resolve(), args.fresh_certificate)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"生成失败：{error}\n")


if __name__ == "__main__":
    main()
