import argparse
import json
import re
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
RULE_SOURCES = (("splash", "reject"), ("adlite", "reject"), ("china", "direct"))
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
    extra_rewrites, extra_hosts = split_rewrite(snapshot_lines(sources["adrewrite"], cache))
    hosts = list(dict.fromkeys(original_hosts + personal_hosts + extra_hosts))

    snapshot_filters = []
    for name, policy in RULE_SOURCES:
        snapshot_filters.extend(with_policy(snapshot_lines(sources[name], cache), policy))

    add_rules(base, MARKER_FILTER, read_lines(ROOT / "filter" / "filter.list"))
    add_rules(base, MARKER_UPSTREAM_FILTER, snapshot_filters)
    add_rules(base, MARKER_REWRITE, personal_rewrites)
    add_rules(base, MARKER_UPSTREAM_REWRITE, extra_rewrites)
    add_rules(base, MARKER_HOSTNAME, ["hostname = " + ", ".join(hosts)])
    if fresh_certificate:
        base = [line for line in base if not re.match(r"^\s*(?:p12|passphrase)\s*=", line, re.IGNORECASE)]

    complete_profile_sections(base)
    text = "\n".join(base).rstrip() + "\n"
    atomic_write(output, text.encode("utf-8"))
    print(f"已生成 {output.name}，加载 {len(snapshot_filters)} 条固定分流、{len(extra_rewrites)} 条固定重写")


def main():
    parser = argparse.ArgumentParser(description="从本地规则和固定上游快照生成 Quantumult X 私有配置")
    parser.add_argument("--base", type=Path, required=True, help="仓库外的私有基础配置")
    parser.add_argument("--cache", type=Path, required=True, help="仓库外的固定快照目录")
    parser.add_argument("--output", type=Path, required=True, help="仓库外的配置输出路径")
    parser.add_argument("--fresh-certificate", action="store_true", help="去掉旧的 MITM 证书和口令")
    args = parser.parse_args()
    try:
        write_profile(args.base.resolve(), args.cache.resolve(), args.output.resolve(), args.fresh_certificate)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"生成失败：{error}\n")


if __name__ == "__main__":
    main()
