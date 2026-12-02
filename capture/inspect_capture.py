import json
import re
import sys
import time
from collections import Counter, defaultdict, deque
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from mitmproxy import exceptions, flowfilter, http, io


MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_SCHEMA_NODES = 16000
NO_JSON = object()
SENSITIVE_KEY = re.compile(
    r"authorization|cookie|token|password|passwd|secret|session|credential|phone|mobile|email|signature|openid|udid|idfa|imei|device_id",
    re.I,
)
SAFE_SEGMENT = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,38}\Z")
SAFE_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_ -]{0,63}\Z")
AD_FIELD = re.compile(
    r"(?:^|[._ ])(?:ads?|adjson|ad_?info|ad_?id|ad_?source|ad_?zone_?id|advert\w*|campaign|creative|commercial\w*|splash_?ad\w*|za_ad_info\w*)(?:$|[._ ])",
    re.I,
)
CARD_TYPES = {
    "feed_advert",
    "market_card",
    "ad",
    "advert",
    "answer",
    "article",
    "question",
    "zvideo",
    "commercial",
}

# 常见国内/聚合第三方广告 SDK 域名（聚焦广告 API/配置/竞价接口，尽量避开大体积常规图片 CDN）
THIRD_PARTY_AD_PATTERNS = (
    r"(?:[^:]+\.)?pangolin-sdk-toutiao(?:-[a-z0-9]+)?\.com",
    r"(?:[^:]+\.)?csjplatform\.com",
    r"(?:[^:]+\.)?pglstatp-toutiao\.com",
    r"ad\.zijieapi\.com",
    r"(?:[^:]+\.)?gdt\.qq\.com",
    r"sdk\.e\.qq\.com",
    r"adsmind\.gdtimg\.com",
    r"open\.e\.kuaishou\.com",
    r"ad\.partner\.gifshow\.com",
    r"mobads(?:-[a-z0-9-]+)?\.baidu\.com",
    r"cpro\.baidu\.com",
    r"(?:[^:]+\.)?sigmob\.cn",
    r"(?:[^:]+\.)?anythinktech\.com",
    r"(?:[^:]+\.)?rayjump\.com",
    r"(?:[^:]+\.)?mintegral\.com",
    r"(?:[^:]+\.)?tanx\.com",
    r"(?:[^:]+\.)?miaozhen\.com",
    r"(?:[^:]+\.)?beizi\.biz",
    r"(?:[^:]+\.)?ubixioe\.com",
)
THIRD_PARTY_AD_SCOPE = "|".join(THIRD_PARTY_AD_PATTERNS)
THIRD_PARTY_AD_HOST_RE = re.compile(rf"^(?:{THIRD_PARTY_AD_SCOPE})(?::\d+)?$", re.I)

PROBE_SCOPE = r"example\.com|httpbin\.org"

SCOPE_PRESETS = {
    "zhihu": rf"^(?:(?:[^:]+\.)?zhihu\.com|{THIRD_PARTY_AD_SCOPE}|{PROBE_SCOPE})(?::\d+)?$",
    "zhihu-core": rf"^(?:(?:[^:]+\.)?zhihu\.com|{PROBE_SCOPE})(?::\d+)?$",
    "wechat": rf"^(?:(?:[^:]+\.)?weixin\.qq\.com|(?:[^:]+\.)?wechat\.com|{THIRD_PARTY_AD_SCOPE}|{PROBE_SCOPE})(?::\d+)?$",
    "maimai": rf"^(?:(?:[^:]+\.)?maimai\.cn|{THIRD_PARTY_AD_SCOPE}|{PROBE_SCOPE})(?::\d+)?$",
    "ads-sdk": rf"^(?:{THIRD_PARTY_AD_SCOPE}|{PROBE_SCOPE})(?::\d+)?$",
    "all": "",
}


def json_body(message):
    if message is None or not message.raw_content or len(message.raw_content) > MAX_JSON_BYTES:
        return NO_JSON
    try:
        content = message.get_content(strict=False)
        if content and len(content) <= MAX_JSON_BYTES:
            return json.loads(content)
    except (ValueError, RecursionError):
        pass
    return NO_JSON


def endpoint(flow):
    path = urlsplit(flow.request.path).path
    segments = path.split("/")
    # 查询参数、动态 ID 和无法识别的片段保留在本机抓包原件中。
    path = "/".join(
        segment if not segment or SAFE_SEGMENT.fullmatch(segment) else "{id}"
        for segment in segments
    )
    return f"{flow.request.method} {flow.request.host}{path}"


def is_third_party_ad_host(host):
    return bool(host and THIRD_PARTY_AD_HOST_RE.fullmatch(host.strip()))


def summarize_json(root, collect_ad_paths=False):
    fields = set()
    markers = Counter()
    ad_paths = set()
    if root is NO_JSON:
        return (fields, markers, ad_paths) if collect_ad_paths else (fields, markers)
    stack = [("$", root, 0)]
    visited = 0
    while stack and visited < MAX_SCHEMA_NODES:
        path, node, depth = stack.pop()
        visited += 1
        fields.add(f"{path} [{type(node).__name__}]")
        if depth >= 18:
            continue
        if isinstance(node, dict):
            for key, value in node.items():
                if not SAFE_KEY.fullmatch(key) or SENSITIVE_KEY.search(key):
                    continue
                child_path = f"{path}.{key}"
                if AD_FIELD.search(key):
                    markers[f"字段 {key}"] += 1
                    if collect_ad_paths:
                        ad_paths.add(f"{child_path} [{type(value).__name__}]")
                if key in {"type", "card_type", "event", "action"} and isinstance(value, str):
                    if value in CARD_TYPES or value.startswith("AD_ZHI_PLUS"):
                        label = value if value in CARD_TYPES else "AD_ZHI_PLUS"
                        markers[f"标记 {label}"] += 1
                        if collect_ad_paths and label in {"ad", "advert", "feed_advert", "market_card", "commercial", "AD_ZHI_PLUS"}:
                            ad_paths.add(f"{child_path}={label}")
                stack.append((child_path, value, depth + 1))
        elif isinstance(node, list):
            stack.extend((f"{path}[]", item, depth + 1) for item in node[:500])
        elif isinstance(node, str) and len(node) <= MAX_JSON_BYTES and node.lstrip().startswith(("{", "[")):
            try:
                stack.append((f"{path}<JSON>", json.loads(node), depth + 1))
            except (ValueError, RecursionError):
                pass
    if collect_ad_paths:
        return fields, markers, ad_paths
    return fields, markers


def classify(flow, request_markers, response_markers):
    """按证据给出待核对分类，最终归因需要复现与一次一条规则的测试。"""
    host = flow.request.host or ""
    path = flow.request.path.split("?", 1)[0].lower()
    path_segments = set(path.strip("/").split("/"))
    labels = []
    if is_third_party_ad_host(host):
        labels.append("第三方广告SDK域名")
    if "标记 AD_ZHI_PLUS" in request_markers or path_segments & {"track", "log", "report", "tracklog"}:
        labels.append("疑似行为上报")
    if "config" in path_segments and (response_markers or "commercial_api" in path_segments):
        labels.append("疑似广告配置")
    if "commercial_api" in path_segments or any(
        tag in response_markers
        for tag in ("标记 feed_advert", "标记 ad", "标记 advert", "字段 ad_info", "字段 adjson", "字段 ads")
    ):
        labels.append("含广告接口或字段线索")
    if path_segments & {"adunion", "creative", "ad_material", "ad_assets"}:
        labels.append("疑似广告素材")
    if not labels and path_segments & {"feeds", "answers", "recommend", "questions", "articles", "comments", "next-render"}:
        labels.append("业务接口，需核对是否混入广告")
    return labels


def build_flow_record(flow, include_schema=False, include_ad_paths=True):
    """构建脱敏后的单条流索引记录，供实时 live.jsonl 与离线 query 复用。"""
    req = flow.request
    res = flow.response
    req_json = json_body(req)
    res_json = json_body(res)
    req_fields, req_marks, req_ad_paths = summarize_json(req_json, collect_ad_paths=True)
    res_fields, res_marks, res_ad_paths = summarize_json(res_json, collect_ad_paths=True)
    hot_hits = flow.metadata.get("hot_rules") or []
    ts = req.timestamp_start
    row = {
        "id": flow.id,
        "ts": round(ts, 3),
        "time": datetime.fromtimestamp(ts).astimezone().isoformat(timespec="milliseconds"),
        "host": req.host,
        "endpoint": endpoint(flow),
        "scheme": req.scheme,
        "http": req.http_version,
        "status": res.status_code if res else None,
        "error": bool(flow.error),
        "request_bytes": None if req.raw_content is None else len(req.raw_content),
        "response_bytes": None if res is None or res.raw_content is None else len(res.raw_content),
        "response_json": res_json is not NO_JSON,
        "third_party_ad": is_third_party_ad_host(req.host),
        "request_marks": dict(req_marks),
        "response_marks": dict(res_marks),
        "classification": classify(flow, req_marks, res_marks),
    }
    if include_ad_paths:
        combined_paths = sorted(res_ad_paths | {f"req:{p}" for p in req_ad_paths})
        if combined_paths:
            row["ad_paths"] = combined_paths[:40]
    if hot_hits:
        row["hot_rules"] = hot_hits
    if flow.comment:
        row["comment"] = flow.comment
    if include_schema:
        row["request_fields"] = sorted(req_fields)
        row["response_fields"] = sorted(res_fields)
    return row


def read_flows(batch, args):
    source = batch / "traffic.mitm"
    pattern = flowfilter.parse(args.filter) if getattr(args, "filter", None) else None
    since = datetime.fromisoformat(args.since).timestamp() if getattr(args, "since", None) else float("-inf")
    until = datetime.fromisoformat(args.until).timestamp() if getattr(args, "until", None) else float("inf")
    if since >= until:
        raise ValueError("起始时间必须早于结束时间。")
    try:
        with source.open("rb") as stream:
            for flow in io.FlowReader(stream).stream():
                if (
                    isinstance(flow, http.HTTPFlow)
                    and since <= flow.request.timestamp_start < until
                    and (not pattern or flowfilter.match(pattern, flow))
                ):
                    yield flow
    except exceptions.FlowReadException:
        print("抓包文件末端不可读。代理正在写入时可稍后重试，停机后若仍出现则检查本机日志。", file=sys.stderr)
        raise SystemExit(2)


def batch_summary(batch, args):
    summary = defaultdict(lambda: {"count": 0, "status": Counter(), "fields": set(), "marks": Counter()})
    for flow in read_flows(batch, args):
        row = summary[endpoint(flow)]
        row["count"] += 1
        row["status"][str(flow.response.status_code) if flow.response else "no_response"] += 1
        fields, markers = summarize_json(json_body(flow.response))
        row["fields"].update(fields)
        row["marks"].update(markers)
    return summary


def output(value):
    print(json.dumps(value, ensure_ascii=False, sort_keys=True))


def query(batch, args):
    rows = deque(maxlen=args.limit)
    matched = 0
    for flow in read_flows(batch, args):
        matched += 1
        rows.append(build_flow_record(flow, include_schema=args.schema, include_ad_paths=True))
    output({"matched": matched, "shown": list(rows)})


def _is_ad_candidate_row(row):
    if row.get("third_party_ad") or row.get("hot_rules") or row.get("ad_paths"):
        return True
    labels = row.get("classification") or []
    return any(
        label in {"第三方广告SDK域名", "含广告接口或字段线索", "疑似广告配置", "疑似广告素材"}
        for label in labels
    )


def _match_recent_row(row, args, cutoff_ts):
    ts = row.get("ts")
    if ts is None and row.get("time"):
        try:
            ts = datetime.fromisoformat(row["time"]).timestamp()
        except ValueError:
            ts = 0.0
    if cutoff_ts is not None and (ts is None or ts < cutoff_ts):
        return False
    if args.ads_only and not _is_ad_candidate_row(row):
        return False
    if args.host:
        target = f"{row.get('host', '')} {row.get('endpoint', '')}"
        if not re.search(args.host, target, re.I):
            return False
    if args.grep:
        haystack = json.dumps(
            {
                "endpoint": row.get("endpoint"),
                "classification": row.get("classification"),
                "ad_paths": row.get("ad_paths"),
                "request_marks": row.get("request_marks"),
                "response_marks": row.get("response_marks"),
                "hot_rules": row.get("hot_rules"),
                "comment": row.get("comment"),
            },
            ensure_ascii=False,
        )
        if args.grep.lower() not in haystack.lower():
            return False
    return True


def _resolve_target_batch(batch_name, batch_path, batches, current_batch_fn=None):
    if batch_name:
        return batch_path(batch_name)
    if current_batch_fn is not None:
        running = current_batch_fn()
        if running:
            return running[0]
    candidates = sorted(
        (p.parent for p in batches.glob("*/session.json")),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not candidates:
        raise ValueError("本地没有可用的抓包批次。")
    return candidates[0]


def recent(batch, args):
    live_file = batch / "live.jsonl"
    cutoff_ts = None if args.seconds <= 0 else (time.time() - args.seconds)
    rows = deque(maxlen=args.limit)
    matched = 0
    source_name = "live.jsonl"

    if live_file.is_file():
        with live_file.open("r", encoding="utf-8") as stream:
            for line in stream:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if _match_recent_row(row, args, cutoff_ts):
                    matched += 1
                    if not args.paths:
                        row.pop("ad_paths", None)
                    rows.append(row)
    else:
        source_name = "traffic.mitm"
        mitm_file = batch / "traffic.mitm"
        if mitm_file.is_file():
            try:
                with mitm_file.open("rb") as stream:
                    for flow in io.FlowReader(stream).stream():
                        if not isinstance(flow, http.HTTPFlow):
                            continue
                        if cutoff_ts is not None and flow.request.timestamp_start < cutoff_ts:
                            continue
                        row = build_flow_record(flow, include_schema=False, include_ad_paths=args.paths)
                        if _match_recent_row(row, args, cutoff_ts):
                            matched += 1
                            rows.append(row)
            except exceptions.FlowReadException:
                print("抓包文件末端不可读，已返回已解析部分。", file=sys.stderr)

    output({
        "batch": batch.name,
        "source": source_name,
        "window_seconds": args.seconds,
        "matched": matched,
        "shown": list(rows),
    })


def compare(before, after, args):
    original = batch_summary(before, args)
    revised = batch_summary(after, args)
    changes = {}
    for key in sorted(set(original) & set(revised)):
        first, second = original[key], revised[key]
        if first != second:
            changes[key] = {
                "counts": [first["count"], second["count"]],
                "status": [first["status"], second["status"]],
                "added_fields": sorted(second["fields"] - first["fields"]),
                "removed_fields": sorted(first["fields"] - second["fields"]),
                "marks": [first["marks"], second["marks"]],
            }
    output({
        "added": {key: revised[key]["count"] for key in sorted(set(revised) - set(original))},
        "removed": {key: original[key]["count"] for key in sorted(set(original) - set(revised))},
        "changed": changes,
    })


def events(batch):
    rows = []
    for name in ("events.jsonl", "notes.jsonl"):
        path = batch / name
        if path.is_file():
            for line in path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    print("事件文件正在写入，可稍后再次读取。", file=sys.stderr)
    for row in sorted(rows, key=lambda row: row["time"]):
        output(row)


def add_analysis_commands(commands, batch_path, batches, current_batch_fn=None):
    listing = commands.add_parser("list", help="列出本地批次")
    listing.set_defaults(
        run=lambda args: output(sorted(path.parent.name for path in batches.glob("*/session.json")))
    )

    presets_cmd = commands.add_parser("presets", help="列出可用的 App 抓包范围预设")
    presets_cmd.set_defaults(run=lambda _args: output(SCOPE_PRESETS))

    event = commands.add_parser("events", help="读取连接、TLS 失败、热规则命中和人工标记")
    event.add_argument("batch", nargs="?", help="批次名，省略时默认当前运行批次或最新批次")
    event.set_defaults(
        run=lambda args: events(_resolve_target_batch(args.batch, batch_path, batches, current_batch_fn))
    )

    rec = commands.add_parser("recent", help="快速读取最近时间窗的实时脱敏索引 (live.jsonl)")
    rec.add_argument("batch", nargs="?", help="批次名，省略时自动选当前运行批次或最新批次")
    rec.add_argument("--seconds", type=float, default=60, help="时间窗秒数，默认 60；0 表示全批次")
    rec.add_argument("--ads-only", action="store_true", help="仅显示含广告线索、第三方广告 SDK 或命中热规则的请求")
    rec.add_argument("--host", help="按主机/端点正则筛选")
    rec.add_argument("--grep", help="按关键词筛选端点、标记或广告字段路径")
    rec.add_argument("--no-paths", dest="paths", action="store_false", default=True, help="省略高亮广告字段路径")
    rec.add_argument("--limit", type=int, default=50, choices=range(1, 1001), metavar="N")
    rec.set_defaults(
        run=lambda args: recent(_resolve_target_batch(args.batch, batch_path, batches, current_batch_fn), args)
    )

    search = commands.add_parser("query", help="检索抓包，输出匹配项和可选 JSON 结构")
    search.add_argument("batch", nargs="?", help="批次名，省略时自动选当前运行批次或最新批次")
    search.add_argument("--schema", action="store_true")
    search.add_argument("--limit", type=int, default=20, choices=range(1, 1001), metavar="N")
    search.set_defaults(
        run=lambda args: query(_resolve_target_batch(args.batch, batch_path, batches, current_batch_fn), args)
    )

    diff = commands.add_parser("compare", help="对比批次的接口、状态码和 JSON 响应字段")
    diff.add_argument("before")
    diff.add_argument("after")
    diff.set_defaults(run=lambda args: compare(batch_path(args.before), batch_path(args.after), args))

    for command in (search, diff):
        command.add_argument("--filter", help="mitmproxy 原生过滤表达式")
        command.add_argument("--since", help="起始 ISO 时间，包含该时刻")
        command.add_argument("--until", help="结束 ISO 时间，排除该时刻")
