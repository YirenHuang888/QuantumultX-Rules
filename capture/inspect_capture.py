import json
import re
import sys
from collections import Counter, defaultdict, deque
from datetime import datetime
from urllib.parse import urlsplit

from mitmproxy import exceptions, flowfilter, http, io


MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_SCHEMA_NODES = 16000
NO_JSON = object()
SENSITIVE_KEY = re.compile(
    r"authorization|cookie|token|password|passwd|secret|session|credential|phone|mobile|email|signature|openid",
    re.I,
)
SAFE_SEGMENT = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,38}\Z")
SAFE_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_ -]{0,63}\Z")
AD_FIELD = re.compile(r"(?:^|[._ ])(?:ads?|advert\w*|adinfo|campaign|creative)(?:$|[._ ])", re.I)
CARD_TYPES = {"feed_advert", "market_card", "ad", "advert", "answer", "article", "question", "zvideo"}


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
    path = "/".join(segment if not segment or SAFE_SEGMENT.fullmatch(segment) else "{id}"
                    for segment in segments)
    return f"{flow.request.method} {flow.request.host}{path}"


def summarize_json(root):
    fields = set()
    markers = Counter()
    if root is NO_JSON:
        return fields, markers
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
                if AD_FIELD.search(key):
                    markers[f"字段 {key}"] += 1
                if key in {"type", "card_type", "event", "action"} and isinstance(value, str):
                    if value in CARD_TYPES or value.startswith("AD_ZHI_PLUS"):
                        label = value if value in CARD_TYPES else "AD_ZHI_PLUS"
                        markers[f"标记 {label}"] += 1
                stack.append((f"{path}.{key}", value, depth + 1))
        elif isinstance(node, list):
            stack.extend((f"{path}[]", item, depth + 1) for item in node[:500])
        elif isinstance(node, str) and len(node) <= MAX_JSON_BYTES and node.lstrip().startswith(("{", "[")):
            try:
                stack.append((f"{path}<JSON>", json.loads(node), depth + 1))
            except (ValueError, RecursionError):
                pass
    return fields, markers


def classify(flow, request_markers, response_markers):
    """按证据给出待核对分类，最终归因需要复现与一次一条规则的测试。"""
    path = flow.request.path.split("?", 1)[0].lower()
    path_segments = set(path.strip("/").split("/"))
    labels = []
    if "标记 AD_ZHI_PLUS" in request_markers or path_segments & {"track", "log", "report", "tracklog"}:
        labels.append("疑似行为上报")
    if "config" in path_segments and (response_markers or "commercial_api" in path_segments):
        labels.append("疑似广告配置")
    if "commercial_api" in path_segments or any(
        tag in response_markers for tag in ("标记 feed_advert", "标记 ad", "标记 advert", "字段 ad_info")
    ):
        labels.append("含广告接口或字段线索")
    if path_segments & {"adunion", "creative", "ad_material", "ad_assets"}:
        labels.append("疑似广告素材")
    if not labels and path_segments & {"feeds", "answers", "recommend", "questions", "articles", "comments"}:
        labels.append("业务接口，需核对是否混入广告")
    return labels


def read_flows(batch, args):
    source = batch / "traffic.mitm"
    pattern = flowfilter.parse(args.filter) if args.filter else None
    since = datetime.fromisoformat(args.since).timestamp() if args.since else float("-inf")
    until = datetime.fromisoformat(args.until).timestamp() if args.until else float("inf")
    if since >= until:
        raise ValueError("起始时间必须早于结束时间。")
    try:
        with source.open("rb") as stream:
            for flow in io.FlowReader(stream).stream():
                if (isinstance(flow, http.HTTPFlow) and since <= flow.request.timestamp_start < until
                        and (not pattern or flowfilter.match(pattern, flow))):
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
        req = flow.request
        res = flow.response
        req_json = json_body(req)
        res_json = json_body(res)
        req_fields, req_marks = summarize_json(req_json)
        res_fields, res_marks = summarize_json(res_json)
        row = {"id": flow.id, "time": datetime.fromtimestamp(req.timestamp_start).astimezone().isoformat(),
               "endpoint": endpoint(flow), "scheme": req.scheme, "http": req.http_version,
               "status": res.status_code if res else None, "error": bool(flow.error),
               "request_bytes": None if req.raw_content is None else len(req.raw_content),
               "response_bytes": None if res is None or res.raw_content is None else len(res.raw_content),
               "response_json": res_json is not NO_JSON, "request_marks": req_marks, "response_marks": res_marks,
               "classification": classify(flow, req_marks, res_marks)}
        if args.schema:
            row["request_fields"] = sorted(req_fields)
            row["response_fields"] = sorted(res_fields)
        rows.append(row)
    output({"matched": matched, "shown": list(rows)})


def compare(before, after, args):
    original = batch_summary(before, args)
    revised = batch_summary(after, args)
    changes = {}
    for key in sorted(set(original) & set(revised)):
        first, second = original[key], revised[key]
        if first != second:
            changes[key] = {"counts": [first["count"], second["count"]],
                            "status": [first["status"], second["status"]],
                            "added_fields": sorted(second["fields"] - first["fields"]),
                            "removed_fields": sorted(first["fields"] - second["fields"]),
                            "marks": [first["marks"], second["marks"]]}
    output({"added": {key: revised[key]["count"] for key in sorted(set(revised) - set(original))},
            "removed": {key: original[key]["count"] for key in sorted(set(original) - set(revised))},
            "changed": changes})


def events(batch):
    rows = []
    for name in ("events.jsonl", "notes.jsonl"):
        path = batch / name
        if path.is_file():
            for line in path.read_text(encoding="utf-8").splitlines():
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    print("事件文件正在写入，可稍后再次读取。", file=sys.stderr)
    for row in sorted(rows, key=lambda row: row["time"]):
        output(row)


def add_analysis_commands(commands, batch_path, batches):
    listing = commands.add_parser("list", help="列出本地批次")
    listing.set_defaults(run=lambda args: output(sorted(path.parent.name for path in batches.glob("*/session.json"))))
    event = commands.add_parser("events", help="读取连接、TLS 失败、试验命中和人工标记")
    event.add_argument("batch")
    event.set_defaults(run=lambda args: events(batch_path(args.batch)))

    search = commands.add_parser("query", help="检索抓包，输出匹配项和可选 JSON 结构")
    search.add_argument("batch")
    search.add_argument("--schema", action="store_true")
    search.add_argument("--limit", type=int, default=20, choices=range(1, 1001), metavar="N")
    search.set_defaults(run=lambda args: query(batch_path(args.batch), args))
    diff = commands.add_parser("compare", help="对比批次的接口、状态码和 JSON 响应字段")
    diff.add_argument("before")
    diff.add_argument("after")
    diff.set_defaults(run=lambda args: compare(batch_path(args.before), batch_path(args.after), args))
    for command in (search, diff):
        command.add_argument("--filter", help="mitmproxy 原生过滤表达式")
        command.add_argument("--since", help="起始 ISO 时间，包含该时刻")
        command.add_argument("--until", help="结束 ISO 时间，排除该时刻")
