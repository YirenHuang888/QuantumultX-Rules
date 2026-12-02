import copy
import json
import os
import re
import subprocess
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from mitmproxy import http, io
from ruamel.yaml import YAML


ROOT = Path(os.environ.get("LOCALAPPDATA", ".")) / "iPhoneCapture"
DEFAULT_RULES_PATH = ROOT / "candidate_rules.yaml"
JQ_BINARY = ROOT / "jq-windows-amd64.exe"
MAX_JSON_BYTES = 4 * 1024 * 1024
_YAML = YAML(typ="safe")


def _jq_key(segment):
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", segment):
        return f".{segment}"
    return f"[{json.dumps(segment)}]"


def _jq_path(dot_path):
    if not dot_path or dot_path == ".":
        return "."
    return "".join(_jq_key(part) for part in dot_path.split(".") if part)


def _get_nested(obj, dot_path):
    if not dot_path or dot_path == ".":
        return obj, True
    cur = obj
    for part in dot_path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None, False
        cur = cur[part]
    return cur, True


def _set_nested(obj, dot_path, value):
    parts = [p for p in dot_path.split(".") if p]
    cur = obj
    for part in parts[:-1]:
        if not isinstance(cur, dict) or part not in cur:
            return False
        cur = cur[part]
    if not isinstance(cur, dict):
        return False
    cur[parts[-1]] = value
    return True


def _delete_nested(obj, dot_path):
    parts = [p for p in dot_path.split(".") if p]
    if not parts:
        return False
    cur = obj
    for part in parts[:-1]:
        if not isinstance(cur, dict) or part not in cur:
            return False
        cur = cur[part]
    if isinstance(cur, dict) and parts[-1] in cur:
        del cur[parts[-1]]
        return True
    return False


def _match_item_condition(item, cond):
    if not isinstance(item, dict) or not isinstance(cond, dict):
        return False

    any_of = cond.get("any_of")
    if any_of is not None:
        if not any(_match_item_condition(item, sub) for sub in any_of):
            return False

    equals = cond.get("equals") or {}
    for key, expected in equals.items():
        if item.get(key) != expected:
            return False

    in_map = cond.get("in") or {}
    for key, choices in in_map.items():
        if item.get(key) not in choices:
            return False

    has_keys = cond.get("has_key") or []
    for key in has_keys:
        val = item.get(key)
        if val is None or val == "" or val == [] or val == {}:
            return False

    emb = cond.get("embedded_json_nonempty_array")
    if emb:
        field = emb["field"]
        nested_key = emb["key"]
        raw = item.get(field)
        if not isinstance(raw, str):
            return False
        try:
            nested = json.loads(raw)
        except (ValueError, RecursionError):
            return False
        arr = nested.get(nested_key) if isinstance(nested, dict) else None
        if not isinstance(arr, list) or len(arr) == 0:
            return False

    return True


def _compile_condition_jq(cond):
    clauses = ['type == "object"']

    any_of = cond.get("any_of")
    if any_of is not None:
        sub_exprs = [f"({_compile_condition_jq(sub)})" for sub in any_of]
        clauses.append("(" + " or ".join(sub_exprs) + ")")

    equals = cond.get("equals") or {}
    for key, expected in equals.items():
        clauses.append(f"({_jq_key(key)}? == {json.dumps(expected, ensure_ascii=False)})")

    in_map = cond.get("in") or {}
    for key, choices in in_map.items():
        opts = " or ".join(f"({_jq_key(key)}? == {json.dumps(c, ensure_ascii=False)})" for c in choices)
        clauses.append(f"({opts})")

    has_keys = cond.get("has_key") or []
    for key in has_keys:
        k = _jq_key(key)
        clauses.append(f'({k}? != null and {k}? != "" and {k}? != [] and {k}? != {{}})')

    emb = cond.get("embedded_json_nonempty_array")
    if emb:
        fk = _jq_key(emb["field"])
        nk = _jq_key(emb["key"])
        clauses.append(
            f'(({fk}? | type) == "string" and (try ({fk} | fromjson | type == "object" and ({nk}? | type) == "array" and ({nk} | length) > 0) catch false))'
        )

    return " and ".join(clauses)


def compile_rule_to_jq(rule):
    """将结构化 JSON 规则编译为 Quantumult X 兼容的 jq 表达式。"""
    action = rule.action
    if action == "jq":
        return rule.raw["expr"]

    if action == "delete-fields":
        fields = rule.raw.get("fields") or []
        if not fields:
            raise ValueError(f"规则 {rule.id} 缺少 fields")
        paths = ", ".join(_jq_path(f) for f in fields)
        return f'if type == "object" then del({paths}) else . end'

    if action == "filter-array":
        path = rule.raw.get("path", "")
        cond = rule.raw.get("remove_if") or {}
        pred = _compile_condition_jq(cond)
        # 禁止使用 def ...; 语法，因为 Quantumult X 会把 ; 当作行内注释截断整条规则。
        if not path or path == ".":
            return f'if type == "array" then map(select(({pred}) | not)) else . end'
        jq_p = _jq_path(path)
        return (
            f'if type != "object" then . '
            f'elif ({jq_p}? | type) == "array" then {jq_p} |= map(select(({pred}) | not)) '
            f'else . end'
        )

    if action == "clean-embedded-json":
        field = rule.raw["field"]
        jq_f = _jq_path(field)
        clear_arrays = rule.raw.get("clear_arrays") or []
        delete_keys = rule.raw.get("delete_keys") or []
        transforms = []
        checks = []
        for key in clear_arrays:
            k = _jq_key(key)
            checks.append(f'(({k}? | type) == "array" and ({k} | length) > 0)')
            transforms.append(f'if ({k}? | type) == "array" then {k} = [] else . end')
        for key in delete_keys:
            k = _jq_key(key)
            checks.append(f'has({json.dumps(key)})')
            transforms.append(f'del({k})')
        if not transforms:
            raise ValueError(f"规则 {rule.id} 必须指定 clear_arrays 或 delete_keys")
        cond_expr = " or ".join(checks)
        body_expr = " | ".join(transforms)
        return (
            f'if type != "object" then . '
            f'elif ({jq_f}? | type) == "string" then {jq_f} |= (. as $orig | '
            f'try (fromjson | if type == "object" and ({cond_expr}) then ({body_expr} | tojson) else $orig end) '
            f'catch $orig) '
            f'else . end'
        )

    return None


def compile_rule_to_qx(rule):
    """编译为单行 Quantumult X rewrite 规则。"""
    if rule.raw.get("qx_override"):
        line = rule.raw["qx_override"].strip()
        if "#" in line or ";" in line:
            raise ValueError(f"规则 {rule.id} 的 QX 行包含 # 或 ; 字符，会被 Quantumult X 当作注释截断")
        return line

    if "#" in rule.url_regex_str or ";" in rule.url_regex_str:
        raise ValueError(f"规则 {rule.id} 的 url_regex 包含 # 或 ; 字符，会被 Quantumult X 当作注释截断")

    action = rule.action
    if action in {"reject", "reject-200", "reject-dict", "reject-array", "reject-img"}:
        return f"{rule.url_regex_str} url {action}"

    jq_expr = compile_rule_to_jq(rule)
    if jq_expr:
        if "'" in jq_expr or "#" in jq_expr or ";" in jq_expr:
            raise ValueError(f"规则 {rule.id} 编译后的 jq 表达式含单引号、# 或 ;，会被 QX 截断")
        return f"{rule.url_regex_str} url jsonjq-response-body '{jq_expr}'"

    raise ValueError(f"不支持编译为 QX 的规则动作：{action}")


def run_jq_binary(jq_expr, payload_bytes, jq_bin=JQ_BINARY):
    if not Path(jq_bin).is_file():
        raise FileNotFoundError(f"未找到 jq 可执行文件：{jq_bin}")
    proc = subprocess.run(
        [str(jq_bin), "-c", jq_expr],
        input=payload_bytes,
        capture_output=True,
        timeout=5,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"jq 执行失败: {err}")
    return proc.stdout


class CandidateRule:
    REQUEST_ACTIONS = {"reject", "reject-200", "reject-dict", "reject-array", "reject-img"}
    RESPONSE_ACTIONS = {"delete-fields", "filter-array", "clean-embedded-json", "jq"}

    def __init__(self, raw):
        self.raw = raw
        self.id = str(raw["id"])
        self.name = str(raw.get("name") or self.id)
        self.enabled = bool(raw.get("enabled", True))
        self.verified = bool(raw.get("verified", False))
        self.note = str(raw.get("note") or "")
        self.url_regex_str = str(raw["url_regex"])
        self.url_regex = re.compile(self.url_regex_str)
        self.methods = {m.upper() for m in (raw.get("methods") or [])}
        self.action = str(raw["action"]).strip()
        if self.action not in (self.REQUEST_ACTIONS | self.RESPONSE_ACTIONS):
            raise ValueError(f"规则 {self.id} 动作不支持: {self.action}")
        hosts = raw.get("hostname") or []
        if isinstance(hosts, str):
            hosts = [h.strip() for h in hosts.split(",") if h.strip()]
        self.hostnames = list(dict.fromkeys(hosts))

    def matches_request(self, flow):
        if not self.enabled:
            return False
        if self.methods and flow.request.method.upper() not in self.methods:
            return False
        return bool(self.url_regex.search(flow.request.pretty_url))

    def apply_request(self, flow):
        if self.action == "reject-dict":
            flow.response = http.Response.make(200, b"{}", {"Content-Type": "application/json; charset=utf-8"})
        elif self.action == "reject-array":
            flow.response = http.Response.make(200, b"[]", {"Content-Type": "application/json; charset=utf-8"})
        elif self.action == "reject-200":
            flow.response = http.Response.make(200, b"", {"Content-Type": "text/plain; charset=utf-8"})
        elif self.action == "reject-img":
            # 1x1 透明 GIF
            gif = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
            flow.response = http.Response.make(200, gif, {"Content-Type": "image/gif"})
        else:
            flow.response = http.Response.make(403, b"", {"Content-Type": "text/plain; charset=utf-8"})
        return {"removed": 1, "detail": self.action}

    def apply_json(self, doc):
        """对解析后的 JSON 对象执行规则，返回 (new_doc, removed_count, detail_dict)。"""
        if self.action == "delete-fields":
            removed = 0
            deleted = []
            for field in self.raw.get("fields") or []:
                if _delete_nested(doc, field):
                    removed += 1
                    deleted.append(field)
            return doc, removed, {"deleted_fields": deleted}

        if self.action == "filter-array":
            path = self.raw.get("path", "")
            arr, ok = _get_nested(doc, path)
            if not ok or not isinstance(arr, list):
                return doc, 0, {}
            cond = self.raw.get("remove_if") or {}
            retained = [item for item in arr if not _match_item_condition(item, cond)]
            removed = len(arr) - len(retained)
            if removed > 0:
                if not path or path == ".":
                    doc = retained
                else:
                    _set_nested(doc, path, retained)
            return doc, removed, {"before_len": len(arr), "after_len": len(retained)}

        if self.action == "clean-embedded-json":
            field = self.raw["field"]
            raw_val, ok = _get_nested(doc, field)
            if not ok or not isinstance(raw_val, str):
                return doc, 0, {}
            try:
                nested = json.loads(raw_val)
            except (ValueError, RecursionError):
                return doc, 0, {}
            if not isinstance(nested, dict):
                return doc, 0, {}
            removed = 0
            for key in self.raw.get("clear_arrays") or []:
                val = nested.get(key)
                if isinstance(val, list) and len(val) > 0:
                    removed += len(val)
                    nested[key] = []
            for key in self.raw.get("delete_keys") or []:
                if key in nested:
                    del nested[key]
                    removed += 1
            if removed > 0:
                new_str = json.dumps(nested, ensure_ascii=False, separators=(",", ":"))
                _set_nested(doc, field, new_str)
            return doc, removed, {"field": field}

        if self.action == "jq":
            raw_in = json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            raw_out = run_jq_binary(self.raw["expr"], raw_in)
            new_doc = json.loads(raw_out)
            changed = 1 if new_doc != doc else 0
            return new_doc, changed, {"jq": True}

        return doc, 0, {}


def load_rules_file(path):
    path = Path(path)
    if not path.is_file():
        return []
    data = _YAML.load(path.read_text(encoding="utf-8"))
    if not data:
        return []
    raw_rules = data.get("rules") if isinstance(data, dict) else data
    if not isinstance(raw_rules, list):
        raise ValueError("candidate_rules.yaml 顶层必须包含 rules 列表")
    return [CandidateRule(item) for item in raw_rules]


def infer_hostnames(rule):
    if rule.hostnames:
        return rule.hostnames
    match = re.search(r"https?://([A-Za-z0-9\\.*_-]+)", rule.url_regex_str)
    if match:
        host = match.group(1).replace("\\.", ".")
        if re.fullmatch(r"[A-Za-z0-9*.-]+", host):
            return [host]
    return []


class HotRulesAddon:
    """mitmproxy 热加载候选规则引擎：监控 YAML 变更，1 秒内生效，无需重启抓包。"""

    def __init__(self, rules_path=None):
        env_path = os.environ.get("IPHONE_CAPTURE_RULES_FILE")
        self.rules_path = Path(rules_path or env_path or DEFAULT_RULES_PATH)
        batch_env = os.environ.get("IPHONE_CAPTURE_BATCH")
        self.batch = Path(batch_env) if batch_env else None
        self.rules = []
        self._last_sig = None
        self._last_check = 0.0
        self.stats = Counter()
        self.reload_if_needed(force=True)

    def _event(self, kind, **fields):
        if not self.batch:
            return
        row = {
            "time": datetime.now().astimezone().isoformat(timespec="milliseconds"),
            "event": kind,
            **fields,
        }
        with (self.batch / "events.jsonl").open("a", encoding="utf-8") as output:
            output.write(json.dumps(row, ensure_ascii=False) + "\n")

    def reload_if_needed(self, force=False):
        now = time.monotonic()
        if not force and (now - self._last_check) < 0.25:
            return
        self._last_check = now
        if not self.rules_path.is_file():
            if self._last_sig is not None:
                self.rules = []
                self._last_sig = None
                self._event("hot_rules_cleared", path=str(self.rules_path))
            return
        stat = self.rules_path.stat()
        sig = (stat.st_mtime_ns, stat.st_size)
        if not force and sig == self._last_sig:
            return
        try:
            loaded = load_rules_file(self.rules_path)
        except Exception as exc:
            self._event("hot_rules_error", path=str(self.rules_path), error=str(exc))
            return
        self.rules = loaded
        self._last_sig = sig
        enabled_ids = [r.id for r in loaded if r.enabled]
        self._event("hot_rules_reloaded", total=len(loaded), enabled=enabled_ids)

    def _record_hit(self, flow, rule, removed, detail, before_bytes=None, after_bytes=None):
        self.stats[f"{rule.id}:hits"] += 1
        self.stats[f"{rule.id}:removed"] += removed
        hit = {
            "rule_id": rule.id,
            "action": rule.action,
            "removed": removed,
            "detail": detail,
        }
        if before_bytes is not None and after_bytes is not None:
            hit["before_bytes"] = before_bytes
            hit["after_bytes"] = after_bytes
        flow.metadata.setdefault("hot_rules", []).append(hit)
        tag = f"hot:{rule.id}(removed={removed})"
        flow.comment = f"{flow.comment}; {tag}" if flow.comment else tag
        path_only = urlsplit(flow.request.path).path
        self._event(
            "hot_rule_hit",
            rule_id=rule.id,
            action=rule.action,
            host=flow.request.host,
            path_len=len(path_only),
            removed=removed,
            total_hits=self.stats[f"{rule.id}:hits"],
            total_removed=self.stats[f"{rule.id}:removed"],
            flow_id=flow.id,
        )

    def request(self, flow: http.HTTPFlow):
        self.reload_if_needed()
        for rule in self.rules:
            if rule.action in CandidateRule.REQUEST_ACTIONS and rule.matches_request(flow):
                info = rule.apply_request(flow)
                self._record_hit(flow, rule, info["removed"], info)
                return

    def response(self, flow: http.HTTPFlow):
        self.reload_if_needed()
        if not flow.response or flow.response.status_code != 200 or not flow.response.raw_content:
            return
        if len(flow.response.raw_content) > MAX_JSON_BYTES:
            return
        matching = [
            rule
            for rule in self.rules
            if rule.action in CandidateRule.RESPONSE_ACTIONS and rule.matches_request(flow)
        ]
        if not matching:
            return
        try:
            content_bytes = flow.response.get_content(strict=False)
            if not content_bytes or len(content_bytes) > MAX_JSON_BYTES:
                return
            doc = json.loads(content_bytes)
        except (ValueError, RecursionError):
            return

        before_bytes = len(content_bytes)
        modified = False
        for rule in matching:
            try:
                new_doc, removed, detail = rule.apply_json(doc)
            except Exception as exc:
                self._event("hot_rule_runtime_error", rule_id=rule.id, error=str(exc))
                continue
            if removed > 0:
                doc = new_doc
                modified = True
                after_bytes = len(json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
                self._record_hit(flow, rule, removed, detail, before_bytes=before_bytes, after_bytes=after_bytes)
                before_bytes = after_bytes

        if modified:
            flow.response.content = json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def replay_rules_on_batch(rules_path, batch_dir, verify_jq=True, include_disabled=False):
    """在历史抓包批次上离线回放候选规则，并可选用本机 jq 交叉校验 QX 导出等价性。"""
    rules = load_rules_file(rules_path)
    if not include_disabled:
        rules = [r for r in rules if r.enabled]
    source = Path(batch_dir) / "traffic.mitm"
    if not source.is_file():
        raise FileNotFoundError(f"批次抓包文件不存在：{source}")

    results = {}
    for rule in rules:
        qx_line = compile_rule_to_qx(rule)
        jq_expr = compile_rule_to_jq(rule)
        results[rule.id] = {
            "id": rule.id,
            "name": rule.name,
            "action": rule.action,
            "verified": rule.verified,
            "qx_rule": qx_line,
            "matched_flows": 0,
            "modified_flows": 0,
            "total_removed": 0,
            "jq_checked": 0,
            "jq_mismatches": 0,
            "samples": [],
            "_jq_expr": jq_expr,
        }

    jq_available = verify_jq and JQ_BINARY.is_file()

    with source.open("rb") as stream:
        for flow in io.FlowReader(stream).stream():
            if not isinstance(flow, http.HTTPFlow):
                continue
            for rule in rules:
                if not rule.matches_request(flow):
                    continue
                entry = results[rule.id]
                entry["matched_flows"] += 1

                if rule.action in CandidateRule.REQUEST_ACTIONS:
                    entry["modified_flows"] += 1
                    entry["total_removed"] += 1
                    if len(entry["samples"]) < 5:
                        entry["samples"].append({
                            "flow_id": flow.id,
                            "status": flow.response.status_code if flow.response else None,
                            "action": rule.action,
                        })
                    continue

                if not flow.response or flow.response.status_code != 200 or not flow.response.raw_content:
                    continue
                try:
                    raw_bytes = flow.response.get_content(strict=False)
                    orig_doc = json.loads(raw_bytes)
                except (ValueError, RecursionError):
                    continue

                work_doc = copy.deepcopy(orig_doc)
                new_doc, removed, detail = rule.apply_json(work_doc)

                jq_ok = None
                if jq_available and entry["_jq_expr"]:
                    entry["jq_checked"] += 1
                    jq_raw = run_jq_binary(entry["_jq_expr"], raw_bytes)
                    jq_doc = json.loads(jq_raw)
                    # 对内嵌 JSON 字符串字段做语义等价比较（忽略 JSON 序列化键序/空格差异）
                    if _semantic_equal(new_doc, jq_doc):
                        jq_ok = True
                    else:
                        jq_ok = False
                        entry["jq_mismatches"] += 1

                if removed > 0:
                    entry["modified_flows"] += 1
                    entry["total_removed"] += removed
                if len(entry["samples"]) < 10:
                    entry["samples"].append({
                        "flow_id": flow.id,
                        "status": flow.response.status_code,
                        "removed": removed,
                        "detail": detail,
                        "jq_parity": jq_ok,
                    })

    summary = []
    for item in results.values():
        item.pop("_jq_expr", None)
        summary.append(item)
    return {
        "batch": Path(batch_dir).name,
        "rules_file": str(rules_path),
        "jq_binary_used": jq_available,
        "rules": summary,
    }


def _semantic_equal(a, b):
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return False
        return all(_semantic_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_semantic_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, str) and a != b and a.lstrip().startswith(("{", "[")) and b.lstrip().startswith(("{", "[")):
        try:
            return _semantic_equal(json.loads(a), json.loads(b))
        except ValueError:
            return False
    return a == b


addons = [HotRulesAddon()]
