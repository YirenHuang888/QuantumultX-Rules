import argparse
import ctypes
import ipaddress
import json
import os
import re
import ssl
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from hot_rules import (
    DEFAULT_RULES_PATH,
    JQ_BINARY,
    compile_rule_to_jq,
    compile_rule_to_qx,
    infer_hostnames,
    load_rules_file,
    run_jq_binary,
)
from net_utils import detect_lan_interface, tcp_port_open
from presets import SCOPE_PRESETS, get_active_preset, preset_app_name, render_qx_capture_scope


REPO_ROOT = Path(__file__).resolve().parents[1]
APP_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
DEFAULT_APP = "zhihu"
LOCAL_ROOT = Path(os.environ["LOCALAPPDATA"]) / "iPhoneCapture"
CA_PEM = LOCAL_ROOT / "ca" / "mitmproxy-ca.pem"
TLS_DIR = LOCAL_ROOT / "sync-tls"
STATE_FILE = LOCAL_ROOT / "rule_sync.json"
DEFAULT_SYNC_PORT = 18881
GITHUB_RAW_BASE = "https://raw.githubusercontent.com/YirenHuang888/QuantumultX-Rules/main"


def _normalize_app_name(app_name):
    name = (app_name or "").strip().lower()
    if not APP_NAME_RE.fullmatch(name):
        raise ValueError(f"非法的 App 名称：{app_name!r}（仅允许小写字母、数字、下划线、短横线）")
    return name


def app_rewrite_path(app_name=DEFAULT_APP):
    return REPO_ROOT / "rewrite" / f"{_normalize_app_name(app_name)}.conf"


def app_filter_path(app_name=DEFAULT_APP):
    return REPO_ROOT / "filter" / f"{_normalize_app_name(app_name)}.list"


def _process_alive(pid):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = (ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32)
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.WaitForSingleObject.argtypes = (ctypes.c_void_p, ctypes.c_uint32)
    kernel.WaitForSingleObject.restype = ctypes.c_uint32
    kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
    handle = kernel.OpenProcess(0x00100000, False, pid)
    if not handle:
        return False
    try:
        return kernel.WaitForSingleObject(handle, 0) == 258
    finally:
        kernel.CloseHandle(handle)


def _split_rewrite_conf(text):
    hosts = []
    body_lines = []
    for line in text.splitlines():
        if re.match(r"^\s*hostname\s*=", line, re.IGNORECASE):
            hosts.extend(h.strip() for h in line.partition("=")[2].split(",") if h.strip())
        else:
            body_lines.append(line)
    return list(dict.fromkeys(hosts)), body_lines


def validate_rule_jq(rule):
    jq_expr = compile_rule_to_jq(rule)
    if jq_expr and JQ_BINARY.is_file():
        run_jq_binary(jq_expr, b"{}")


def render_candidates_conf(rules_path, only_enabled=True):
    rules = load_rules_file(rules_path)
    if only_enabled:
        rules = [r for r in rules if r.enabled]
    hosts = []
    lines = [
        f"# Candidate rewrite rules generated at {datetime.now().astimezone().isoformat(timespec='seconds')}",
    ]
    for rule in rules:
        validate_rule_jq(rule)
        hosts.extend(infer_hostnames(rule))
        qx_line = compile_rule_to_qx(rule)
        lines.append(f"# [{rule.id}] {rule.name}")
        if rule.note:
            lines.append(f"# {rule.note}")
        lines.append(qx_line)
    hosts = list(dict.fromkeys(hosts))
    header = [f"hostname = {', '.join(hosts)}", ""] if hosts else []
    return "\n".join(header + lines).rstrip() + "\n", rules, hosts


def render_merged_dev_conf(rules_path, rewrite_path=None):
    target_path = rewrite_path or app_rewrite_path(DEFAULT_APP)
    base_text = target_path.read_text(encoding="utf-8-sig") if target_path.is_file() else ""
    base_hosts, base_lines = _split_rewrite_conf(base_text)
    existing_patterns = set()
    for line in base_lines:
        stripped = line.strip()
        if stripped and not stripped.startswith(("#", ";", "//")):
            existing_patterns.add(stripped.split(" url ", 1)[0].strip())

    rules = [r for r in load_rules_file(rules_path) if r.enabled]
    extra_hosts = []
    extra_lines = []
    for rule in rules:
        validate_rule_jq(rule)
        qx_line = compile_rule_to_qx(rule)
        pattern = qx_line.split(" url ", 1)[0].strip()
        if pattern in existing_patterns:
            continue
        extra_hosts.extend(infer_hostnames(rule))
        extra_lines.append(f"# [candidate:{rule.id}] {rule.name}")
        extra_lines.append(qx_line)

    hosts = list(dict.fromkeys(base_hosts + extra_hosts))
    merged = [f"hostname = {', '.join(hosts)}"] + base_lines
    if extra_lines:
        merged += ["", "# ===== 本地候选规则（热推送预览） ====="] + extra_lines + ["# ===== 本地候选规则结束 ====="]
    return "\n".join(merged).rstrip() + "\n"


def _ensure_server_cert(ip_str):
    if not CA_PEM.is_file():
        raise FileNotFoundError(f"未找到已信任的 mitmproxy CA 证书：{CA_PEM}")
    TLS_DIR.mkdir(parents=True, exist_ok=True)
    safe_ip = ip_str.replace(":", "_")
    cert_path = TLS_DIR / f"server-{safe_ip}.pem"
    key_path = TLS_DIR / f"server-{safe_ip}.key"

    if cert_path.is_file() and key_path.is_file():
        try:
            existing = x509.load_pem_x509_certificate(cert_path.read_bytes())
            if existing.not_valid_after_utc > datetime.now(UTC) + timedelta(days=2):
                return cert_path, key_path
        except Exception:
            pass

    ca_pem = CA_PEM.read_bytes()
    ca_key = serialization.load_pem_private_key(ca_pem, password=None)
    ca_cert = x509.load_pem_x509_certificate(ca_pem)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    san_ips = [x509.IPAddress(ipaddress.ip_address(ip_str))]
    if ip_str != "127.0.0.1":
        san_ips.append(x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")))

    certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ip_str)]))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName(san_ips), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _parse_allowed_networks(allow_spec):
    nets = []
    allow_private = False
    for token in (t.strip() for t in allow_spec.split(",") if t.strip()):
        if token.lower() == "private":
            allow_private = True
        elif "/" in token:
            nets.append(ipaddress.ip_network(token, strict=False))
        else:
            addr = ipaddress.ip_address(token)
            nets.append(ipaddress.ip_network(f"{addr}/{32 if addr.version == 4 else 128}", strict=False))
    return nets, allow_private


def _client_allowed(ip_str, nets, allow_private):
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    if allow_private and addr.is_private and not addr.is_multicast:
        return True
    return any(addr in net for net in nets)


def _resolve_server_net(listen_arg, client_arg, allow_private):
    if listen_arg == "auto":
        iface = detect_lan_interface()
        if not iface:
            raise ValueError("未能自动检测到本机局域网/热点 IPv4，请传入 --listen。")
        listen_ip = iface["ip"]
        subnet = iface["subnet"]
    else:
        listen_ip = listen_arg
        if ipaddress.ip_address(listen_ip).is_loopback:
            subnet = "127.0.0.1/32"
        else:
            iface = detect_lan_interface(listen_ip)
            subnet = iface["subnet"]

    if client_arg:
        allow_spec = f"{client_arg},127.0.0.1"
    elif allow_private:
        allow_spec = "private"
    else:
        allow_spec = f"{subnet},127.0.0.1"
    return listen_ip, subnet, allow_spec


def build_qx_snippet(ip_str, capture_port=18880, sync_port=DEFAULT_SYNC_PORT):
    return f"""# ===== 一次性加入 Quantumult X 配置（此后切换 App 零手动编辑） =====
# 1) 在 [server_local] 添加指向电脑 mitmproxy 的 HTTP 节点（Windows 移动热点固定 IP 为 192.168.137.1）：
http={ip_str}:{capture_port}, fast-open=false, udp-relay=false, tag=PC-Mitmproxy

# 2) 在 [filter_remote] 顶部添加动态抓包范围订阅（平时关闭；换 App 时电脑切 --preset，手机点刷新并开启）：
https://{ip_str}:{sync_port}/filter/capture-scope.list, tag=PC-Lab抓包范围, force-policy=PC-Mitmproxy, update-interval=3600, opt-parser=false, enabled=false

# 3) 在 [rewrite_remote] 添加本地候选规则验收订阅（平时关闭，零缓存实时拉取）：
https://{ip_str}:{sync_port}/rewrite/candidates.conf, tag=PC-Lab候选规则, update-interval=3600, opt-parser=false, enabled=false
# ===== 结束 =====
"""


def cmd_serve(args):
    listen_ip, subnet, allow_spec = _resolve_server_net(args.listen, args.client, args.allow_private)
    nets, allow_private = _parse_allowed_networks(allow_spec)
    cert_path, key_path = _ensure_server_cert(listen_ip)
    rules_path = Path(args.rules).resolve()
    stop_flag = LOCAL_ROOT / "rule_sync.stop"
    stop_flag.unlink(missing_ok=True)

    class RuleSyncHandler(BaseHTTPRequestHandler):
        def _send_bytes(self, status, payload, content_type="text/plain; charset=utf-8"):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
            self.send_header("Pragma", "no-cache")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            try:
                line = json.dumps(
                    {
                        "time": datetime.now().astimezone().isoformat(timespec="seconds"),
                        "client": self.client_address[0],
                        "path": self.path.split("?", 1)[0],
                        "status": status,
                        "bytes": len(payload),
                    },
                    ensure_ascii=False,
                )
                with (LOCAL_ROOT / "rule_sync_access.log").open("a", encoding="utf-8") as log:
                    log.write(line + "\n")
            except OSError:
                pass

        def do_GET(self):
            peer = self.client_address[0]
            if not _client_allowed(peer, nets, allow_private):
                self.send_error(403, "Client outside allowlist")
                return
            parsed = urlsplit(self.path)
            path = parsed.path
            query = parse_qs(parsed.query)
            requested_app = (query.get("app", [None])[0] or "").strip() or None
            requested_preset = (query.get("preset", [None])[0] or "").strip() or None
            try:
                if path == "/health":
                    rules = load_rules_file(rules_path) if rules_path.is_file() else []
                    body = json.dumps(
                        {
                            "ok": True,
                            "listen": listen_ip,
                            "port": args.port,
                            "active_preset": get_active_preset(),
                            "available_presets": sorted(SCOPE_PRESETS.keys()),
                            "enabled_candidates": [r.id for r in rules if r.enabled],
                        },
                        ensure_ascii=False,
                    ).encode("utf-8")
                    self._send_bytes(200, body, "application/json; charset=utf-8")
                elif path == "/filter/capture-scope.list":
                    text, _, _ = render_qx_capture_scope(preset_name=requested_preset)
                    self._send_bytes(200, text.encode("utf-8"))
                elif path == "/rewrite/candidates.conf":
                    text, _, _ = render_candidates_conf(rules_path, only_enabled=True)
                    self._send_bytes(200, text.encode("utf-8"))
                elif path == "/rewrite/dev.conf":
                    app_name = requested_app or preset_app_name(get_active_preset())
                    target = app_rewrite_path(app_name if app_name in {"zhihu", "nhentai"} or app_rewrite_path(app_name).is_file() else DEFAULT_APP)
                    text = render_merged_dev_conf(rules_path, target)
                    self._send_bytes(200, text.encode("utf-8"))
                elif path == "/rewrite/prod.conf":
                    app_name = requested_app or DEFAULT_APP
                    target = app_rewrite_path(app_name)
                    if not target.is_file():
                        self.send_error(404)
                        return
                    text = target.read_text(encoding="utf-8-sig")
                    self._send_bytes(200, text.encode("utf-8"))
                elif path == "/filter/dev.list":
                    app_name = requested_app or DEFAULT_APP
                    target = app_filter_path(app_name)
                    if not target.is_file():
                        self.send_error(404)
                        return
                    text = target.read_text(encoding="utf-8-sig")
                    self._send_bytes(200, text.encode("utf-8"))
                elif path == "/qx-snippet":
                    text = build_qx_snippet(listen_ip, sync_port=args.port)
                    self._send_bytes(200, text.encode("utf-8"))
                else:
                    self.send_error(404)
            except Exception as exc:
                self._send_bytes(500, f"Rule compile error: {exc}\n".encode("utf-8"))

        def log_message(self, fmt, *fmt_args):
            pass

    server = ThreadingHTTPServer((listen_ip, args.port), RuleSyncHandler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(cert_path, key_path)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    server.timeout = 0.5

    state = {
        "pid": os.getpid(),
        "listen": listen_ip,
        "port": args.port,
        "subnet": subnet,
        "allow_clients": allow_spec,
        "rules_file": str(rules_path),
        "urls": {
            "capture_scope": f"https://{listen_ip}:{args.port}/filter/capture-scope.list",
            "candidates": f"https://{listen_ip}:{args.port}/rewrite/candidates.conf",
            "dev": f"https://{listen_ip}:{args.port}/rewrite/dev.conf",
            "prod": f"https://{listen_ip}:{args.port}/rewrite/prod.conf",
            "filter": f"https://{listen_ip}:{args.port}/filter/dev.list",
            "health": f"https://{listen_ip}:{args.port}/health",
        },
    }
    STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(state, ensure_ascii=False), flush=True)

    try:
        while not stop_flag.exists():
            server.handle_request()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        stop_flag.unlink(missing_ok=True)


def _running_sync_server():
    if not STATE_FILE.is_file():
        return None
    try:
        state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not _process_alive(state.get("pid", 0)):
        return None
    return state


def cmd_serve_start(args):
    running = _running_sync_server()
    if running:
        print(json.dumps(running, ensure_ascii=False))
        return
    listen_ip, _, _ = _resolve_server_net(args.listen, args.client, args.allow_private)
    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "serve",
        "--listen",
        listen_ip,
        "--port",
        str(args.port),
        "--rules",
        str(args.rules),
    ]
    if args.client:
        cmd += ["--client", args.client]
    if args.allow_private:
        cmd += ["--allow-private"]

    LOCAL_ROOT.mkdir(parents=True, exist_ok=True)
    log_path = LOCAL_ROOT / "rule_sync.log"
    with log_path.open("wb") as log:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP,
        )

    for _ in range(40):
        if proc.poll() is not None:
            raise ValueError(f"本地规则订阅服务启动失败，请查看 {log_path}")
        if tcp_port_open(listen_ip, args.port, timeout=0.25):
            state = _running_sync_server()
            if state:
                print(json.dumps(state, ensure_ascii=False))
                return
        time.sleep(0.15)
    raise ValueError(f"等待本地规则订阅服务就绪超时，请查看 {log_path}")


def cmd_serve_status(_args):
    running = _running_sync_server()
    print(json.dumps(running, ensure_ascii=False, indent=2) if running else "本地规则订阅服务未运行。")


def cmd_serve_stop(_args):
    running = _running_sync_server()
    if not running:
        print("本地规则订阅服务未运行。")
        return
    (LOCAL_ROOT / "rule_sync.stop").touch()
    # 触发一次连接让 handle_request 立刻返回检查 stop 标志
    tcp_port_open(running["listen"], running["port"], timeout=0.2)
    for _ in range(30):
        if not _process_alive(running["pid"]):
            print("已停止本地规则订阅服务。")
            return
        time.sleep(0.15)
    raise ValueError("停止本地规则订阅服务超时。")


def cmd_compile(args):
    text, rules, hosts = render_candidates_conf(args.rules, only_enabled=not args.all)
    if args.json:
        print(
            json.dumps(
                {
                    "rules_file": str(args.rules),
                    "count": len(rules),
                    "hostnames": hosts,
                    "content": text,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(text, end="")


def cmd_promote(args):
    app_name = _normalize_app_name(args.app)
    target_conf = app_rewrite_path(app_name)

    all_rules = load_rules_file(args.rules)
    if args.id:
        wanted = set(args.id)
        selected = [r for r in all_rules if r.id in wanted]
        missing = wanted - {r.id for r in selected}
        if missing:
            raise ValueError(f"未找到指定规则 ID：{', '.join(sorted(missing))}")
    elif args.verified:
        selected = [r for r in all_rules if r.verified]
    else:
        raise ValueError(f"请指定 --id <规则ID> 或 --verified 选择要合入 rewrite/{app_name}.conf 的规则。")

    if not selected:
        raise ValueError("没有符合条件的候选规则可合入。")

    if target_conf.is_file():
        base_text = target_conf.read_text(encoding="utf-8-sig")
        base_hosts, base_lines = _split_rewrite_conf(base_text)
    else:
        base_hosts = []
        base_lines = ["", f"# ===== {app_name} 去广告 =====", f"# ===== {app_name} 去广告结束 ====="]

    existing_patterns = {}
    for idx, line in enumerate(base_lines):
        stripped = line.strip()
        if stripped and not stripped.startswith(("#", ";", "//")) and " url " in stripped:
            existing_patterns[stripped.split(" url ", 1)[0].strip()] = idx

    added = []
    updated = []
    extra_hosts = []
    new_blocks = []

    for rule in selected:
        validate_rule_jq(rule)
        qx_line = compile_rule_to_qx(rule)
        pattern = qx_line.split(" url ", 1)[0].strip()
        extra_hosts.extend(infer_hostnames(rule))
        if pattern in existing_patterns:
            base_lines[existing_patterns[pattern]] = qx_line
            updated.append(rule.id)
        else:
            block = [f"# {rule.name}"]
            if rule.note:
                block.append(f"# {rule.note}")
            block.append(qx_line)
            new_blocks.extend(block)
            added.append(rule.id)

    hosts = list(dict.fromkeys(base_hosts + extra_hosts))
    if new_blocks:
        end_idx = next(
            (i for i, row in enumerate(base_lines) if re.match(r"^#\s*=====\s*.*去广告结束\s*=====\s*$", row)),
            None,
        )
        if end_idx is not None:
            base_lines[end_idx:end_idx] = new_blocks
        else:
            base_lines.extend([""] + new_blocks)

    header = [f"hostname = {', '.join(hosts)}"] if hosts else []
    final_text = "\n".join(header + base_lines).rstrip() + "\n"
    if args.dry_run:
        print(final_text, end="")
        return

    target_conf.parent.mkdir(parents=True, exist_ok=True)
    target_conf.write_text(final_text, encoding="utf-8", newline="\n")
    print(
        json.dumps(
            {
                "app": app_name,
                "rewrite_conf": str(target_conf),
                "added": added,
                "updated": updated,
                "hostnames": hosts,
            },
            ensure_ascii=False,
        )
    )


FORBIDDEN_EXTS = {".mitm", ".har", ".pcap", ".pcapng", ".jsonl", ".pem", ".key", ".p12", ".pfx", ".mobileconfig"}
ALLOWED_CONF_RE = re.compile(r"^(?:config\.example\.conf|rewrite/[a-z0-9][a-z0-9_-]*\.conf)$")
SECRET_PATTERNS = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("proxy_uri", re.compile(r"\b(?:ss|ssr|vmess|vless|trojan|hysteria2?)://[^\s\"']{12,}", re.I)),
    ("auth_header", re.compile(r"(?:^|\s)(?:Authorization:\s*(?:Bearer|Basic)\s+\S{8,}|Cookie:\s*\S+=\S+)", re.I)),
    ("mitm_passphrase", re.compile(r"^\s*(?:p12|passphrase)\s*=\s*\S+", re.I | re.M)),
    ("user_home_path", re.compile(r"[A-Za-z]:\\Users\\[^\\\s]+\\", re.I)),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
)


def cmd_check_secrets(_args):
    proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files", "--cached", "--others", "--exclude-standard"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    files = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    issues = []

    for rel in files:
        norm = rel.replace("\\", "/")
        path = REPO_ROOT / norm
        if not path.is_file():
            continue
        ext = path.suffix.lower()
        if ext in FORBIDDEN_EXTS:
            issues.append({"file": norm, "reason": f"禁止提交敏感/抓包文件后缀 {ext}"})
            continue
        if ext == ".conf" and not ALLOWED_CONF_RE.fullmatch(norm):
            issues.append({"file": norm, "reason": "未在白名单中的 .conf 文件禁止提交"})
            continue

        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        # 跳过 check_secrets 自身正则定义所在行
        if norm == "capture/rule_sync.py":
            continue

        for name, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                line_no = text.count("\n", 0, match.start()) + 1
                issues.append({"file": norm, "line": line_no, "reason": f"命中敏感特征 {name}"})

    result = {"repo": str(REPO_ROOT), "checked_files": len(files), "clean": not issues, "issues": issues}
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if issues:
        sys.exit(1)


def cmd_qx_snippet(args):
    if args.ip:
        ip_str = args.ip
    else:
        iface = detect_lan_interface()
        ip_str = iface["ip"] if iface else "192.168.137.1"
    print(build_qx_snippet(ip_str, capture_port=args.capture_port, sync_port=args.sync_port))


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="本地规则 HTTPS 热推送、编译合入与提交前脱敏校验")
    commands = parser.add_subparsers(dest="command", required=True)

    for name, fn, help_text in (
        ("serve", cmd_serve, "前台启动本地 HTTPS 规则订阅服务（供 QX rewrite_remote 拉取）"),
        ("serve-start", cmd_serve_start, "后台常驻启动本地 HTTPS 规则订阅服务"),
    ):
        p = commands.add_parser(name, help=help_text)
        p.add_argument("--listen", default="auto", help="监听 IPv4 或 auto（默认 auto）")
        p.add_argument("--port", type=int, default=DEFAULT_SYNC_PORT)
        p.add_argument("--client", help="可选：限制只放行单个手机 IPv4")
        p.add_argument("--allow-private", action="store_true", help="放行全部私网 IPv4")
        p.add_argument("--rules", type=Path, default=DEFAULT_RULES_PATH)
        p.set_defaults(run=fn)

    commands.add_parser("serve-status", help="查看本地规则订阅服务状态").set_defaults(run=cmd_serve_status)
    commands.add_parser("serve-stop", help="停止本地规则订阅服务").set_defaults(run=cmd_serve_stop)

    comp = commands.add_parser("compile", help="预览 candidate_rules.yaml 编译后的 QX 重写规则并校验 jq")
    comp.add_argument("--rules", type=Path, default=DEFAULT_RULES_PATH)
    comp.add_argument("--all", action="store_true", help="包含 disabled 规则")
    comp.add_argument("--json", action="store_true")
    comp.set_defaults(run=cmd_compile)

    prom = commands.add_parser("promote", help="将已验证的候选规则安全合入 rewrite/<app>.conf")
    prom.add_argument("--app", default=DEFAULT_APP, help="目标 App 文件名（默认 zhihu，如 bilibili 会写入 rewrite/bilibili.conf）")
    prom.add_argument("--rules", type=Path, default=DEFAULT_RULES_PATH)
    prom.add_argument("--id", action="append", default=[], help="指定合入的规则 ID，可重复")
    prom.add_argument("--verified", action="store_true", help="合入所有 verified: true 的规则")
    prom.add_argument("--dry-run", action="store_true", help="仅预览合并结果，不写入文件")
    prom.set_defaults(run=cmd_promote)

    scope_cmd = commands.add_parser("capture-scope", help="预览当前或指定 App 预设生成的 QX 抓包分流列表")
    scope_cmd.add_argument("--preset", help="预设名（默认读取当前抓包预设）")
    scope_cmd.set_defaults(run=lambda a: print(render_qx_capture_scope(preset_name=a.preset)[0], end=""))

    commands.add_parser("check-secrets", help="发布前敏感信息与禁止文件扫描").set_defaults(run=cmd_check_secrets)

    snip = commands.add_parser("qx-snippet", help="生成一次性 Quantumult X 手机端配置片段")
    snip.add_argument("--ip", help="指定电脑局域网/热点 IP，省略时自动检测")
    snip.add_argument("--capture-port", type=int, default=18880)
    snip.add_argument("--sync-port", type=int, default=DEFAULT_SYNC_PORT)
    snip.set_defaults(run=cmd_qx_snippet)

    args = parser.parse_args()
    try:
        args.run(args)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
