import argparse
import ctypes
import hashlib
import ipaddress
import json
import msvcrt
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from mitmproxy import flowfilter

from hot_rules import DEFAULT_RULES_PATH, load_rules_file, replay_rules_on_batch
from inspect_capture import SCOPE_PRESETS, add_analysis_commands
from net_utils import detect_lan_interface, list_lan_interfaces, tcp_port_open
from presets import save_active_preset


ROOT = Path(os.environ["LOCALAPPDATA"]) / "iPhoneCapture"
BATCHES = ROOT / "batches"
SCRIPT_DIR = Path(__file__).resolve().parent
PORT = 18880
WG_PORT = 51820
WEB_PORT = 18882
DEFAULT_PRESET = "zhihu"
DEFAULT_SCOPE = SCOPE_PRESETS[DEFAULT_PRESET]
BATCH_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")


def ipv4(value):
    address = ipaddress.IPv4Address(value)
    if not address.is_private or address.is_unspecified or address.is_multicast:
        raise argparse.ArgumentTypeError("请输入本机或手机的私有 IPv4 地址。")
    return str(address)


def listen_arg(value):
    if value.lower() == "auto":
        return "auto"
    return ipv4(value)


def resolve_entry(value):
    host, separator, address = value.partition("=")
    if not separator or not re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.[a-z0-9-]+", host.lower()):
        raise argparse.ArgumentTypeError("上游地址格式为 HOST=IPv4。")
    ip = ipaddress.IPv4Address(address)
    if not ip.is_global or ip.is_multicast:
        raise argparse.ArgumentTypeError("上游地址必须为公网 IPv4。")
    return host.lower(), str(ip)


def batch_path(name):
    if not BATCH_NAME.fullmatch(name):
        raise ValueError("批次名只能使用英文字母、数字、下划线、短横线，且最多 64 字符。")
    return BATCHES / name


def process_alive(pid):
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


def current_batch():
    pointer = ROOT / "current.json"
    if not pointer.exists():
        return None
    state = json.loads(pointer.read_text(encoding="utf-8"))
    batch = batch_path(state["batch"])
    if (batch / "stopped").exists() or not process_alive(state["pid"]):
        return None
    return batch, state


def _resolve_listen_and_clients(args):
    if args.listen == "auto":
        iface = detect_lan_interface()
        if not iface:
            raise ValueError("未能自动检测到局域网或热点 IPv4，请检查网络连接或手动传入 --listen。")
        listen_ip = iface["ip"]
        detected_subnet = iface["subnet"]
        detected_iface = iface["interface"]
    else:
        listen_ip = args.listen
        if ipaddress.ip_address(listen_ip).is_loopback:
            detected_subnet = "127.0.0.1/32"
            detected_iface = "loopback"
        else:
            iface = detect_lan_interface(listen_ip)
            detected_subnet = iface["subnet"]
            detected_iface = iface["interface"]

    local_only = ipaddress.ip_address(listen_ip).is_loopback
    if args.client:
        if not local_only and ipaddress.ip_address(args.client).is_loopback:
            raise ValueError("局域网入口的 --client 不能指定回环地址。")
        allow_spec = f"{args.client},127.0.0.1"
    elif args.allow_private:
        allow_spec = "private"
    elif local_only:
        allow_spec = "127.0.0.1"
    else:
        allow_spec = f"{detected_subnet},127.0.0.1"

    if args.wireguard and "10.0.0.0/8" not in allow_spec and allow_spec != "private":
        allow_spec = f"{allow_spec},10.0.0.0/8"

    return listen_ip, detected_iface, detected_subnet, allow_spec


def start(args):
    running = current_batch()
    if running:
        raise ValueError(f"批次 {running[0].name} 还在运行，请先停止。")

    listen_ip, detected_iface, detected_subnet, allow_spec = _resolve_listen_and_clients(args)

    if args.wireguard:
        if args.resolve:
            raise ValueError("--resolve 不适用于 --wireguard 模式。")
        mode = f"wireguard@{listen_ip}:{args.wg_port}"
        listen_port = args.wg_port
    elif args.direct:
        if args.resolve:
            raise ValueError("--resolve 只用于显式上游代理。")
        mode = "regular"
        listen_port = args.port
    else:
        if args.upstream_port == args.port:
            raise ValueError("抓包端口和上游端口必须不同，避免循环转发。")
        if not tcp_port_open("127.0.0.1", args.upstream_port):
            raise ValueError(
                f"未检测到上游代理 127.0.0.1:{args.upstream_port}（Clash Verge）。"
                "请先启动 Clash Verge，或显式传入 --direct / --upstream-port。"
            )
        mode = f"upstream:http://127.0.0.1:{args.upstream_port}"
        listen_port = args.port

    scope = SCOPE_PRESETS[args.preset] if args.scope is None else args.scope
    if scope:
        re.compile(scope)
    if args.save_filter:
        flowfilter.parse(args.save_filter)
    if args.addon and (not args.addon.is_file() or args.addon.suffix != ".py"):
        raise ValueError("候选规则须提供一个本机已有的 Python addon 文件。")

    rules_file = None if args.no_hot_rules else Path(args.rules).resolve()
    if rules_file and rules_file.is_file():
        # 启动前校验一次 YAML，避免语法错误静默失效
        load_rules_file(rules_file)

    batch = batch_path(args.batch or datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    batch.mkdir(parents=True)
    observer = batch / "observe.py"
    shutil.copyfile(SCRIPT_DIR / "observe.py", observer)

    entry_cmd = (
        "from mitmproxy.tools.main import mitmweb; mitmweb()"
        if args.web
        else "from mitmproxy.tools.main import mitmdump; mitmdump()"
    )
    command = [
        sys.executable,
        "-c",
        entry_cmd,
        "--mode",
        mode,
        "--set",
        f"confdir={ROOT / 'ca'}",
        "--set",
        "flow_detail=0",
        "--set",
        f"termlog_verbosity={'info' if args.wireguard else 'warn'}",
        "--set",
        "connection_strategy=lazy",
        "--set",
        "stream_large_bodies=8m",
        "-w",
        str(batch / "traffic.mitm"),
    ]
    if args.web:
        command += [
            "--web-host",
            "127.0.0.1",
            "--web-port",
            str(args.web_port),
            "--web-open-browser" if args.open_browser else "--no-web-open-browser",
        ]
    if not args.wireguard:
        command += ["--listen-host", listen_ip, "--listen-port", str(args.port)]

    # 热加载候选规则先于 observe.py 挂载，确保 live.jsonl 能记录命中结果
    if rules_file:
        command += ["-s", str(SCRIPT_DIR / "hot_rules.py")]

    candidate_sha256 = None
    if args.addon:
        candidate = batch / "candidate.py"
        shutil.copyfile(args.addon, candidate)
        candidate_sha256 = hashlib.sha256(candidate.read_bytes()).hexdigest()
        command += ["-s", str(candidate)]

    command += ["-s", str(observer)]

    filters = []
    if scope:
        # 保留 mitm.it 和 HTTPS 探针。其余没有加入范围的域名走原始 TLS 隧道。
        allowed_hosts = rf"(?:{scope})|^mitm\.it(?::\d+)?$"
        command += ["--allow-hosts", allowed_hosts]
        filters.append(f"~d {json.dumps(allowed_hosts)}")
    if args.save_filter:
        filters.append(f"({args.save_filter})")
    if filters:
        save_filter = " & ".join(filters)
        flowfilter.parse(save_filter)
        command += ["--set", f"save_stream_filter={save_filter}"]

    env = dict(
        os.environ,
        PYTHONUTF8="1",
        IPHONE_CAPTURE_RESOLVE=json.dumps(dict(args.resolve)),
        IPHONE_CAPTURE_BATCH=str(batch),
        IPHONE_CAPTURE_CLIENTS=allow_spec,
        IPHONE_CAPTURE_SCRIPT_DIR=str(SCRIPT_DIR),
    )
    if rules_file:
        env["IPHONE_CAPTURE_RULES_FILE"] = str(rules_file)

    with (batch / "proxy.log").open("wb") as log:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            env=env,
            cwd=batch,
            creationflags=subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP,
        )

    state = {
        "batch": batch.name,
        "pid": process.pid,
        "interface": detected_iface,
        "listen": listen_ip,
        "port": listen_port,
        "subnet": detected_subnet,
        "mode": mode,
        "wireguard": args.wireguard,
        "client": args.client,
        "allow_clients": allow_spec,
        "preset": args.preset if args.scope is None else "custom",
        "scope": scope,
        "save_filter": args.save_filter,
        "hot_rules_file": str(rules_file) if rules_file else None,
        "candidate_sha256": candidate_sha256,
        "upstream_resolve": dict(args.resolve),
    }
    if args.wireguard:
        state["wireguard_conf"] = str(ROOT / "ca" / "wireguard.conf")
    (batch / "session.json").write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    (ROOT / "current.json").write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    if args.scope is None:
        save_active_preset(args.preset)

    for _ in range(80):
        if (batch / "ready").exists() and process.poll() is None:
            web_url_file = batch / "web_url.txt"
            if web_url_file.is_file():
                state["web_url"] = web_url_file.read_text(encoding="utf-8").strip()
                (batch / "session.json").write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
                (ROOT / "current.json").write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
            print(json.dumps(state, ensure_ascii=False))
            return
        if process.poll() is not None:
            break
        time.sleep(0.15)
    (batch / "stop").touch()
    raise ValueError(f"启动未通过，请查看本机日志 {batch / 'proxy.log'}")


def status(_args):
    running = current_batch()
    print(json.dumps(running[1], ensure_ascii=False) if running else "没有运行中的抓包批次。")


def stop(_args):
    running = current_batch()
    if not running:
        print("没有运行中的抓包批次。")
        return
    batch, state = running
    (batch / "stop").touch()
    for _ in range(60):
        if not process_alive(state["pid"]):
            print(f"已停止 {batch.name}，文件保存在 {batch}")
            return
        time.sleep(0.15)
    raise ValueError(f"等待代理结束超时，请查看本机日志 {batch / 'proxy.log'}")


def mark(args):
    if args.batch:
        batch = batch_path(args.batch)
    else:
        running = current_batch()
        if not running:
            raise ValueError("没有运行中的批次，请显式传入批次名。")
        batch = running[0]
    row = {"time": datetime.now().astimezone().isoformat(timespec="seconds"), "note": args.note}
    with (batch / "notes.jsonl").open("a", encoding="utf-8") as output:
        output.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(json.dumps({"batch": batch.name, **row}, ensure_ascii=False))


def netinfo(args):
    interfaces = list_lan_interfaces()
    selected = interfaces[0] if interfaces else None
    clash_open = tcp_port_open("127.0.0.1", args.upstream_port)
    rules_path = Path(args.rules)
    rules_info = {"path": str(rules_path), "exists": rules_path.is_file(), "total": 0, "enabled": []}
    if rules_path.is_file():
        loaded = load_rules_file(rules_path)
        rules_info["total"] = len(loaded)
        rules_info["enabled"] = [r.id for r in loaded if r.enabled]
    running = current_batch()
    print(
        json.dumps(
            {
                "selected_interface": selected,
                "all_lan_interfaces": interfaces,
                "clash_upstream": {"host": "127.0.0.1", "port": args.upstream_port, "reachable": clash_open},
                "default_capture_port": PORT,
                "default_wireguard_port": WG_PORT,
                "hot_rules": rules_info,
                "running_batch": running[1] if running else None,
            },
            ensure_ascii=False,
            indent=2,
        )
    )


def test_rules(args):
    if args.batch:
        batch = batch_path(args.batch)
    else:
        running = current_batch()
        if running:
            batch = running[0]
        else:
            candidates = sorted(
                (p.parent for p in BATCHES.glob("*/session.json")),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            if not candidates:
                raise ValueError("本地没有可用的抓包批次。")
            batch = candidates[0]
    report = replay_rules_on_batch(
        args.rules,
        batch,
        verify_jq=not args.no_jq,
        include_disabled=args.include_disabled,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="iPhone 抓包、热加载规则与批次分析")
    commands = parser.add_subparsers(dest="command", required=True)

    launch = commands.add_parser("start", help="启动新批次（默认自动检测本机局域网/热点 IP 与 Clash 端口）")
    launch.add_argument("--batch", help="批次名，省略时自动按时间戳生成")
    launch.add_argument("--listen", type=listen_arg, default="auto", help="监听 IPv4 或 auto（默认 auto）")
    launch.add_argument("--client", type=ipv4, help="可选：限制只放行单个手机 IPv4；省略时自动放行同子网私网客户端")
    launch.add_argument("--allow-private", action="store_true", help="放行全部私网 IPv4 客户端")
    launch.add_argument("--port", type=int, default=PORT, choices=range(1024, 65536), metavar="PORT")
    launch.add_argument("--direct", action="store_true", help="不走 Clash 上游，直接按 Windows 路由转发")
    launch.add_argument("--wireguard", action="store_true", help="使用 mitmproxy WireGuard 备用模式（捕获绕过 HTTP 代理的流量）")
    launch.add_argument("--wg-port", type=int, default=WG_PORT, choices=range(1024, 65536), metavar="PORT")
    launch.add_argument("--upstream-port", type=int, default=7897, help="上游代理端口（默认 Clash Verge 7897）")
    launch.add_argument(
        "--resolve",
        action="append",
        type=resolve_entry,
        default=[],
        metavar="HOST=IP",
        help="本批次改用指定的上游连接地址，可重复指定",
    )
    launch.add_argument(
        "--preset",
        choices=sorted(SCOPE_PRESETS.keys()),
        default=DEFAULT_PRESET,
        help="按 App 选择抓包范围预设（默认 zhihu，含第三方广告 SDK 域名）",
    )
    launch.add_argument("--scope", default=None, help="自定义允许解密的主机正则，覆盖 --preset；空字符串表示全部")
    launch.add_argument("--save-filter", help="mitmproxy 原生保存过滤器")
    launch.add_argument("--rules", type=Path, default=DEFAULT_RULES_PATH, help="热加载候选规则 YAML 路径")
    launch.add_argument("--no-hot-rules", action="store_true", help="禁用热加载候选规则引擎")
    launch.add_argument("--addon", type=Path, help="额外挂载的本机 Python addon 文件")
    launch.add_argument("--web", action="store_true", help="开启 mitmweb 浏览器实时抓包面板（不影响 AI 读取日志）")
    launch.add_argument("--web-port", type=int, default=WEB_PORT, choices=range(1024, 65536), metavar="PORT")
    launch.add_argument("--open-browser", action="store_true", help="配合 --web 自动用默认浏览器打开面板")
    launch.set_defaults(run=start)

    commands.add_parser("status", help="查看当前批次").set_defaults(run=status)
    commands.add_parser("stop", help="正常停止并保存抓包").set_defaults(run=stop)

    net = commands.add_parser("netinfo", help="自动检测本机局域网/热点 IP、子网与 Clash 端口")
    net.add_argument("--upstream-port", type=int, default=7897)
    net.add_argument("--rules", type=Path, default=DEFAULT_RULES_PATH)
    net.set_defaults(run=netinfo)

    note = commands.add_parser("mark", help="记录广告出现、刷新或切换页面的时间")
    note.add_argument("note", help="标记内容")
    note.add_argument("--batch", help="批次名，省略时写入当前运行批次")
    note.set_defaults(run=mark)

    replay = commands.add_parser("test-rules", help="在历史抓包批次上离线回放 candidate_rules.yaml 并校验 QX jq 等价性")
    replay.add_argument("batch", nargs="?", help="批次名，省略时默认当前或最新批次")
    replay.add_argument("--rules", type=Path, default=DEFAULT_RULES_PATH)
    replay.add_argument("--no-jq", action="store_true", help="跳过本机 jq 等价性交叉校验")
    replay.add_argument("--include-disabled", action="store_true", help="同时测试 disabled 状态的规则")
    replay.set_defaults(run=test_rules)

    add_analysis_commands(commands, batch_path, BATCHES, current_batch_fn=current_batch)

    args = parser.parse_args()
    try:
        if args.command in {"start", "stop"}:
            ROOT.mkdir(parents=True, exist_ok=True)
            # 同时只允许一个启动或停止操作，避免互相覆盖当前批次。
            with (ROOT / "control.lock").open("a+b") as lock:
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                args.run(args)
        else:
            args.run(args)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
