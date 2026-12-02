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

from inspect_capture import add_analysis_commands


ROOT = Path(os.environ["LOCALAPPDATA"]) / "iPhoneCapture"
BATCHES = ROOT / "batches"
SCRIPT_DIR = Path(__file__).resolve().parent
PORT = 18880
DEFAULT_SCOPE = r"^(?:(?:[^:]+\.)?zhihu\.com|example\.com|httpbin\.org)(?::\d+)?$"
BATCH_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")


def ipv4(value):
    address = ipaddress.IPv4Address(value)
    if not address.is_private or address.is_unspecified or address.is_multicast:
        raise argparse.ArgumentTypeError("请输入本机或手机的私有 IPv4 地址。")
    return str(address)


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


def start(args):
    running = current_batch()
    if running:
        raise ValueError(f"批次 {running[0].name} 还在运行，请先停止。")
    local_only = ipaddress.ip_address(args.listen).is_loopback
    if not local_only and (not args.client or ipaddress.ip_address(args.client).is_loopback):
        raise ValueError("局域网入口必须用 --client 指定手机 IPv4。")
    if args.upstream_port == args.port and not args.direct:
        raise ValueError("抓包端口和上游端口必须不同，避免循环转发。")
    if args.direct and args.resolve:
        raise ValueError("--resolve 只用于显式上游代理。")
    if args.scope:
        re.compile(args.scope)
    if args.save_filter:
        flowfilter.parse(args.save_filter)
    if args.addon and (not args.addon.is_file() or args.addon.suffix != ".py"):
        raise ValueError("候选规则须提供一个本机已有的 Python addon 文件。")

    batch = batch_path(args.batch or datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    batch.mkdir(parents=True)
    observer = batch / "observe.py"
    shutil.copyfile(SCRIPT_DIR / "observe.py", observer)
    mode = "regular" if args.direct else f"upstream:http://127.0.0.1:{args.upstream_port}"
    command = [sys.executable, "-c", "from mitmproxy.tools.main import mitmdump; mitmdump()",
               "--mode", mode, "--listen-host", args.listen,
               "--listen-port", str(args.port), "--set", f"confdir={ROOT / 'ca'}",
               "--set", "flow_detail=0", "--set", "termlog_verbosity=warn", "--set",
               "connection_strategy=lazy", "--set", "stream_large_bodies=8m",
               "-w", str(batch / "traffic.mitm"), "-s", str(observer)]
    filters = []
    if args.scope:
        # 保留 mitm.it 和 HTTPS 探针。其余没有加入范围的域名走原始 TLS 隧道。
        allowed_hosts = rf"(?:{args.scope})|^mitm\.it(?::\d+)?$"
        command += ["--allow-hosts", allowed_hosts]
        filters.append(f"~d {json.dumps(allowed_hosts)}")
    if args.save_filter:
        filters.append(f"({args.save_filter})")
    if filters:
        save_filter = " & ".join(filters)
        flowfilter.parse(save_filter)
        command += ["--set", f"save_stream_filter={save_filter}"]
    candidate_sha256 = None
    if args.addon:
        candidate = batch / "candidate.py"
        shutil.copyfile(args.addon, candidate)
        candidate_sha256 = hashlib.sha256(candidate.read_bytes()).hexdigest()
        command += ["-s", str(candidate)]

    env = dict(os.environ, PYTHONUTF8="1", IPHONE_CAPTURE_RESOLVE=json.dumps(dict(args.resolve)))
    env["IPHONE_CAPTURE_BATCH"] = str(batch)
    env["IPHONE_CAPTURE_CLIENTS"] = args.client or args.listen
    with (batch / "proxy.log").open("wb") as log:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log,
                                   stderr=subprocess.STDOUT, env=env, cwd=batch,
                                   creationflags=subprocess.CREATE_NO_WINDOW)
    state = {"batch": batch.name, "pid": process.pid, "listen": args.listen,
             "port": args.port, "mode": mode, "client": args.client,
             "scope": args.scope, "save_filter": args.save_filter, "candidate_sha256": candidate_sha256,
             "upstream_resolve": dict(args.resolve)}
    (batch / "session.json").write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    (ROOT / "current.json").write_text(json.dumps(state), encoding="utf-8")
    for _ in range(80):
        if (batch / "ready").exists() and process.poll() is None:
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
    batch = batch_path(args.batch)
    row = {"time": datetime.now().astimezone().isoformat(timespec="seconds"), "note": args.note}
    with (batch / "notes.jsonl").open("a", encoding="utf-8") as output:
        output.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(row["time"])


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="iPhone 抓包与批次分析")
    commands = parser.add_subparsers(dest="command", required=True)
    launch = commands.add_parser("start", help="启动新批次")
    launch.add_argument("--batch")
    launch.add_argument("--listen", type=ipv4, default="127.0.0.1")
    launch.add_argument("--client", type=ipv4)
    launch.add_argument("--port", type=int, default=PORT, choices=range(1024, 65536), metavar="PORT")
    launch.add_argument("--direct", action="store_true")
    launch.add_argument("--upstream-port", type=int, default=7897)
    launch.add_argument("--resolve", action="append", type=resolve_entry, default=[], metavar="HOST=IP",
                        help="本批次改用指定的上游连接地址，可重复指定")
    launch.add_argument("--scope", default=DEFAULT_SCOPE, help="允许解密的主机正则，空字符串表示全部")
    launch.add_argument("--save-filter", help="mitmproxy 原生保存过滤器")
    launch.add_argument("--addon", type=Path, help="本机候选规则文件，每批可试一份")
    launch.set_defaults(run=start)
    commands.add_parser("status", help="查看当前批次").set_defaults(run=status)
    commands.add_parser("stop", help="正常停止并保存抓包").set_defaults(run=stop)
    note = commands.add_parser("mark", help="记录广告出现、刷新或切换页面的时间")
    note.add_argument("batch")
    note.add_argument("note")
    note.set_defaults(run=mark)
    add_analysis_commands(commands, batch_path, BATCHES)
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
