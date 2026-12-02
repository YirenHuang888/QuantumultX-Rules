import argparse
import json
import subprocess
import sys
import webbrowser
from datetime import datetime
from pathlib import Path

from hot_rules import DEFAULT_RULES_PATH, load_rules_file
from lab import PORT, current_batch
from net_utils import detect_lan_interface, tcp_port_open
from presets import DEFAULT_PRESET, SCOPE_PRESETS
from rule_sync import DEFAULT_SYNC_PORT, _running_sync_server


SCRIPT_DIR = Path(__file__).resolve().parent


def _run_py(script_name, *args):
    proc = subprocess.run(
        [sys.executable, str(SCRIPT_DIR / script_name), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def start_all(preset=DEFAULT_PRESET):
    print("=" * 56)
    print("  iPhone 无缝抓包 & 本地规则热推送 一键启动")
    print("=" * 56)

    iface = detect_lan_interface()
    if not iface:
        print("[失败] 未检测到可用的局域网或热点 IPv4，请先开启电脑移动热点或连接 Wi-Fi。")
        return 1

    clash_ok = tcp_port_open("127.0.0.1", 7897)
    print(f"本机网卡   : {iface['interface']} ({iface['ip']} / 网段 {iface['subnet']})")
    print(f"目标预设   : {preset}")
    print(f"Clash 7897 : {'在线（抓包流量将经 Clash 转发）' if clash_ok else '未检测到（将改为直连 --direct 模式）'}")

    # 1. 启动本地 HTTPS 规则订阅服务 (18881)
    sync_state = _running_sync_server()
    if sync_state:
        print(f"\n[1/2] 规则订阅服务已在运行 (PID {sync_state['pid']})")
    else:
        code, out, err = _run_py("rule_sync.py", "serve-start")
        if code != 0:
            print(f"\n[失败] 启动规则订阅服务失败：{err or out}")
            return 1
        sync_state = json.loads(out)
        print(f"\n[1/2] 规则订阅服务已启动 (PID {sync_state['pid']})")

    # 2. 启动抓包 + 热加载规则引擎 + 浏览器实时面板 (18880 / 18882)
    running = current_batch()
    if running:
        batch_state = running[1]
        print(f"[2/2] 抓包代理已在运行 (批次 {batch_state['batch']} / PID {batch_state['pid']})")
        if batch_state.get("web_url"):
            webbrowser.open(batch_state["web_url"])
    else:
        batch_name = datetime.now().strftime(f"{preset}-live-%m%d-%H%M%S")
        extra = ["--preset", preset, "--web", "--open-browser"] + (["--direct"] if not clash_ok else [])
        code, out, err = _run_py("lab.py", "start", "--batch", batch_name, *extra)
        if code != 0:
            print(f"\n[失败] 启动抓包代理失败：{err or out}")
            return 1
        batch_state = json.loads(out)
        print(f"[2/2] 抓包代理已启动 (批次 {batch_state['batch']} / PID {batch_state['pid']})")

    enabled = []
    if DEFAULT_RULES_PATH.is_file():
        enabled = [r.id for r in load_rules_file(DEFAULT_RULES_PATH) if r.enabled]

    sync_listen = sync_state["listen"]
    sync_port = sync_state.get("port", DEFAULT_SYNC_PORT)
    print("\n" + "-" * 56)
    print(f"  抓包代理 (PC-Mitmproxy) : {batch_state['listen']}:{batch_state.get('port', PORT)}")
    print(f"  抓包范围 (filter_remote): https://{sync_listen}:{sync_port}/filter/capture-scope.list")
    print(f"  候选规则 (rewrite)      : https://{sync_listen}:{sync_port}/rewrite/candidates.conf")
    if batch_state.get("web_url"):
        print(f"  抓包可视化面板 (浏览器) : {batch_state['web_url']}")
    print(f"  热加载候选规则 ({len(enabled)} 条)   : {', '.join(enabled) if enabled else '无'}")
    print("-" * 56)
    print("两个服务均在后台常驻运行，现在可以直接关闭此窗口。")
    print("不需要抓包时，双击「停止抓包与规则服务.bat」即可。")
    return 0


def stop_all():
    print("=" * 56)
    print("  iPhone 抓包 & 本地规则热推送 一键停止")
    print("=" * 56)
    _, out1, err1 = _run_py("lab.py", "stop")
    print(f"[1/2] 抓包代理   : {out1 or err1}")
    _, out2, err2 = _run_py("rule_sync.py", "serve-stop")
    print(f"[2/2] 规则订阅   : {out2 or err2}")
    return 0


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="一键启动或停止抓包代理与本地规则订阅服务")
    parser.add_argument("action", choices=("start", "stop"), nargs="?", default="start")
    parser.add_argument("--preset", choices=sorted(SCOPE_PRESETS.keys()), default=DEFAULT_PRESET, help="抓包目标 App 预设")
    args = parser.parse_args()
    if args.action == "stop":
        raise SystemExit(stop_all())
    raise SystemExit(start_all(preset=args.preset))


if __name__ == "__main__":
    main()
