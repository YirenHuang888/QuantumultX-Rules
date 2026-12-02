import asyncio
import ipaddress
import json
import os
import sys
from datetime import datetime
from pathlib import Path

from mitmproxy import ctx

_SCRIPT_DIR = os.environ.get("IPHONE_CAPTURE_SCRIPT_DIR")
if _SCRIPT_DIR and _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

try:
    from inspect_capture import build_flow_record
except ImportError:
    build_flow_record = None


def _parse_allowlist(spec):
    networks = []
    allow_all_private = False
    for token in (item.strip() for item in spec.split(",") if item.strip()):
        if token.lower() == "private":
            allow_all_private = True
            continue
        try:
            if "/" in token:
                networks.append(ipaddress.ip_network(token, strict=False))
            else:
                addr = ipaddress.ip_address(token)
                prefix = 32 if addr.version == 4 else 128
                networks.append(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))
        except ValueError:
            continue
    return networks, allow_all_private


def _ip_allowed(peer_ip, networks, allow_all_private):
    try:
        addr = ipaddress.ip_address(peer_ip)
    except ValueError:
        return False
    if getattr(addr, "ipv4_mapped", None) is not None:
        addr = addr.ipv4_mapped
    if addr.is_loopback:
        return True
    if allow_all_private and addr.is_private and not addr.is_multicast:
        return True
    return any(addr in net for net in networks)


class Observe:
    def __init__(self):
        self.batch = Path(os.environ["IPHONE_CAPTURE_BATCH"])
        self.networks, self.allow_all_private = _parse_allowlist(
            os.environ.get("IPHONE_CAPTURE_CLIENTS", "127.0.0.1")
        )
        self.resolve = json.loads(os.environ.get("IPHONE_CAPTURE_RESOLVE", "{}"))
        self.task = None
        self.live_path = self.batch / "live.jsonl"

    def event(self, kind, **fields):
        row = {
            "time": datetime.now().astimezone().isoformat(timespec="milliseconds"),
            "event": kind,
            **fields,
        }
        with (self.batch / "events.jsonl").open("a", encoding="utf-8") as output:
            output.write(json.dumps(row, ensure_ascii=False) + "\n")

    def _write_live(self, flow):
        if build_flow_record is None:
            return
        try:
            record = build_flow_record(flow, include_schema=False, include_ad_paths=True)
            with self.live_path.open("a", encoding="utf-8") as output:
                output.write(json.dumps(record, ensure_ascii=False) + "\n")
        except Exception as exc:
            self.event("live_index_error", host=getattr(flow.request, "host", ""), error=type(exc).__name__)

    def client_connected(self, client):
        peer_ip = client.peername[0]
        if not _ip_allowed(peer_ip, self.networks, self.allow_all_private):
            client.error = "Client is outside the capture allowlist."
            self.event("client_denied", client=peer_ip)
            return
        self.event("client_connected", client=peer_ip)

    def http_connect(self, flow):
        self.event("connect", host=flow.request.host, port=flow.request.port)

    def http_connect_upstream(self, flow):
        host = flow.request.host
        address = self.resolve.get(host.lower())
        if address:
            # 只改发给 Clash 的 CONNECT 地址，实际 HTTPS 仍按原域名校验证书。
            flow.request.host = address
            self.event("upstream_resolved", host=host, address=address)

    def http_connect_error(self, flow):
        self.event("connect_error", host=flow.request.host, port=flow.request.port)

    def tls_failed_client(self, data):
        self.event("tls_failed_client", host=data.conn.sni)

    def tls_failed_server(self, data):
        self.event("tls_failed_server", host=data.conn.sni)

    def error(self, flow):
        self.event("http_error", host=flow.request.host, id=flow.id)
        self._write_live(flow)

    def response(self, flow):
        if flow.response.raw_content is None:
            self.event("response_body_unavailable", host=flow.request.host, id=flow.id)
        self._write_live(flow)

    async def watch_stop(self):
        while not (self.batch / "stop").exists():
            await asyncio.sleep(0.3)
        ctx.master.shutdown()

    def running(self):
        web_url = None
        try:
            web_auth = ctx.master.addons.get("webauth")
            if web_auth is not None and getattr(web_auth, "web_url", None):
                web_url = web_auth.web_url
                (self.batch / "web_url.txt").write_text(web_url, encoding="utf-8")
        except Exception:
            pass
        self.event("started", **({"web_url": web_url} if web_url else {}))
        (self.batch / "ready").touch()
        self.task = asyncio.create_task(self.watch_stop())

    def done(self):
        if self.task:
            self.task.cancel()
        self.event("stopped")
        (self.batch / "stopped").touch()


addons = [Observe()]
