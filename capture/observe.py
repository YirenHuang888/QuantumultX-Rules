import asyncio
import json
import os
from datetime import datetime
from pathlib import Path

from mitmproxy import ctx


class Observe:
    def __init__(self):
        self.batch = Path(os.environ["IPHONE_CAPTURE_BATCH"])
        self.clients = set(os.environ["IPHONE_CAPTURE_CLIENTS"].split(","))
        self.resolve = json.loads(os.environ.get("IPHONE_CAPTURE_RESOLVE", "{}"))
        self.task = None

    def event(self, kind, **fields):
        row = {"time": datetime.now().astimezone().isoformat(timespec="milliseconds"),
               "event": kind, **fields}
        with (self.batch / "events.jsonl").open("a", encoding="utf-8") as output:
            output.write(json.dumps(row, ensure_ascii=False) + "\n")

    def client_connected(self, client):
        if client.peername[0] not in self.clients:
            client.error = "Client is outside the capture allowlist."
            self.event("client_denied", client=client.peername[0])
            return
        self.event("client_connected", client=client.peername[0])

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

    def response(self, flow):
        if flow.response.raw_content is None:
            self.event("response_body_unavailable", host=flow.request.host, id=flow.id)

    async def watch_stop(self):
        while not (self.batch / "stop").exists():
            await asyncio.sleep(0.3)
        ctx.master.shutdown()

    def running(self):
        self.event("started")
        (self.batch / "ready").touch()
        self.task = asyncio.create_task(self.watch_stop())

    def done(self):
        if self.task:
            self.task.cancel()
        self.event("stopped")
        (self.batch / "stopped").touch()


addons = [Observe()]
