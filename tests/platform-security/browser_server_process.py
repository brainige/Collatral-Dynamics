"""Local Chrome verification process; token lines travel only through parent pipes."""

import asyncio
import json
import sys

from backend.security.audit import SecurityAudit
from backend.security.browser import create_browser_app
from backend.security.launch import LocalTransportServer
from backend.security.sessions import SessionGuard, SessionStore

OBSERVED_PATHS = {
    "/",
    "/static/bootstrap.js",
    "/static/app.css",
    "/api/v1/session/bootstrap",
    "/api/v1/session/csrf",
    "/api/v1/session/logout",
    "/api/v1/session/status",
    "/openapi.json",
}
SAFE_HEADER_NAMES = {
    b"host",
    b"origin",
    b"sec-fetch-site",
    b"sec-fetch-mode",
    b"sec-fetch-dest",
    b"content-type",
}


def current_url(port, token):
    return f"http://127.0.0.1:{port}/#{token}"


def attack_document(port, token):
    target = f"http://127.0.0.1:{port}"
    return f"""<!doctype html><html><body><p id="result">waiting</p>
<script>
const target = "{target}";
const token = "{token}";
fetch(target + "/api/v1/session/bootstrap", {{
  method: "POST",
  credentials: "include",
  headers: {{"Content-Type": "text/plain"}},
  body: JSON.stringify({{bootstrapToken: token}})
}}).then(() => {{
  document.getElementById("result").textContent = "unexpected response";
}}).catch(() => {{
  document.getElementById("result").textContent = "blocked";
}});
</script></body></html>""".encode()


async def start_attack_server(target_port, token_provider):
    async def handle(reader, writer):
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            lines = raw.split(b"\r\n")
            method, path, _ = lines[0].split(b" ", 2)
            hosts = [line[5:].strip() for line in lines if line.lower().startswith(b"host:")]
            port = writer.get_extra_info("sockname")[1]
            if method == b"GET" and path == b"/attack" and hosts == [f"127.0.0.1:{port}".encode()]:
                body = attack_document(target_port, token_provider())
                status = b"200 OK"
            else:
                body = b"Rejected"
                status = b"400 Bad Request"
            writer.write(
                b"HTTP/1.1 "
                + status
                + b"\r\nContent-Type: text/html; charset=utf-8"
                + b"\r\nCache-Control: no-store"
                + b"\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
            await writer.drain()
        except asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError, ValueError:
            pass
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, limit=16_384)
    return server, server.sockets[0].getsockname()[1]


async def main():
    store = SessionStore()
    audit = SecurityAudit()
    observations = []

    async def capture(scope, receive, send):
        if scope["type"] == "http" and scope["path"] in OBSERVED_PATHS:
            headers = {}
            for name in SAFE_HEADER_NAMES:
                values = [
                    value.decode("ascii", "replace")
                    for key, value in scope["headers"]
                    if key.lower() == name
                ]
                if values:
                    headers[name.decode()] = values
            observations.append(
                {
                    "route": scope["path"],
                    "method": scope["method"],
                    "headers": headers,
                    "has_cookie": any(key.lower() == b"cookie" for key, _ in scope["headers"]),
                    "has_csrf": any(
                        key.lower() == b"x-collatral-csrf" for key, _ in scope["headers"]
                    ),
                }
            )
        await guarded(scope, receive, send)

    guarded = SessionGuard(create_browser_app(store), store, audit=audit)
    server = LocalTransportServer(capture, audit=audit)
    await server.start()
    token = store.issue_bootstrap()
    attack_server, attack_port = await start_attack_server(server.port, lambda: token)
    print(current_url(server.port, token), flush=True)

    try:
        while True:
            command = await asyncio.to_thread(sys.stdin.readline)
            if not command or command.strip() == "stop":
                break
            if command.strip() == "new":
                token = store.issue_bootstrap()
                print(current_url(server.port, token), flush=True)
            elif command.strip() == "attack-info":
                print(
                    json.dumps({"attack_url": f"http://127.0.0.1:{attack_port}/attack"}),
                    flush=True,
                )
    finally:
        store.close()
        attack_server.close()
        await attack_server.wait_closed()
        await server.stop()

    print(
        json.dumps(
            {
                "observations": observations,
                "audit_codes": [record.fields["code"] for record in audit.records],
            },
            separators=(",", ":"),
        ),
        flush=True,
    )


if __name__ == "__main__":
    asyncio.run(main())
