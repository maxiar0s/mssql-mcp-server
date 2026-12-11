"""Local authenticated Streamable HTTP transport for the low-level MCP server."""
import hmac
import os
from contextlib import asynccontextmanager

import uvicorn
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route


def create_http_app(server, token: str, port: int):
    if not token or not token.isascii() or any(c.isspace() for c in token):
        raise ValueError("MCP_AUTH_TOKEN must be a non-empty ASCII token without whitespace")
    expected = ("Bearer " + token).encode("ascii")
    allowed_hosts = [f"127.0.0.1:{port}", f"localhost:{port}"]
    allowed_origins = [f"http://{host}" for host in allowed_hosts]
    manager = StreamableHTTPSessionManager(
        app=server,
        stateless=True,
        json_response=True,
        security_settings=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=allowed_hosts,
            allowed_origins=allowed_origins,
        ),
    )

    @asynccontextmanager
    async def lifespan(_app):
        async with manager.run():
            yield

    # ASGI endpoint, not a Request-to-Response handler: the MCP manager
    # owns the response and can stream directly through ASGI.
    class Endpoint:
        async def __call__(self, scope, receive, send):
            headers = scope.get("headers", [])
            values = [value for key, value in headers if key.lower() == b"authorization"]
            if len(values) != 1 or not hmac.compare_digest(values[0], expected):
                response = PlainTextResponse(
                    "Unauthorized", status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
                await response(scope, receive, send)
                return
            await manager.handle_request(scope, receive, send)

    return Starlette(
        routes=[Route("/mcp", Endpoint(), methods=["POST", "GET", "DELETE"])],
        lifespan=lifespan,
    )


def http_settings():
    host = os.getenv("MCP_HOST", "127.0.0.1")
    if host != "127.0.0.1":
        raise ValueError("MCP_HOST must be 127.0.0.1 for local HTTP")
    port = int(os.getenv("MCP_PORT", "9002"))
    if not 1 <= port <= 65535:
        raise ValueError("MCP_PORT must be between 1 and 65535")
    token = os.getenv("MCP_AUTH_TOKEN", "")
    if not token or not token.isascii() or any(c.isspace() for c in token):
        raise ValueError("MCP_AUTH_TOKEN must be a non-empty ASCII token without whitespace")
    return host, port, token


async def run_http(server, settings):
    host, port, token = settings
    application = create_http_app(server, token, port)
    await uvicorn.Server(uvicorn.Config(
        application, host=host, port=port, log_level="info",
        lifespan="on", proxy_headers=False,
    )).serve()
