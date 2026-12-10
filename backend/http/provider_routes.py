"""Same-origin/CSRF protected administration routes, separate from token APIs."""
import json
import secrets
from urllib.parse import urlsplit
from backend.providers.service import ProviderService
from backend.providers.errors import ProviderError

SERVICE = ProviderService()
CSRF = secrets.token_urlsafe(32)
MAX_BODY = 65536

def boundary(handler, write=False):
    host = handler.headers.get("Host","")
    try:
        url = urlsplit("http://"+host)
        valid = url.hostname in ("127.0.0.1","localhost") and url.port == handler.server.server_port and url.netloc == host
    except ValueError:
        valid = False
    if not valid:
        raise ProviderError("Administrative requests require the local loopback host.",403)
    if write:
        if handler.headers.get("Origin") != "http://"+host:
            raise ProviderError("Administrative requests require the app's exact origin.",403)
        if handler.headers.get("Sec-Fetch-Site") not in (None,"same-origin"):
            raise ProviderError("Cross-site administrative requests are not allowed.",403)
        if not secrets.compare_digest(handler.headers.get("X-Playground-Admin",""),CSRF):
            raise ProviderError("Reload the provider tools before making an administrative request.",403)
        if handler.headers.get_content_type() != "application/json":
            raise ProviderError("Administrative requests require application/json.",415)

def handle(handler):
    path = urlsplit(handler.path).path
    try:
        boundary(handler,write=handler.command == "POST")
        if handler.command == "GET" and path == "/api/providers":
            return handler.send_json(200,{"providers":SERVICE.descriptors(),"csrfToken":CSRF})
        actions = {"/api/providers/read":SERVICE.read,
                   "/api/providers/prepare":SERVICE.prepare,
                   "/api/providers/apply":SERVICE.apply}
        if handler.command != "POST" or path not in actions or handler.path != path:
            return handler.send_json(404,{"error":"Unknown provider route."})
        try:
            length = int(handler.headers.get("Content-Length","0"))
            if not 0 < length <= MAX_BODY:
                raise ProviderError("Administrative request is empty or too large.",413)
            payload = json.loads(handler.rfile.read(length))
        except (ValueError, UnicodeDecodeError):
            raise ProviderError("Invalid administrative JSON request.") from None
        return handler.send_json(200,actions[path](payload))
    except ProviderError as error:
        return handler.send_json(error.status,error.public())
