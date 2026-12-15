"""Per-request, sanitized observations. Never persist or log request credentials."""
import re
from time import perf_counter
from urllib.parse import parse_qsl, quote, quote_plus, urlencode, urlsplit, urlunsplit
from uuid import uuid4

SENSITIVE = re.compile(r"secret|token|authorization|verifier|code|nonce|assertion|password|private.?key", re.I)
PUBLIC_TOKEN_TYPES = frozenset({
    "jwt", "urn:oci:token-type:oci-upst", "urn:oci:token-type:oci-rpst",
    "urn:ietf:params:oauth:token-type:id-jag",
    *["urn:ietf:params:oauth:token-type:" + name for name in
      ("access_token", "id_token", "jwt", "refresh_token", "saml1", "saml2")],
})


def public_token_type(key, value):
    return key.lower() in {"requested_token_type", "subject_token_type"} and isinstance(value, str) and value in PUBLIC_TOKEN_TYPES


RESPONSE_HEADERS = ("Content-Type", "Cache-Control", "Pragma", "WWW-Authenticate", "Retry-After", "X-Request-ID", "opc-request-id", "Location", "ETag", "Last-Modified", "Allow", "Content-Length")


class TokenTrace:
    def __init__(self, execution_id, target="IdP"):
        self.target = target
        self.id = execution_id if re.fullmatch(r"[A-Za-z0-9-]{1,80}", execution_id or "") else str(uuid4())
        self.provider = {"outcome": "not_sent", "request": None, "response": None, "durationMs": None}
        self._private = set()
        self._started = None

    def protect(self, *values):
        for value in values:
            if isinstance(value, str) and value:
                self._private.update((value, quote(value, safe=""), quote_plus(value)))

    def _text(self, value):
        for private in sorted(self._private, key=len, reverse=True):
            value = value.replace(private, "[redacted]")
        return value[:12000] + ("… [truncated]" if len(value) > 12000 else "")

    def clean_url(self, value):
        try:
            parts = urlsplit(value)
            query = [(key, "[redacted]" if SENSITIVE.search(key) and not public_token_type(key,item) else self._text(item))
                     for key, item in parse_qsl(parts.query, keep_blank_values=True)]
            netloc = "[redacted]@" + parts.netloc.rsplit("@", 1)[-1] if parts.username or parts.password else parts.netloc
            return self._text(urlunsplit((parts.scheme, netloc, parts.path, urlencode(query), "")))
        except ValueError:
            return "[invalid URL]"

    def clean(self, value, key="", depth=0):
        if depth > 10:
            return "[truncated]"
        if SENSITIVE.search(key) and not key.lower().endswith("endpoint") and not public_token_type(key,value):
            return "[redacted]" if value is not None else None
        if isinstance(value, dict):
            result = {self._text(str(k)): self.clean(v, str(k), depth + 1) for k, v in list(value.items())[:100]}
            if len(value) > 100:
                result["_truncated"] = True
            return result
        if isinstance(value, list):
            return [self.clean(item, depth=depth + 1) for item in value[:100]]
        if isinstance(value, str):
            return self.clean_url(value) if key.lower() in ("url", "location") or key.lower().endswith("endpoint") else self._text(value)
        return value

    def start(self, request, authentication):
        for key, value in parse_qsl(urlsplit(request.full_url).query, keep_blank_values=True):
            if SENSITIVE.search(key) and not public_token_type(key,value):
                self.protect(value)
        parameters = {}
        for key, value in parse_qsl((request.data or b"").decode(), keep_blank_values=True):
            if SENSITIVE.search(key) and not public_token_type(key,value):
                self.protect(value)
            if key in parameters:
                previous = parameters[key]
                parameters[key] = (previous if isinstance(previous, list) else [previous]) + [value]
            else:
                parameters[key] = value
        headers = dict(request.header_items())
        for key, value in headers.items():
            if key.lower() == "authorization":
                self.protect(value, value.partition(" ")[2])
        self.provider.update({
            "outcome": "pending",
            "authentication": self.clean(authentication),
            "request": self.clean({"method": request.get_method(), "url": request.full_url,
                                   "headers": headers, "parameters": parameters}),
        })
        self._started = perf_counter()

    def received(self, response):
        headers = getattr(response, "headers", None)
        selected = {key: headers.get(key) for key in RESPONSE_HEADERS if headers and headers.get(key) is not None}
        self.provider["response"] = {"status": response.status, "headers": self.clean(selected)}

    def _stop(self):
        if self._started is not None:
            self.provider["durationMs"] = round((perf_counter() - self._started) * 1000, 2)

    def finish(self, status, body):
        if isinstance(body, dict):
            self.protect(body.get("device_code"), body.get("user_code"))
        self._stop()
        self.provider["outcome"] = "success" if 200 <= status < 300 else "http_error"
        self.provider["response"]["body"] = self.clean(body)

    def fail(self):
        self._stop()
        received = self.provider["response"] is not None
        self.provider.update({
            "outcome": "invalid_response" if received else "network_error",
            "error": {"message": f"The {self.target} response could not be read." if received else f"No {self.target} response was received; the connection failed or timed out."},
        })

    def local_failure(self, category="local_validation"):
        self.provider["error"] = {"category": category, "message": f"The local relay stopped the request before contacting the {self.target}."}

    def envelope(self, status, body):
        return {"playgroundTrace": {"version": 1, "id": self.id, "provider": self.provider},
                "result": {"status": status, "body": body}}
