"""HTTP boundary: existing routes and explicit public assets only."""
import json
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

from agentsafe import AgentSafeError

from backend.connections.service import ProfileService
from backend.connections.storage import ProfileStore
from backend.http.routes import PUBLIC_ASSETS
from backend.oauth.discovery import discover_provider
from backend.oauth.grants import build_token_request
from backend.oauth.device import build_device_authorization_request
from backend.resources.service import test_api
from backend.resources.oci import test_oci_api
from backend.settings import FRONTEND
from backend.http.provider_routes import handle as handle_provider
from backend.shared.errors import SecretStoreNotInitialized
from backend.shared.transport import send_token_request
from backend.shared.tracing import TokenTrace


class PlaygroundHandler(BaseHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        self.profiles = ProfileService(self.make_profile_store())
        super().__init__(*args, **kwargs)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))

    def make_profile_store(self):
        """Override in isolated tests; real requests use the project-local store."""
        return ProfileStore()

    def serve_asset(self, head=False):
        asset = PUBLIC_ASSETS.get(urlsplit(self.path).path)
        if asset is None:
            if head:
                self.send_response(404)
                self.end_headers()
                return
            return self.send_json(404, {"error": "Not found"})
        relative_path, content_type = asset
        try:
            body = (FRONTEND / relative_path).read_bytes()
        except FileNotFoundError:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def do_HEAD(self):
        return self.serve_asset(head=True)

    def do_GET(self):
        if urlsplit(self.path).path == "/api/providers":
            return handle_provider(self)
        path = urlsplit(self.path).path
        if path == "/api/secrets-status":
            try:
                self.profiles.store.safe()
                return self.send_json(200, {"ready": True})
            except SecretStoreNotInitialized as error:
                return self.send_json(503, {"ready": False, "code": "secrets_not_initialized", "error": str(error)})
            except AgentSafeError as error:
                return self.send_json(503, {"ready": False, "code": "secrets_unavailable", "error": str(error)})
        if path == "/api/profiles":
            try:
                return self.send_json(200, self.profiles.public_profiles())
            except SecretStoreNotInitialized as error:
                return self.send_json(503, {"code": "secrets_not_initialized", "error": str(error)})
            except (AgentSafeError, ValueError) as error:
                return self.send_json(503, {"error": f"Encrypted profile store is unavailable: {error}"})
        return self.serve_asset()

    def do_POST(self):
        if self.path.startswith("/api/providers/"):
            return handle_provider(self)
        if self.path in ("/api/test-api", "/api/test-oci-api"):
            return self.test_api()
        if self.path == "/api/discovery":
            try:
                payload = self.read_body()
                if not isinstance(payload, dict):
                    raise ValueError("A JSON object is required.")
                return self.send_json(200, discover_provider(payload.get("metadataUrl")))
            except (ValueError, UnicodeDecodeError) as error:
                return self.send_json(400, {"error": str(error)})
        if self.path == "/api/profiles":
            try:
                return self.send_json(200, self.profiles.save_profile(self.read_body()))
            except SecretStoreNotInitialized as error:
                return self.send_json(503, {"code": "secrets_not_initialized", "error": str(error)})
            except (ValueError, json.JSONDecodeError, AgentSafeError) as error:
                return self.send_json(400, {"error": str(error)})
        if self.path not in {
            "/api/token",
            "/api/device-authorization",
            "/api/id-token-to-id-jag",
            "/api/id-jag-to-access-token",
            "/api/jwt-to-upst",
            "/api/jwt-to-rpst",
            "/api/jwt-to-oauth",
        }:
            return self.send_json(404, {"error": "Not found"})
        trace = TokenTrace(self.headers.get("X-Playground-Execution")) if self.headers.get("X-Playground-Trace") == "1" else None
        try:
            payload = self.read_body()
            if not isinstance(payload, dict):
                raise ValueError("A JSON object is required.")
            config = self.profiles.resolve_connection(payload, device=self.path == "/api/device-authorization")
            if trace:
                trace.protect(config.get("clientSecret"))
            request = build_device_authorization_request(payload, config) if self.path == "/api/device-authorization" else build_token_request(self.path, payload, config)
            status, result = send_token_request(request, trace, config.get("clientAuth", "basic"))
            self.send_token_result(status, result, trace)
        except SecretStoreNotInitialized as error:
            if trace:
                trace.local_failure("secret_store")
            self.send_token_result(503, {"code": "secrets_not_initialized", "error": str(error)}, trace)
        except (ValueError, OSError, AgentSafeError) as error:
            if trace and trace.provider["outcome"] == "not_sent":
                trace.local_failure("secret_store" if isinstance(error, AgentSafeError) else "local_validation")
            if trace and trace.provider["outcome"] in ("network_error", "invalid_response"):
                message = trace.provider["error"]["message"]
            else:
                message = str(error)
            self.send_token_result(400, {"error": message}, trace)

    def test_api(self):
        observation = TokenTrace(self.headers.get("X-Playground-Execution"), target="API")
        trace = observation if self.headers.get("X-Playground-Trace") == "1" else None
        try:
            action=test_oci_api if self.path=="/api/test-oci-api" else test_api
            result = action(self.read_body(), observation)
            return self.send_token_result(200, result, trace)
        except (ValueError, OSError) as error:
            if observation.provider["outcome"] == "not_sent":
                observation.local_failure()
                status, message = 400, str(error)
            else:
                status = 502
                message = observation.provider.get("error", {}).get("message", "The API request failed.")
            return self.send_token_result(status, {"error": message}, trace)

    def send_token_result(self, status, result, trace):
        # Opt-in envelope keeps trace metadata outside provider JSON and leaves
        # existing API callers' response shape unchanged.
        self.send_json(status, trace.envelope(status, result) if trace else result)

    def do_DELETE(self):
        if not self.path.startswith("/api/profiles/"):
            return self.send_json(404, {"error": "Not found"})
        profile_id = self.path.rsplit("/", 1)[-1]
        try:
            self.send_json(200, self.profiles.delete_profile(profile_id))
        except SecretStoreNotInitialized as error:
            self.send_json(503, {"code": "secrets_not_initialized", "error": str(error)})
        except (AgentSafeError, ValueError) as error:
            self.send_json(400, {"error": str(error)})
