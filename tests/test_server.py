"""Connection/discovery regression checks; no OCI access or real credentials."""
import base64
import copy
import io
import json
import threading
import unittest
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from unittest.mock import patch

from http.server import ThreadingHTTPServer

from agentsafe import KeyNotFoundError
from backend.connections.storage import ProfileStore
from backend.http.handler import PlaygroundHandler
from backend.http.routes import PUBLIC_ASSETS
from backend.oauth import discovery
from backend.shared import transport

METADATA_URL = "https://issuer.example/.well-known/openid-configuration"
DOCUMENT = {
    "issuer": "https://issuer.example",
    "authorization_endpoint": "https://issuer.example/authorize",
    "token_endpoint": "https://issuer.example/token",
    "jwks_uri": "https://issuer.example/keys",
}
CONNECTION = {
    "connectionMode": "discovery",
    "metadataUrl": METADATA_URL,
    "issuer": DOCUMENT["issuer"],
    "authorizationEndpoint": DOCUMENT["authorization_endpoint"],
    "tokenEndpoint": DOCUMENT["token_endpoint"],
    "discoveryLoadedAt": "2026-11-05T00:00:00Z",
    "clientId": "test-client",
    "clientSecret": "synthetic-secret",
    "clientAuth": "body",
    "redirectUri": "http://localhost:5177/",
}


class ProviderResponse:
    status = 200

    def __init__(self, body, url=METADATA_URL):
        self.body = body
        self.url = url

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def read(self, limit=-1):
        return self.body if limit == -1 else self.body[:limit]

    def geturl(self):
        return self.url


class MemoryStore:
    def __init__(self):
        self.entries = {}

    def get(self, key):
        if key not in self.entries:
            raise KeyNotFoundError(key)
        return self.entries[key]

    def set(self, key, value):
        self.entries[key] = value

    def remove(self, key):
        if key not in self.entries:
            raise KeyNotFoundError(key)
        del self.entries[key]


class TestProfileStore(ProfileStore):
    records = []
    memory = MemoryStore()

    def profiles(self):
        return copy.deepcopy(self.records)

    def save_profiles(self, profiles):
        self.records[:] = copy.deepcopy(profiles)

    def safe(self):
        return self.memory


class TestHandler(PlaygroundHandler):
    records = TestProfileStore.records
    memory = TestProfileStore.memory

    def make_profile_store(self):
        return TestProfileStore()

    def log_message(self, *args):
        pass


class RelayTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.http = ThreadingHTTPServer(("127.0.0.1", 0), TestHandler)
        cls.worker = threading.Thread(target=cls.http.serve_forever, daemon=True)
        cls.worker.start()
        cls.base = "http://127.0.0.1:" + str(cls.http.server_port)

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.http.server_close()
        cls.worker.join()

    def setUp(self):
        TestHandler.records.clear()
        TestHandler.memory.entries.clear()

    def call(self, path, payload=None, method=None, headers=None):
        request = Request(
            self.base + path,
            data=json.dumps(payload).encode() if payload is not None else None,
            headers={key:value for key,value in {"Content-Type":"application/json", "Origin":self.base, **(headers or {})}.items() if value is not None},
            method=method or ("POST" if payload is not None else "GET"),
        )
        try:
            response = urlopen(request, timeout=3)
        except HTTPError as error:
            response = error
        with response:
            raw = response.read()
            return response.status, json.loads(raw) if raw and raw.startswith((b"{", b"[")) else raw

    def save(self, **changes):
        return self.call("/api/profiles", {**CONNECTION, "id": "test-profile", "name": "Test connection", **changes})


class ConnectionTests(RelayTestCase):
    def test_discovery_does_not_need_agent_safe(self):
        with patch.object(discovery, "build_opener") as opener, patch.object(TestProfileStore, "safe", side_effect=AssertionError("Discovery accessed KMS")):
            opener.return_value.open.return_value = ProviderResponse(json.dumps(DOCUMENT).encode())
            status, body = self.call("/api/discovery", {"metadataUrl": METADATA_URL})
        self.assertEqual(status, 200)
        self.assertEqual(body["tokenEndpoint"], DOCUMENT["token_endpoint"])
        self.assertEqual(body["metadataUrl"], METADATA_URL)
        self.assertNotIn("jwks_uri", body)
        self.assertIn("discoveryLoadedAt", body)

    def test_idcs_shared_issuer_and_relative_endpoints(self):
        document = {
            "issuer": "https://identity.oraclecloud.com/",
            "authorization_endpoint": "/oauth2/v1/authorize",
            "token_endpoint": "/oauth2/v1/token",
        }
        with patch.object(discovery, "build_opener") as opener:
            opener.return_value.open.return_value = ProviderResponse(json.dumps(document).encode())
            status, body = self.call("/api/discovery", {"metadataUrl": METADATA_URL})
        self.assertEqual(status, 200)
        self.assertEqual(body["issuer"], "https://identity.oraclecloud.com/")
        self.assertEqual(body["authorizationEndpoint"], "https://issuer.example/oauth2/v1/authorize")
        self.assertEqual(body["tokenEndpoint"], "https://issuer.example/oauth2/v1/token")

    def test_invalid_discovery_urls_never_make_network_requests(self):
        with patch.object(discovery, "build_opener") as opener:
            for url in ("http://issuer.example/config", "https://user:pass@issuer.example/config", "https://issuer.example/config#fragment", None):
                with self.subTest(url=url):
                    status, body = self.call("/api/discovery", {"metadataUrl": url})
                    self.assertEqual(status, 400)
            opener.assert_not_called()

    def test_discovery_rejects_non_object_input(self):
        self.assertEqual(self.call("/api/discovery", [METADATA_URL])[0], 400)

    def test_discovery_validates_response(self):
        documents = [
            [],
            {},
            {**DOCUMENT, "token_endpoint": "http://issuer.example/token"},
            {**DOCUMENT, "authorization_endpoint": None},
            {**DOCUMENT, "issuer": "https://issuer.example?bad=true"},
            {**DOCUMENT, "issuer": "http://invalid.example"},
        ]
        with patch.object(discovery, "build_opener") as opener:
            for document in documents:
                with self.subTest(document=document):
                    opener.return_value.open.return_value = ProviderResponse(json.dumps(document).encode())
                    self.assertEqual(self.call("/api/discovery", {"metadataUrl": METADATA_URL})[0], 400)

    def test_missing_issuer_identifies_the_document_field(self):
        document = {key: value for key, value in DOCUMENT.items() if key != "issuer"}
        with patch.object(discovery, "build_opener") as opener:
            opener.return_value.open.return_value = ProviderResponse(json.dumps(document).encode())
            status, body = self.call("/api/discovery", {"metadataUrl": METADATA_URL})
        self.assertEqual(status, 400)
        self.assertIn("downloaded JSON", body["error"])
        self.assertIn("issuer", body["error"])
        self.assertIn("/.well-known/openid-configuration", body["error"])

    def test_non_string_issuer_has_specific_error(self):
        with patch.object(discovery, "build_opener") as opener:
            opener.return_value.open.return_value = ProviderResponse(json.dumps({**DOCUMENT, "issuer": {}}).encode())
            status, body = self.call("/api/discovery", {"metadataUrl": METADATA_URL})
        self.assertEqual(status, 400)
        self.assertIn("field 'issuer' must be a string", body["error"])

    def test_discovery_invalid_json_and_size_limit(self):
        with patch.object(discovery, "build_opener") as opener:
            for raw in (b"<html>error</html>", b"x" * (1024 * 1024 + 1)):
                opener.return_value.open.return_value = ProviderResponse(raw)
                self.assertEqual(self.call("/api/discovery", {"metadataUrl": METADATA_URL})[0], 400)

    def test_discovery_network_errors_are_clear(self):
        with patch.object(discovery, "build_opener") as opener:
            opener.return_value.open.side_effect = URLError("synthetic timeout")
            status, body = self.call("/api/discovery", {"metadataUrl": METADATA_URL})
        self.assertEqual(status, 400)
        self.assertIn("Could not reach", body["error"])

    def test_discovery_http_error_body_is_not_forwarded(self):
        with patch.object(discovery, "build_opener") as opener:
            opener.return_value.open.side_effect = HTTPError(METADATA_URL, 403, "Forbidden", {}, io.BytesIO(b"do-not-forward-this"))
            status, body = self.call("/api/discovery", {"metadataUrl": METADATA_URL})
        self.assertEqual(status, 400)
        self.assertIn("HTTP 403", body["error"])
        self.assertNotIn("do-not-forward", json.dumps(body))

    def test_discovery_redirect_cannot_downgrade_https(self):
        handler = discovery.HTTPSDiscoveryRedirect()
        with self.assertRaises(ValueError):
            handler.redirect_request(Request(METADATA_URL), None, 302, "Found", {}, "http://issuer.example/config")

    def test_saved_snapshot_round_trips_without_secret_or_flow_settings(self):
        status, saved = self.save(customScopes="never-persist", nonce="never-persist")
        self.assertEqual(status, 200)
        self.assertNotIn("clientSecret", saved)
        self.assertTrue(saved["hasClientSecret"])
        with patch.object(discovery, "build_opener", side_effect=AssertionError("Profile load fetched metadata")):
            status, profiles = self.call("/api/profiles")
        self.assertEqual(status, 200)
        self.assertEqual(profiles[0]["metadataUrl"], METADATA_URL)
        self.assertEqual(profiles[0]["clientAuth"], "body")
        self.assertNotIn("clientSecret", profiles[0])
        self.assertNotIn("customScopes", profiles[0])
        stored = json.loads(TestHandler.memory.entries["oauth-profile:test-profile"])
        self.assertEqual(stored["clientSecret"], "synthetic-secret")
        self.assertNotIn("nonce", stored)
        self.assertEqual(set(TestHandler.records[0]), {"id", "name", "updatedAt"})

    def test_blank_secret_retains_saved_secret_on_update(self):
        self.save()
        self.save(clientSecret="", name="Renamed")
        stored = json.loads(TestHandler.memory.entries["oauth-profile:test-profile"])
        self.assertEqual(stored["clientSecret"], "synthetic-secret")

    def test_manual_profile_needs_no_discovery(self):
        status, _ = self.save(connectionMode="manual", metadataUrl="", issuer="", discoveryLoadedAt="", authorizationEndpoint="")
        self.assertEqual(status, 200)

    def test_discovery_profile_must_have_loaded_snapshot(self):
        self.assertEqual(self.save(discoveryLoadedAt="")[0], 400)

    def test_live_fields_and_saved_secret_are_used_for_exchange(self):
        self.save()
        payload = {**CONNECTION, "clientSecret": "", "clientAuth": "basic", "profileId": "test-profile", "params": {"grant_type": "client_credentials"}}
        with patch.object(transport, "urlopen", return_value=ProviderResponse(b'{"access_token":"synthetic-access"}')) as provider:
            status, _ = self.call("/api/token", payload)
        self.assertEqual(status, 200)
        request = provider.call_args.args[0]
        expected = base64.b64encode(b"test-client:synthetic-secret").decode()
        self.assertEqual(request.get_header("Authorization"), "Basic " + expected)

    def test_changed_endpoint_requires_reentering_saved_secret(self):
        self.save()
        payload = {**CONNECTION, "clientSecret": "", "tokenEndpoint": "https://other.example/token", "profileId": "test-profile", "params": {}}
        with patch.object(transport, "urlopen") as provider:
            status, body = self.call("/api/token", payload)
        self.assertEqual(status, 400)
        self.assertIn("Enter the client secret again", body["error"])
        provider.assert_not_called()

    def test_unsaved_manual_exchange_uses_visible_endpoint(self):
        payload = {**CONNECTION, "profileId": "", "tokenEndpoint": "https://other.example/token", "params": {"grant_type": "client_credentials"}}
        with patch.object(transport, "urlopen", return_value=ProviderResponse(b'{"access_token":"synthetic-access"}')) as provider, patch.object(TestProfileStore, "safe", side_effect=AssertionError("Unsaved flow accessed KMS")):
            self.assertEqual(self.call("/api/token", payload)[0], 200)
        self.assertEqual(provider.call_args.args[0].full_url, payload["tokenEndpoint"])

    def test_public_client_never_sends_secret(self):
        self.save()
        payload = {**CONNECTION, "clientSecret": "", "clientAuth": "none", "profileId": "test-profile", "params": {"grant_type": "client_credentials"}}
        with patch.object(transport, "urlopen", return_value=ProviderResponse(b'{"access_token":"synthetic-access"}')) as provider:
            self.assertEqual(self.call("/api/token", payload)[0], 200)
        request = provider.call_args.args[0]
        self.assertIsNone(request.get_header("Authorization"))
        self.assertNotIn(b"client_secret", request.data)
        self.assertIn(b"client_id=test-client", request.data)

    def test_all_grants_share_connection_and_correct_parameters(self):
        for route, params, expected in [
            ("/api/token", {"params": {"grant_type": "authorization_code", "code": "synthetic-code", "code_verifier": "synthetic-verifier"}}, b"grant_type=authorization_code"),
            ("/api/id-token-to-id-jag", {"idToken": "synthetic-id", "audience": "https://target.example", "resource": "https://resource.example", "scope": "read"}, b"subject_token=synthetic-id"),
            ("/api/id-jag-to-access-token", {"idJagToken": "synthetic-jag", "scope": "read"}, b"assertion=synthetic-jag"),
        ]:
            with self.subTest(route=route), patch.object(transport, "urlopen", return_value=ProviderResponse(b'{"access_token":"synthetic-access"}')) as provider:
                self.assertEqual(self.call(route, {**CONNECTION, **params})[0], 200)
                self.assertIn(expected, provider.call_args.args[0].data)
                self.assertEqual(provider.call_args.args[0].full_url, CONNECTION["tokenEndpoint"])

    def test_id_jag_rejects_invalid_audience_types_or_multiple_identifiers(self):
        for audience in (None, False, 123, {}, ["https://one.example", "https://two.example"], "one two"):
            with self.subTest(audience=audience), patch.object(transport, "urlopen") as provider:
                status, body = self.call("/api/id-token-to-id-jag", {**CONNECTION, "idToken": "synthetic-id", "audience": audience})
                self.assertEqual(status, 400)
                provider.assert_not_called()

    def test_id_jag_omits_missing_or_blank_audience_from_actual_provider_request(self):
        from urllib.parse import parse_qs
        for extra in ({}, {"audience":""}, {"audience":"  \t "}):
            with self.subTest(extra=extra), patch.object(transport,"urlopen",return_value=ProviderResponse(b'{"access_token":"synthetic-jag"}')) as provider:
                status,_=self.call("/api/id-token-to-id-jag",{**CONNECTION,"idToken":"synthetic-id","scope":"api.read","resource":"https://api.example/",**extra})
                self.assertEqual(status,200)
                params=parse_qs(provider.call_args.args[0].data.decode(),keep_blank_values=True)
                self.assertNotIn("audience",params)
                self.assertEqual(params["subject_token"],["synthetic-id"])
                self.assertEqual(params["resource"],["https://api.example/"])
                self.assertEqual(params["scope"],["api.read"])

    def test_id_jag_audience_is_form_encoded_and_optional_empty_fields_are_omitted(self):
        from urllib.parse import parse_qs
        for audience in ("https://target.example/", "urn:example:target"):
            with self.subTest(audience=audience), patch.object(transport, "urlopen", return_value=ProviderResponse(b'{"access_token":"synthetic-jag"}')) as provider:
                status, _ = self.call("/api/id-token-to-id-jag", {**CONNECTION, "idToken": "synthetic-id", "audience": audience, "scope": "", "resource": ""})
                self.assertEqual(status, 200)
                params = parse_qs(provider.call_args.args[0].data.decode(), keep_blank_values=True)
                self.assertEqual(params["audience"], [audience])
                self.assertEqual(params["grant_type"], ["urn:ietf:params:oauth:grant-type:token-exchange"])
                self.assertNotIn("resource", params)
                self.assertNotIn("scope", params)

    def test_independent_exchange_profiles_resolve_only_the_selected_credentials(self):
        from urllib.parse import parse_qs
        for role in ("source", "target"):
            status, _ = self.call("/api/profiles", {**CONNECTION, "id": role, "name": role, "clientId": role + "-client", "clientSecret": role + "-secret", "tokenEndpoint": "https://" + role + ".example/token"})
            self.assertEqual(status, 200)
        for role, route, inputs in (
            ("source", "/api/id-token-to-id-jag", {"idToken": "synthetic-id", "audience": "https://target.example/"}),
            ("target", "/api/id-jag-to-access-token", {"idJagToken": "synthetic-jag"}),
        ):
            with self.subTest(role=role), patch.object(transport, "urlopen", return_value=ProviderResponse(b'{"access_token":"synthetic-result"}')) as provider:
                self.assertEqual(self.call(route, {"profileId": role, **inputs})[0], 200)
                request = provider.call_args.args[0]
                params = parse_qs(request.data.decode())
                self.assertEqual(request.full_url, "https://" + role + ".example/token")
                self.assertEqual(params["client_id"], [role + "-client"])
                self.assertEqual(params["client_secret"], [role + "-secret"])

    def test_authorization_code_pkce_variants_keep_client_auth_independent(self):
        from urllib.parse import parse_qs
        for pkce in (False, True):
            for authentication in ("none", "basic", "body"):
                params = {"grant_type": "authorization_code", "code": "synthetic-code", "redirect_uri": CONNECTION["redirectUri"]}
                if pkce:
                    params["code_verifier"] = "synthetic-verifier"
                with self.subTest(pkce=pkce, authentication=authentication), patch.object(transport, "urlopen", return_value=ProviderResponse(b'{"access_token":"synthetic-access"}')) as provider:
                    self.assertEqual(self.call("/api/token", {**CONNECTION, "clientAuth": authentication, "params": params})[0], 200)
                request = provider.call_args.args[0]
                form = parse_qs(request.data.decode())
                self.assertEqual("code_verifier" in form, pkce)
                if pkce:
                    self.assertEqual(form["code_verifier"], ["synthetic-verifier"])
                self.assertEqual(request.get_header("Authorization") is not None, authentication == "basic")
                self.assertEqual("client_secret" in form, authentication == "body")
                self.assertEqual("client_id" in form, authentication != "basic")

    def test_project_files_are_not_served(self):
        for path in ("/server.py", "/profiles.json", "/appconfig", "/.agentsafe/config", "/requirements.txt", "/README.md", "/.venv-oauthplayground/pyvenv.cfg",
                     "/backend/connections/storage.py", "/backend/http/routes.py", "/frontend/index.html",
                     "/tests/test_server.py", "/ARCHITECTURE.md", "/js/not-public.js", "/js/app.js.map",
                     "/js/../server.py", "/js/%2e%2e/server.py", "/styles/../../appconfig", "/js/",
                     "/work/mockups/oauth-workspace.html"):
            for method in ("GET", "HEAD"):
                with self.subTest(path=path, method=method):
                    self.assertEqual(self.call(path, method=method)[0], 404)

    def test_public_assets_have_correct_content_types_and_head_lengths(self):
        for route, (_, content_type) in PUBLIC_ASSETS.items():
            with self.subTest(route=route):
                with urlopen(self.base + route + "?cache=test", timeout=3) as response:
                    body = response.read()
                    self.assertEqual(response.status, 200)
                    self.assertEqual(response.headers["Content-Type"], content_type)
                    self.assertEqual(response.headers["Cache-Control"], "no-store")
                    self.assertEqual(len(body), int(response.headers["Content-Length"]))
                with urlopen(Request(self.base + route, method="HEAD"), timeout=3) as response:
                    self.assertEqual(response.status, 200)
                    self.assertEqual(response.read(), b"")
                    self.assertEqual(int(response.headers["Content-Length"]), len(body))

    def test_provider_errors_and_non_json_responses_are_preserved(self):
        cases = [
            (ProviderResponse(b"opaque provider response"), 200, {"raw": "opaque provider response"}),
            (HTTPError(CONNECTION["tokenEndpoint"], 401, "Unauthorized", {},
                       io.BytesIO(b'{"error":"invalid_client"}')), 401, {"error": "invalid_client"}),
            (HTTPError(CONNECTION["tokenEndpoint"], 502, "Bad Gateway", {},
                       io.BytesIO(b"upstream unavailable")), 502, {"raw": "upstream unavailable"}),
        ]
        for response, expected_status, expected_body in cases:
            with self.subTest(status=expected_status):
                effect = {"side_effect": response} if isinstance(response, Exception) else {"return_value": response}
                with patch.object(transport, "urlopen", **effect):
                    status, body = self.call("/api/token", {**CONNECTION, "params": {"grant_type": "client_credentials"}})
                self.assertEqual(status, expected_status)
                self.assertEqual(body, expected_body)

    def test_profile_delete_removes_index_and_encrypted_configuration(self):
        self.save()
        self.assertEqual(self.call("/api/profiles/test-profile", method="DELETE"), (200, {"deleted": "test-profile"}))
        self.assertEqual(TestHandler.records, [])
        self.assertEqual(TestHandler.memory.entries, {})

    def test_app_shell_is_served(self):
        status, body = self.call("/")
        self.assertEqual(status, 200)
        self.assertIn(b"OpenID configuration URL", body)


if __name__ == "__main__":
    unittest.main()
