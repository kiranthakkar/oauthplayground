"""Device authorization request/discovery/profile checks without real IdP/KMS."""
import io
import json
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs
from unittest.mock import patch

from backend.oauth import discovery
from backend.shared import transport
from test_server import CONNECTION, DOCUMENT, METADATA_URL, ProviderResponse, RelayTestCase, TestHandler, TestProfileStore

DEVICE_ENDPOINT = "https://issuer.example/device"
CODES = {"device_code": "private-device-code", "user_code": "ABCD-EFGH",
         "verification_uri": "https://issuer.example/verify",
         "verification_uri_complete": "https://issuer.example/verify?user_code=ABCD-EFGH",
         "expires_in": 300, "interval": 5}


class DeviceTests(RelayTestCase):
    def start_device(self, changes=None, traced=True):
        return self.call("/api/device-authorization", {
            **CONNECTION, "deviceAuthorizationEndpoint": DEVICE_ENDPOINT,
            "scopes": "openid api.read", **(changes or {})
        }, headers={"X-Playground-Trace": "1", "X-Playground-Execution": "device-execution"} if traced else {})

    def response(self, body=None):
        response = ProviderResponse(json.dumps(CODES if body is None else body).encode(), url=DEVICE_ENDPOINT)
        response.headers = {"Content-Type": "application/json"}
        return response

    def test_discovery_device_endpoint_is_optional_and_relative_paths_resolve(self):
        for endpoint, expected in ((None, ""), ("/device", DEVICE_ENDPOINT), (DEVICE_ENDPOINT, DEVICE_ENDPOINT)):
            document = {**DOCUMENT}
            if endpoint is not None:
                document["device_authorization_endpoint"] = endpoint
            with self.subTest(endpoint=endpoint), patch.object(discovery, "build_opener") as opener:
                opener.return_value.open.return_value = ProviderResponse(json.dumps(document).encode())
                status, body = self.call("/api/discovery", {"metadataUrl": METADATA_URL})
            self.assertEqual(status, 200)
            self.assertEqual(body["deviceAuthorizationEndpoint"], expected)
        with patch.object(discovery, "build_opener") as opener:
            opener.return_value.open.return_value = ProviderResponse(json.dumps({**DOCUMENT, "device_authorization_endpoint": "http://unsafe.example/device"}).encode())
            self.assertEqual(self.call("/api/discovery", {"metadataUrl": METADATA_URL})[0], 400)

    def test_device_endpoint_is_encrypted_and_older_profiles_remain_readable(self):
        status, saved = self.save(deviceAuthorizationEndpoint=DEVICE_ENDPOINT)
        self.assertEqual(status, 200)
        self.assertEqual(saved["deviceAuthorizationEndpoint"], DEVICE_ENDPOINT)
        self.assertNotIn("deviceAuthorizationEndpoint", TestHandler.records[0])
        blob = json.loads(TestHandler.memory.entries["oauth-profile:test-profile"])
        self.assertEqual(blob["deviceAuthorizationEndpoint"], DEVICE_ENDPOINT)
        self.assertEqual(self.call("/api/profiles")[1][0]["deviceAuthorizationEndpoint"], DEVICE_ENDPOINT)
        self.assertNotIn("clientSecret", self.call("/api/profiles")[1][0])
        del blob["deviceAuthorizationEndpoint"]
        TestHandler.memory.entries["oauth-profile:test-profile"] = json.dumps(blob)
        self.assertEqual(self.call("/api/profiles")[0], 200)
        self.assertEqual(self.save(deviceAuthorizationEndpoint="http://unsafe.example")[0], 400)

    def test_device_request_uses_only_standard_scope_and_selected_client_auth(self):
        for authentication in ("none", "basic", "body"):
            with self.subTest(authentication=authentication), patch.object(transport, "urlopen", return_value=self.response()) as provider:
                status, envelope = self.start_device({"clientAuth": authentication, "params": {"code_verifier": "must-not-send"}, "nonce": "must-not-send"})
            self.assertEqual(status, 200)
            request = provider.call_args.args[0]
            form = parse_qs(request.data.decode())
            self.assertEqual(request.full_url, DEVICE_ENDPOINT)
            self.assertEqual(request.get_method(), "POST")
            self.assertEqual(form["scope"], ["openid api.read"])
            self.assertNotIn("code_verifier", form)
            self.assertNotIn("grant_type", form)
            self.assertNotIn("response_type", form)
            self.assertNotIn("nonce", form)
            self.assertEqual(request.get_header("Authorization") is not None, authentication == "basic")
            self.assertEqual("client_secret" in form, authentication == "body")
            self.assertEqual(form["client_id"], [CONNECTION["clientId"]])
            self.assertEqual(envelope["result"]["body"]["device_code"], CODES["device_code"])
            self.assertEqual(envelope["playgroundTrace"]["provider"]["request"]["url"], DEVICE_ENDPOINT)

    def test_unsaved_device_request_does_not_require_agent_safe(self):
        with patch.object(TestProfileStore, "safe", side_effect=AssertionError("Unsaved device request accessed KMS")), patch.object(transport, "urlopen", return_value=self.response()):
            self.assertEqual(self.start_device(traced=False)[1]["user_code"], CODES["user_code"])

    def test_invalid_device_endpoint_scopes_and_client_are_not_dispatched(self):
        with patch.object(transport, "urlopen", side_effect=AssertionError("Invalid device request dispatched")):
            for changes in ({"deviceAuthorizationEndpoint": ""}, {"deviceAuthorizationEndpoint": "http://unsafe.example"}, {"deviceAuthorizationEndpoint": "https://u:p@issuer.example/device"}, {"clientId": ""}, {"scopes": []}):
                with self.subTest(changes=changes):
                    status, envelope = self.start_device(changes)
                    self.assertEqual(status, 400)
                    self.assertEqual(envelope["playgroundTrace"]["provider"]["outcome"], "not_sent")

    def test_changing_device_endpoint_requires_reentering_saved_secret(self):
        self.save(deviceAuthorizationEndpoint=DEVICE_ENDPOINT)
        with patch.object(transport, "urlopen", side_effect=AssertionError("Saved secret leaked")):
            status, envelope = self.start_device({"profileId": "test-profile", "clientSecret": "", "deviceAuthorizationEndpoint": "https://different.example/device"})
        self.assertEqual(status, 400)
        self.assertIn("Enter the client secret again", envelope["result"]["body"]["error"])
        with patch.object(transport, "urlopen", return_value=self.response()):
            self.assertEqual(self.start_device({"profileId": "test-profile", "clientSecret": ""})[0], 200)

    def test_device_codes_and_complete_verification_url_are_redacted_in_trace(self):
        with patch.object(transport, "urlopen", return_value=self.response()):
            status, envelope = self.start_device()
        self.assertEqual(status, 200)
        observed = envelope["playgroundTrace"]["provider"]
        for private in (CODES["device_code"], CODES["user_code"], CONNECTION["clientSecret"]):
            self.assertNotIn(private, json.dumps(observed))
        self.assertEqual(observed["response"]["body"]["device_code"], "[redacted]")
        self.assertEqual(observed["response"]["body"]["user_code"], "[redacted]")

    def test_polling_uses_token_endpoint_and_standard_device_grant(self):
        params = {"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "device_code": CODES["device_code"]}
        for authentication in ("none", "basic", "body"):
            with self.subTest(authentication=authentication), patch.object(transport, "urlopen", return_value=self.response({"access_token": "device-access"})) as provider:
                status, envelope = self.call("/api/token", {**CONNECTION, "clientAuth": authentication, "params": params},
                                             headers={"X-Playground-Trace": "1", "X-Playground-Execution": "device-poll"})
            request = provider.call_args.args[0]
            self.assertEqual(status, 200)
            self.assertEqual(request.full_url, CONNECTION["tokenEndpoint"])
            form = parse_qs(request.data.decode())
            self.assertEqual(form["grant_type"], [params["grant_type"]])
            self.assertEqual(form["device_code"], [CODES["device_code"]])
            self.assertNotIn("code_verifier", form)
            self.assertNotIn(CODES["device_code"], json.dumps(envelope["playgroundTrace"]))

    def test_device_errors_and_network_failures_have_observed_trace_outcomes(self):
        with patch.object(transport, "urlopen", side_effect=HTTPError(DEVICE_ENDPOINT, 400, "Bad Request", {"Content-Type": "application/json"}, io.BytesIO(b'{"error":"unauthorized_client"}'))):
            status, envelope = self.start_device()
        self.assertEqual(status, 400)
        self.assertEqual(envelope["result"]["body"]["error"], "unauthorized_client")
        self.assertEqual(envelope["playgroundTrace"]["provider"]["outcome"], "http_error")
        with patch.object(transport, "urlopen", side_effect=URLError("sensitive failure")):
            status, envelope = self.start_device()
        self.assertEqual(status, 400)
        self.assertEqual(envelope["playgroundTrace"]["provider"]["outcome"], "network_error")
        self.assertNotIn("sensitive failure", json.dumps(envelope))

    def test_optional_device_parameters_are_form_encoded_and_observed(self):
        extras = {"response_type": "device_code", "audience": "https://api.example/?a=b&c=d", "custom.empty": ""}
        for authentication in ("none", "basic", "body"):
            with self.subTest(authentication=authentication), patch.object(transport, "urlopen", return_value=self.response()) as provider:
                status, envelope = self.start_device({"deviceParameters": extras, "clientAuth": authentication})
            self.assertEqual(status, 200)
            request = provider.call_args.args[0]
            form = parse_qs(request.data.decode(), keep_blank_values=True)
            for key, value in extras.items():
                self.assertEqual(form[key], [value])
                self.assertEqual(envelope["playgroundTrace"]["provider"]["request"]["parameters"][key], value)
            self.assertEqual(form["scope"], ["openid api.read"])
            self.assertEqual(form["client_id"], [CONNECTION["clientId"]])
            self.assertEqual(request.get_header("Authorization") is not None, authentication == "basic")
            self.assertEqual("client_secret" in form, authentication == "body")

    def test_device_parameter_overrides_and_invalid_types_are_not_dispatched(self):
        invalid = [None, [], "response_type=device_code", {"response_type": 123}, {"bad key": "value"}]
        invalid += [{key: "blocked"} for key in ("scope", "SCOPE", "client_id", "client_secret", "client_assertion", "grant_type", "device_code", "code_verifier", "redirect_uri")]
        with patch.object(transport, "urlopen", side_effect=AssertionError("Invalid extras dispatched")):
            for extras in invalid:
                with self.subTest(extras=extras):
                    status, envelope = self.start_device({"deviceParameters": extras})
                    self.assertEqual(status, 400)
                    self.assertEqual(envelope["playgroundTrace"]["provider"]["outcome"], "not_sent")

    def test_sensitive_device_extras_remain_redacted_in_actual_request_trace(self):
        with patch.object(transport, "urlopen", return_value=self.response()) as provider:
            status, envelope = self.start_device({"deviceParameters": {"response_type": "device_code", "vendor_token_hint": "private-extra-value"}})
        self.assertEqual(status, 200)
        form = parse_qs(provider.call_args.args[0].data.decode())
        self.assertEqual(form["vendor_token_hint"], ["private-extra-value"])
        observed = envelope["playgroundTrace"]["provider"]
        self.assertEqual(observed["request"]["parameters"]["vendor_token_hint"], "[redacted]")
        self.assertNotIn("private-extra-value", json.dumps(observed))

    def test_initial_device_extras_cannot_leak_into_polling_form(self):
        params = {"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "device_code": CODES["device_code"]}
        with patch.object(transport, "urlopen", return_value=self.response({"access_token": "device-access"})) as provider:
            self.assertEqual(self.call("/api/token", {**CONNECTION, "params": params, "deviceParameters": {"response_type": "device_code"}})[0], 200)
        self.assertNotIn("response_type", parse_qs(provider.call_args.args[0].data.decode()))
