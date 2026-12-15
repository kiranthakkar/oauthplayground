"""Actual relay observations, correlation and credential masking; no real IdP/KMS."""
import base64
import io
import json
from urllib.error import HTTPError, URLError
from urllib.request import Request
from unittest.mock import patch

from backend.shared import transport
from backend.shared.errors import SecretStoreNotInitialized
from backend.shared.tracing import TokenTrace
from test_server import CONNECTION, ProviderResponse, RelayTestCase, TestProfileStore


class TokenTraceTests(RelayTestCase):
    execution_id = "synthetic-execution-1"

    def traced(self, changes=None, path="/api/token", execution_id=None):
        return self.call(path, {**CONNECTION, "params": {"grant_type": "client_credentials"}, **(changes or {})},
                         headers={"X-Playground-Trace": "1", "X-Playground-Execution": execution_id or self.execution_id})

    def response(self, body=b'{"access_token":"synthetic-access","token_type":"Bearer"}', status=200):
        response = ProviderResponse(body, url=CONNECTION["tokenEndpoint"])
        response.status = status
        response.headers = {"Content-Type": "application/json", "Cache-Control": "no-store",
                            "opc-request-id": "safe-provider-id", "Set-Cookie": "must-not-return",
                            "Authorization": "must-not-return"}
        return response

    def test_known_token_type_metadata_is_public_but_unknown_values_and_tokens_stay_masked(self):
        trace=TokenTrace('metadata-test')
        cleaned=trace.clean({'requested_token_type':'urn:oci:token-type:oci-rpst',
          'subject_token_type':'jwt','subject_token':'jwt','access_token':'private-token',
          'nested':{'requested_token_type':'possibly-secret','subject_token_type':['jwt']}})
        self.assertEqual(cleaned['requested_token_type'],'urn:oci:token-type:oci-rpst')
        self.assertEqual(cleaned['subject_token_type'],'jwt');self.assertEqual(cleaned['subject_token'],'[redacted]')
        self.assertEqual(cleaned['access_token'],'[redacted]')
        self.assertEqual(cleaned['nested'],{'requested_token_type':'[redacted]','subject_token_type':'[redacted]'})
        trace.protect('jwt');self.assertEqual(trace.clean('jwt','subject_token_type'),'[redacted]')

    def test_refresh_grant_authentication_rotation_and_trace_redaction(self):
        from urllib.parse import parse_qs
        for authentication in ("none", "basic", "body"):
            with self.subTest(authentication=authentication), patch.object(
                transport, "urlopen", return_value=self.response(
                    b'{"access_token":"refreshed-access","refresh_token":"rotated-refresh","expires_in":3600}'
                )
            ) as provider:
                status, envelope = self.traced({
                    "clientAuth": authentication,
                    "params": {"grant_type": "refresh_token", "refresh_token": "original-refresh"}
                })
            self.assertEqual(status, 200)
            form = parse_qs(provider.call_args.args[0].data.decode())
            self.assertEqual(form["grant_type"], ["refresh_token"])
            self.assertEqual(form["refresh_token"], ["original-refresh"])
            self.assertNotIn("code_verifier", form)
            self.assertNotIn("code", form)
            self.assertEqual("client_secret" in form, authentication == "body")
            self.assertEqual(provider.call_args.args[0].get_header("Authorization") is not None, authentication == "basic")
            self.assertEqual(envelope["result"]["body"]["refresh_token"], "rotated-refresh")
            observation = envelope["playgroundTrace"]["provider"]
            self.assertEqual(observation["request"]["parameters"]["refresh_token"], "[redacted]")
            for value in ("original-refresh", "rotated-refresh", CONNECTION["clientSecret"]):
                self.assertNotIn(value, json.dumps(observation))

    def test_saved_basic_secret_used_upstream_never_appears_in_trace(self):
        self.save()
        with patch.object(transport, "urlopen", return_value=self.response()) as provider:
            status, envelope = self.traced({"profileId": "test-profile", "clientSecret": "", "clientAuth": "basic"})
        self.assertEqual(status, 200)
        self.assertEqual(envelope["result"]["body"]["access_token"], "synthetic-access")
        trace = envelope["playgroundTrace"]
        self.assertEqual(trace["version"], 1)
        self.assertEqual(trace["id"], self.execution_id)
        observed = trace["provider"]
        self.assertEqual(observed["outcome"], "success")
        self.assertEqual(observed["authentication"], "basic")
        request = provider.call_args.args[0]
        encoded = base64.b64encode(b"test-client:synthetic-secret").decode()
        self.assertEqual(request.get_header("Authorization"), "Basic " + encoded)
        self.assertEqual(observed["request"]["method"], request.get_method())
        self.assertEqual(observed["request"]["url"], request.full_url)
        self.assertEqual(observed["request"]["headers"]["Authorization"], "[redacted]")
        self.assertEqual(observed["request"]["parameters"]["grant_type"], "client_credentials")
        self.assertNotIn("client_secret", observed["request"]["parameters"])
        self.assertGreaterEqual(observed["durationMs"], 0)
        for private in ("synthetic-secret", encoded, "synthetic-access", "must-not-return"):
            self.assertNotIn(private, json.dumps(trace))
        self.assertEqual(observed["response"]["headers"]["opc-request-id"], "safe-provider-id")

    def test_body_and_public_client_observations_match_actual_authentication(self):
        for method in ("body", "none"):
            with self.subTest(method=method), patch.object(transport, "urlopen", return_value=self.response()) as provider:
                _, envelope = self.traced({"clientAuth": method})
                observed = envelope["playgroundTrace"]["provider"]
                self.assertEqual(observed["authentication"], method)
                self.assertEqual(observed["request"]["parameters"]["client_id"], "test-client")
                self.assertIsNone(provider.call_args.args[0].get_header("Authorization"))
                if method == "body":
                    self.assertIn(b"client_secret=synthetic-secret", provider.call_args.args[0].data)
                    self.assertEqual(observed["request"]["parameters"]["client_secret"], "[redacted]")
                else:
                    self.assertNotIn("client_secret", observed["request"]["parameters"])
                    self.assertNotIn(b"client_secret", provider.call_args.args[0].data)

    def test_each_grant_observes_its_final_parameters_and_masks_assertions(self):
        cases = [
            ("/api/token", {"params": {"grant_type": "authorization_code", "code": "private-code", "code_verifier": "private-verifier"}}, "code"),
            ("/api/id-token-to-id-jag", {"idToken": "private-id-token", "audience": "https://target.example", "scope": "read", "resource": "https://resource.example"}, "subject_token"),
            ("/api/id-jag-to-access-token", {"idJagToken": "private-jag-token", "scope": "read"}, "assertion"),
        ]
        for path, values, private_key in cases:
            with self.subTest(path=path), patch.object(transport, "urlopen", return_value=self.response()):
                status, envelope = self.traced(values, path=path)
            self.assertEqual(status, 200)
            trace = envelope["playgroundTrace"]
            if path == "/api/id-token-to-id-jag":
                self.assertEqual(trace["provider"]["request"]["parameters"]["audience"], "https://target.example")
            self.assertEqual(trace["provider"]["request"]["parameters"][private_key], "[redacted]")
            for private in ("private-code", "private-verifier", "private-id-token", "private-jag-token", "synthetic-secret"):
                self.assertNotIn(private, json.dumps(trace))

    def test_id_jag_without_audience_trace_matches_actual_omitted_parameter(self):
        with patch.object(transport,"urlopen",return_value=self.response()) as provider:
            status,envelope=self.traced({"idToken":"private-id-token","audience":"  ","scope":"read","resource":"https://api.example/"},path="/api/id-token-to-id-jag")
        self.assertEqual(status,200)
        parameters=envelope["playgroundTrace"]["provider"]["request"]["parameters"]
        self.assertNotIn("audience",parameters)
        self.assertNotIn(b"audience=",provider.call_args.args[0].data)
        self.assertEqual(parameters["subject_token"],"[redacted]")

    def test_local_validation_is_distinct_from_an_upstream_error(self):
        with patch.object(transport, "urlopen") as provider:
            status, envelope = self.traced({"tokenEndpoint": "http://not-allowed.example"})
        self.assertEqual(status, 400)
        provider.assert_not_called()
        observed = envelope["playgroundTrace"]["provider"]
        self.assertEqual(observed["outcome"], "not_sent")
        self.assertIsNone(observed["request"])
        self.assertIsNone(observed["response"])
        self.assertIsNone(observed["durationMs"])
        self.assertIn("HTTPS", envelope["result"]["body"]["error"])

    def test_secret_store_failure_is_local_and_keeps_original_status(self):
        with patch.object(TestProfileStore, "safe", side_effect=SecretStoreNotInitialized("Synthetic unavailable")), patch.object(transport, "urlopen") as provider:
            status, envelope = self.traced({"profileId": "saved-client"})
        self.assertEqual(status, 503)
        self.assertEqual(envelope["playgroundTrace"]["provider"]["outcome"], "not_sent")
        self.assertEqual(envelope["result"]["body"]["code"], "secrets_not_initialized")
        provider.assert_not_called()

    def test_provider_http_error_retains_its_status_and_sanitized_detail(self):
        body = {"error": "invalid_client", "error_description": "Rejected synthetic-secret", "access_token": "echoed-token"}
        error = HTTPError(CONNECTION["tokenEndpoint"], 401, "Unauthorized", {"WWW-Authenticate": "Basic"}, io.BytesIO(json.dumps(body).encode()))
        with patch.object(transport, "urlopen", side_effect=error):
            status, envelope = self.traced()
        self.assertEqual(status, 401)
        self.assertEqual(envelope["result"]["body"], body)
        observed = envelope["playgroundTrace"]["provider"]
        self.assertEqual(observed["outcome"], "http_error")
        self.assertEqual(observed["response"]["status"], 401)
        self.assertEqual(observed["response"]["body"]["error"], "invalid_client")
        self.assertNotIn("synthetic-secret", json.dumps(observed))
        self.assertNotIn("echoed-token", json.dumps(observed))

    def test_network_failures_have_no_invented_provider_response(self):
        for error in (URLError("private-code synthetic-secret"), TimeoutError("synthetic-secret")):
            with self.subTest(kind=type(error).__name__), patch.object(transport, "urlopen", side_effect=error):
                status, envelope = self.traced()
            self.assertEqual(status, 400)
            observed = envelope["playgroundTrace"]["provider"]
            self.assertEqual(observed["outcome"], "network_error")
            self.assertIsNotNone(observed["request"])
            self.assertIsNone(observed["response"])
            self.assertGreaterEqual(observed["durationMs"], 0)
            self.assertNotIn("synthetic-secret", json.dumps(envelope))

    def test_unreadable_provider_response_retains_observed_http_status(self):
        with patch.object(transport, "urlopen", return_value=self.response(b"\xff")):
            status, envelope = self.traced()
        self.assertEqual(status, 400)
        observed = envelope["playgroundTrace"]["provider"]
        self.assertEqual(observed["outcome"], "invalid_response")
        self.assertEqual(observed["response"]["status"], 200)
        self.assertNotIn("body", observed["response"])

    def test_non_json_and_reserved_provider_fields_are_not_confused_with_metadata(self):
        cases = [(b"<h1>provider text</h1>", {"raw": "<h1>provider text</h1>"}),
                 (b'{"playgroundTrace":{"version":1},"result":{"body":"provider-owned"},"access_token":"actual-token"}',
                  {"playgroundTrace": {"version": 1}, "result": {"body": "provider-owned"}, "access_token": "actual-token"})]
        for body, expected in cases:
            with self.subTest(body=body), patch.object(transport, "urlopen", return_value=self.response(body)):
                _, envelope = self.traced()
            self.assertEqual(envelope["result"]["body"], expected)
            self.assertEqual(envelope["playgroundTrace"]["id"], self.execution_id)

    def test_token_redirect_is_reported_without_following_another_request(self):
        policy = transport.NoTokenRedirect()
        self.assertIsNone(policy.redirect_request(Request(CONNECTION["tokenEndpoint"]), None, 302, "Found", {}, "https://other.example/token"))
        error = HTTPError(CONNECTION["tokenEndpoint"], 302, "Found", {"Location": "https://other.example/token"}, io.BytesIO(b"redirected"))
        with patch.object(transport, "build_opener") as opener:
            opener.return_value.open.side_effect = error
            status, envelope = self.traced()
            self.assertIsInstance(opener.call_args.args[0], transport.NoTokenRedirect)
            opener.return_value.open.assert_called_once()
        self.assertEqual(status, 302)
        self.assertEqual(envelope["playgroundTrace"]["provider"]["response"]["status"], 302)
        self.assertEqual(envelope["playgroundTrace"]["provider"]["response"]["headers"]["Location"], "https://other.example/token")

    def test_trace_observes_repeated_form_values_and_redacts_sensitive_url_values(self):
        trace = TokenTrace(self.execution_id)
        request = Request("https://issuer.example/token?client_secret=url-private&resource=api", data=b"resource=a&resource=b&code=private-code", method="POST")
        trace.start(request, "none")
        observed = trace.provider["request"]
        self.assertEqual(observed["parameters"]["resource"], ["a", "b"])
        self.assertEqual(observed["parameters"]["code"], "[redacted]")
        self.assertIn("resource=api", observed["url"])
        self.assertNotIn("url-private", observed["url"])
        self.assertNotIn("private-code", json.dumps(observed))

    def test_bad_correlation_id_is_replaced_rather_than_reflected(self):
        with patch.object(transport, "urlopen", return_value=self.response()):
            _, envelope = self.traced(execution_id="<unsafe-id>")
        self.assertNotEqual(envelope["playgroundTrace"]["id"], "<unsafe-id>")
        self.assertNotIn("<unsafe-id>", json.dumps(envelope))


    def test_trace_scrubs_encoded_credentials_and_reflected_dictionary_keys(self):
        trace = TokenTrace(self.execution_id)
        trace.protect("private@secret")
        observed = trace.clean({"private@secret": "Echo private%40secret", "error": "private@secret"})
        serialized = json.dumps(observed)
        self.assertNotIn("private@secret", serialized)
        self.assertNotIn("private%40secret", serialized)

    def test_redirect_location_removes_userinfo_and_sensitive_query_values(self):
        trace = TokenTrace(self.execution_id)
        observed = trace.clean({"Location": "https://user:password@other.example/token?code=private-code&resource=api"})
        self.assertNotIn("user:password", observed["Location"])
        self.assertNotIn("private-code", observed["Location"])
        self.assertIn("other.example/token", observed["Location"])
        self.assertIn("resource=api", observed["Location"])
