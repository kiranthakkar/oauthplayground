"""Protected-resource relay tests with synthetic API responses only."""
import io
import json
from urllib.error import HTTPError, URLError
from unittest.mock import patch

from backend.resources.service import MAX_RESPONSE_BYTES
from backend.shared import transport
from test_server import ProviderResponse, RelayTestCase, TestProfileStore


class ApiTests(RelayTestCase):
    def call_api(self, changes=None, traced=True):
        return self.call("/api/test-api", {"url": "https://api.example/resource", "accessToken": "synthetic-bearer", **(changes or {})},
                         headers={"X-Playground-Trace": "1", "X-Playground-Execution": "api-test-1"} if traced else {})

    def response(self, body=b'{"message":"hello"}', status=200, headers=None):
        response = ProviderResponse(body, url="https://api.example/resource")
        response.status = status
        response.headers = headers or {"Content-Type": "application/json"}
        return response

    def test_get_sends_only_bearer_and_never_reads_saved_credentials(self):
        with patch.object(transport, "urlopen", return_value=self.response()) as api, patch.object(TestProfileStore, "safe", side_effect=AssertionError("API call accessed KMS")):
            status, envelope = self.call_api({"profileId": "ignored", "clientSecret": "must-not-send", "headers": {"Cookie": "must-not-send"}})
        self.assertEqual(status, 200)
        request = api.call_args.args[0]
        self.assertEqual(request.get_method(), "GET")
        self.assertIsNone(request.data)
        self.assertEqual(request.get_header("Authorization"), "Bearer synthetic-bearer")
        self.assertIsNone(request.get_header("Cookie"))
        self.assertNotIn("must-not-send", str(request.header_items()))
        self.assertEqual(envelope["result"]["body"]["body"], {"message": "hello"})
        observed = envelope["playgroundTrace"]["provider"]
        self.assertEqual(observed["request"]["method"], "GET")
        self.assertEqual(observed["authentication"], "bearer")
        self.assertNotIn("synthetic-bearer", json.dumps(observed))

    def test_invalid_urls_tokens_and_methods_are_not_dispatched(self):
        cases = [{"url": value} for value in ("http://api.example", "file:///etc/passwd", "https://u:p@api.example", "https://api.example/#fragment", "https://api.example/\npath", None)]
        cases += [{"accessToken": value} for value in ("", None, 42, "token\r\nInjected: header")]
        cases += [{"method": "POST"}]
        with patch.object(transport, "urlopen", side_effect=AssertionError("Invalid input dispatched")):
            for changes in cases:
                with self.subTest(changes=changes):
                    status, envelope = self.call_api(changes)
                    self.assertEqual(status, 400)
                    self.assertEqual(envelope["playgroundTrace"]["provider"]["outcome"], "not_sent")
            self.assertEqual(self.call("/api/test-api", [])[0], 400)

    def test_json_and_text_errors_remain_api_responses(self):
        for body, content_type, expected in ((b'{"error":"denied"}', "application/json", {"error": "denied"}), (b"access denied", "text/plain", "access denied")):
            with self.subTest(content_type=content_type), patch.object(transport, "urlopen", side_effect=HTTPError("https://api.example/resource", 403, "Forbidden", {"Content-Type": content_type}, io.BytesIO(body))):
                status, envelope = self.call_api()
            self.assertEqual(status, 200)
            self.assertEqual(envelope["result"]["body"]["status"], 403)
            self.assertEqual(envelope["result"]["body"]["body"], expected)
            self.assertEqual(envelope["playgroundTrace"]["provider"]["outcome"], "http_error")

    def test_redirects_are_reported_without_forwarding_bearer(self):
        response = HTTPError("https://api.example/resource", 302, "Found", {"Location": "https://other.example/?token=private", "Content-Type": "text/plain"}, io.BytesIO(b"moved"))
        with patch.object(transport, "urlopen", side_effect=response) as api:
            status, envelope = self.call_api()
        self.assertEqual(api.call_count, 1)
        self.assertEqual(status, 200)
        self.assertEqual(envelope["result"]["body"]["status"], 302)
        self.assertNotIn("private", envelope["result"]["body"]["headers"]["Location"])
        self.assertIsNone(transport.NoTokenRedirect().redirect_request(None, None, 302, "", {}, "https://other.example"))

    def test_bearer_echoes_query_secrets_and_private_headers_are_redacted(self):
        body = b'{"echo":"synthetic-bearer","access_token":"another-token","html":"<script>example</script>"}'
        headers = {"Content-Type": "application/json", "Authorization": "synthetic-bearer", "Set-Cookie": "private", "ETag": "safe"}
        with patch.object(transport, "urlopen", return_value=self.response(body, headers=headers)):
            status, envelope = self.call_api({"url": "https://api.example/?secret=query-private"})
        self.assertEqual(status, 200)
        self.assertNotIn("synthetic-bearer", json.dumps(envelope))
        self.assertNotIn("query-private", json.dumps(envelope))
        self.assertNotIn("Set-Cookie", json.dumps(envelope))
        self.assertEqual(envelope["result"]["body"]["headers"]["ETag"], "safe")
        self.assertEqual(envelope["result"]["body"]["body"]["html"], "<script>example</script>")

    def test_network_failure_has_no_invented_api_response(self):
        with patch.object(transport, "urlopen", side_effect=URLError("sensitive network detail")):
            status, envelope = self.call_api()
        self.assertEqual(status, 502)
        self.assertIsNone(envelope["playgroundTrace"]["provider"]["response"])
        self.assertEqual(envelope["playgroundTrace"]["provider"]["outcome"], "network_error")
        self.assertIn("API", envelope["result"]["body"]["error"])
        self.assertNotIn("sensitive network detail", json.dumps(envelope))

    def test_large_and_empty_bodies_are_bounded(self):
        for body in (b"x" * (MAX_RESPONSE_BYTES + 10), b""):
            with self.subTest(length=len(body)), patch.object(transport, "urlopen", return_value=self.response(body)):
                status, result = self.call_api(traced=False)
            self.assertEqual(status, 200)
            self.assertEqual(result["truncated"], len(body) > MAX_RESPONSE_BYTES)
            self.assertLessEqual(len(result["body"]), 12100)
            self.assertEqual(result["bodyFormat"], "text")

    def test_no_trace_caller_still_gets_a_sanitized_result(self):
        with patch.object(transport, "urlopen", return_value=self.response(b"synthetic-bearer")):
            status, result = self.call_api(traced=False)
        self.assertEqual(status, 200)
        self.assertEqual(result["body"], "[redacted]")
        self.assertNotIn("playgroundTrace", result)
