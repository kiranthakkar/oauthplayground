"""A bounded HTTPS GET with only the explicitly supplied bearer token."""
import json
from urllib.error import HTTPError
from urllib.request import Request

from backend.shared import transport
from backend.shared.urls import https_url

MAX_RESPONSE_BYTES = 64 * 1024


def test_api(payload, observation):
    if not isinstance(payload, dict):
        raise ValueError("A JSON object is required.")
    url = https_url(payload.get("url"), "API URL")
    if any(ord(char) < 33 or ord(char) == 127 for char in url):
        raise ValueError("API URL must not contain whitespace or control characters.")
    if payload.get("method", "GET") != "GET":
        raise ValueError("Only GET is supported.")
    token = payload.get("accessToken")
    if not isinstance(token, str) or not token or any(ord(char) < 33 or ord(char) > 126 for char in token):
        raise ValueError("A valid access token is required.")
    request = Request(url, headers={"Accept": "application/json, text/plain, */*",
                                   "Authorization": "Bearer " + token}, method="GET")
    return send_api_request(request, observation, "bearer")


def send_api_request(request, observation, authentication):
    """Bounded response handling shared by the bearer and signed GET relays."""
    observation.start(request, authentication)
    try:
        try:
            response = transport.urlopen(request, timeout=30)
        except HTTPError as error:
            response = error
        with response:
            observation.received(response)
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            truncated = len(raw) > MAX_RESPONSE_BYTES
            text = raw[:MAX_RESPONSE_BYTES].decode("utf-8", errors="replace")
            try:
                body = json.loads(text)
                body_format = "json"
            except ValueError:
                body, body_format = text, "text"
            status = response.status
        observation.finish(status, body)
        observed = observation.provider
        return {"status": status, "headers": observed["response"]["headers"],
                "body": observed["response"]["body"], "bodyFormat": body_format,
                "durationMs": observed["durationMs"], "truncated": truncated}
    except (OSError, ValueError):
        observation.fail()
        raise
