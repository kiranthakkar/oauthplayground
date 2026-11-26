"""RFC 8628 device authorization requests; polling uses the token endpoint."""
from urllib.parse import urlencode
from urllib.request import Request
from backend.oauth.client_auth import apply_client_auth
from backend.shared.urls import https_url


def build_device_authorization_request(payload, config):
    endpoint = https_url(config.get("deviceAuthorizationEndpoint"), "Device authorization endpoint")
    if not isinstance(config.get("clientId"), str) or not config["clientId"]:
        raise ValueError("A client ID is required.")
    scope = payload.get("scopes", "")
    if not isinstance(scope, str):
        raise ValueError("Device scopes must be a string.")
    params = {"scope": scope} if scope else {}
    headers = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
    apply_client_auth(config, params, headers)
    return Request(endpoint, data=urlencode(params).encode(), headers=headers, method="POST")
