"""Build token requests without performing network or storage operations."""
from urllib.parse import urlencode
from urllib.request import Request

from backend.oauth.client_auth import apply_client_auth
from backend.oauth.exchanges import exchange_parameters
from backend.shared.urls import https_url


def build_token_request(path, payload, config):
    endpoint = https_url(config.get("tokenEndpoint"), "Token endpoint")
    if path == "/api/token" and not isinstance(payload.get("params", {}), dict):
        raise ValueError("Token parameters must be a JSON object.")
    params = dict(payload.get("params", {})) if path == "/api/token" else exchange_parameters(path, payload)
    headers = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
    apply_client_auth(config, params, headers)
    return Request(endpoint, data=urlencode(params).encode(), headers=headers, method="POST")
