"""RFC 8628 device authorization requests; polling uses the token endpoint."""
import re
from urllib.parse import urlencode
from urllib.request import Request
from backend.oauth.client_auth import apply_client_auth
from backend.shared.urls import https_url

# These fields belong to the flow or shared client-authentication settings.
PROTECTED_DEVICE_PARAMETERS = {
    "client_id", "client_secret", "client_assertion", "client_assertion_type",
    "clientid", "clientsecret", "clientauth", "authorization",
    "scope", "scopes", "grant_type", "device_code", "user_code", "code",
    "code_verifier", "code_challenge", "code_challenge_method", "redirect_uri",
    "access_token", "refresh_token", "id_token", "state", "nonce",
}


def device_parameters(value):
    if not isinstance(value, dict):
        raise ValueError("Additional device parameters must be an object of string values.")
    for key, item in value.items():
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_.~-]+", key):
            raise ValueError("Additional device parameter names may contain letters, digits, dots, underscores, tildes and hyphens.")
        if key.lower() in PROTECTED_DEVICE_PARAMETERS:
            raise ValueError(f"Additional device parameters cannot replace {key}.")
        if not isinstance(item, str):
            raise ValueError("Additional device parameter values must be strings.")
    return value


def build_device_authorization_request(payload, config):
    endpoint = https_url(config.get("deviceAuthorizationEndpoint"), "Device authorization endpoint")
    if not isinstance(config.get("clientId"), str) or not config["clientId"]:
        raise ValueError("A client ID is required.")
    scope = payload.get("scopes", "")
    if not isinstance(scope, str):
        raise ValueError("Device scopes must be a string.")
    params = {**device_parameters(payload.get("deviceParameters", {})), "client_id": config["clientId"]}
    if scope:
        params["scope"] = scope
    headers = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
    apply_client_auth(config, params, headers)
    return Request(endpoint, data=urlencode(params).encode(), headers=headers, method="POST")
