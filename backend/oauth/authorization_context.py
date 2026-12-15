"""Bounded, expiring authorization credentials in relay memory only."""
from copy import deepcopy
from secrets import token_urlsafe, compare_digest
from threading import Lock
from time import monotonic
import re
from backend.shared.urls import https_url


class AuthorizationContexts:
    def __init__(self, clock=monotonic):
        self.clock, self.entries, self.lock = clock, {}, Lock()

    def create(self, config, state):
        if not isinstance(state, str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,200}", state):
            raise ValueError("A valid authorization state is required.")
        https_url(config.get("tokenEndpoint"), "Token endpoint")
        if config.get("clientAuth", "basic") not in ("basic", "body", "none"):
            raise ValueError("Unknown client authentication method.")
        for key in ("clientId", "clientSecret"):
            if not isinstance(config.get(key, ""), str):
                raise ValueError("Client credentials must be strings.")
        with self.lock:
            self.entries = {key:value for key,value in self.entries.items() if value["expires"] > self.clock()}
            if len(self.entries) >= 50:
                raise ValueError("Too many pending sign-ins. Wait for earlier contexts to expire.")
            key = token_urlsafe(32)
            self.entries[key] = {"config":deepcopy(config), "state":state, "expires":self.clock()+900, "active":False}
            return {"authorizationContextId":key, "expiresIn":900}

    def resolve(self, payload, path="/api/token"):
        key, state = payload.get("authorizationContextId"), payload.get("authorizationState")
        if not isinstance(key, str) or not isinstance(state, str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,200}", state):
            raise ValueError("Restart sign-in to create an authorization context.")
        params = payload.get("params", {})
        if not isinstance(params, dict):
            raise ValueError("Token parameters must be a JSON object.")
        grant = params.get("grant_type")
        with self.lock:
            entry = self.entries.get(key)
            if not entry or entry["expires"] <= self.clock():
                self.entries.pop(key, None)
                raise ValueError("Authorization context expired or the relay restarted. Start a new sign-in.")
            if not compare_digest(state, entry["state"]):
                raise ValueError("Authorization context does not match this sign-in.")
            runtime_paths = {"/api/id-token-to-id-jag", "/api/id-jag-to-access-token", "/api/jwt-to-upst", "/api/jwt-to-rpst", "/api/jwt-to-oauth", "/api/device-authorization"}
            allowed = (path == "/api/token" and (grant == "authorization_code" or entry["active"] and grant in ("refresh_token", "client_credentials", "urn:ietf:params:oauth:grant-type:device_code"))) or (entry["active"] and path in runtime_paths)
            if not allowed:
                raise ValueError("This authorization context cannot be used for that grant.")
            # Destination and authentication always come from the initiating snapshot.
            fields = ("tokenEndpoint", "clientId", "clientAuth", "redirectUri") + (("deviceAuthorizationEndpoint",) if path == "/api/device-authorization" else ())
            for field in fields:
                if payload.get(field, entry["config"].get(field, "")) != entry["config"].get(field, ""):
                    raise ValueError("Authorization connection changed. Start a new sign-in.")
            return deepcopy(entry["config"])

    def activate(self, key):
        if not isinstance(key, str):
            return
        with self.lock:
            if key in self.entries:
                self.entries[key].update(active=True, expires=self.clock()+12*60*60)


CONTEXTS = AuthorizationContexts()
