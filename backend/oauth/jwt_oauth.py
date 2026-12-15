"""JWT-to-OAuth access-token exchange; no workload keys or provider administration."""
import re

SUBJECT_TYPES = {"jwt", "urn:ietf:params:oauth:token-type:jwt"}


def parameters(payload):
    token = payload.get("subjectToken")
    if not isinstance(token, str) or len(token) > 100000 or not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token):
        raise ValueError("Provide an encoded signed JWT as the subject token.")
    subject_type = payload.get("subjectTokenType", "jwt")
    if not isinstance(subject_type, str) or subject_type not in SUBJECT_TYPES:
        raise ValueError("Select jwt or the standard JWT subject token type.")
    scope = payload.get("scope", "")
    if not isinstance(scope, str) or len(scope) > 16000 or any(ord(c) < 32 or ord(c) > 126 or c in '\\"' for c in scope):
        raise ValueError("Scope must contain space-separated OAuth scope identifiers.")
    scope = scope.strip()
    result = {"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
              "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
              "subject_token_type": subject_type, "subject_token": token}
    if scope:
        result["scope"] = scope
    return result
