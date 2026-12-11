"""Vendor-neutral ID-JAG token exchange and JWT bearer request parameters."""


def exchange_parameters(path, payload):
    if path == "/api/jwt-to-oauth":
        from backend.oauth.jwt_oauth import parameters
        return parameters(payload)
    if path == "/api/jwt-to-rpst":
        from backend.oauth.rpst import parameters
        return parameters(payload)
    if path == "/api/jwt-to-upst":
        from backend.oauth.upst import parameters
        return parameters(payload)
    if path == "/api/id-token-to-id-jag":
        id_token = payload.get("idToken", "")
        if not isinstance(id_token, str) or not id_token:
            raise ValueError("An ID token is required for ID-JAG token exchange.")
        audience = payload.get("audience", "")
        if not isinstance(audience, str) or any(char.isspace() for char in audience.strip()):
            raise ValueError("Audience must be a single identifier when provided.")
        params = {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "requested_token_type": "urn:ietf:params:oauth:token-type:id-jag",
            "audience": audience.strip(),
            "subject_token": id_token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:id_token",
            "scope": payload.get("scope", ""),
            "resource": payload.get("resource", ""),
        }
    elif path == "/api/id-jag-to-access-token":
        id_jag_token = payload.get("idJagToken", "")
        if not isinstance(id_jag_token, str) or not id_jag_token:
            raise ValueError("An ID-JAG token is required for access token exchange.")
        params = {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": id_jag_token,
            "scope": payload.get("scope", ""),
        }
    else:
        raise ValueError("Unknown token exchange.")
    return {key: value for key, value in params.items() if value != ""}
