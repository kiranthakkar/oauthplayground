"""Apply the existing Basic, body or public-client authentication strategy."""
import base64


def apply_client_auth(config, params, headers):
    client_id, secret = config.get("clientId", ""), config.get("clientSecret", "")
    client_auth = config.get("clientAuth", "basic")
    if client_auth == "basic" and secret:
        credential = base64.b64encode(f"{client_id}:{secret}".encode()).decode()
        headers["Authorization"] = f"Basic {credential}"
    elif client_id:
        params["client_id"] = client_id
    if client_auth == "body" and secret:
        params["client_secret"] = secret
