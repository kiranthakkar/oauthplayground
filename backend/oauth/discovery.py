"""Fetch and validate provider metadata independently of encrypted storage."""
import json
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from backend.shared.clock import now
from backend.shared.urls import https_url


class HTTPSDiscoveryRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        https_url(new_url, "Metadata redirect")
        return super().redirect_request(request, response, code, message, headers, new_url)


def discover_provider(metadata_url):
    """Fetch only provider connection fields; discovery never accesses AgentSafe."""
    https_url(metadata_url, "OpenID configuration URL")
    request = Request(metadata_url, headers={"Accept": "application/json"})
    try:
        with build_opener(HTTPSDiscoveryRedirect()).open(request, timeout=15) as response:
            document_url = https_url(response.geturl(), "Metadata response URL")
            raw = response.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("Provider metadata exceeds the 1 MiB limit.")
        document = json.loads(raw)
    except HTTPError as error:
        error.close()
        raise ValueError(f"Metadata request failed (HTTP {error.code}).") from None
    except (URLError, TimeoutError) as error:
        raise ValueError("Could not reach the metadata URL. Check the URL and network connection.") from error
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ValueError("The metadata URL did not return a JSON document.") from None
    if not isinstance(document, dict):
        raise ValueError("Provider metadata must be a JSON object.")
    required = ("issuer", "authorization_endpoint", "token_endpoint")
    missing = [key for key in required if key not in document or document[key] is None]
    if missing:
        fields = ", ".join(missing)
        raise ValueError(
            f"The downloaded JSON is missing required OpenID metadata fields: {fields}. "
            "Use the full discovery document URL, usually ending in "
            "/.well-known/openid-configuration, rather than the provider homepage or an API endpoint."
        )
    if not isinstance(document["issuer"], str):
        raise ValueError("The downloaded metadata field 'issuer' must be a string containing the provider's HTTPS issuer URL.")
    if not document["issuer"]:
        raise ValueError("The downloaded metadata field 'issuer' is empty; an HTTPS issuer URL is required.")
    issuer = https_url(document["issuer"], "The downloaded metadata field 'issuer'")
    if urlsplit(issuer).query:
        raise ValueError("Metadata issuer must not contain a query string.")
    # The user supplies an explicit document URL, not an expected issuer.
    # IDCS, for example, uses a shared issuer with tenant-specific metadata URLs.
    def endpoint(key, label):
        value = document.get(key)
        if isinstance(value, str) and value.startswith("/") and not value.startswith("//"):
            value = urljoin(document_url, value)
        return https_url(value, label)

    return {
        "metadataUrl": metadata_url,
        "issuer": issuer,
        "authorizationEndpoint": endpoint("authorization_endpoint", "Metadata authorization endpoint"),
        "tokenEndpoint": endpoint("token_endpoint", "Metadata token endpoint"),
        "deviceAuthorizationEndpoint": endpoint("device_authorization_endpoint", "Metadata device authorization endpoint") if document.get("device_authorization_endpoint") is not None else "",
        "discoveryLoadedAt": now(),
    }
