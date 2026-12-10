"""Bounded HTTPS management requests with domain-bound bearer credentials."""
import json
from urllib.error import HTTPError
from urllib.parse import urlsplit, urlencode, quote, quote_plus
from urllib.request import Request
from backend.shared import transport
from backend.shared.urls import https_url
from backend.providers.errors import ProviderError

MAX_RESPONSE = 2 * 1024 * 1024

def environment(value):
    if not isinstance(value, dict) or set(value) - {"domainUrl", "accessToken"}:
        raise ProviderError("Provide a domain URL and a separate administrative access token.")
    try:
        domain = https_url(value.get("domainUrl"), "Administrative domain URL")
    except ValueError as error:
        raise ProviderError(str(error)) from None
    parts = urlsplit(domain)
    if parts.path not in ("", "/") or parts.query:
        raise ProviderError("Use the administrative domain origin only, without a path or query.")
    token = value.get("accessToken")
    if not isinstance(token, str) or not token or len(token) > 24000 or any(c.isspace() for c in token):
        raise ProviderError("Enter a valid administrative bearer access token without the Bearer prefix.")
    origin = "https://" + parts.hostname.lower() + ((":" + str(parts.port)) if parts.port and parts.port != 443 else "")
    return {"domainUrl": origin, "accessToken": token}

def scrub_credentials(value, token, depth=0):
    if depth > 30:
        raise ProviderError("Management response nesting exceeds the limit.",502)
    if isinstance(value,str):
        for private in sorted({token,quote(token,safe=""),quote_plus(token)},key=len,reverse=True):
            value = value.replace(private,"[redacted]")
        return value
    if isinstance(value,list):
        return [scrub_credentials(item,token,depth+1) for item in value]
    if isinstance(value,dict):
        return {scrub_credentials(key,token,depth+1):scrub_credentials(item,token,depth+1) for key,item in value.items()}
    return value

def request(env, method, path, body=None, *, headers=None, query=None):
    if not path.startswith("/admin/v1/") or "?" in path or ".." in path:
        raise ProviderError("Unsupported management resource.")
    url = env["domainUrl"] + path + ("?" + urlencode(query) if query else "")
    outgoing = {"Accept": "application/scim+json, application/json",
                "Authorization": "Bearer " + env["accessToken"]}
    if body is not None:
        outgoing["Content-Type"] = "application/json"
    outgoing.update(headers or {})
    req = Request(url, data=json.dumps(body).encode() if body is not None else None,
                  headers=outgoing, method=method)
    write = method not in ("GET", "HEAD")
    try:
        try:
            response = transport.urlopen(req, timeout=30)
        except HTTPError as error:
            response = error
        with response:
            status = response.status
            response_headers = getattr(response, "headers", {}) or {}
            request_id = response_headers.get("opc-request-id")
            # Provider-controlled identifiers are bounded, never echo a reflected bearer.
            if not isinstance(request_id, str) or len(request_id) > 160 or any(ord(c)<32 for c in request_id) or env["accessToken"] in request_id:
                request_id = None
            raw = response.read(MAX_RESPONSE + 1)
            if not 200 <= status < 300:
                raise ProviderError("Provider rejected the management request. Check administrative privileges and configuration.",
                                    409 if status == 412 else 502, provider_status=status, request_id=request_id, uncertain=write and (status >= 500 or status == 408))
            if len(raw) > MAX_RESPONSE:
                raise ProviderError("Management response exceeded the size limit.", 502, uncertain=write)
            try:
                result = json.loads(raw) if raw else {}
            except (ValueError, UnicodeDecodeError):
                raise ProviderError("Provider returned an unreadable management response.", 502, uncertain=write) from None
            if not isinstance(result, dict):
                raise ProviderError("Provider returned an invalid management response.", 502, uncertain=write)
            etag = response_headers.get("ETag")
            if etag and (not isinstance(etag,str) or len(etag) > 500 or any(c in etag for c in "\r\n") or env["accessToken"] in etag):
                etag = None
            return scrub_credentials(result,env["accessToken"]), etag, request_id
    except ProviderError:
        raise
    except (OSError, ValueError):
        raise ProviderError("Management connection failed or timed out. Read current state before retrying a write.",
                            502, uncertain=write) from None

def collection(env, name, *, attributes, filter_value=None):
    items, start = [], 1
    for _ in range(20):
        query = {"startIndex": start, "count": 100, "attributes": attributes}
        if filter_value:
            query["filter"] = filter_value
        data, _, _ = request(env, "GET", "/admin/v1/" + name, query=query)
        page, total = data.get("Resources", []), data.get("totalResults")
        if not isinstance(page, list) or any(not isinstance(item, dict) for item in page):
            raise ProviderError("Provider returned an invalid resource collection.", 502)
        if total is not None and (type(total) is not int or total < 0):
            raise ProviderError("Provider returned invalid pagination.", 502)
        items.extend(page)
        if not page and total is not None and len(items) < total:
            raise ProviderError("Provider returned an incomplete resource collection.",502)
        if not page or (total is not None and len(items) >= total) or (total is None and len(page) < 100):
            return items
        start += len(page)
    raise ProviderError("Collection is too large to review safely; narrow the provider configuration.", 502)
