"""Forward an already browser-signed OCI GET; never loads keys or profiles."""
import base64
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit
from urllib.request import Request
from backend.shared.urls import https_url
from backend.resources.service import send_api_request

AUTH = re.compile(r'Signature version="1",keyId="ST\$([A-Za-z0-9_.-]{1,100000})",algorithm="rsa-sha256",headers="date \(request-target\) host",signature="([A-Za-z0-9+/]+={0,2})"')

def test_oci_api(payload, observation):
    if not isinstance(payload, dict) or set(payload) != {"url", "date", "authorization"}:
        raise ValueError("Provide only the signed OCI GET URL, date and Authorization header.")
    url = https_url(payload["url"], "OCI API URL")
    parts = urlsplit(url)
    if len(url)>12000 or any(ord(c)<33 or ord(c)>126 for c in url) or not parts.path.startswith("/") or "#" in url:
        raise ValueError("Use an encoded HTTPS API URL without credentials or a fragment.")
    auth, date = payload["authorization"], payload["date"]
    if not isinstance(auth,str) or len(auth)>102000 or not (match := AUTH.fullmatch(auth)):
        raise ValueError("A browser-generated OCI security-token signature is required.")
    try:
        if not 256 <= len(base64.b64decode(match[2],validate=True)) <= 512:raise ValueError()
        if not isinstance(date,str) or len(date)>40 or not re.fullmatch(r"[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT",date):raise ValueError()
        stamp=parsedate_to_datetime(date)
        if stamp.utcoffset() is None or abs((datetime.now(timezone.utc)-stamp).total_seconds())>300:raise ValueError()
    except (ValueError,TypeError,OverflowError):
        raise ValueError("The OCI signature or request date is invalid or expired. Send a new signed GET.") from None
    observation.protect(match[1],match[2])
    request=Request(url,headers={"Authorization":auth,"Date":date,"Host":parts.netloc,"Accept":"application/json, text/plain, */*"},method="GET")
    return send_api_request(request,observation,"oci-signature")
