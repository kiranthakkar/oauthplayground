"""Outbound token transport, preserving provider response bodies and status."""
import json
from urllib.error import HTTPError
from urllib.request import urlopen


def send_token_request(request):
    try:
        with urlopen(request, timeout=30) as response:
            body, status = response.read().decode("utf-8"), response.status
    except HTTPError as error:
        with error:
            body, status = error.read().decode("utf-8"), error.code
    try:
        result = json.loads(body)
    except json.JSONDecodeError:
        result = {"raw": body}
    return status, result
