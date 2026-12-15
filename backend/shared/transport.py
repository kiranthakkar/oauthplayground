"""Outbound token transport with optional observations of the actual request."""
import json
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, build_opener


MAX_TOKEN_RESPONSE_BYTES = 1024 * 1024


class NoTokenRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        # Report the redirect response instead of hiding an additional request
        # (or forwarding client credentials to a different destination).
        return None


def urlopen(request, timeout):
    return build_opener(NoTokenRedirect()).open(request, timeout=timeout)


def send_token_request(request, trace=None, authentication=None):
    if trace:
        trace.start(request, authentication)
    try:
        try:
            with urlopen(request, timeout=30) as response:
                if trace:
                    trace.received(response)
                raw, status = response.read(MAX_TOKEN_RESPONSE_BYTES + 1), response.status
        except HTTPError as error:
            with error:
                if trace:
                    trace.received(error)
                raw, status = error.read(MAX_TOKEN_RESPONSE_BYTES + 1), error.code
        if len(raw) > MAX_TOKEN_RESPONSE_BYTES:
            raise ValueError("Token response exceeds the 1 MiB limit.")
        body = raw.decode("utf-8")
        try:
            result = json.loads(body)
        except json.JSONDecodeError:
            result = {"raw": body}
        if trace:
            trace.finish(status, result)
        return status, result
    except (OSError, ValueError) as error:
        if trace:
            trace.fail()
            if str(error) == "Token response exceeds the 1 MiB limit.":
                trace.provider["error"]["message"] = str(error)
        raise
