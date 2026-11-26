"""Outbound token transport with optional observations of the actual request."""
import json
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, build_opener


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
                body, status = response.read().decode("utf-8"), response.status
        except HTTPError as error:
            with error:
                if trace:
                    trace.received(error)
                body, status = error.read().decode("utf-8"), error.code
        try:
            result = json.loads(body)
        except json.JSONDecodeError:
            result = {"raw": body}
        if trace:
            trace.finish(status, result)
        return status, result
    except (OSError, ValueError):
        if trace:
            trace.fail()
        raise
