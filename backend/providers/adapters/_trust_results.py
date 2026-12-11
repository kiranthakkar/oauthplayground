"""Separate the reviewed request, provider response and authoritative saved trust."""
import re
from urllib.parse import quote
from backend.providers import client
from backend.providers.errors import ProviderError
from . import _trust_capabilities, _oci_source


def observe_write(env, operation, response, request_id, attributes, project):
    observation = {"providerResponse":project(response), "verification":{"state":"unavailable", "fields":[]}}
    def uncertain(message):
        raise ProviderError(message+" Load trusts and reconcile before preparing again; the write will not be retried automatically.",
                            502, request_id=request_id, uncertain=True, write_result=observation)
    actual_id = response.get("id")
    if not isinstance(actual_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,200}", actual_id):
        uncertain("Write returned no valid trust ID.")
    if operation["method"] == "PATCH" and actual_id != operation["trustId"]:
        uncertain("PATCH returned a different trust ID.")
    if operation["method"] == "POST":
        fields = set(operation["body"]) - {"schemas", "id", "meta"}
    else:
        fields = set(operation.get("verifyFields", []))
        fields.update(change.get("path", "").split("[", 1)[0] for change in operation["body"].get("Operations", []))
        fields -= {"", "schemas", "id", "meta"}
    observation["verification"]["fields"] = sorted(fields)
    path = "/admin/v1/IdentityPropagationTrusts/"+quote(actual_id, safe="")
    try:
        saved, _, _ = client.request(env, "GET", path, query={"attributes":attributes})
    except ProviderError:
        uncertain("OCI accepted the write, but saved trust verification failed: the saved trust could not be read back.")
    observation["savedTrust"] = project(saved)
    mismatch = saved.get("id") != actual_id
    normal_fields = fields - {"idJagClients"}
    mismatch = mismatch or not _trust_capabilities.matches(operation["after"], saved, normal_fields)
    if "idJagClients" in fields:
        policies_match = _oci_source.policies_match(operation["after"].get("idJagClients", []), saved.get("idJagClients", []))
        if not policies_match:
            observation["verification"]["state"] = "mismatch"
            uncertain("OCI accepted the write, but the saved idJagClients policies do not match the reviewed changes.")
    if mismatch:
        observation["verification"]["state"] = "mismatch"
        uncertain("OCI accepted the write, but saved trust verification failed: saved settings do not match the reviewed changes.")
    observation["verification"]["state"] = "matched"
    return actual_id, observation
