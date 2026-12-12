"""Reviewed full-resource ID-JAG updates with schema-aware setting preservation."""
from copy import deepcopy
from hashlib import sha256
import json
from urllib.parse import quote
from backend.providers import client
from backend.providers.errors import ProviderError

SCHEMA = "urn:ietf:params:scim:schemas:oracle:idcs:IdentityPropagationTrust"
COMMON_READ_ONLY = {"id", "meta", "ocid", "idcsCreatedBy", "idcsLastModifiedBy",
                    "idcsLastUpgradedInRelease", "idcsLastReplicatedTime", "idcsPreventedOperations",
                    "deleteInProgress", "compartmentOcid", "tenancyOcid", "domainOcid"}


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def read(env, trust_id):
    result, etag, _ = client.request(env, "GET", "/admin/v1/IdentityPropagationTrusts/"+quote(trust_id, safe=""),
                                     query={"attributeSets":"all"})
    if result.get("id") != trust_id:
        raise ProviderError("The full trust read returned a different resource. Read trusts again.", 409)
    return result, etag


def schemas_for(env, uris):
    if not isinstance(uris, list) or not 1 <= len(uris) <= 10 or SCHEMA not in uris or any(
            not isinstance(uri, str) or not uri.startswith("urn:") or len(uri)>512 for uri in uris):
        raise ProviderError("The trust has invalid schema identifiers; it cannot safely be replaced.")
    count = 0
    def definitions(attributes, depth=0):
        nonlocal count
        if depth>12 or not isinstance(attributes, list):
            raise ProviderError("The trust schema is invalid or too deeply nested.", 502)
        result = {}
        for attribute in attributes:
            count += 1
            if count>2000 or not isinstance(attribute, dict):
                raise ProviderError("The trust schema exceeds the supported attribute limit.", 502)
            name = attribute.get("name")
            if not isinstance(name, str) or not name or len(name)>512 or name in result:
                raise ProviderError("The trust schema has invalid or ambiguous attribute names.", 502)
            mutability = attribute.get("mutability", "readWrite")
            if mutability not in ("readOnly", "readWrite", "immutable", "writeOnly"):
                raise ProviderError("The trust schema has unsupported attribute mutability.", 502)
            result[name] = {"mutability":mutability, "type":attribute.get("type"), "multiValued":attribute.get("multiValued",False),
                            "complex":attribute.get("type")=="complex",
                            "children":definitions(attribute.get("subAttributes", []), depth+1)}
        return result
    combined = {}
    for uri in sorted(set(uris)):
        schema, _, _ = client.request(env, "GET", "/admin/v1/Schemas/"+quote(uri, safe=""))
        if schema.get("id") != uri:
            raise ProviderError("The provider returned an unexpected trust schema.", 502)
        attributes = definitions(schema.get("attributes"))
        if uri==SCHEMA:
            combined.update(attributes)
        else:
            combined[uri] = {"mutability":"readWrite", "complex":True, "children":attributes}
    return combined


def writable(value, definitions, path=""):
    if not isinstance(value, dict):
        raise ProviderError("The provider returned invalid complex trust settings.", 502)
    result = {}
    for key, item in value.items():
        if not path and key in ("id", "meta"):
            continue
        if not path and key=="schemas":
            result[key] = deepcopy(item)
            continue
        definition = definitions.get(key)
        if definition is None:
            if not path and key in COMMON_READ_ONLY:
                continue
            if not path and key=="externalId":
                result[key] = deepcopy(item)
                continue
            raise ProviderError("Cannot safely preserve trust setting "+path+key+": its schema definition is unavailable.", 409)
        if definition["mutability"]=="readOnly":
            continue
        if definition["mutability"]=="writeOnly":
            raise ProviderError("A write-only trust setting was returned; replacement cannot safely preserve it.", 409)
        if definition["complex"] and item is not None:
            children = definition["children"]
            result[key] = ([writable(row, children, path+key+".") for row in item] if isinstance(item, list)
                           else writable(item, children, path+key+"."))
        else:
            result[key] = deepcopy(item)
    return result


def view(value, definitions):
    return writable(value, definitions) | {key:deepcopy(value[key]) for key in ("id", "meta") if key in value}


def prepare(env, operation, project, normalize, fingerprint):
    """Only the retained plan may carry this complete, freshly read PUT body."""
    original, etag = read(env, operation["trustId"])
    if normalize(project(original)) != normalize(operation["before"]):
        raise ProviderError("Trust changed while preparing its full replacement. Read trusts again.", 409)
    uris = original.get("schemas", [SCHEMA])
    definitions = schemas_for(env, uris)
    original = {**original, "schemas":deepcopy(uris)}
    before = writable(original, definitions)
    candidate = deepcopy(original)
    for key in operation["before"].keys() | operation["after"].keys():
        if key in ("id", "meta", "schemas") or operation["before"].get(key)==operation["after"].get(key):
            continue
        definition = definitions.get(key)
        if definition and definition["mutability"] in ("readOnly", "immutable"):
            raise ProviderError("The trust schema does not permit changing "+key+" on an existing trust.", 409)
        if key in operation["after"]:
            candidate[key] = deepcopy(operation["after"][key])
        else:
            candidate.pop(key, None)
    body = writable(candidate, definitions)
    operation.update(method="PUT", body=body, before=view(original, definitions),
                     after=view(candidate, definitions), etag=etag,
                     verifyFields=sorted((before.keys() | body.keys())-{"schemas"}),
                     _put={"definitions":definitions, "schemas":deepcopy(uris),
                           "fingerprint":fingerprint(original), "schemaFingerprint":digest(definitions),
                           "opaqueFields":sorted((before.keys() | body.keys())-set(project(original))-{"schemas"})})


def preflight(adapter, env, operation, fingerprint):
    original, _ = read(env, operation["trustId"])
    original.setdefault("schemas", deepcopy(operation["_put"]["schemas"]))
    if fingerprint(original) != operation["_put"]["fingerprint"]:
        raise ProviderError("Trust changed after review, including retained settings. Read and prepare again.", 409)
    definitions = schemas_for(env, operation["_put"]["schemas"])
    if digest(definitions) != operation["_put"]["schemaFingerprint"]:
        raise ProviderError("Trust schema changed after review. Read and prepare again.", 409)
    if operation["after"]["active"] and any(trust.get("active") is True and
            trust.get("issuer")==operation["after"]["issuer"] and trust.get("id")!=operation["trustId"]
            for trust in adapter.trusts(env)):
        raise ProviderError("Another active trust matches this issuer.", 409)
