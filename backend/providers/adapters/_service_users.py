"""OCI service-user listing and narrowly reviewed creation; no credentials retained."""
from backend.providers import client
from backend.providers.errors import ProviderError

EXTENSION = "urn:ietf:params:scim:schemas:oracle:idcs:extension:user:User"
CORE = "urn:ietf:params:scim:schemas:core:2.0:User"
ATTRIBUTES = "id,userName,active," + EXTENSION + ":serviceUser"

def view(user):
    extension=user.get(EXTENSION)
    if not isinstance(extension,dict) or extension.get("serviceUser") is not True:
        return None
    if any(not isinstance(user.get(key), str) or not user[key] or len(user[key]) > 255 for key in ("id", "userName")):
        raise ProviderError("Provider returned an invalid service user.", 502)
    return {"id": user["id"], "userName": user["userName"], "active": user.get("active") is True}

def read(env):
    users = client.collection(env, "Users", attributes=ATTRIBUTES, filter_value=EXTENSION + ":serviceUser eq true")
    return {"serviceUsers": [value for user in users if (value := view(user)) is not None]}

def available(env, name):
    # The provider enforces uniqueness too; never convert an ordinary account.
    import json
    matches = client.collection(env, "Users", attributes="id,userName", filter_value="userName eq " + json.dumps(name))
    if matches:
        raise ProviderError("That username already exists. Choose another name or load existing service users.", 409)

def prepare(environments, fields, selections, mode, templates):
    if mode != "source" or selections or templates or not isinstance(fields, dict) or set(fields) != {"serviceUserCreate"}:
        raise ProviderError("Service-user creation requires one domain and no trust selections.")
    incoming = fields["serviceUserCreate"]
    if not isinstance(incoming, dict) or set(incoming) != {"userName"}:
        raise ProviderError("Only a service-user username can be configured.")
    name = incoming["userName"]
    if not isinstance(name, str) or not name.strip() or len(name) > 255 or any(ord(c) < 32 for c in name):
        raise ProviderError("Enter a service-user username of 1–255 characters without control characters.")
    name = name.strip()
    available(environments["source"], name)
    body = {"schemas": [CORE], EXTENSION: {"serviceUser": True}, "userName": name}
    return {"userName": name}, [{"role": "source", "kind": "service-user-create", "method": "POST", "path": "/admin/v1/Users", "domainUrl": environments["source"]["domainUrl"], "body": body, "before": None, "after": body}]

def preflight(env, operation):
    available(env, operation["body"]["userName"])

def apply(env, operation, plan_id):
    from uuid import uuid5, NAMESPACE_URL
    result, _, request_id = client.request(env, "POST", "/admin/v1/Users", operation["body"], headers={"opc-retry-token": str(uuid5(NAMESPACE_URL, plan_id + "service-user"))})
    try:
        user = view(result)
        if not user or user["userName"] != operation["body"]["userName"]:
            raise ProviderError("Unexpected created user.")
    except (ProviderError, AttributeError, TypeError):
        raise ProviderError("Creation response could not be verified. Load service users to reconcile; do not automatically retry creation.", 502, uncertain=True, request_id=request_id) from None
    return {"state": "applied", "user": user, "requestId": request_id}
