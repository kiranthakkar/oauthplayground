"""OCI IAM ID-JAG trust adapter; uses existing target resources and scopes only."""
from copy import deepcopy
from hashlib import sha256
import json
import re
from urllib.parse import quote
from uuid import uuid5, NAMESPACE_URL
from backend.providers import client
from backend.providers.adapters import _oci_source as oci_source
from backend.providers.adapters import _directional_trust, _trust_capabilities, _service_users
from backend.providers.errors import ProviderError
from backend.shared.urls import https_url

SCHEMA = "urn:ietf:params:scim:schemas:oracle:idcs:IdentityPropagationTrust"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
TRUST_FIELDS = ["id", "name", "type", "issuer", "active", "idJagEnabled", "idJagClients",
                "description", "oauthClients", "publicKeyEndpoint", "publicCertificate", "subjectClaimName",
                "subjectMappingAttribute", "subjectType", "allowImpersonation", "meta"] + _trust_capabilities.EXTRA_FIELDS
TRUST_ATTRIBUTES = ",".join(TRUST_FIELDS)
FORM_FIELDS = [
    {"key":"sourceIssuer","label":"Source issuer (exact ID-token / ID-JAG iss)","required":True,"type":"url"},
    {"key":"sourceClientId","label":"Source runtime client ID","required":True},
    {"key":"targetClientId","label":"Target runtime client ID","required":True},
    {"key":"sourceActive","label":"Source trust active","type":"checkbox","default":True},
    {"key":"targetActive","label":"Target trust active","type":"checkbox","default":True},
    {"key":"sourceTrustName","label":"Source outbound trust name","required":True,"default":"Playground outbound ID-JAG trust"},
    {"key":"targetTrustName","label":"Target inbound trust name","required":True,"default":"Playground inbound ID-JAG trust"},
    {"key":"resources","label":"Existing target resources (one identifier per line)","type":"textarea","required":True},
    {"key":"scopes","label":"Existing target scopes (space or newline separated)","type":"textarea","required":True},
    {"key":"keyMethod","label":"Source signing-key verification","type":"select","default":"endpoint",
     "choices":[{"value":"endpoint","label":"Public-key endpoint"},{"value":"certificate","label":"Public X.509 certificate"}]},
    {"key":"publicKeyEndpoint","label":"Source public-key endpoint (HTTPS)","type":"url","visibleWhen":{"keyMethod":"endpoint"}},
    {"key":"publicCertificate","label":"Source public certificate (base64 DER or PEM; public certificate only)","type":"textarea","visibleWhen":{"keyMethod":"certificate"}},
    {"key":"subjectClaimName","label":"ID-JAG subject claim","default":"sub","required":True},
    {"key":"subjectMappingAttribute","label":"Target user attribute matching that claim","default":"userName","required":True},
] + oci_source.FIELDS
def fingerprint(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def trust_view(value):
    return {key: deepcopy(value[key]) for key in TRUST_FIELDS if key in value}

def identifier(value, label):
    if not isinstance(value, str) or not value.strip() or len(value) > 2048 or any(c in value for c in "\r\n\x00"):
        raise ProviderError(label + " is required and must be a bounded single-line value.")
    return value.strip()

def trust_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,200}", value):
        raise ProviderError("Invalid trust ID.")
    return value

def strings(value, label):
    if not isinstance(value, list) or not value or len(value) > 100 or any(not isinstance(v, str) or not v or len(v) > 2048 or any(c.isspace() for c in v) for v in value):
        raise ProviderError(label + " must contain 1–100 nonempty identifiers.")
    return list(dict.fromkeys(value))

class OciIamAdapter:
    descriptor = {"id":"oci-iam","label":"OCI IAM Domains","version":"1.0","contractVersion":1,
                  "serviceUsers":True,"credentialMethod":"bearer","sourceSigningKeyPath":"/admin/v1/SigningCert/jwk","operations":[{"id":"idjag-trust-pair","label":"ID-JAG source and target trusts",
                  "description":"Choose a capability and one domain. Review shared changes before applying. No resources, scopes, clients or users are created.",
                  "fields":FORM_FIELDS,"directionalTrustForm":True,"singleDomainTrustForm":True,
                  "capabilityTrustForm":True,"capabilities":_trust_capabilities.CAPABILITIES},{"id":"service-user-create","label":"Create service user","fields":[]}]}

    def trusts(self, env):
        return [trust_view(item) for item in client.collection(env, "IdentityPropagationTrusts", attributes=TRUST_ATTRIBUTES)]

    def resources(self, env):
        apps = client.collection(env, "Apps", attributes="id,displayName,active,isOAuthResource,resource,audience,scopes",
                                 filter_value="isOAuthResource eq true")
        result = []
        for app in apps:
            if app.get("active") is not True or app.get("isOAuthResource") is not True:
                continue
            scopes = app.get("scopes", [])
            if not isinstance(scopes, list):
                raise ProviderError("Provider returned invalid API scopes.", 502)
            resource = app.get("resource") or app.get("audience")
            if not isinstance(resource, str) or not resource:
                continue
            values = []
            for scope in scopes:
                if isinstance(scope, dict):
                    audience, value = app.get("audience") or "", scope.get("value", "")
                    if not isinstance(audience,str) or not isinstance(value,str):
                        raise ProviderError("Provider returned invalid scope identifiers.",502)
                    fqs = scope.get("fqs") or (audience + value)
                    if isinstance(fqs, str) and fqs:
                        values.append(fqs)
            result.append({"id":app.get("id",""),"name":app.get("displayName",""),"resource":resource,"scopes":values})
        return result

    def validate_fields(self, fields,mode="both"):
        allowed = {f["key"] for f in FORM_FIELDS} | {"sourcePolicyBaseline","sourcePolicyIndices"}
        if not isinstance(fields, dict) or set(fields) - allowed:
            raise ProviderError("Unexpected trust configuration fields.")
        structured = mode != "target" and "sourcePolicies" in fields
        result = {}
        for field in FORM_FIELDS:
            key = field["key"]
            if key in oci_source.KEYS: continue
            if key in ("sourceActive","targetActive"):
                value=fields.get(key,True)
                if type(value) is not bool: raise ProviderError("Trust active state must be true or false.")
                result[key]=value
            elif key in ("resources", "scopes"):
                result[key] = [] if structured or (mode=="target" and not fields.get(key)) else strings(fields.get(key), field["label"])
            else:
                value = fields.get(key, field.get("default", ""))
                if not isinstance(value, str) or len(value) > (24000 if key == "publicCertificate" else 2048):
                    raise ProviderError("Invalid " + field["label"] + ".")
                result[key] = value.strip()
                required=field.get("required")
                if structured and mode=="source" and key=="sourceClientId": required=False
                if mode=="source" and key in ("targetClientId","targetTrustName","subjectClaimName","subjectMappingAttribute"): required=False
                if mode=="target" and key=="sourceTrustName": required=False
                if required:
                    result[key] = identifier(value, field["label"])
        if "PRIVATE KEY" in result["publicCertificate"]:
            raise ProviderError("Provide only a public certificate, never a private key.")
        if result["keyMethod"] == "endpoint":
            result["publicCertificate"] = ""
        else:
            result["publicKeyEndpoint"] = ""
        try:
            https_url(result["sourceIssuer"], "Source issuer")
            if mode=="source" and (structured or (not result["publicKeyEndpoint"] and not result["publicCertificate"])):
                pass
            elif result["keyMethod"] == "endpoint":
                https_url(result["publicKeyEndpoint"], "Source public-key endpoint")
            elif result["keyMethod"] == "certificate":
                certificate = result["publicCertificate"]
                if not certificate or "PRIVATE KEY" in certificate:
                    raise ValueError("A public X.509 certificate is required; never provide a private key.")
                import base64, ssl
                if "BEGIN CERTIFICATE" in certificate:
                    certificate = ssl.PEM_cert_to_DER_cert(certificate)
                der = base64.b64decode(certificate, validate=True)
                # Validate certificate shape using the standard-library TLS certificate loader.
                ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(der))
                result["publicCertificate"] = certificate
            else:
                raise ValueError("Choose a public-key endpoint or public certificate.")
        except (ValueError, OSError):
            raise ProviderError("Provide a valid HTTPS source issuer and signing-key endpoint, or a valid public X.509 certificate.") from None
        if len({scope.startswith("urn:opc:idm:") for scope in result["scopes"]})>1:
            raise ProviderError("Use one scope family per plan.")
        if structured:
            result["sourceCreation"] = oci_source.creation(fields)
            for key in ("sourcePolicyBaseline","sourcePolicyIndices"):
                if key in fields: result[key]=deepcopy(fields[key])
        return result

    def read(self, env, kind):
        if kind == "service-users":
            return _service_users.read(env)
        if kind == "trusts":
            return {"trusts": self.trusts(env)}
        if kind == "resources":
            return {"resources": self.resources(env)}
        raise ProviderError("Unsupported configuration resource.")

    def selected(self, env, selected_id, issuer,active=True,*,allow_impersonation=False):
        trusts = self.trusts(env)
        matches = [item for item in trusts if item.get("active") is True and item.get("issuer") == issuer]
        if active and any(item.get("id") != selected_id for item in matches):
            raise ProviderError("Another active trust already matches this issuer. Select that trust rather than creating a duplicate.")
        if not selected_id:
            return None, None
        path = "/admin/v1/IdentityPropagationTrusts/" + quote(trust_id(selected_id), safe="")
        before, etag, _ = client.request(env, "GET", path, query={"attributes":TRUST_ATTRIBUTES})
        before = trust_view(before)
        if before.get("type") != "JWT" or before.get("issuer") != issuer:
            raise ProviderError("Select a JWT trust with the exact source issuer; this workflow does not repurpose unrelated trusts.")
        if before.get("allowImpersonation") is True and not allow_impersonation:
            raise ProviderError("This trust enables impersonation. Use a dedicated non-impersonating ID-JAG trust.")
        return before, etag

    def entry(self, before, fields, role):
        entries = deepcopy((before or {}).get("idJagClients", []))
        if not isinstance(entries, list) or any(not isinstance(item, dict) for item in entries):
            raise ProviderError("Existing trust has invalid ID-JAG client policies.")
        client_id = fields["sourceClientId"] if role == "source" else fields["targetClientId"]
        def same(values, value):
            return isinstance(values, list) and any(isinstance(v, str) and v.lower() == value.lower() for v in values)
        matches = [entry for entry in entries if same(entry.get("idJagOauthClientIds"), client_id) and
                   (role == "source" or same(entry.get("inboundIdJagCrossDomainClientId"),fields["sourceClientId"]))]
        if len(matches) > 1:
            raise ProviderError("Multiple matching client-policy entries exist. Resolve the ambiguity before editing.")
        if matches:
            entry = matches[0]
            if len(entry["idJagOauthClientIds"]) != 1 or (role == "target" and len(entry["inboundIdJagCrossDomainClientId"]) != 1):
                raise ProviderError("This client policy is shared with other clients. Split it before editing through this workflow.")
        else:
            entry = {"idJagOauthClientIds":[client_id]}
            entries.append(entry)
        if role == "source":
            entry.update(outboundIdJagPermittedScopes=fields["scopes"],outboundIdJagPermittedResources=fields["resources"])
        else:
            entry["inboundIdJagCrossDomainClientId"] = [fields["sourceClientId"]]
        return entries

    def prepare(self, environments, values, selections,mode="both",templates=None):
        if isinstance(values,dict) and "serviceUserCreate" in values:
            return _service_users.prepare(environments,values,selections,mode,templates or {})
        if isinstance(values,dict) and "capabilityEdit" in values:
            return _trust_capabilities.prepare(self,environments,values,selections,mode,templates or {})
        if isinstance(values,dict) and "deleteTrust" in values:
            return _directional_trust.prepare_delete(self,environments,values,selections,mode,templates or {})
        if isinstance(values,dict) and "trustEdits" in values:
            return _directional_trust.prepare(self,environments,values,selections,mode,templates or {})
        fields = self.validate_fields(values,mode)
        templates=templates or {}
        operations = []
        for role in (("source","target") if mode=="both" else (mode,)):
            env, selected_id = environments[role], selections.get(role, "")
            active=fields[role+"Active"]
            before, etag = self.selected(env, selected_id, fields["sourceIssuer"],active)
            template_id=templates.get(role,"")
            template=None
            if template_id:
                if selected_id: raise ProviderError("A duplicate must create a new trust.")
                template,_,_=client.request(env,"GET","/admin/v1/IdentityPropagationTrusts/"+quote(trust_id(template_id),safe=""),query={"attributes":TRUST_ATTRIBUTES})
                template=trust_view(template)
                if template.get("type")!="JWT" or template.get("allowImpersonation") is True:
                    raise ProviderError("Only non-impersonating JWT trusts can be duplicated.")
                if fields[role+"TrustName"]==template.get("name"):
                    raise ProviderError("Give the duplicate a new trust name.")
            base=before or template
            existing_clients = (base or {}).get("oauthClients",[])
            if not isinstance(existing_clients,list) or any(not isinstance(item,str) for item in existing_clients):
                raise ProviderError("Existing trust has invalid OAuth client references.")
            desired = {"schemas":[SCHEMA],"name":fields[role+"TrustName"],"type":"JWT","issuer":fields["sourceIssuer"],
                       "active":active,"idJagEnabled":True,
                       "idJagClients":[] if role=="source" and "sourceCreation" in fields else self.entry(base,fields,role),
                       "oauthClients":list(dict.fromkeys(existing_clients + [fields[role+"ClientId"]]))}
            key = "publicKeyEndpoint" if fields["keyMethod"] == "endpoint" else "publicCertificate"
            if fields[key]: desired[key] = fields[key]
            if role == "target":
                desired.update(subjectClaimName=fields["subjectClaimName"],subjectMappingAttribute=fields["subjectMappingAttribute"])
            if role=="source" and "sourceCreation" in fields:
                # Source optional fields are independent from Target verification/mapping.
                desired={"schemas":[SCHEMA],"name":fields["sourceTrustName"],"type":"JWT",
                         "issuer":fields["sourceIssuer"],"active":active,"idJagEnabled":True,
                         **deepcopy(fields["sourceCreation"])}
                key="publicCertificate" if "publicCertificate" in desired else "publicKeyEndpoint"
                if base:
                    desired["idJagClients"]=oci_source.merge_policies(
                        deepcopy(base.get("idJagClients",[])),desired["idJagClients"],
                        fields.get("sourcePolicyBaseline"),fields.get("sourcePolicyIndices"))
                elif "sourcePolicyBaseline" in fields or "sourcePolicyIndices" in fields:
                    raise ProviderError("Policy row bindings require a selected Source trust or duplicate template.")
            removed_optional = (oci_source.OPTIONAL_FIELDS-set(desired)) if role=="source" and "sourceCreation" in fields else set()
            if before:
                changes = oci_source.patch_changes(before,desired)
                if role=="target" and before.get("subjectType")=="User":changes.append({"op":"REMOVE","path":"subjectType"})
                other_key = "publicCertificate" if key == "publicKeyEndpoint" else "publicKeyEndpoint"
                for name in sorted(removed_optional | ({other_key} if before.get(other_key) else set())):
                    if name in before: changes.append({"op":"REMOVE","path":name})
                body = {"schemas":[PATCH],"Operations":changes}
                method = "PATCH" if changes else "NONE"
            else:
                body, method = desired, "POST"
            path = "/admin/v1/IdentityPropagationTrusts" + ("/"+selected_id if selected_id else "")
            after = deepcopy(before or {})
            after.update(desired)
            if role=="target" and before and before.get("subjectType")=="User":after.pop("subjectType",None)
            after.pop("publicCertificate" if key == "publicKeyEndpoint" else "publicKeyEndpoint", None)
            for name in removed_optional: after.pop(name,None)
            operations.append({"role":role,"domainUrl":env["domainUrl"],"trustId":selected_id,"method":method,"path":path,
                               "before":before,"after":after,"body":body,"etag":etag,
                               **({"verifyFields":["subjectType"]} if role=="target" and before and before.get("subjectType")=="User" else {}),
                               "fingerprint":fingerprint(before),"templateId":template_id,"templateFingerprint":fingerprint(template)})
        return fields, operations

    def preflight(self, env, operation):
        if operation.get("kind")=="service-user-create":
            return _service_users.preflight(env,operation)
        if "direction" in operation:
            return _directional_trust.preflight(self,env,operation)
        before, _ = self.selected(env, operation["trustId"], operation["after"]["issuer"],operation["after"]["active"])
        if operation.get("templateId"):
            template,_,_=client.request(env,"GET","/admin/v1/IdentityPropagationTrusts/"+quote(trust_id(operation["templateId"]),safe=""),query={"attributes":TRUST_ATTRIBUTES})
            if fingerprint(trust_view(template))!=operation["templateFingerprint"]:
                raise ProviderError("The duplicate template changed. Read and prepare again.",409)
        if fingerprint(before) != operation["fingerprint"]:
            raise ProviderError("Trust changed after preparation. Read fresh configuration and prepare again.",409)

    def apply(self, env, operation, plan_id):
        if operation.get("kind")=="service-user-create":
            return _service_users.apply(env,operation,plan_id)
        if operation["method"] == "NONE":
            return {"state":"unchanged","trustId":operation["trustId"]}
        headers = {"opc-retry-token":str(uuid5(NAMESPACE_URL,plan_id+operation["role"]))}
        if operation["etag"]:
            headers["If-Match"] = operation["etag"]
        result, _, request_id = client.request(env,operation["method"],operation["path"],operation["body"],headers=headers)
        if operation["method"]=="DELETE":
            return {"state":"applied","trustId":operation["trustId"],"requestId":request_id}
        if not result.get("id"):
            raise ProviderError("Write returned no trust ID. Read current state before preparing another plan.",502,uncertain=True)
        if operation.get("verifyFields") and operation["method"]=="PATCH":
            try:
                observed,_,_=client.request(env,"GET",operation["path"],query={"attributes":TRUST_ATTRIBUTES})
                if observed.get("id")!=operation["trustId"] or not _trust_capabilities.matches(operation["after"],observed,operation["verifyFields"]):
                    raise ProviderError("Saved trust does not match the reviewed changes.")
            except ProviderError:
                raise ProviderError("OCI accepted the PATCH, but saved trust verification failed. Load trusts and reconcile before preparing again; the write will not be retried automatically.",502,request_id=request_id,uncertain=True) from None
        policy_patch=operation["method"]=="PATCH" and any(
            (change.get("path")=="idJagClients" or change.get("path","").startswith("idJagClients[")) for change in operation["body"].get("Operations",[]))
        if policy_patch:
            if result["id"]!=operation["trustId"]:
                raise ProviderError("PATCH returned a different trust ID. Read current state before preparing again.",502,
                                    request_id=request_id,uncertain=True)
            try:
                observed,_,_=client.request(env,"GET",operation["path"],query={"attributes":"id,idJagClients"})
            except ProviderError:
                raise ProviderError("OCI accepted the PATCH, but saved-policy verification failed. Read trusts and reconcile before preparing again; the write will not be retried automatically.",
                                    502,request_id=request_id,uncertain=True) from None
            if observed.get("id")!=operation["trustId"] or not oci_source.policies_match(
                    operation["after"].get("idJagClients",[]),observed.get("idJagClients",[])):
                raise ProviderError("OCI accepted the PATCH, but the saved idJagClients policies do not match the reviewed changes. Read trusts and reconcile before preparing again; the write will not be retried automatically.",
                                    502,request_id=request_id,uncertain=True)
        client_patch=operation["method"]=="PATCH" and any(change.get("path","").startswith("oauthClients") for change in operation["body"].get("Operations",[]))
        if client_patch and not operation.get("capability"):
            try:
                observed,_,_=client.request(env,"GET",operation["path"],query={"attributes":"id,oauthClients"})
                if observed.get("id")!=operation["trustId"] or not _trust_capabilities.matches(operation["after"],observed,["oauthClients"]):
                    raise ProviderError("Client list mismatch.")
            except ProviderError:
                raise ProviderError("OCI accepted the PATCH, but saved OAuth clients do not match review. Load trusts and reconcile; no automatic write retry.",502,request_id=request_id,uncertain=True) from None
        return {"state":"applied","trustId":result["id"],"requestId":request_id,
                **({"policyVerification":"matched"} if policy_patch else {})}

ADAPTER = OciIamAdapter()
