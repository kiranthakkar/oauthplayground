"""OCI-specific capability metadata and reviewed JWT trust edits.

OAuth access-token and UPST trusts share schema fields. Classification is evidence
of compatible configuration, not proof that a particular exchange is enabled.
"""
from copy import deepcopy
import json
from urllib.parse import quote
from backend.providers.errors import ProviderError
from backend.shared.urls import https_url
from . import _oci_source as source
from . import _directional_trust as directional

CAPABILITIES = [
    {"id":"idjag-inbound","label":"ID-JAG inbound","group":"ID-JAG","description":"Redeem an ID-JAG for an OAuth access token.","direction":"inbound"},
    {"id":"idjag-outbound","label":"ID-JAG outbound","group":"ID-JAG","description":"Issue an ID-JAG from a source-domain ID token.","direction":"outbound"},
    {"id":"jwt-oauth","label":"JWT → OAuth / UPST","group":"Token Exchange","description":"One User trust supports JWT exchange for OAuth access tokens and UPST. Configure shared issuer verification, allowed clients and user mapping here."},
    {"id":"jwt-rpst","label":"JWT → RPST","group":"Token Exchange","description":"Configure an OCI resource-principal trust for workload identity federation."},
]
EXTRA_FIELDS = ["accountId","clientClaimName","clientClaimValues","clockSkewSeconds",
                "impersonationServiceUsers","impersonatingResource","claimValidations","claimPropagations"]
RUNTIME = {item["id"] for item in CAPABILITIES if item["id"].startswith("jwt-")} | {"jwt-upst"}  # Legacy API alias; not a separate UI capability.

def classify(trust):
    if trust.get("type") != "JWT": return []
    rows=trust.get("idJagClients",[])
    if not isinstance(rows,list): rows=[]
    result=[]
    if trust.get("idJagEnabled") is True:
        if any(isinstance(row,dict) and row.get("idJagOauthClientIds") and row.get("inboundIdJagCrossDomainClientId") for row in rows):
            result.append("idjag-inbound")
        if any(isinstance(row,dict) and row.get("idJagOauthClientIds") and row.get("outboundIdJagPermittedScopes") and row.get("outboundIdJagPermittedResources") for row in rows):
            result.append("idjag-outbound")
    if trust.get("subjectType")=="Resource": result.append("jwt-rpst")
    elif trust.get("subjectType")=="User" and (trust.get("subjectMappingAttribute") or trust.get("impersonationServiceUsers")):
        result.append("jwt-oauth")
    return result

def list_value(value,label,*,clients=False,optional=True):
    return [] if value==[] and optional else source.identifiers(value,label,clients=clients)

def complex_rows(incoming,original,keys,label,limit):
    """Merge known fields using unambiguous authoritative row indices."""
    if not isinstance(incoming,list) or len(incoming)>limit: raise ProviderError("Invalid "+label+" rows.")
    if not isinstance(original,list) or any(not isinstance(row,dict) for row in original): raise ProviderError("Invalid saved "+label+" rows.")
    used=set();result=[];identities=set()
    for item in incoming:
        if not isinstance(item,dict) or set(item)!={"index",*keys}: raise ProviderError("Invalid "+label+" row.")
        index=item["index"]
        if index is not None and (type(index) is not int or index<0 or index>=len(original) or index in used): raise ProviderError("Invalid "+label+" row binding.")
        if index is not None: used.add(index)
        row=deepcopy(original[index]) if index is not None else {}
        row.update({key:directional.bounded(item[key],label+" "+key,True) for key in keys})
        identity=tuple(row[key] for key in keys)
        if identity in identities: raise ProviderError("Duplicate "+label+" row.")
        identities.add(identity);result.append(row)
    return result

def writable_service_user_rules(rows):
    """$ref is server-derived; keep writable OCIDs and unknown saved settings."""
    return [{key:deepcopy(value) for key,value in row.items() if key != "$ref"}
            if isinstance(row,dict) else deepcopy(row) for row in rows]

def array_changes(before,after,name,*,keys=None,clients=False):
    """Remove precise old values/entries and add only new values, never bulk clear."""
    old=before.get(name,[]) or [];new=after.get(name,[]) or []
    if not isinstance(old,list) or not isinstance(new,list):raise ProviderError("Invalid saved "+name+".")
    if name=="impersonationServiceUsers":
        old,new=writable_service_user_rules(old),writable_service_user_rules(new)
    if old==new:return []
    changes=[]
    ordered=name=="impersonationServiceUsers"
    for value in old:
        if value in new and not ordered:continue
        if keys:
            if not isinstance(value,dict) or any(not isinstance(value.get(k),str) for k in keys):raise ProviderError("Cannot identify saved "+name+" row.")
            if sum(all(row.get(k)==value[k] for k in keys) for row in old)!=1:raise ProviderError("Ambiguous saved "+name+" row.")
            predicate=" and ".join(k+" eq "+json.dumps(value[k]) for k in keys)
        else:
            if not isinstance(value,str):raise ProviderError("Invalid saved "+name+" value.")
            if sum((item.lower()==value.lower() if clients and isinstance(item,str) else item==value) for item in old)!=1:raise ProviderError("Ambiguous saved "+name+" value.")
            predicate="value eq "+json.dumps(value)
        changes.append({"op":"REMOVE","path":name+"["+predicate+"]"})
    additions=deepcopy(new) if ordered else [value for value in new if value not in old]
    if additions:changes.append({"op":"ADD","path":name,"value":deepcopy(additions)})
    return changes

def prepare(adapter,environments,values,selections,mode,templates):
    if mode!="source" or set(values)!={"capabilityEdit"}:raise ProviderError("Configure one domain and capability at a time.")
    edit=values["capabilityEdit"]
    if not isinstance(edit,dict) or set(edit)!={"capability","baseline","common","verification","settings"}:raise ProviderError("Invalid capability trust edit.")
    capability=edit["capability"]
    if capability not in RUNTIME:raise ProviderError("Unsupported JWT trust capability.")
    common,verification,settings=edit["common"],edit["verification"],edit["settings"]
    if not isinstance(common,dict) or set(common)!={"name","issuer","description","active"}:raise ProviderError("Unexpected common trust fields.")
    if not isinstance(verification,dict) or set(verification)!={"keyMethod","publicKeyEndpoint","publicCertificate"}:raise ProviderError("Unexpected key fields.")
    allowed={"oauthClients","clientClaimName","clientClaimValues","subjectClaimName","subjectMappingAttribute","allowImpersonation","impersonationServiceUsers","impersonatingResource","claimValidations","claimPropagations","accountId","clockSkewSeconds"}
    if not isinstance(settings,dict) or set(settings)!=allowed:raise ProviderError("Unexpected JWT trust settings.")
    name=directional.bounded(common["name"],"trust name",True);issuer=directional.bounded(common["issuer"],"issuer",True)
    try:https_url(issuer,"Issuer")
    except ValueError as error:raise ProviderError(str(error)) from None
    if type(common["active"]) is not bool or type(settings["allowImpersonation"]) is not bool:raise ProviderError("Active and allowImpersonation must be booleans.")
    env=environments["source"];selected_id=selections.get("source","");template_id=templates.get("source","")
    if set(selections)-{"source"} or set(templates)-{"source"} or (selected_id and template_id):raise ProviderError("Invalid single-domain trust selection.")
    origin_id=selected_id or template_id;base=None;etag=None;baseline=edit["baseline"]
    if origin_id:
        if not isinstance(baseline,dict) or baseline.get("id")!=origin_id:raise ProviderError("Load the trust before editing.",409)
        base,etag=adapter.selected(env,origin_id,baseline.get("issuer"),False,allow_impersonation=True)
        if directional.snapshot(base)!=directional.snapshot(baseline):raise ProviderError("Trust changed since loading. Read it again.",409)
    elif baseline is not None:raise ProviderError("A new trust cannot include an existing snapshot.")
    if selected_id and name!=base.get("name"):
        raise ProviderError("Trust names cannot be changed after creation. Restore the saved name, or use Duplicate to create a separately named trust.")
    if template_id and (name==base.get("name") or common["active"]):raise ProviderError("Duplicates require a new name and must start inactive.")
    if common["active"] and any(t.get("active") is True and t.get("issuer")==issuer and t.get("id")!=selected_id for t in adapter.trusts(env)):
        raise ProviderError("Another active trust matches this issuer. Select it rather than creating a duplicate.")
    resource=capability=="jwt-rpst"
    subject_type="Resource" if resource else "User"
    # Switching a shared subject type silently breaks existing principal mappings.
    if base and base.get("subjectType") not in (None,"",subject_type):raise ProviderError("This trust has a different shared subjectType. It cannot safely combine User and Resource capabilities.")
    if resource and "idjag-inbound" in classify(base or {}):raise ProviderError("RPST Resource mapping conflicts with this trust's inbound ID-JAG User mapping.")
    desired={"schemas":[source.SCHEMA],"name":name,"issuer":issuer,"type":"JWT","active":common["active"],"subjectType":subject_type}
    description=directional.bounded(common["description"],"description")
    managed={"name","issuer","active","type","description","oauthClients","allowImpersonation","accountId","clockSkewSeconds","subjectType"}
    if description:desired["description"]=description
    desired["oauthClients"]=list_value(settings["oauthClients"],"oauthClients",clients=True,optional=resource)
    if not resource and not desired["oauthClients"]:raise ProviderError("Enter at least one allowed OAuth client.")
    if not resource:managed.update({"clientClaimName","clientClaimValues"})
    for key in (("accountId",) if resource else ("clientClaimName","accountId")):
        value=directional.bounded(settings[key],key)
        if value:desired[key]=value
    if not resource:
        raw_claims=settings["clientClaimValues"]
        if not isinstance(raw_claims,list) or len(raw_claims)>100:raise ProviderError("Invalid clientClaimValues.")
        claim_values=list(dict.fromkeys(directional.bounded(value,"clientClaimValues",True) for value in raw_claims))
        if bool(desired.get("clientClaimName"))!=bool(claim_values):raise ProviderError("Configure clientClaimName and clientClaimValues together.")
        if claim_values:desired["clientClaimValues"]=claim_values
    skew=settings["clockSkewSeconds"]
    if skew not in (None,""):
        if type(skew) is not int or not 0<=skew<=300:raise ProviderError("clockSkewSeconds must be an integer from 0 to 300.")
        desired["clockSkewSeconds"]=skew
    norm=source.creation({"sourcePolicies":[{"idJagOauthClientIds":["validation"],"outboundIdJagPermittedScopes":["validation"],"outboundIdJagPermittedResources":["validation"]}],"sourceOauthClientMode":"omit","sourceKeyMethod":verification["keyMethod"],"sourcePublicKeyEndpoint":verification["publicKeyEndpoint"],"sourcePublicCertificate":verification["publicCertificate"]})
    key_fields={"publicKeyEndpoint","publicCertificate"}
    key_changed=not base or any(verification[k]!=(base or {}).get(k,"") for k in key_fields) or verification["keyMethod"]!=("endpoint" if base.get("publicKeyEndpoint") else "certificate" if base.get("publicCertificate") else "none")
    if key_changed:
        if not key_fields.intersection(norm):raise ProviderError("Configure an HTTPS key endpoint or public certificate.")
        managed.update(key_fields);desired.update({k:norm[k] for k in key_fields if k in norm})
    elif not any(base.get(k) for k in key_fields):raise ProviderError("Configure a verification key.")
    desired["allowImpersonation"]=settings["allowImpersonation"]
    array_keys={"oauthClients":None}
    if not resource:array_keys["clientClaimValues"]=None
    if resource:
        managed.update({"impersonatingResource","claimValidations","claimPropagations"})
        if not settings["allowImpersonation"]:raise ProviderError("The documented RPST workflow requires explicitly enabling resource impersonation and specifying impersonatingResource.")
        desired["impersonatingResource"]=directional.bounded(settings["impersonatingResource"],"impersonatingResource",True)
        desired["claimValidations"]=complex_rows(settings["claimValidations"],(base or {}).get("claimValidations",[]),("name","value"),"claim validation",5)
        if len({row["name"] for row in desired["claimValidations"]})!=len(desired["claimValidations"]):raise ProviderError("Use each claim validation name once.")
        desired["claimPropagations"]=list_value(settings["claimPropagations"],"claimPropagations")
        if len(desired["claimPropagations"])>3 or any(not value.startswith("ext_") for value in desired["claimPropagations"]):raise ProviderError("Use at most three ext_ claim propagation names.")
        array_keys.update(claimValidations=("name",),claimPropagations=None)
    else:
        managed.update({"subjectClaimName","subjectMappingAttribute","impersonationServiceUsers"})
        for key in ("subjectClaimName","subjectMappingAttribute"):
            value=directional.bounded(settings[key],key)
            if value:desired[key]=value
        if not settings["allowImpersonation"] and not desired.get("subjectMappingAttribute"):raise ProviderError("Configure subjectMappingAttribute for non-impersonating user lookup.")
        rules=complex_rows(settings["impersonationServiceUsers"],(base or {}).get("impersonationServiceUsers",[]),("rule","value"),"service-user rule",20)
        if settings["allowImpersonation"] and not rules:raise ProviderError("Add an explicit impersonationServiceUsers rule before enabling impersonation.")
        if rules:desired["impersonationServiceUsers"]=rules
        array_keys["impersonationServiceUsers"]=("rule","value")
    before=base if selected_id else None;after=deepcopy(base or {});after.update(desired)
    for key in managed-set(desired):after.pop(key,None)
    if resource and before is None:
        # New trusts, including duplicates, omit unsupported RPST client-claim controls.
        for key in ("clientClaimName","clientClaimValues"):after.pop(key,None)
    if before:
        scalar={key:value for key,value in desired.items() if key not in array_keys}
        changes=source.patch_changes(before,scalar)
        for key,keys in array_keys.items():changes.extend(array_changes(before,after,key,keys=keys,clients=key=="oauthClients"))
        changes.extend({"op":"REMOVE","path":key} for key in sorted(managed-set(desired)-set(array_keys)) if key in before)
        body={"schemas":[directional.PATCH],"Operations":changes};method="PATCH" if changes else "NONE"
    else:
        # Copy only the trusted adapter's writable projection, never SCIM identity/meta.
        after={key:value for key,value in after.items() if key not in ("id","ocid","meta")}
        if "impersonationServiceUsers" in after:
            after["impersonationServiceUsers"]=writable_service_user_rules(after["impersonationServiceUsers"])
        body=deepcopy(after);method="POST"
    operation={"role":"source","capability":capability,"direction":capability,"domainUrl":env["domainUrl"],"trustId":selected_id,
        "method":method,"path":"/admin/v1/IdentityPropagationTrusts"+("/"+quote(selected_id,safe="") if selected_id else ""),
        "before":before,"after":after,"body":body,"etag":etag if selected_id else None,"fingerprint":directional.fingerprint(before),
        "lookupIssuer":(before or {}).get("issuer",issuer),"templateId":template_id,"templateIssuer":(base or {}).get("issuer",issuer),
        "templateFingerprint":directional.fingerprint(base if template_id else None),"verifyFields":sorted(managed|key_fields|{"idJagClients"})}
    operation["affectedCapabilities"]=classify(base or {})
    return {},[operation]


def matches(expected,observed,fields):
    """Bounded read-back checks catch ignored removals/merge-only implementations."""
    def canon(key,value):
        if value is None and key in {"oauthClients","clientClaimValues","claimValidations","claimPropagations","impersonationServiceUsers","idJagClients"}:value=[]
        if isinstance(value,list):
            result=[json.dumps(canon(key,item),sort_keys=True) for item in value]
            return result if key=="impersonationServiceUsers" else sorted(result)
        if isinstance(value,dict):return {k:canon(k,v) for k,v in value.items() if not (key=="impersonationServiceUsers" and k=="$ref")}
        return value.lower() if key in ("oauthClients","idJagOauthClientIds","inboundIdJagCrossDomainClientId") and isinstance(value,str) else value
    return all(canon(key,expected.get(key))==canon(key,observed.get(key)) for key in fields)
