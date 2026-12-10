"""Validated Source trust form fields, policies and preservation of unmanaged settings."""
from copy import deepcopy
import base64
import ssl
from backend.providers.errors import ProviderError
from backend.shared.urls import https_url

SCHEMA = "urn:ietf:params:scim:schemas:oracle:idcs:IdentityPropagationTrust"
FIELDS = [
    {"key":"sourceDescription","label":"Description","type":"textarea"},
    {"key":"sourcePolicies","label":"Outbound policies","type":"outbound-policies"},
    {"key":"sourceOauthClientMode","label":"Top-level OAuth clients","type":"select","default":"policies",
     "choices":[{"value":"policies","label":"Use all policy client IDs"},{"value":"custom","label":"Custom list"},{"value":"omit","label":"Omit optional field"}]},
    {"key":"sourceOauthClients","label":"OAuth client IDs (space or newline separated)","type":"textarea","visibleWhen":{"sourceOauthClientMode":"custom"}},
    {"key":"sourceKeyMethod","label":"Optional source trust verification key","type":"select","default":"none",
     "choices":[{"value":"none","label":"Not configured"},{"value":"endpoint","label":"Public-key endpoint"},{"value":"certificate","label":"Public X.509 certificate"}]},
    {"key":"sourcePublicKeyEndpoint","label":"Source trust public-key endpoint (HTTPS)","type":"url","visibleWhen":{"sourceKeyMethod":"endpoint"}},
    {"key":"sourcePublicCertificate","label":"Source trust public certificate (base64 DER or PEM)","type":"textarea","visibleWhen":{"sourceKeyMethod":"certificate"}},
    {"key":"sourceSubjectClaimName","label":"Optional subject claim name"},
    {"key":"sourceSubjectMappingAttribute","label":"Optional subject mapping attribute"},
    {"key":"sourceSubjectType","label":"Optional subject type","type":"select","default":"",
     "choices":[{"value":"","label":"Not configured"},{"value":"User","label":"User"},{"value":"App","label":"App"},{"value":"Resource","label":"Resource"}]},
]
for field in FIELDS: field["sourceForm"]=True
KEYS = {field["key"] for field in FIELDS}
POLICY_KEYS = {"idJagOauthClientIds","outboundIdJagPermittedScopes","outboundIdJagPermittedResources"}

def identifiers(value, label, *, clients=False):
    if not isinstance(value,list) or not 1 <= len(value) <= 100:
        raise ProviderError(label+" must contain 1–100 identifiers.")
    result, seen = [], set()
    for item in value:
        if not isinstance(item,str) or not item or len(item)>2048 or any(char.isspace() or ord(char)<32 or ord(char)==127 for char in item):
            raise ProviderError(label+" contains an invalid identifier.")
        key=item.lower() if clients else item
        if key not in seen:
            result.append(item);seen.add(key)
    return result

def text(values, key, default=""):
    value=values.get(key,default)
    if not isinstance(value,str) or len(value)>(24000 if key=="sourcePublicCertificate" else 4000) or "\x00" in value:
        raise ProviderError("Invalid "+key+".")
    return value.strip()

def creation(values):
    rows=values["sourcePolicies"]
    if not isinstance(rows,list) or not 1 <= len(rows) <= 20:
        raise ProviderError("Provide 1–20 outbound policy rows.")
    policies,seen_clients=[],set()
    for index,row in enumerate(rows,1):
        if not isinstance(row,dict) or set(row)!=POLICY_KEYS:
            raise ProviderError("Each outbound policy needs client IDs, permitted scopes and permitted resources only.")
        policy={key:identifiers(row[key],"Policy "+str(index)+" "+key,clients=key=="idJagOauthClientIds") for key in sorted(POLICY_KEYS)}
        clients={item.lower() for item in policy["idJagOauthClientIds"]}
        if clients & seen_clients:
            raise ProviderError("A source client may appear in only one outbound policy row. Combine its permissions in that row.")
        seen_clients.update(clients)
        if len({scope.startswith("urn:opc:idm:") for scope in policy["outboundIdJagPermittedScopes"]})>1:
            raise ProviderError("Use one scope family within each outbound policy row.")
        policies.append(policy)
    result={"idJagClients":policies}
    description=text(values,"sourceDescription")
    if description:result["description"]=description
    mode=text(values,"sourceOauthClientMode","policies")
    if mode=="policies":
        result["oauthClients"]=[value for row in policies for value in row["idJagOauthClientIds"]]
    elif mode=="custom":
        result["oauthClients"]=[] if values.get("sourceOauthClients")==[] else identifiers(values.get("sourceOauthClients"),"Top-level OAuth clients",clients=True)
    elif mode!="omit":
        raise ProviderError("Choose a supported top-level OAuth client mode.")
    # Never accept a private key, even from a currently inactive field.
    certificate=text(values,"sourcePublicCertificate")
    if "PRIVATE KEY" in certificate:
        raise ProviderError("Provide only a public certificate, never a private key.")
    method=text(values,"sourceKeyMethod","none")
    if method=="endpoint":
        try:result["publicKeyEndpoint"]=https_url(text(values,"sourcePublicKeyEndpoint"),"Source trust public-key endpoint")
        except ValueError as error:raise ProviderError(str(error)) from None
    elif method=="certificate":
        try:
            der=ssl.PEM_cert_to_DER_cert(certificate) if "BEGIN CERTIFICATE" in certificate else base64.b64decode(certificate,validate=True)
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(der))
            result["publicCertificate"]=base64.b64encode(der).decode("ascii")
        except (ValueError,OSError):
            raise ProviderError("Provide a valid public X.509 certificate.") from None
    elif method!="none":
        raise ProviderError("Choose no source key, a public-key endpoint or a public certificate.")
    for field,key in [("sourceSubjectClaimName","subjectClaimName"),("sourceSubjectMappingAttribute","subjectMappingAttribute")]:
        value=text(values,field)
        if value:result[key]=value
    subject_type=text(values,"sourceSubjectType")
    if subject_type not in ("","User","App","Resource"):
        raise ProviderError("Choose a supported source subject type.")
    if subject_type:result["subjectType"]=subject_type
    return result


OPTIONAL_FIELDS={"description","oauthClients","publicKeyEndpoint","publicCertificate",
                 "subjectClaimName","subjectMappingAttribute","subjectType"}

def merge_policies(original, proposed, baseline, indices):
    """Only edit represented outbound rows, using authoritative provider values."""
    if not isinstance(original,list) or baseline != original:
        raise ProviderError("Source policies changed since loading. Read the trust again before preparing.",409)
    if not isinstance(indices,list) or len(indices)!=len(proposed):
        raise ProviderError("Invalid Source policy row bindings.")
    managed={i for i,row in enumerate(original) if isinstance(row,dict) and
             ("outboundIdJagPermittedScopes" in row or "outboundIdJagPermittedResources" in row)}
    bound=[i for i in indices if i is not None]
    if any(type(i) is not int or i not in managed for i in bound) or len(set(bound))!=len(bound):
        raise ProviderError("Invalid or duplicate Source policy row bindings.")
    replacements={index:row for index,row in zip(indices,proposed) if index is not None}
    result=[({**row,**replacements[i]} if i in replacements else row)
            for i,row in enumerate(original) if i not in managed or i in replacements]
    result.extend(row for index,row in zip(indices,proposed) if index is None)
    return result


def patch_changes(before,desired):
    """Target changed complex entries explicitly; never clear the entire collection."""
    import json
    changes=[]
    for name,value in desired.items():
        if name=="schemas" or before.get(name)==value:
            continue
        if name=="oauthClients" and before.get(name):
            from ._trust_capabilities import array_changes
            changes.extend(array_changes(before,desired,name,clients=True))
        elif name=="idJagClients" and before.get(name):
            original=before[name]
            if not isinstance(original,list) or any(not isinstance(row,dict) for row in original):
                raise ProviderError("The saved policy collection is invalid. Read the trust again.")
            for row in original:
                if row in value:continue
                clients=identifiers(row.get("idJagOauthClientIds"),"Original policy client IDs",clients=True)
                wanted={client.lower() for client in clients}
                matches=[candidate for candidate in original if wanted <= {
                    client.lower() for client in candidate.get("idJagOauthClientIds",[]) if isinstance(client,str)}]
                if len(matches)!=1:
                    raise ProviderError("Cannot uniquely identify this policy for removal. Split ambiguous client-policy entries before editing.")
                predicate=" and ".join("idJagOauthClientIds eq "+json.dumps(client) for client in clients)
                changes.append({"op":"REMOVE","path":"idJagClients["+predicate+"]"})
            additions=[row for row in value if row not in original]
            if additions:changes.append({"op":"ADD","path":name,"value":deepcopy(additions)})
        else:
            changes.append({"op":"REPLACE" if name in before else "ADD","path":name,"value":deepcopy(value)})
    return changes


def policies_match(expected,actual):
    """Compare policy sets without assuming provider array order or client-ID casing."""
    import json
    keys=("idJagOauthClientIds","outboundIdJagPermittedScopes","outboundIdJagPermittedResources","inboundIdJagCrossDomainClientId","outboundIdJagAud")
    def normalized(row):
        if not isinstance(row,dict):raise ValueError()
        values={}
        for key in keys:
            value=row.get(key,[])
            if value is None:value=[]
            if not isinstance(value,list) or any(not isinstance(item,str) for item in value):raise ValueError()
            values[key]=sorted(item.lower() if key in (keys[0],keys[3]) else item for item in value)
        return json.dumps(values,sort_keys=True)
    if not isinstance(expected,list) or not isinstance(actual,list) or len(expected)!=len(actual):return False
    try:
        remaining=list(actual)
        for row in expected:
            signature=normalized(row)
            matches=[(index,candidate) for index,candidate in enumerate(remaining) if normalized(candidate)==signature]
            if len(matches)!=1:return False
            index,candidate=matches[0]
            # Verify retained unknown values too; provider-added defaults may be present.
            if any(candidate.get(key)!=value for key,value in row.items() if key not in keys):return False
            remaining.pop(index)
        return not remaining
    except (ValueError,TypeError):
        return False
