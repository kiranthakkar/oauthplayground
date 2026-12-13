"""Direction-specific changes to shared ID-JAG trust records."""
from copy import deepcopy
from hashlib import sha256
import json
from urllib.parse import quote
from backend.providers.errors import ProviderError
from backend.shared.urls import https_url
from backend.providers.adapters import _oci_source as source

OUT=("outboundIdJagPermittedScopes","outboundIdJagPermittedResources","outboundIdJagAud")
IN=("inboundIdJagCrossDomainClientId",)
CLIENTS="idJagOauthClientIds"
SCHEMA=source.SCHEMA
PATCH="urn:ietf:params:scim:api:messages:2.0:PatchOp"
COMMON={"name","description","issuer","active","oauthMode","oauthClients"}
INBOUND={"keyMethod","publicKeyEndpoint","publicCertificate","subjectClaimName","subjectMappingAttribute"}
def snapshot(value):
    """Compare set-valued policy data independently of provider serialization order.

    Preserve duplicate values, absence, casing and unknown fields. Ordered rules
    (such as impersonationServiceUsers) must retain their exact order.
    """
    result=deepcopy({key:item for key,item in value.items() if key!="meta"})
    def ordered(items):
        return sorted(items) if isinstance(items,list) and all(isinstance(item,str) for item in items) else items
    if "oauthClients" in result:result["oauthClients"]=ordered(result["oauthClients"])
    rows=result.get("idJagClients")
    if isinstance(rows,list) and all(isinstance(row,dict) for row in rows):
        for row in rows:
            for key in (CLIENTS,*OUT,*IN):
                if key in row:row[key]=ordered(row[key])
        result["idJagClients"]=sorted(rows,key=lambda row:json.dumps(row,sort_keys=True,separators=(",",":")))
    return result

def fingerprint(value):
    retained=None if value is None else snapshot(value)
    # Preserve version/metadata preflight checks while ignoring set ordering only.
    if retained is not None and "meta" in value:retained["meta"]=value["meta"]
    return sha256(json.dumps(retained,sort_keys=True,separators=(",",":")).encode()).hexdigest()
def bounded(value,label,required=False):
    if not isinstance(value,str) or len(value)>4000 or "\x00" in value or (required and not value.strip()):
        raise ProviderError("Enter a valid "+label+".")
    return value.strip()
def has(row,keys):return any(row.get(key) for key in keys)

def policies(rows,indices,baseline,direction):
    if not isinstance(rows,list) or not 1<=len(rows)<=20 or not isinstance(indices,list) or len(indices)!=len(rows):
        raise ProviderError("Provide 1–20 policy rows with valid row bindings.")
    original=(baseline or {}).get("idJagClients",[])
    if not isinstance(original,list) or any(not isinstance(row,dict) for row in original):
        raise ProviderError("The existing trust has invalid policies.")
    used=[index for index in indices if index is not None]
    if any(type(index) is not int or index<0 or index>=len(original) for index in used) or len(set(used))!=len(used):
        raise ProviderError("Invalid or duplicate policy row bindings.")
    active_keys=OUT if direction=="outbound" else IN
    other_keys=IN if direction=="outbound" else OUT
    replacements,new_rows={},[]
    count=0;seen_clients={}
    for row,index in zip(rows,indices):
        if not isinstance(row,dict) or set(row)-{CLIENTS,*OUT,*IN} or not {CLIENTS,*OUT[:2],*IN}<=set(row):
            raise ProviderError("Unexpected policy fields.")
        old=deepcopy(original[index]) if index is not None else {}
        # Inactive-direction data from the browser is never used to construct a change.
        if not has(row,active_keys) and old and has(old,other_keys) and row[CLIENTS]==old.get(CLIENTS,[]):
            replacements[index]=old
            continue
        count+=1
        normalized={CLIENTS:source.identifiers(row[CLIENTS],"idJagOauthClientIds",clients=True)}
        for key in active_keys:
            if key=="outboundIdJagAud":
                if key in row and row[key]:normalized[key]=source.identifiers(row[key],key)
            else:normalized[key]=source.identifiers(row[key],key)
        clients={value.lower() for value in normalized[CLIENTS]}
        original_clients={value.lower() for value in source.identifiers(old.get(CLIENTS),"Original policy client IDs",clients=True)} if old else set()
        for client in clients:
            # Loaded overlaps can be edited/preserved through original row
            # bindings; new or reassigned overlapping clients remain blocked.
            retained=client in original_clients
            if client in seen_clients and not (retained and seen_clients[client]):
                raise ProviderError("Use each OAuth client in only one policy for new or reassigned client bindings.")
            seen_clients[client]=retained
        if direction=="outbound" and len({scope.startswith("urn:opc:idm:") for scope in normalized[OUT[0]]})>1:
            raise ProviderError("Use one scope family per outbound policy.")
        if index is None:new_rows.append(normalized)
        else:
            merged={**old,**normalized}
            if direction=="outbound" and "outboundIdJagAud" in row and not row["outboundIdJagAud"]:merged.pop("outboundIdJagAud",None)
            replacements[index]=merged
    if not count:raise ProviderError("Configure at least one "+direction+" policy.")
    result=[]
    for index,old in enumerate(original):
        if index in replacements:result.append(replacements[index])
        elif has(old,active_keys):
            remaining={key:value for key,value in old.items() if key not in active_keys}
            if has(remaining,other_keys):result.append(remaining)
        else:result.append(deepcopy(old))
    return result+new_rows

def prepare(adapter,environments,values,selections,mode,templates):
    expected={"source","target"} if mode=="both" else {mode}
    edits=values.get("trustEdits")
    if set(values)!={"trustEdits"} or not isinstance(edits,dict) or set(edits)!=expected:
        raise ProviderError("Provide trust edits for exactly the selected domains.")
    operations=[]
    for role in ("source","target"):
        if role not in expected:continue
        edit=edits[role]
        if not isinstance(edit,dict) or set(edit)!={"direction","common","inbound","rows","indices","baseline"}:
            raise ProviderError("Invalid directional trust edit.")
        direction=edit["direction"]
        if direction not in ("inbound","outbound"):raise ProviderError("Choose inbound or outbound.")
        common,inbound=edit["common"],edit["inbound"]
        if not isinstance(common,dict) or set(common)!=COMMON or not isinstance(inbound,dict) or set(inbound)-(INBOUND|{"subjectType"}) or not INBOUND<=set(inbound):
            raise ProviderError("Unexpected trust settings.")
        name=bounded(common["name"],"trust name",True)
        issuer=bounded(common["issuer"],"issuer",True)
        try:https_url(issuer,"Issuer")
        except ValueError as error:raise ProviderError(str(error)) from None
        if type(common["active"]) is not bool:raise ProviderError("Active must be true or false.")
        env=environments[role];selected_id=selections.get(role,"");template_id=templates.get(role,"")
        if selected_id and template_id:raise ProviderError("A duplicate must create a new trust.")
        origin_id=selected_id or template_id
        baseline=edit["baseline"];base=None;etag=None
        if origin_id:
            if not isinstance(baseline,dict) or baseline.get("id")!=origin_id:
                raise ProviderError("Load the selected trust before editing.",409)
            base,etag=adapter.selected(env,origin_id,baseline.get("issuer"),False,allow_impersonation=True)
            fresh_snapshot,loaded_snapshot=snapshot(base),snapshot(baseline)
            if fresh_snapshot!=loaded_snapshot:
                fields=sorted(key for key in fresh_snapshot.keys()|loaded_snapshot.keys()
                              if (key in fresh_snapshot)!=(key in loaded_snapshot) or fresh_snapshot.get(key)!=loaded_snapshot.get(key))
                raise ProviderError("Trust changed since loading. Read it again before preparing. Changed fields: "+", ".join(fields)+".",409)
        elif baseline is not None:
            raise ProviderError("A new trust cannot include an existing trust snapshot.")
        if template_id and name==base.get("name"):raise ProviderError("Give the duplicate a new trust name.")
        if common["active"]:
            for trust in adapter.trusts(env):
                if trust.get("active") is True and trust.get("issuer")==issuer and trust.get("id")!=selected_id:
                    raise ProviderError("Another active trust matches this issuer.")
        desired={"schemas":[SCHEMA],"name":name,"issuer":issuer,"active":common["active"],"type":"JWT","idJagEnabled":True}
        description=bounded(common["description"],"description")
        if description:desired["description"]=description
        # Row indices belong to the loaded baseline, not a reordered fresh GET.
        # The complete baseline has already been compared with authoritative data.
        desired["idJagClients"]=policies(edit["rows"],edit["indices"],baseline,direction)
        oauth_mode=common["oauthMode"]
        if oauth_mode=="policies":
            # Only selected-direction clients; other existing OAuth clients are retained on edit.
            selected_clients=[c for row in desired["idJagClients"] if has(row,OUT if direction=="outbound" else IN) for c in row.get(CLIENTS,[])]
            existing=(base or {}).get("oauthClients",[])
            if not isinstance(existing,list):raise ProviderError("Existing OAuth clients are invalid.")
            desired["oauthClients"]=source.identifiers(existing+selected_clients,"Top-level OAuth clients",clients=True)
        elif oauth_mode=="custom":
            desired["oauthClients"]=[] if common["oauthClients"]==[] else source.identifiers(common["oauthClients"],"Top-level OAuth clients",clients=True)
        elif oauth_mode!="omit":raise ProviderError("Choose a top-level OAuth client mode.")
        managed={"name","issuer","active","type","idJagEnabled","description","oauthClients","idJagClients"}
        # Keys belong to the JWT trust schema even when outbound issuance does not read them.
        key_fields={"publicKeyEndpoint","publicCertificate"}
        original_method="endpoint" if (base or {}).get("publicKeyEndpoint") else "certificate" if (base or {}).get("publicCertificate") else "none"
        key_changed=inbound["keyMethod"]!=original_method or any(
            inbound[key]!=(base or {}).get(key,"") for key in key_fields)
        normalization={"sourcePolicies":[{CLIENTS:["validation"],OUT[0]:["validation"],OUT[1]:["validation"]}],
            "sourceOauthClientMode":"omit","sourceKeyMethod":inbound["keyMethod"],
            "sourcePublicKeyEndpoint":inbound["publicKeyEndpoint"],"sourcePublicCertificate":inbound["publicCertificate"]}
        if direction=="inbound":
            normalization.update(sourceSubjectClaimName=inbound["subjectClaimName"],
                sourceSubjectMappingAttribute=inbound["subjectMappingAttribute"])
        normalized=source.creation(normalization)
        if not (key_fields & set(normalized)) and (not base or direction=="inbound" or key_changed):
            raise ProviderError("A new JWT trust or changed key configuration requires a public-key endpoint or public certificate, including for outbound ID-JAG.")
        if not base or key_changed:
            desired.update({key:normalized[key] for key in key_fields if key in normalized})
            managed.update(key_fields)
        # Preserve both saved key sources when the editor did not explicitly change them.
        if direction=="inbound":
            if not normalized.get("subjectMappingAttribute"):
                raise ProviderError("Inbound requires a target user mapping.")
            mapping_fields={"subjectClaimName","subjectMappingAttribute"}
            desired.update({key:normalized[key] for key in mapping_fields if key in normalized})
            desired.setdefault("subjectClaimName","sub")
            managed.update(mapping_fields)
            # subjectType belongs to other capabilities sharing this record.
            # Preserve its saved value or absence; legacy browser input is ignored.
        before=base if selected_id else None
        # Outbound preserves subject mapping; key changes are shared, explicit and reviewed.
        after=deepcopy(base or {})
        after.update(desired)
        for key in managed-set(desired):after.pop(key,None)
        if not before:
            after={key:value for key,value in after.items() if key not in ("id","ocid","meta")}
            # A duplicate is a new ID-JAG trust too; do not copy this unrelated setting.
            after.pop("allowImpersonation",None)
            if direction=="inbound":after.pop("subjectType",None)
            body=deepcopy(after);method="POST"
        else:
            changes=source.patch_changes(before,desired)
            changes.extend({"op":"REMOVE","path":key} for key in sorted(managed-set(desired)) if key in before)
            method="PATCH" if changes else "NONE";body={"schemas":[PATCH],"Operations":changes}
        operations.append({"role":role,"direction":direction,"domainUrl":env["domainUrl"],"trustId":selected_id,
            "method":method,"path":"/admin/v1/IdentityPropagationTrusts"+("/"+quote(selected_id,safe="") if selected_id else ""),
            "before":before,"after":after,"body":body,"etag":etag if selected_id else None,
            **({"verifyFields":["subjectType"]} if before and direction=="inbound" and before.get("subjectType")=="User" else {}),
            "fingerprint":fingerprint(before),"lookupIssuer":(before or {}).get("issuer",issuer),
            "templateId":template_id,"templateIssuer":(base or {}).get("issuer",issuer),"templateFingerprint":fingerprint(base if template_id else None)})
    return {},operations

def preflight(adapter,env,operation):
    before,_=adapter.selected(env,operation["trustId"],operation["lookupIssuer"],False,allow_impersonation=True)
    if fingerprint(before)!=operation["fingerprint"]:raise ProviderError("Trust changed after review. Read and prepare again.",409)
    if operation["method"]=="DELETE":return
    if operation["after"]["active"]:
        for trust in adapter.trusts(env):
            if trust.get("active") is True and trust.get("issuer")==operation["after"]["issuer"] and trust.get("id")!=operation["trustId"]:
                raise ProviderError("Another active trust matches this issuer.",409)
    if operation["templateId"]:
        template,_=adapter.selected(env,operation["templateId"],operation["templateIssuer"],False,allow_impersonation=True)
        if fingerprint(template)!=operation["templateFingerprint"]:raise ProviderError("Duplicate template changed. Read and prepare again.",409)

def prepare_delete(adapter,environments,values,selections,mode,templates):
    if mode not in ("source","target") or selections or templates or set(values)!={"deleteTrust"}:
        raise ProviderError("Delete exactly one selected trust in one domain.")
    selection=values["deleteTrust"]
    if not isinstance(selection,dict) or set(selection)!={"id","baseline"}:
        raise ProviderError("Load the trust before preparing deletion.")
    trust_id=selection["id"];baseline=selection["baseline"]
    if not isinstance(trust_id,str) or not trust_id or not isinstance(baseline,dict) or baseline.get("id")!=trust_id:
        raise ProviderError("Load the trust before preparing deletion.")
    env=environments[mode]
    before,etag=adapter.selected(env,trust_id,baseline.get("issuer"),False,allow_impersonation=True)
    if snapshot(before)!=snapshot(baseline):
        raise ProviderError("Trust changed since loading. Read it again before preparing deletion.",409)
    return {},[{"role":mode,"action":"delete","direction":"all","domainUrl":env["domainUrl"],
        "trustId":trust_id,"method":"DELETE","path":"/admin/v1/IdentityPropagationTrusts/"+quote(trust_id,safe=""),
        "before":before,"after":None,"body":None,"etag":etag,"fingerprint":fingerprint(before),
        "lookupIssuer":before.get("issuer"),"templateId":""}]
