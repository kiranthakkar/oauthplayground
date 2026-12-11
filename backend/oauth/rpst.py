"""OCI JWT-to-RPST request parameters, independent of UPST runtime state."""
import base64
import json
import re
from backend.oauth.oci_tokens import exchange_parameters


def resource_type(value):
    return isinstance(value,str) and bool(value) and len(value)<=255 and not any(c.isspace() or ord(c)<33 or ord(c)==127 for c in value)


def jwt_resource_type(token):
    # Presence check only. Signature and claims are authoritatively validated by OCI.
    try:
        encoded=token.split(".")[1]
        claims=json.loads(base64.urlsafe_b64decode(encoded+"="*((4-len(encoded)%4)%4)))
        value=claims.get("res_type") if isinstance(claims,dict) else None
        return value if resource_type(value) else None
    except (ValueError,IndexError,UnicodeDecodeError):
        return None


def parameters(payload):
    result=exchange_parameters(payload,"urn:oci:token-type:oci-rpst")
    res_type=payload.get("resType","")
    if not isinstance(res_type,str):raise ValueError("res_type must be one resource subtype.")
    res_type=res_type.strip()
    if res_type:
        if not resource_type(res_type):raise ValueError("res_type must be one resource subtype of at most 255 characters.")
        result["res_type"]=res_type
    elif not jwt_resource_type(result["subject_token"]):
        raise ValueError("Enter res_type when the source JWT does not contain a resource subtype.")
    expiry=payload.get("rpstExp","")
    if expiry != "":
        if type(expiry) not in (int,str) or not re.fullmatch(r"[0-9]+",str(expiry)) or not 20<=int(expiry)<=720:
            raise ValueError("rpst_exp must be a whole number from 20 to 720 minutes, or blank for the provider default.")
        result["rpst_exp"]=str(int(expiry))
    return result
