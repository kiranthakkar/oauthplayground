"""OCI JWT-to-UPST request construction; transport remains direct HTTP."""
from backend.oauth.oci_tokens import public_key, exchange_parameters


def parameters(payload):
    return exchange_parameters(payload, "urn:oci:token-type:oci-upst")
