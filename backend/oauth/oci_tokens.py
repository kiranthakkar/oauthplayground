"""Shared OCI security-token exchange parameters. Workload private keys never enter this relay."""
import base64
import re


def public_key(value):
    message = "Provide an RSA 2048–4096-bit public key in PUBLIC KEY PEM or base64 SPKI format."
    if not isinstance(value, str) or len(value) > 5000 or "PRIVATE" in value.upper():
        raise ValueError(message)
    raw = value.strip()
    if raw.startswith("-----BEGIN PUBLIC KEY-----") and raw.endswith("-----END PUBLIC KEY-----"):
        raw = raw[len("-----BEGIN PUBLIC KEY-----"):-len("-----END PUBLIC KEY-----")]
    try:
        der = base64.b64decode(re.sub(r"\s", "", raw), validate=True)
        def part(data, tag):
            if len(data) < 2 or data[0] != tag:
                raise ValueError(message)
            length, offset = data[1], 2
            if length & 128:
                count = length & 127
                if not 1 <= count <= 2 or len(data) < offset + count:
                    raise ValueError(message)
                length = int.from_bytes(data[offset:offset+count], "big"); offset += count
            if len(data) < offset + length:
                raise ValueError(message)
            return data[offset:offset+length], data[offset+length:]
        spki, tail = part(der, 48)
        if tail: raise ValueError(message)
        algorithm, rest = part(spki, 48)
        if algorithm != bytes.fromhex("06092a864886f70d0101010500"):
            raise ValueError(message)
        bits, tail = part(rest, 3)
        if tail or not bits or bits[0] != 0: raise ValueError(message)
        rsa, tail = part(bits[1:], 48)
        if tail: raise ValueError(message)
        modulus, rest = part(rsa, 2); exponent, tail = part(rest, 2)
        if tail or not modulus or modulus[0] & 128 or not exponent or exponent[0] & 128:
            raise ValueError(message)
        n, e = int.from_bytes(modulus, "big"), int.from_bytes(exponent, "big")
        if not 2048 <= n.bit_length() <= 4096 or n % 2 != 1 or not 3 <= e <= 2**32-1 or e % 2 != 1:
            raise ValueError(message)
    except (ValueError, IndexError, OverflowError):
        raise ValueError(message) from None
    # OCI TokenExchangeSigner sends base64 SPKI without PEM framing or line breaks.
    return base64.b64encode(der).decode("ascii")


def exchange_parameters(payload, requested_token_type):
    if any(re.search(r"private.?key", key, re.I) for key in payload):
        raise ValueError("Private keys must stay in the browser.")
    token = payload.get("subjectToken")
    if not isinstance(token, str) or len(token) > 100000 or not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token):
        raise ValueError("Provide an encoded signed JWT as the subject token.")
    return {"grant_type":"urn:ietf:params:oauth:grant-type:token-exchange", "requested_token_type":requested_token_type, "subject_token_type":"jwt", "subject_token":token, "public_key":public_key(payload.get("publicKey"))}
