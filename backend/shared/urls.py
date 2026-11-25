"""Provider URL validation."""
from urllib.parse import urlsplit


def https_url(value, label):
    """Validate URLs before any provider request or profile write."""
    if not isinstance(value, str):
        raise ValueError(f"{label} must be an HTTPS URL.")
    try:
        parsed = urlsplit(value)
        _ = parsed.port  # Force validation of an explicitly supplied port.
    except ValueError:
        raise ValueError(f"{label} must be an HTTPS URL.") from None
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ValueError(f"{label} must be an HTTPS URL without credentials or a fragment.")
    return value
