"""Existing encrypted profile schema; no storage migration in this refactor."""
PROFILE_SCHEMA_VERSION = 2
METADATA_KEYS = {"id", "name", "updatedAt"}
PROFILE_CONFIG_KEYS = {
    "connectionMode",
    "metadataUrl",
    "issuer",
    "discoveryLoadedAt",
    "clientAuth",
    "authorizationEndpoint",
    "tokenEndpoint",
    "deviceAuthorizationEndpoint",
    "clientId",
    "clientSecret",
    "redirectUri",
}
REQUIRED_AGENTSAFE_SETTINGS = ("profile", "crypto_endpoint", "key_id")
