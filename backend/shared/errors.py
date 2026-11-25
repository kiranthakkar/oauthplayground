"""Application errors shared by HTTP and profile storage."""
from agentsafe import AgentSafeError


class SecretStoreNotInitialized(AgentSafeError):
    """Raised before an OCI KMS operation when AgentSafe is unconfigured."""
