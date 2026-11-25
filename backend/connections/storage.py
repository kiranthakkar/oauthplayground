"""Project-local AgentSafe bootstrap and profile metadata persistence."""
import json
import os

from agentsafe import AgentSafe

from backend.settings import PROFILES_FILE, SECRETS_FILE
from backend.connections.schema import PROFILE_SCHEMA_VERSION, REQUIRED_AGENTSAFE_SETTINGS
from backend.shared.errors import SecretStoreNotInitialized


class ProfileStore:
    def __init__(self, profiles_file=PROFILES_FILE, secrets_file=SECRETS_FILE):
        self.profiles_file = profiles_file
        self.secrets_file = secrets_file

    def ensure_agent_safe_store_schema(self):
        """Repair only the legacy empty ``{}`` store shape before AgentSafe uses it."""
        if not self.secrets_file.exists():
            return
        try:
            document = json.loads(self.secrets_file.read_text())
        except (OSError, json.JSONDecodeError) as error:
            raise SecretStoreNotInitialized(
                "AgentSafe appconfig is unreadable; it was not changed."
            ) from error
        if document == {}:
            temporary = self.secrets_file.with_suffix(".tmp")
            temporary.write_text(json.dumps({"schema_version": 1, "entries": {}}, indent=2) + "\n")
            os.chmod(temporary, 0o600)
            temporary.replace(self.secrets_file)
            os.chmod(self.secrets_file, 0o600)
        elif not isinstance(document, dict) or not isinstance(document.get("entries"), dict):
            raise SecretStoreNotInitialized(
                "AgentSafe appconfig has an unsupported format; it was not changed."
            )

    def safe(self):
        self.ensure_agent_safe_store_schema()
        safe = AgentSafe(self.secrets_file)
        missing = [key for key in REQUIRED_AGENTSAFE_SETTINGS if not safe.settings.get(key)]
        if missing:
            raise SecretStoreNotInitialized(
                "AgentSafe is not initialized. "
                "Run: agentsafe init --profile DEFAULT "
                "--crypto-endpoint <vault-crypto-url> "
                "--key-id <key-ocid>"
            )
        # AgentSafe creates appconfig lazily on the first write, but this
        # playground reads profiles before it writes one. Bootstrap the empty
        # encrypted store once configuration has been validated.
        safe.store.ensure_initialized()
        return safe

    def profiles(self):
        if not self.profiles_file.exists():
            return []
        try:
            document = json.loads(self.profiles_file.read_text())
        except json.JSONDecodeError:
            return []
        # Read legacy top-level arrays so they can be migrated safely.
        if isinstance(document, list):
            return document
        profiles = document.get("profiles", []) if isinstance(document, dict) else []
        return profiles if isinstance(profiles, list) else []

    def save_profiles(self, profiles):
        document = {"schemaVersion": PROFILE_SCHEMA_VERSION, "profiles": profiles}
        temporary = self.profiles_file.with_suffix(".tmp")
        temporary.write_text(json.dumps(document, indent=2) + "\n")
        os.chmod(temporary, 0o600)
        temporary.replace(self.profiles_file)
        os.chmod(self.profiles_file, 0o600)
