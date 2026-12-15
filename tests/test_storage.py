"""Storage extraction checks using disposable files and synthetic credentials."""
import copy
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agentsafe import AgentSafe, AgentSafeError

from backend.connections.service import ProfileService
from backend.connections.storage import ProfileStore
from backend.shared.errors import SecretStoreNotInitialized
from test_server import CONNECTION, MemoryStore


class DisposableProfileStore(ProfileStore):
    def __init__(self, root):
        super().__init__(root / "profiles.json", root / "appconfig")
        self.memory = MemoryStore()

    def safe(self):
        return self.memory


class StorageTests(unittest.TestCase):
    def test_configured_missing_agentsafe_store_is_created_with_private_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = ProfileStore(root / "profiles.json", root / "appconfig")

            def configured(path):
                # Real AgentSafe file bootstrap, no OCI/KMS request or local config.
                return AgentSafe(path, config_path=root / "missing-config", profile="synthetic",
                                 crypto_endpoint="https://vault.example", key_id="synthetic-key")

            with patch("backend.connections.storage.AgentSafe", side_effect=configured):
                safe = store.safe()
            self.assertTrue(store.secrets_file.exists())
            self.assertEqual(stat.S_IMODE(store.secrets_file.stat().st_mode), 0o600)
            self.assertEqual(json.loads(store.secrets_file.read_text())["entries"], {})
            self.assertIsNotNone(safe)

    def test_unconfigured_agentsafe_does_not_create_a_store(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = ProfileStore(root / "profiles.json", root / "appconfig")
            with patch("backend.connections.storage.AgentSafe") as factory:
                factory.return_value.settings = {}
                with self.assertRaises(SecretStoreNotInitialized):
                    store.safe()
                factory.return_value.store.ensure_initialized.assert_not_called()
            self.assertFalse(store.secrets_file.exists())

    def test_legacy_empty_store_shape_is_repaired_privately(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = ProfileStore(root / "profiles.json", root / "appconfig")
            store.secrets_file.write_text("{}")
            os.chmod(store.secrets_file, 0o644)
            store.ensure_agent_safe_store_schema()
            self.assertEqual(json.loads(store.secrets_file.read_text()), {"schema_version": 1, "entries": {}})
            self.assertEqual(stat.S_IMODE(store.secrets_file.stat().st_mode), 0o600)

    def test_legacy_migration_keeps_plaintext_index_until_all_encryption_succeeds(self):
        with tempfile.TemporaryDirectory() as directory:
            store = DisposableProfileStore(Path(directory))
            service = ProfileService(store)
            legacy = [{**CONNECTION, "id": "one", "name": "First"},
                      {**CONNECTION, "id": "two", "name": "Second"}]
            store.profiles_file.write_text(json.dumps(legacy))
            original = store.profiles_file.read_bytes()
            original_set = store.memory.set

            def fail_second(key, value):
                if key == "oauth-profile:two":
                    raise AgentSafeError("Synthetic encryption failure")
                original_set(key, value)

            with patch.object(store.memory, "set", side_effect=fail_second):
                with self.assertRaises(AgentSafeError):
                    service.migrate_legacy_profiles(copy.deepcopy(legacy))
            self.assertEqual(store.profiles_file.read_bytes(), original)
            self.assertNotIn("oauth-profile:two", store.memory.entries)
            # Retry after the transient failure completes the existing migration.
            migrated = service.migrate_legacy_profiles(store.profiles())
            self.assertTrue(all(set(record) == {"id", "name", "updatedAt"} for record in migrated))
            self.assertEqual(store.profiles(), migrated)
            self.assertEqual(json.loads(store.profiles_file.read_text())["schemaVersion"], 2)
            self.assertEqual(stat.S_IMODE(store.profiles_file.stat().st_mode), 0o600)
            for profile_id in ("one", "two"):
                self.assertEqual(service.read_config(profile_id)["clientSecret"], CONNECTION["clientSecret"])


if __name__ == "__main__":
    unittest.main()
