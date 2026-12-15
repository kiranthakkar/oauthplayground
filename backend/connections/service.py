"""Encrypted profile lifecycle and effective connection resolution."""
import json

from agentsafe import KeyNotFoundError

from backend.connections.schema import METADATA_KEYS, PROFILE_CONFIG_KEYS
from backend.shared.clock import now
from backend.shared.urls import https_url


class ProfileService:
    def __init__(self, store):
        self.store = store

    @staticmethod
    def config_key(profile_id):
        """Deterministic: one encrypted configuration blob for each profile ID."""
        return f"oauth-profile:{profile_id}"

    @staticmethod
    def legacy_secret_key(profile_id):
        return f"oauth-profile:{profile_id}:client-secret"

    @staticmethod
    def metadata(profile):
        return {key: profile[key] for key in METADATA_KEYS if key in profile}

    def read_config(self, profile_id):
        try:
            raw = self.store.safe().get(self.config_key(profile_id))
        except KeyNotFoundError:
            raise ValueError("No encrypted configuration exists for this profile.") from None
        try:
            config = json.loads(raw)
        except json.JSONDecodeError:
            raise ValueError("The encrypted profile configuration is invalid.") from None
        if not isinstance(config, dict):
            raise ValueError("The encrypted profile configuration is invalid.")
        return config

    def migrate_legacy_profiles(self, profiles):
        """Encrypt v1 profile fields as one blob before deleting them from profiles.json."""
        legacy = [profile for profile in profiles if set(profile) - METADATA_KEYS]
        if not legacy:
            return profiles
        safe = self.store.safe()
        migrated, old_keys = [], []
        for profile in profiles:
            if not (set(profile) - METADATA_KEYS):
                migrated.append(profile)
                continue
            profile_id = profile.get("id")
            if not profile_id:
                raise ValueError("A legacy profile is missing its ID.")
            config = {key: value for key, value in profile.items() if key in PROFILE_CONFIG_KEYS}
            if not config.get("clientSecret"):
                try:
                    config["clientSecret"] = safe.get(self.legacy_secret_key(profile_id))
                    old_keys.append(self.legacy_secret_key(profile_id))
                except KeyNotFoundError:
                    pass
            safe.set(self.config_key(profile_id), json.dumps(config))
            migrated.append({**self.metadata(profile), "updatedAt": profile.get("updatedAt") or now()})
        # Only remove legacy plaintext after every replacement blob was encrypted.
        self.store.save_profiles(migrated)
        for key in old_keys:
            try:
                safe.remove(key)
            except KeyNotFoundError:
                pass
        return migrated

    def public_profiles(self):
        profiles = self.migrate_legacy_profiles(self.store.profiles())
        result = []
        for profile in profiles:
            try:
                stored_config = self.read_config(profile["id"])
            except ValueError:
                # Keep an orphaned profile selectable so saving it can recreate
                # its encrypted configuration rather than breaking every profile.
                result.append({**profile, "hasClientSecret": False, "configurationUnavailable": True})
                continue
            config = {key: value for key, value in stored_config.items() if key in PROFILE_CONFIG_KEYS}
            if config != stored_config:
                self.store.safe().set(self.config_key(profile["id"]), json.dumps(config))
            has_secret = bool(config.pop("clientSecret", ""))
            result.append({**profile, **{key: value for key, value in config.items() if key in PROFILE_CONFIG_KEYS}, "hasClientSecret": has_secret})
        return result

    def save_profile(self, incoming):
        if not incoming.get("id") or not incoming.get("name"):
            raise ValueError("A profile name is required.")
        if incoming.get("connectionMode", "manual") not in ("manual", "discovery"):
            raise ValueError("Unknown connection method.")
        https_url(incoming.get("tokenEndpoint"), "Token endpoint")
        if incoming.get("authorizationEndpoint"):
            https_url(incoming["authorizationEndpoint"], "Authorization endpoint")
        if incoming.get("deviceAuthorizationEndpoint"):
            https_url(incoming["deviceAuthorizationEndpoint"], "Device authorization endpoint")
        if incoming.get("connectionMode") == "discovery":
            https_url(incoming.get("metadataUrl"), "OpenID configuration URL")
            https_url(incoming.get("issuer"), "Issuer")
            if not incoming.get("discoveryLoadedAt"):
                raise ValueError("Load provider configuration before saving.")
        if incoming.get("clientAuth", "basic") not in ("basic", "body", "none"):
            raise ValueError("Unknown client authentication method.")
        profiles = self.migrate_legacy_profiles(self.store.profiles())
        existing = next((profile for profile in profiles if profile.get("id") == incoming["id"]), None)
        config = {key: value for key, value in incoming.items() if key in PROFILE_CONFIG_KEYS}
        # A blank browser field means retain—not erase—the stored secret.
        if not config.get("clientSecret") and existing:
            try:
                config["clientSecret"] = self.read_config(existing["id"]).get("clientSecret", "")
            except ValueError:
                # The metadata may outlive a lost/corrupt encrypted blob. Saving
                # the form recreates it; no secret can be recovered or inferred.
                pass
        self.store.safe().set(self.config_key(incoming["id"]), json.dumps(config))
        record = {"id": incoming["id"], "name": incoming["name"], "updatedAt": now()}
        self.store.save_profiles([profile for profile in profiles if profile.get("id") != record["id"]] + [record])
        return {**record, **{key: value for key, value in config.items() if key != "clientSecret"}, "hasClientSecret": bool(config.get("clientSecret"))}

    def resolve_connection(self, payload, *, device=False):
        profile_id = payload.get("profileId", "")
        stored = self.read_config(profile_id) if profile_id else {}
        config = {**stored, **{key: value for key, value in payload.items() if key in PROFILE_CONFIG_KEYS}}
        protected_keys = ("clientId", "tokenEndpoint") + (("deviceAuthorizationEndpoint",) if device else ())
        if profile_id and not config.get("clientSecret") and config.get("clientAuth") != "none":
            if stored.get("clientSecret") and any(config.get(key) != stored.get(key) for key in protected_keys):
                raise ValueError("Enter the client secret again after changing the client ID or an endpoint used by this request.")
            config["clientSecret"] = stored.get("clientSecret", "")
        return config

    def delete_profile(self, profile_id):
        profiles, safe = self.migrate_legacy_profiles(self.store.profiles()), self.store.safe()
        try:
            safe.remove(self.config_key(profile_id))
        except KeyNotFoundError:
            pass
        self.store.save_profiles([profile for profile in profiles if profile.get("id") != profile_id])
        return {"deleted": profile_id}
