"""Project paths remain anchored to the checkout, regardless of startup directory."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROFILES_FILE = ROOT / "profiles.json"
SECRETS_FILE = ROOT / "appconfig"
FRONTEND = ROOT / "frontend"
