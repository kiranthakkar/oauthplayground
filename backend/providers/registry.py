"""Discover trusted adapter packages without coupling protocol code to vendors."""
from importlib import import_module
from pkgutil import iter_modules
from backend.providers import adapters
from backend.providers.errors import ProviderError

CONTRACT_VERSION = 1

def discover():
    found, unavailable = {}, []
    for module in iter_modules(adapters.__path__):
        if module.name.startswith("_"):
            continue
        try:
            adapter = import_module(adapters.__name__ + "." + module.name).ADAPTER
            descriptor = adapter.descriptor
            if descriptor["contractVersion"] != CONTRACT_VERSION:
                raise ValueError("Incompatible provider contract")
            if descriptor["id"] in found:
                raise ValueError("Duplicate provider ID")
            found[descriptor["id"]] = adapter
        except (ImportError, AttributeError, KeyError, ValueError):
            unavailable.append(module.name)
    if unavailable:
        # Configuration failures are local to administration, never protocol startup.
        raise ProviderError("A provider package is unavailable or has an incompatible/duplicate contract.", 503)
    return found

def get_adapter(provider_id):
    adapter = discover().get(provider_id)
    if adapter is None:
        raise ProviderError("Unsupported provider.", 404)
    return adapter
