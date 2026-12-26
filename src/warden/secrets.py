"""Session-scoped API key storage; never serialized into snapshots or events."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .core import Rejected

ALLOWED_KEYS = {
    "GITHUB_TOKEN", "GITHUB_API_KEY", "SHODAN_API_KEY", "TRICKEST_TOKEN",
    "CENSYS_API_ID", "CENSYS_API_SECRET", "CHAOS_API_KEY",
    "SECURITYTRAILS_API_KEY", "VIRUSTOTAL_API_KEY",
    "CENSYS_API_KEY", "CENSYS_ORG_ID", "PDCP_API_KEY",
    "URLSCAN_API_KEY", "INTELX_API_KEY",
}


SERVICE = "warden"


def _keyring():
    """The system keyring backend when the optional dependency is present."""
    try:
        import keyring  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001 - optional dependency probe
        return None
    try:
        backend = keyring.get_keyring()
        if (type(backend).__module__.startswith(("keyring.backends.SecretService", "keyring.backends.kwallet",
                                                 "keyring.backends.Windows", "keyring.backends.macOS"))
                and backend.priority > 0):
            return keyring
    except Exception:  # noqa: BLE001 - session storage remains available
        return None
    return None


class SecretStore:
    def __init__(self):
        from .environment import data_root

        root = data_root().resolve()
        # The legacy default root keeps the same keyring namespace after the
        # installer moves it to ~/warden.
        defaults = {(Path.home() / "warden").resolve(),
                    (Path.home() / ".local/share/warden").resolve()}
        self.service = (SERVICE if root in defaults else
                        SERVICE + ":" + hashlib.sha256(str(root).encode()).hexdigest()[:16])
        self._values: dict[str, str] = {}
        self._storage: dict[str, str] = {}
        backend = _keyring()
        if backend is not None:
            for name in ALLOWED_KEYS:
                try:
                    value = backend.get_password(self.service, name)
                except Exception:  # noqa: BLE001 - backend availability varies by host
                    value = None
                if value:
                    self._values[name] = value
                    self._storage[name] = 'keyring'

    def _persist(self, name: str, value: str | None) -> bool:
        backend = _keyring()
        if backend is None:
            return False
        try:
            if value is None:
                backend.delete_password(self.service, name)
            else:
                backend.set_password(self.service, name, value)
            return True
        except Exception:  # noqa: BLE001 - persistence is best-effort
            return False

    def set(self, name: str, value: str) -> dict:
        if not isinstance(name, str) or name not in ALLOWED_KEYS:
            raise Rejected("unsupported API key name")
        if not isinstance(value, str) or not value or len(value) > 8192:
            raise Rejected("API key must be nonempty text up to 8192 characters")
        if re.search(r"[\r\n\x00]", value):
            raise Rejected("API key contains a control character")
        self._values[name] = value
        self._storage[name] = 'keyring' if self._persist(name, value) else 'session'
        return {"name": name, "stored": True, "storage": self._storage[name]}

    def remove(self, name: str) -> dict:
        if name not in self._values:
            raise Rejected("API key is not stored")
        del self._values[name]
        self._storage.pop(name, None)
        return {"name": name, "stored": False, "persistent_removal": self._persist(name, None)}

    def names(self) -> list[str]:
        return sorted(self._values)

    def get(self, name: str) -> str | None:
        return self._values.get(name)

    def storage_status(self) -> list[dict]:
        return [{'name': name, 'storage': self._storage.get(name, 'session')} for name in self.names()]

    def provider_config(self, tool: str) -> dict[str, list[str]]:
        if tool == 'urlfinder':
            return {provider: [self._values[key]] for provider, key in
                    (('urlscan', 'URLSCAN_API_KEY'), ('virustotal', 'VIRUSTOTAL_API_KEY'))
                    if self._values.get(key)}
        if tool != "subfinder":
            return {}
        mapping = {"github": ("GITHUB_TOKEN", "GITHUB_API_KEY"),
                   "shodan": ("SHODAN_API_KEY",), "chaos": ("CHAOS_API_KEY",),
                   "securitytrails": ("SECURITYTRAILS_API_KEY",),
                   "virustotal": ("VIRUSTOTAL_API_KEY",)}
        providers = {}
        for provider, names in mapping.items():
            values = list(dict.fromkeys(self._values[name] for name in names if self._values.get(name)))
            if values:
                providers[provider] = values
        token = self.get("CENSYS_API_KEY")
        if token:
            organization = self.get("CENSYS_ORG_ID")
            providers["censys"] = [token + ":" + organization if organization else token]
        return providers

    def tool_config(self, tool: str) -> dict:
        if tool != 'waymore':
            return {}
        # Only a real provider key justifies replacing waymore's config file.
        # An empty FILTER_URL/FILTER_MIME/FILTER_CODE is not "no filter":
        # waymore splits the empty string, the empty token matches every URL,
        # and it then discarded every result while still exiting 0 (a deep
        # recon archive stage of 98 jobs collected zero URLs that way). A
        # missing key falls back to the tool's own default filter instead.
        return {key: self._values[key] for key in
                ('URLSCAN_API_KEY', 'VIRUSTOTAL_API_KEY', 'INTELX_API_KEY')
                if self._values.get(key)}

    def redact(self, text: str) -> str:
        for secret in sorted(set(self._values.values()), key=len, reverse=True):
            if secret:
                text = text.replace(secret, "[redacted]")
        return text
