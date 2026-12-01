"""Security review regression tests for the 1 Dec 2026 Kura findings."""

import hashlib
import re
import subprocess
from pathlib import Path
from unittest import skipIf

import yaml
from django.conf import settings
from django.test import SimpleTestCase

BASE_DIR = Path(settings.BASE_DIR)

# SHA-256 digests of the two previously exposed Vault AppRole UUIDs so the test
# can verify they never reappear without storing the burned values in git.
BURNED_VAULT_UUID_HASHES = {
    "a8dd8698137d90d49ff4f79693a454c063509be7274b71739a96c5fe68254216",
    "2399b9bfeaf45b1e20ea71e01980a50d83f7e216302fe6bb27b10bbc4db6f0d9",
}
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
INLINE_VAULT_UUID_RE = re.compile(
    r"VAULT_(?:ROLE|SECRET)_ID\s*[:=]\s*['\"]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['\"]?",
    re.IGNORECASE,
)


def _load_compose():
    return yaml.safe_load((BASE_DIR / "docker-compose.yml").read_text(encoding="utf-8"))


class ComposeSecurityTests(SimpleTestCase):
    """Static verification of Docker Compose, Vault AppRole, and repository secret hygiene."""

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml not available")
    def test_compose_has_no_inline_vault_credentials(self):
        compose = _load_compose()
        for svc_name, svc in compose.get("services", {}).items():
            env = svc.get("environment") or {}
            if isinstance(env, dict):
                keys = set(env.keys())
            else:
                keys = {item.split("=", 1)[0] for item in env}
            self.assertNotIn("VAULT_ROLE_ID", keys, f"{svc_name} must not set VAULT_ROLE_ID in environment")
            self.assertNotIn("VAULT_SECRET_ID", keys, f"{svc_name} must not set VAULT_SECRET_ID in environment")

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml not available")
    def test_web_service_mounts_vault_secrets(self):
        compose = _load_compose()
        web_secrets = compose["services"]["web"].get("secrets") or []
        secret_names = {s["source"] if isinstance(s, dict) else s for s in web_secrets}
        self.assertIn("vault_role_id", secret_names)
        self.assertIn("vault_secret_id", secret_names)

    @skipIf(not (BASE_DIR / ".git").exists(), ".git not available")
    def test_no_uuid_shaped_vault_values_in_repo(self):
        tracked = subprocess.check_output(
            ["git", "ls-files"],
            cwd=BASE_DIR,
            text=True,
        ).splitlines()
        for rel_path in tracked:
            full_path = BASE_DIR / rel_path
            if not full_path.is_file():
                continue
            raw = full_path.read_bytes()
            if b"\x00" in raw[:8192]:
                continue
            text = raw.decode("utf-8", errors="ignore")
            self.assertIsNone(
                INLINE_VAULT_UUID_RE.search(text),
                f"Inline Vault AppRole UUID found in {rel_path}",
            )
            for match in UUID_RE.findall(text):
                digest = hashlib.sha256(match.lower().encode("utf-8")).hexdigest()
                self.assertNotIn(
                    digest,
                    BURNED_VAULT_UUID_HASHES,
                    f"Previously exposed Vault AppRole UUID found in {rel_path}",
                )

    @skipIf(not (BASE_DIR / "setup.sh").exists(), "setup.sh not available")
    def test_setup_binds_vault_approle_to_backend_subnet(self):
        setup_text = (BASE_DIR / "setup.sh").read_text(encoding="utf-8")
        self.assertIn("secret_id_ttl=24h", setup_text)
        self.assertIn("secret_id_bound_cidrs=172.28.20.0/24", setup_text)
        self.assertIn("token_bound_cidrs=172.28.20.0/24", setup_text)
