import base64
import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from aegisam.config import Settings
from aegisam.updates import RuleUpdateManager, UpdateError

pytest.importorskip("cryptography")


def create_bundle(tmp_path: Path, version: str = "1.0.0") -> tuple[Path, Path]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key = Ed25519PrivateKey.generate()
    public_key = tmp_path / "public.pem"
    public_key.write_bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    rule = b"rule Test_Update { condition: false }\n"
    manifest = {
        "version": version,
        "files": {"rules/update.yar": hashlib.sha256(rule).hexdigest()},
    }
    manifest_bytes = (
        json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode()
    bundle = tmp_path / f"rules-{version}.zip"
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr("manifest.json", manifest_bytes)
        archive.writestr(
            "manifest.sig", base64.b64encode(private_key.sign(manifest_bytes))
        )
        archive.writestr("rules/update.yar", rule)
    return bundle, public_key


def test_signed_rule_bundle_install(tmp_path: Path) -> None:
    settings = Settings.load(tmp_path / "app")
    bundle, public_key = create_bundle(tmp_path)
    manager = RuleUpdateManager(settings)
    assert manager.verify_bundle(bundle, public_key)["version"] == "1.0.0"
    assert manager.install_bundle(bundle, public_key) == "1.0.0"
    assert (settings.active_rules_dir / "update.yar").is_file()
    assert settings.rule_version() == "1.0.0"


def test_replayed_version_is_rejected(tmp_path: Path) -> None:
    settings = Settings.load(tmp_path / "app")
    bundle, public_key = create_bundle(tmp_path)
    manager = RuleUpdateManager(settings)
    manager.install_bundle(bundle, public_key)
    with pytest.raises(UpdateError, match="downgrade or replay"):
        manager.install_bundle(bundle, public_key)

