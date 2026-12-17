from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import uuid
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from aegisam.config import Settings


class UpdateError(RuntimeError):
    pass


class RuleUpdateManager:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def install_bundle(
        self,
        bundle_path: Path | str,
        public_key_path: Path | str,
        allow_downgrade: bool = False,
    ) -> str:
        bundle = Path(bundle_path)
        public_key = Path(public_key_path)
        manifest_bytes, manifest, files = self._verify_bundle(bundle, public_key)
        del manifest_bytes
        version = str(manifest["version"])
        current = self.settings.rule_version()
        if (
            not allow_downgrade
            and current not in {"builtin", "unknown"}
            and _version_key(version) <= _version_key(current)
        ):
            raise UpdateError(
                f"Refusing rule downgrade or replay: current={current}, candidate={version}"
            )

        staging = self.settings.rules_dir / f".staging-{uuid.uuid4().hex}"
        backup = self.settings.rules_dir / f".backup-{uuid.uuid4().hex}"
        staging.mkdir(parents=True)
        try:
            with zipfile.ZipFile(bundle) as archive:
                for relative_name in files:
                    member = PurePosixPath(relative_name)
                    target = staging.joinpath(*member.parts[1:])
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with archive.open(relative_name) as source, target.open("wb") as output:
                        shutil.copyfileobj(source, output)
            if not any(staging.rglob("*.yar")) and not any(staging.rglob("*.yara")):
                raise UpdateError("Verified bundle contains no YARA rules")
            active = self.settings.active_rules_dir
            if active.exists():
                os.replace(active, backup)
            try:
                os.replace(staging, active)
                (self.settings.rules_dir / "version.json").write_text(
                    json.dumps(
                        {
                            "version": version,
                            "manifest_sha256": hashlib.sha256(
                                json.dumps(manifest, sort_keys=True).encode("utf-8")
                            ).hexdigest(),
                        },
                        indent=2,
                    )
                    + "\n",
                    encoding="utf-8",
                )
            except Exception:
                if active.exists():
                    shutil.rmtree(active, ignore_errors=True)
                if backup.exists():
                    os.replace(backup, active)
                raise
            shutil.rmtree(backup, ignore_errors=True)
            return version
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    def verify_bundle(
        self, bundle_path: Path | str, public_key_path: Path | str
    ) -> dict[str, Any]:
        _, manifest, files = self._verify_bundle(Path(bundle_path), Path(public_key_path))
        return {"version": manifest["version"], "files": sorted(files)}

    def _verify_bundle(
        self, bundle: Path, public_key_path: Path
    ) -> tuple[bytes, dict[str, Any], dict[str, str]]:
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        except ImportError as exc:
            raise UpdateError("cryptography is required for signed rule updates") from exc
        if not bundle.is_file():
            raise UpdateError(f"Bundle does not exist: {bundle}")
        if not public_key_path.is_file():
            raise UpdateError(f"Public key does not exist: {public_key_path}")
        try:
            with zipfile.ZipFile(bundle) as archive:
                names = set(archive.namelist())
                if {"manifest.json", "manifest.sig"} - names:
                    raise UpdateError("Bundle must contain manifest.json and manifest.sig")
                manifest_bytes = archive.read("manifest.json")
                signature_text = archive.read("manifest.sig").strip()
                manifest = json.loads(manifest_bytes)
                files = manifest.get("files")
                if not isinstance(files, dict) or not files:
                    raise UpdateError("Manifest files must be a non-empty mapping")
                for relative_name, expected_digest in files.items():
                    _validate_member_name(str(relative_name))
                    if relative_name not in names:
                        raise UpdateError(f"Manifest file is missing: {relative_name}")
                    actual = hashlib.sha256(archive.read(relative_name)).hexdigest()
                    if actual.lower() != str(expected_digest).lower():
                        raise UpdateError(f"Hash mismatch for {relative_name}")
        except (zipfile.BadZipFile, json.JSONDecodeError) as exc:
            raise UpdateError(f"Invalid rule bundle: {exc}") from exc

        key_data = public_key_path.read_bytes()
        try:
            loaded = serialization.load_pem_public_key(key_data)
            if not isinstance(loaded, Ed25519PublicKey):
                raise UpdateError("Public key is not Ed25519")
            signature = base64.b64decode(signature_text, validate=True)
            loaded.verify(signature, manifest_bytes)
        except UpdateError:
            raise
        except Exception as exc:
            raise UpdateError(f"Rule signature verification failed: {exc}") from exc
        if not isinstance(manifest.get("version"), str) or not manifest["version"].strip():
            raise UpdateError("Manifest version is required")
        return manifest_bytes, manifest, {str(k): str(v) for k, v in files.items()}


def _validate_member_name(name: str) -> None:
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name:
        raise UpdateError(f"Unsafe bundle path: {name}")
    if not name.startswith("rules/"):
        raise UpdateError(f"Rule payload must be below rules/: {name}")


def _version_key(value: str) -> tuple[tuple[int, object], ...]:
    parts: list[tuple[int, object]] = []
    for part in value.replace("-", ".").split("."):
        parts.append((0, int(part)) if part.isdigit() else (1, part.lower()))
    return tuple(parts)

