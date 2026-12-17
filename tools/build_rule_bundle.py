from __future__ import annotations

import argparse
import base64
import hashlib
import json
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build a signed AegisAM rule bundle")
    parser.add_argument("rules_dir", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--private-key", required=True, type=Path)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    rule_files = sorted(
        [*args.rules_dir.rglob("*.yar"), *args.rules_dir.rglob("*.yara")]
    )
    if not rule_files:
        raise SystemExit("No .yar or .yara files found")
    key = serialization.load_pem_private_key(
        args.private_key.read_bytes(), password=None
    )
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("Private key must be Ed25519")
    payloads: dict[str, bytes] = {}
    for path in rule_files:
        name = "rules/" + path.relative_to(args.rules_dir).as_posix()
        payloads[name] = path.read_bytes()
    manifest = {
        "version": args.version,
        "files": {
            name: hashlib.sha256(data).hexdigest()
            for name, data in sorted(payloads.items())
        },
    }
    manifest_bytes = (
        json.dumps(manifest, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        + "\n"
    ).encode("utf-8")
    signature = base64.b64encode(key.sign(manifest_bytes))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(args.output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", manifest_bytes)
        archive.writestr("manifest.sig", signature)
        for name, data in payloads.items():
            archive.writestr(name, data)
    print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

