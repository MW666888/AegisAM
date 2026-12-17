from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

DEFAULT_RULE = r'''
rule EICAR_Test_File
{
    meta:
        description = "Standard EICAR anti-malware test string"
        confidence = 1
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii
    condition:
        $eicar
}

rule Suspicious_PowerShell_Download
{
    meta:
        description = "PowerShell download-and-execute indicators"
        confidence = "0.65"
    strings:
        $a = "DownloadString(" ascii nocase
        $b = "Invoke-Expression" ascii nocase
        $c = "FromBase64String" ascii nocase
    condition:
        2 of them
}
'''.strip() + "\n"


def _default_home() -> Path:
    explicit = os.environ.get("AEGISAM_HOME")
    if explicit:
        return Path(explicit).expanduser()
    try:
        from platformdirs import user_data_path

        return Path(user_data_path("AegisAM", "MaoWei"))
    except ImportError:
        base = Path(os.environ.get("LOCALAPPDATA", Path.home()))
        return base / "AegisAM"


@dataclass(slots=True)
class Settings:
    home: Path
    max_file_size: int = 512 * 1024 * 1024
    max_scan_depth: int = 32
    yara_timeout_seconds: int = 5
    max_workers: int = 4
    monitor_queue_size: int = 2048
    monitor_debounce_seconds: float = 1.5
    monitor_stability_seconds: float = 0.75

    @classmethod
    def load(cls, home: Path | str | None = None) -> Settings:
        resolved_home = Path(home).expanduser() if home else _default_home()
        config_path = resolved_home / "config.json"
        values: dict[str, Any] = {}
        if config_path.exists():
            values = json.loads(config_path.read_text(encoding="utf-8"))
        allowed = {
            "max_file_size",
            "max_scan_depth",
            "yara_timeout_seconds",
            "max_workers",
            "monitor_queue_size",
            "monitor_debounce_seconds",
            "monitor_stability_seconds",
        }
        settings = cls(home=resolved_home, **{k: v for k, v in values.items() if k in allowed})
        settings.ensure_layout()
        return settings

    @property
    def database_path(self) -> Path:
        return self.home / "aegisam.sqlite3"

    @property
    def quarantine_dir(self) -> Path:
        return self.home / "quarantine"

    @property
    def rules_dir(self) -> Path:
        return self.home / "rules"

    @property
    def active_rules_dir(self) -> Path:
        return self.rules_dir / "current"

    @property
    def known_bad_hashes(self) -> Path:
        return self.home / "known_bad_sha256.txt"

    @property
    def trusted_hashes(self) -> Path:
        return self.home / "trusted_sha256.txt"

    @property
    def reports_dir(self) -> Path:
        return self.home / "reports"

    def ensure_layout(self) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.active_rules_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        if not self.known_bad_hashes.exists():
            self.known_bad_hashes.write_text(
                "# Standard EICAR test file SHA-256\n"
                "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f\n",
                encoding="utf-8",
            )
        self.trusted_hashes.touch(exist_ok=True)
        default_rule = self.active_rules_dir / "default.yar"
        if not default_rule.exists():
            default_rule.write_text(DEFAULT_RULE, encoding="utf-8")
        elif self.rule_version() == "builtin" and not default_rule.is_symlink():
            # Migrate only the unmodified original template.
            legacy = DEFAULT_RULE.replace("confidence = 1\n", "confidence = 1.0\n").replace(
                'confidence = "0.65"', 'confidence = 0.65'
            )
            if default_rule.read_bytes().replace(b"\r\n", b"\n") == legacy.encode():
                default_rule.write_text(DEFAULT_RULE, encoding="utf-8")
        version = self.rules_dir / "version.json"
        if not version.exists():
            version.write_text('{"version":"builtin"}\n', encoding="utf-8")
        config_path = self.home / "config.json"
        if not config_path.exists():
            self.save()

    def save(self) -> None:
        values = asdict(self)
        values.pop("home")
        (self.home / "config.json").write_text(
            json.dumps(values, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    def rule_version(self) -> str:
        version_file = self.rules_dir / "version.json"
        try:
            return str(json.loads(version_file.read_text(encoding="utf-8"))["version"])
        except (FileNotFoundError, KeyError, json.JSONDecodeError):
            return "unknown"

