from __future__ import annotations

from typing import Any

from aegisam.models import EngineFinding, FileContext

SUSPICIOUS_APIS = {
    "virtualalloc",
    "virtualallocex",
    "writeprocessmemory",
    "createremotethread",
    "winexec",
    "shellexecutea",
    "shellexecutew",
    "urldownloadtofilea",
    "urldownloadtofilew",
}


class PEEngine:
    name = "pe"

    def analyze(self, context: FileContext) -> EngineFinding:
        if not context.first_bytes.startswith(b"MZ"):
            return EngineFinding(self.name, 0.0, metadata={"is_pe": False})
        try:
            import pefile
        except ImportError:
            return EngineFinding(
                self.name, 0.0, available=False, error="pefile is not installed"
            )
        try:
            pe = pefile.PE(str(context.path), fast_load=True)
            pe.parse_data_directories(
                directories=[
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
                ]
            )
            return self._finding(pe)
        except Exception as exc:
            return EngineFinding(
                self.name,
                0.25,
                reasons=["PE file could not be parsed safely"],
                metadata={"is_pe": True},
                error=str(exc),
            )

    def _finding(self, pe: Any) -> EngineFinding:
        points = 0
        reasons: list[str] = []
        sections: list[dict[str, Any]] = []
        for section in pe.sections[:96]:
            name = section.Name.rstrip(b"\x00").decode("ascii", errors="replace")
            entropy = float(section.get_entropy())
            executable = bool(section.Characteristics & 0x20000000)
            writable = bool(section.Characteristics & 0x80000000)
            sections.append(
                {
                    "name": name,
                    "entropy": round(entropy, 4),
                    "executable": executable,
                    "writable": writable,
                }
            )
            if executable and writable:
                points += 20
                reasons.append(f"Section {name or '<unnamed>'} is writable and executable")
            if entropy > 7.2:
                points += 10
                reasons.append(f"Section {name or '<unnamed>'} has high entropy ({entropy:.2f})")

        imports: set[str] = set()
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])[:256]:
            for imported in entry.imports[:2048]:
                if imported.name:
                    imports.add(imported.name.decode("ascii", errors="ignore").lower())
        suspicious = sorted(imports & SUSPICIOUS_APIS)
        if len(suspicious) >= 3:
            points += 20
            reasons.append("Suspicious process injection API combination")
        elif suspicious:
            points += min(10, len(suspicious) * 5)
            reasons.append("Imports potentially dangerous Windows APIs")

        checksum = int(getattr(pe.OPTIONAL_HEADER, "CheckSum", 0))
        if checksum == 0:
            points += 5
            reasons.append("PE checksum is absent")
        directories = getattr(pe.OPTIONAL_HEADER, "DATA_DIRECTORY", [])
        has_signature = bool(len(directories) > 4 and directories[4].Size)
        if not has_signature:
            points += 5
            reasons.append("No Authenticode signature directory")

        normalized = min(1.0, points / 70.0)
        return EngineFinding(
            self.name,
            normalized,
            reasons=reasons,
            metadata={
                "is_pe": True,
                "raw_points": points,
                "sections": sections,
                "suspicious_imports": suspicious,
                "has_signature_directory": has_signature,
                "section_count": len(sections),
                "import_count": len(imports),
            },
        )

