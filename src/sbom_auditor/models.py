"""Data models used by the SBOM parser and report generator."""

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Package:
    name: str
    version: str | None = None
    purl: str | None = None
    ecosystem: str | None = None
    source_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditReport:
    source_file: str
    sbom_format: str
    packages: list[Package] = field(default_factory=list)
    vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    skipped_packages: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        affected = {
            item.get("package", {}).get("purl")
            or (item.get("package", {}).get("name"), item.get("package", {}).get("version"))
            for item in self.vulnerabilities
        }
        return {
            "scanner": "dynamic-sbom-auditor",
            "scanner_version": "0.1.0",
            "source_file": self.source_file,
            "format": self.sbom_format,
            "summary": {
                "packages_scanned": len(self.packages),
                "packages_with_vulnerabilities": len(affected),
                "vulnerabilities_found": len(self.vulnerabilities),
                "packages_skipped": len(self.skipped_packages),
            },
            "packages": [package.to_dict() for package in self.packages],
            "vulnerabilities": self.vulnerabilities,
            "skipped_packages": self.skipped_packages,
        }
