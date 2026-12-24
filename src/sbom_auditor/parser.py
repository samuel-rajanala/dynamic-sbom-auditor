"""CycloneDX JSON and SPDX JSON parsing."""

import json
from pathlib import Path
from typing import Any

from .models import Package


class SBOMError(ValueError):
    """Raised when an SBOM is invalid or unsupported."""


def _purl_parts(purl: str | None) -> tuple[str | None, str | None]:
    if not purl or not purl.startswith("pkg:"):
        return None, None
    try:
        body = purl[4:].split("#", 1)[0].split("?", 1)[0]
        package_type, remainder = body.split("/", 1)
        name_version = remainder.rsplit("@", 1)
        name = name_version[0].split("/")[-1]
        version = name_version[1] if len(name_version) == 2 else None
        ecosystems = {
            "npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go",
            "cargo": "crates.io", "gem": "RubyGems", "nuget": "NuGet",
            "composer": "Packagist",
        }
        return ecosystems.get(package_type.lower()), version
    except (ValueError, IndexError):
        return None, None


def _package(name: Any, version: Any = None, purl: Any = None, source_id: Any = None) -> Package | None:
    if not isinstance(name, str) or not name.strip():
        return None
    purl_value = purl if isinstance(purl, str) else None
    ecosystem, purl_version = _purl_parts(purl_value)
    version_value = version if isinstance(version, str) and version else purl_version
    return Package(name.strip(), version_value, purl_value, ecosystem,
                   str(source_id) if source_id is not None else None)


def _deduplicate(packages: list[Package]) -> list[Package]:
    unique: dict[tuple[str, str | None, str | None], Package] = {}
    for package in packages:
        unique.setdefault((package.name.lower(), package.version, package.purl), package)
    return list(unique.values())


def parse_sbom_data(data: dict[str, Any], source_file: str = "<memory>") -> tuple[str, list[Package]]:
    if not isinstance(data, dict):
        raise SBOMError("SBOM root must be a JSON object")

    if data.get("bomFormat") == "CycloneDX":
        components = data.get("components", [])
        if not isinstance(components, list):
            raise SBOMError("CycloneDX 'components' must be an array")
        packages = [
            package for item in components if isinstance(item, dict)
            if (package := _package(item.get("name"), item.get("version"),
                                    item.get("purl"), item.get("bom-ref")))
        ]
        return "cyclonedx-json", _deduplicate(packages)

    if str(data.get("spdxVersion", "")).startswith("SPDX-"):
        raw_packages = data.get("packages", [])
        if not isinstance(raw_packages, list):
            raise SBOMError("SPDX 'packages' must be an array")
        packages = []
        for item in raw_packages:
            if not isinstance(item, dict):
                continue
            purl = next((
                ref.get("referenceLocator") for ref in item.get("externalRefs", []) or []
                if isinstance(ref, dict)
                and str(ref.get("referenceType", "")).lower() in {"purl", "package-url"}
            ), None)
            package = _package(item.get("name"), item.get("versionInfo"), purl, item.get("SPDXID"))
            if package:
                packages.append(package)
        return "spdx-json", _deduplicate(packages)

    raise SBOMError("Unsupported SBOM format. Expected CycloneDX JSON or SPDX JSON.")


def parse_sbom(path: str | Path) -> tuple[str, list[Package]]:
    file_path = Path(path)
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SBOMError(f"SBOM file not found: {file_path}") from exc
    except json.JSONDecodeError as exc:
        raise SBOMError(f"Invalid JSON in {file_path}: {exc.msg} at line {exc.lineno}") from exc
    except OSError as exc:
        raise SBOMError(f"Could not read {file_path}: {exc}") from exc
    return parse_sbom_data(data, str(file_path))
