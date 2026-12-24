"""Minimal client for the public OSV batch query API."""

import json
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"


class OSVError(RuntimeError):
    """Raised when the OSV API cannot be queried."""


def _query_for(package: Any) -> dict[str, Any] | None:
    if package.purl:
        return {"package": {"purl": package.purl}}
    if package.ecosystem and package.version:
        return {"package": {"name": package.name, "ecosystem": package.ecosystem},
                "version": package.version}
    return None


def query_vulnerabilities(packages: list[Any], timeout: float = 20.0) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    queries, query_packages, skipped = [], [], []
    for package in packages:
        query = _query_for(package)
        if query is None:
            skipped.append({"name": package.name, "version": package.version or "",
                            "reason": "No supported ecosystem/PURL and version combination"})
        else:
            queries.append(query)
            query_packages.append(package)
    if not queries:
        return [], skipped

    request = Request(
        OSV_BATCH_URL,
        data=json.dumps({"queries": queries}).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "dynamic-sbom-auditor/0.1.0"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            result = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise OSVError(f"OSV API returned HTTP {exc.code}: {detail}") from exc
    except (URLError, TimeoutError) as exc:
        raise OSVError(f"Could not reach OSV API: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise OSVError("OSV API returned invalid JSON") from exc

    findings = []
    for package, package_result in zip(query_packages, result.get("results", [])):
        for vulnerability in package_result.get("vulns", []) or []:
            findings.append({
                "id": vulnerability.get("id"),
                "summary": vulnerability.get("summary") or vulnerability.get("details", "")[:300],
                "modified": vulnerability.get("modified"),
                "published": vulnerability.get("published"),
                "aliases": vulnerability.get("aliases", []),
                "references": [ref.get("url") for ref in vulnerability.get("references", [])
                               if isinstance(ref, dict) and ref.get("url")],
                "affected": vulnerability.get("affected", []),
                "package": package.to_dict(),
            })
    return findings, skipped
