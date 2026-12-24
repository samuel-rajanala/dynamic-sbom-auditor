"""Command-line interface."""

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .models import AuditReport
from .osv import OSVError, query_vulnerabilities
from .parser import SBOMError, parse_sbom


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sbom-auditor",
        description="Audit CycloneDX/SPDX JSON SBOMs against OSV.dev.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser("scan", help="scan an SBOM JSON file")
    scan.add_argument("sbom_file")
    scan.add_argument("-o", "--output", default="sbom-audit-report.json")
    scan.add_argument("--no-vuln-check", action="store_true")
    scan.add_argument("--timeout", type=float, default=20.0)
    return parser


def run_scan(args: argparse.Namespace) -> int:
    sbom_format, packages = parse_sbom(args.sbom_file)
    report = AuditReport(str(args.sbom_file), sbom_format, packages)
    if args.no_vuln_check:
        report.skipped_packages = [
            {"name": p.name, "version": p.version or "", "reason": "Vulnerability lookup disabled"}
            for p in packages
        ]
    else:
        report.vulnerabilities, report.skipped_packages = query_vulnerabilities(
            packages, timeout=args.timeout)
    output_path = Path(args.output)
    output_path.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    summary = report.to_dict()["summary"]
    print(f"SBOM format: {sbom_format}")
    print(f"Packages inventoried: {summary['packages_scanned']}")
    print(f"Vulnerabilities found: {summary['vulnerabilities_found']}")
    print(f"Report written to: {output_path}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan" and args.timeout <= 0:
        parser.error("--timeout must be greater than zero")
    try:
        return run_scan(args)
    except (SBOMError, OSVError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
