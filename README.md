# Dynamic SBOM Auditor

A lightweight Python CLI that audits software bills of materials (SBOMs) against the [OSV.dev](https://osv.dev/) vulnerability database.

It currently accepts **CycloneDX JSON** and **SPDX JSON** documents, extracts component/package identifiers, queries OSV in batches, and writes a machine-readable JSON report.

## Features

- CycloneDX 1.x JSON and SPDX 2.x JSON input
- Package URL (PURL) support where available
- Batched vulnerability lookups through the public OSV API
- JSON report with package inventory, vulnerability IDs, affected ranges, references, and summary counts
- Offline parsing mode with `--no-vuln-check`
- Clear validation errors and automated tests

## Requirements

- Python 3.10+
- Internet access for vulnerability lookups (unless using `--no-vuln-check`)

No third-party Python packages are required.

## Quick start

Clone the repository and run:

```bash
git clone https://github.com/samuel-rajanala/dynamic-sbom-auditor.git
cd dynamic-sbom-auditor

python -m sbom_auditor --help
python -m sbom_auditor scan path/to/sbom.json --output report.json
```

Install locally for the `sbom-auditor` command:

```bash
python -m pip install .
sbom-auditor scan path/to/sbom.json --output report.json
```

## Example

```bash
sbom-auditor scan examples/sample.cdx.json --output sbom-report.json
```

Example report shape:

```json
{
  "scanner": "dynamic-sbom-auditor",
  "scanner_version": "0.1.0",
  "source_file": "examples/sample.cdx.json",
  "format": "cyclonedx-json",
  "summary": {
    "packages_scanned": 2,
    "packages_with_vulnerabilities": 1,
    "vulnerabilities_found": 1
  },
  "packages": [],
  "vulnerabilities": []
}
```

The actual report includes the extracted package inventory and OSV records. Vulnerability results depend on the SBOM contents and the OSV database at scan time.

## Supported SBOM formats

### CycloneDX JSON

Reads `components` entries and their `name`, `version`, `purl`, and `bom-ref` fields.

### SPDX JSON

Reads `packages` entries and their `name`, `versionInfo`, and external references of type `purl`.

For the most accurate matching, generate SBOMs with Package URLs and versions. Packages without a usable PURL or supported ecosystem/name combination are retained in the inventory but skipped for OSV lookup.

## CLI

```
sbom-auditor scan SBOM_FILE [--output REPORT.json] [--no-vuln-check] [--timeout SECONDS]
```

- `SBOM_FILE`: path to a CycloneDX JSON or SPDX JSON file
- `--output`: output path (default: `sbom-audit-report.json`)
- `--no-vuln-check`: parse and inventory packages without contacting OSV
- `--timeout`: HTTP timeout per OSV request in seconds (default: 20)

The tool does not install, modify, or remediate dependencies. It reports findings for human review. OSV data may change, and a clean result is not proof that software is secure.

## Development

```bash
python -m pip install -e ".[dev]"
pytest
```

## Roadmap

- [ ] Add SPDX tag-value and CycloneDX XML support
- [ ] Add severity normalization and CVSS-based sorting
- [ ] Add CI/CD examples and GitHub Action
- [ ] Add dependency manifest ingestion (requirements.txt, package.json)
- [ ] Add HTML report output
- [ ] Add policy thresholds for build failure

## Data source and attribution

Vulnerability information is retrieved from the public [OSV API](https://google.github.io/osv.dev/api/). This project is an independent community tool and is not affiliated with Google or the OSV project.

## License

MIT. See [LICENSE](LICENSE).
