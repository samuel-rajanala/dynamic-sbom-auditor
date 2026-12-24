from sbom_auditor.models import AuditReport, Package


def test_report_summary_counts_unique_affected_packages():
    package = Package(name="demo", version="1.0", purl="pkg:pypi/demo@1.0")
    report = AuditReport("demo.json", "cyclonedx-json", [package], [
        {"id": "OSV-1", "package": package.to_dict()},
        {"id": "OSV-2", "package": package.to_dict()},
    ])
    result = report.to_dict()
    assert result["summary"]["packages_scanned"] == 1
    assert result["summary"]["packages_with_vulnerabilities"] == 1
    assert result["summary"]["vulnerabilities_found"] == 2
