import pytest

from sbom_auditor.parser import SBOMError, parse_sbom_data


def test_parse_cyclonedx_json():
    data = {"bomFormat": "CycloneDX", "components": [
        {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"}
    ]}
    fmt, packages = parse_sbom_data(data)
    assert fmt == "cyclonedx-json"
    assert len(packages) == 1
    assert packages[0].name == "requests"
    assert packages[0].version == "2.31.0"
    assert packages[0].ecosystem == "PyPI"


def test_parse_spdx_json_purl():
    data = {"spdxVersion": "SPDX-2.3", "packages": [{
        "name": "lodash", "versionInfo": "4.17.20", "SPDXID": "SPDXRef-Package",
        "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER",
                          "referenceType": "purl",
                          "referenceLocator": "pkg:npm/lodash@4.17.20"}]
    }]}
    fmt, packages = parse_sbom_data(data)
    assert fmt == "spdx-json"
    assert packages[0].ecosystem == "npm"
    assert packages[0].purl == "pkg:npm/lodash@4.17.20"


def test_unsupported_format_raises():
    with pytest.raises(SBOMError):
        parse_sbom_data({"hello": "world"})


def test_duplicate_components_are_removed():
    data = {"bomFormat": "CycloneDX", "components": [
        {"name": "demo", "version": "1.0", "purl": "pkg:pypi/demo@1.0"},
        {"name": "demo", "version": "1.0", "purl": "pkg:pypi/demo@1.0"}
    ]}
    _, packages = parse_sbom_data(data)
    assert len(packages) == 1
