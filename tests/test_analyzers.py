from pathlib import Path
from remi_sbom_enricher.analyzers import analyze_repository, analyze_runtime_drift


def test_repo_ast_and_rea_bridge_and_version_mismatch(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("requests>=2.31.0\ncryptography==43.0.1\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["httpx>=0.27.0"]\n',
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text("import requests\nfrom cryptography.fernet import Fernet\n", encoding="utf-8")

    base_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "components": [
            {"name": "requests", "version": "2.32.3", "purl": "pkg:pypi/requests@2.32.3"},
            {"name": "cryptography", "version": "43.0.1", "purl": "pkg:pypi/cryptography@43.0.1"},
            {"name": "httpx", "version": "0.26.0", "purl": "pkg:pypi/httpx@0.26.0"},
            {"name": "urllib3", "version": "2.2.2", "purl": "pkg:pypi/urllib3@2.2.2"},
        ],
    }

    remi_props = analyze_repository(tmp_path, base_bom)
    assert remi_props["pkg:pypi/requests@2.32.3"]["remi:source-manifest"] == "requirements.txt"
    assert remi_props["pkg:pypi/requests@2.32.3"]["remi:architectural-role"] == "network-io"
    assert remi_props["pkg:pypi/urllib3@2.2.2"]["remi:source-manifest"] == "transitive"

    rea_obs = {
        "requests": {
            "version": "2.32.3",
            "discovery_method": "wheel-metadata",
            "distribution_metadata_sha256": "meta456",
            "binary_sha256": "abc123",
        },
        "httpx": {
            "version": "0.27.2",
            "discovery_method": "wheel-metadata",
        },
        "psutil": {"name": "psutil", "version": "6.0.0", "discovery_method": "process-map"},
    }
    rea_props, undeclared = analyze_runtime_drift(base_bom, rea_obs)
    assert rea_props["pkg:pypi/requests@2.32.3"]["rea:drift-status"] == "matched"
    assert rea_props["pkg:pypi/requests@2.32.3"]["rea:observed-version"] == "2.32.3"
    assert rea_props["pkg:pypi/requests@2.32.3"]["rea:distribution-metadata-sha256"] == "meta456"
    assert rea_props["pkg:pypi/requests@2.32.3"]["rea:binary-sha256"] == "abc123"
    assert rea_props["pkg:pypi/httpx@0.26.0"]["rea:drift-status"] == "version-mismatch"
    assert rea_props["pkg:pypi/httpx@0.26.0"]["rea:observed-version"] == "0.27.2"
    assert rea_props["pkg:pypi/cryptography@43.0.1"]["rea:drift-status"] == "unused-in-runtime"
    assert len(undeclared) == 1
    assert undeclared[0]["name"] == "psutil"
