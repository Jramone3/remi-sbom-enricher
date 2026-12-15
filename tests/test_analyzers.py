from pathlib import Path

from sbom_ext_suite.analyzers import analyze_repository, analyze_runtime_drift
from sbom_ext_suite.analyzers import rea_bridge as rea_bridge_mod


def _sample_bom() -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "components": [
            {"type": "library", "name": "requests", "version": "2.32.3", "purl": "pkg:pypi/requests@2.32.3"},
            {"type": "library", "name": "urllib3", "version": "2.2.2", "purl": "pkg:pypi/urllib3@2.2.2"},
            {"type": "library", "name": "fastapi", "version": "0.115.0", "purl": "pkg:pypi/fastapi@0.115.0"},
        ],
    }


def test_repo_ast_requirements_and_transitive(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("requests>=2.31.0\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("import requests\n", encoding="utf-8")
    base_bom = _sample_bom()

    sbomx_props = analyze_repository(tmp_path, base_bom)
    assert sbomx_props["pkg:pypi/requests@2.32.3"]["sbomx:source-manifest"] == "requirements.txt"
    assert sbomx_props["pkg:pypi/requests@2.32.3"]["sbomx:architectural-role"] == "network-io"
    assert sbomx_props["pkg:pypi/urllib3@2.2.2"]["sbomx:source-manifest"] == "transitive"


def test_repo_ast_pyproject(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["fastapi>=0.115.0"]\n',
        encoding="utf-8",
    )
    base_bom = _sample_bom()

    props = analyze_repository(tmp_path, base_bom)
    assert props["pkg:pypi/fastapi@0.115.0"]["sbomx:source-manifest"] == "pyproject.toml"
    assert props["pkg:pypi/fastapi@0.115.0"]["sbomx:constraint"] == ">=0.115.0"


def test_rea_bridge_snapshot_drift() -> None:
    base_bom = _sample_bom()
    observations = {
        "requests": {
            "version": "2.32.3",
            "discovery_method": "wheel-metadata",
            "distribution_metadata_sha256": "abc123",
        },
        "fastapi": {
            "version": "0.114.0",
            "discovery_method": "wheel-metadata",
            "distribution_metadata_sha256": "def456",
        },
    }
    drift, _ = analyze_runtime_drift(base_bom, observations)
    assert drift["pkg:pypi/requests@2.32.3"]["rea:drift-status"] == "matched"
    assert drift["pkg:pypi/fastapi@0.115.0"]["rea:drift-status"] == "version-mismatch"
    assert drift["pkg:pypi/urllib3@2.2.2"]["rea:drift-status"] == "unused-in-runtime"
