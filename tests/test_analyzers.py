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


def test_rea_bridge_undeclared_components():
    from sbom_ext_suite.analyzers.rea_bridge import analyze_runtime_drift

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "components": [
            {"name": "fastapi", "version": "0.115.0", "purl": "pkg:pypi/fastapi@0.115.0"},
        ],
    }
    observations = {
        "fastapi": {"version": "0.115.0", "discovery_method": "wheel-metadata"},
        "extra-pkg": {"version": "1.2.3", "discovery_method": "fs-scan"},
    }
    props_map, undeclared = analyze_runtime_drift(bom, observations)
    assert "pkg:pypi/fastapi@0.115.0" in props_map
    assert len(undeclared) == 1
    assert undeclared[0]["name"] == "extra-pkg"
    assert undeclared[0]["purl"] == "pkg:pypi/extra-pkg@1.2.3"
    prop_names = {p["name"] for p in undeclared[0]["properties"]}
    assert "rea:drift-status" in prop_names
    assert "rea:runtime-observed" in prop_names


def test_cli_include_undeclared_flag(tmp_path):
    import json
    from pathlib import Path
    from sbom_ext_suite.cli import main

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("import fastapi\n", encoding="utf-8")

    in_bom = tmp_path / "base.cdx.json"
    in_bom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "components": [
                    {"name": "fastapi", "version": "0.115.0", "purl": "pkg:pypi/fastapi@0.115.0"},
                ],
            }
        ),
        encoding="utf-8",
    )
    rea_report = tmp_path / "rea.json"
    rea_report.write_text(
        json.dumps(
            {
                "discovered_artifacts": [
                    {"name": "fastapi", "version": "0.115.0", "discovery_method": "wheel-metadata"},
                    {"name": "rogue-lib", "version": "0.9.0", "discovery_method": "fs-scan"},
                ]
            }
        ),
        encoding="utf-8",
    )

    out_default = tmp_path / "out_default.cdx.json"
    rc_default = main(
        [
            "--input", str(in_bom),
            "--output", str(out_default),
            "--repo", str(repo_dir),
            "--rea-report", str(rea_report),
        ]
    )
    assert rc_default == 0
    names_default = {c["name"] for c in json.loads(out_default.read_text(encoding="utf-8"))["components"]}
    assert "rogue-lib" not in names_default

    out_with_undeclared = tmp_path / "out_undeclared.cdx.json"
    rc_inc = main(
        [
            "--input", str(in_bom),
            "--output", str(out_with_undeclared),
            "--repo", str(repo_dir),
            "--rea-report", str(rea_report),
            "--include-undeclared",
        ]
    )
    assert rc_inc == 0
    comps_inc = json.loads(out_with_undeclared.read_text(encoding="utf-8"))["components"]
    names_inc = {c["name"] for c in comps_inc}
    assert "rogue-lib" in names_inc
