import json
import sys
from pathlib import Path
import pytest

from remi_sbom_enricher.cli import main as cli_main
from remi_sbom_enricher.merger import enrich_cyclonedx_bom, get_enricher_version
from remi_sbom_enricher.schema_registry import validate_property

VALID_SHA256 = "c" * 64


def test_enrich_deterministic_and_non_destructive():
    base_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {"type": "application", "name": "sbom4python", "version": "0.12.6"},
                    {"type": "application", "name": "sbom4python", "version": "0.12.6"},
                    {"type": "application", "name": "remi-sbom-enricher", "version": "0.0.9"},
                ]
            }
        },
        "components": [
            {
                "type": "library",
                "name": "cryptography",
                "version": "43.0.1",
                "purl": "pkg:pypi/cryptography@43.0.1",
            }
        ],
    }
    annotations = {
        "pkg:pypi/cryptography@43.0.1": {
            "remi:architectural-role": "crypto-auth",
            "rea:runtime-observed": "true",
            "rea:drift-status": "matched",
            "rea:binary-sha256": VALID_SHA256,
        }
    }

    enriched_1 = enrich_cyclonedx_bom(base_bom, annotations)
    enriched_2 = enrich_cyclonedx_bom(enriched_1, annotations)

    prop_names = [p["name"] for p in enriched_1["components"][0]["properties"]]
    assert prop_names == sorted(prop_names)
    assert "properties" not in base_bom["components"][0]
    assert json.dumps(enriched_1, sort_keys=True) == json.dumps(enriched_2, sort_keys=True)

    tool_entries = [
        (t["name"], t["version"]) for t in enriched_2["metadata"]["tools"]["components"]
    ]
    assert tool_entries.count(("sbom4python", "0.12.6")) == 1
    assert ("remi-sbom-enricher", "0.0.9") not in tool_entries
    assert sum(1 for name, _ in tool_entries if name == "remi-sbom-enricher") == 1


def test_rejects_non_cyclonedx_17_and_malformed_components():
    invalid_spec_bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}
    with pytest.raises(ValueError):
        enrich_cyclonedx_bom(invalid_spec_bom, {})

    invalid_format_bom = {"bomFormat": "SPDX", "specVersion": "1.7", "components": []}
    with pytest.raises(ValueError):
        enrich_cyclonedx_bom(invalid_format_bom, {})

    malformed_comp_bom = {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": ["bad"]}
    with pytest.raises(ValueError):
        enrich_cyclonedx_bom(malformed_comp_bom, {})

    malformed_props_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "components": [{"name": "pkg", "properties": [{"name": "x", "value": 123}]}],
    }
    with pytest.raises(ValueError):
        enrich_cyclonedx_bom(malformed_props_bom, {})


def test_schema_registry_rejects_invalid_values_and_hashes():
    with pytest.raises(ValueError):
        validate_property("remi:architectural-role", "invalid-role")
    with pytest.raises(ValueError):
        validate_property("unknown:prefix", "value")
    with pytest.raises(ValueError):
        validate_property("remi:unregistered-custom-prop", "value")
    with pytest.raises(ValueError):
        validate_property("rea:binary-sha256", "not-a-valid-sha256")
    with pytest.raises(ValueError):
        validate_property("rea:distribution-metadata-sha256", "1234")
    assert validate_property("rea:binary-sha256", VALID_SHA256) == ("rea:binary-sha256", VALID_SHA256)


def test_cli_end_to_end_with_setup_cfg_roles_and_undeclared(tmp_path: Path, monkeypatch, capsys):
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "setup.cfg").write_text(
        "[options]\ninstall_requires =\n    custompkg==1.0.0\n    ollama==0.6.4\n",
        encoding="utf-8",
    )
    (repo_dir / "server.py").write_text("import custompkg\nimport ollama\n", encoding="utf-8")

    roles_file = tmp_path / "roles.json"
    roles_file.write_text(
        json.dumps({"custompkg": ["storage-db", "internal", "true"]}),
        encoding="utf-8",
    )

    rea_report = tmp_path / "rea.json"
    rea_report.write_text(
        json.dumps(
            {
                "discovered_artifacts": [
                    {"name": "custompkg", "version": "1.0.0", "method": "wheel-metadata"},
                    {"name": "extra-runtime-pkg", "version": "2.1.0", "method": "process-map"},
                ]
            }
        ),
        encoding="utf-8",
    )

    base_bom_path = tmp_path / "base.cdx.json"
    out_bom_path = tmp_path / "enriched.cdx.json"
    base_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "components": [
            {"type": "library", "name": "custompkg", "version": "1.0.0", "purl": "pkg:pypi/custompkg@1.0.0"},
            {"type": "library", "name": "ollama", "version": "0.6.4", "purl": "pkg:pypi/ollama@0.6.4"},
        ],
    }
    base_bom_path.write_text(json.dumps(base_bom), encoding="utf-8")

    monkeypatch.setattr(sys, "argv", ["remi-enrich", "--version"])
    with pytest.raises(SystemExit) as exc_info:
        cli_main()
    assert exc_info.value.code == 0
    assert get_enricher_version() in capsys.readouterr().out

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "remi-enrich",
            "--input",
            str(base_bom_path),
            "--repo",
            str(repo_dir),
            "--roles-file",
            str(roles_file),
            "--rea-report",
            str(rea_report),
            "--include-undeclared",
            "--output",
            str(out_bom_path),
        ],
    )
    assert cli_main() == 0
    result = json.loads(out_bom_path.read_text(encoding="utf-8"))
    by_name = {c["name"]: {p["name"]: p["value"] for p in c["properties"]} for c in result["components"]}
    assert by_name["custompkg"]["remi:source-manifest"] == "setup.cfg"
    assert by_name["custompkg"]["remi:architectural-role"] == "storage-db"
    assert by_name["ollama"]["remi:architectural-role"] == "core-inference"
    assert by_name["ollama"]["remi:airgap-ready"] == "true"
    assert by_name["extra-runtime-pkg"]["rea:drift-status"] == "undeclared-in-repo"
