import json
import sys
from pathlib import Path

import pytest

from sbom_ext_suite.cli import main as cli_main
from sbom_ext_suite.merger import enrich_cyclonedx_bom, get_enricher_version
from sbom_ext_suite.pqc_integrity import (
    PQCSignatureEnvelope,
    PQCUnavailableError,
    generate_keypair_mldsa65,
    read_signature_envelope,
    sign_artifact_mldsa65,
    verify_artifact_mldsa65,
    write_signature_envelope,
)
from sbom_ext_suite.schema_registry import validate_property


def test_merger_tool_deduplication_and_determinism() -> None:
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "metadata": {
            "tools": {
                "components": [
                    {"type": "application", "name": "sbom-ext-suite", "version": "0.0.9"},
                    {"type": "application", "name": "sbom4python", "version": "0.12.6"},
                ]
            }
        },
        "components": [
            {
                "type": "library",
                "name": "cryptography",
                "version": "43.0.1",
                "purl": "pkg:pypi/cryptography@43.0.1",
                "bom-ref": "ref-crypto",
            }
        ],
    }
    props = {
        "pkg:pypi/cryptography@43.0.1": {
            "sbomx:architectural-role": "crypto-auth",
            "sbomx:data-sensitivity": "credentials-keys",
            "sbomx:airgap-ready": "true",
        }
    }

    out1 = enrich_cyclonedx_bom(bom, props)
    out2 = enrich_cyclonedx_bom(bom, props)

    assert json.dumps(out1, sort_keys=True) == json.dumps(out2, sort_keys=True)
    assert out1["components"][0]["bom-ref"] == "ref-crypto"

    tool_comps = out1["metadata"]["tools"]["components"]
    tool_entries = [(c["name"], c["version"]) for c in tool_comps]
    assert ("sbom-ext-suite", "0.0.9") not in tool_entries
    assert sum(1 for name, _ in tool_entries if name == "sbom-ext-suite") == 1
    assert ("sbom4python", "0.12.6") in tool_entries


def test_schema_validation_rejects_invalid() -> None:
    with pytest.raises(ValueError):
        validate_property("sbomx:architectural-role", "invalid-role")
    with pytest.raises(ValueError):
        validate_property("sbomx:unregistered-custom-prop", "value")


def test_cli_version_and_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["sbom-ext", "--version"])
    assert cli_main() == 0
    assert isinstance(get_enricher_version(), str)

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "setup.cfg").write_text(
        "[options]\ninstall_requires =\n    custompkg>=1.0.0\n",
        encoding="utf-8",
    )

    in_bom = tmp_path / "in.cdx.json"
    out_bom = tmp_path / "out.cdx.json"
    in_bom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "components": [
                    {"type": "library", "name": "custompkg", "version": "1.2.0", "purl": "pkg:pypi/custompkg@1.2.0"},
                ],
            }
        ),
        encoding="utf-8",
    )

    rc = cli_main(["--input", str(in_bom), "--output", str(out_bom), "--repo", str(repo_dir)])
    assert rc == 0
    enriched = json.loads(out_bom.read_text(encoding="utf-8"))
    comp_props = {p["name"]: p["value"] for p in enriched["components"][0]["properties"]}
    assert comp_props["sbomx:source-manifest"] == "setup.cfg"
    assert comp_props["sbomx:constraint"] == ">=1.0.0"


def test_pqc_envelope_roundtrip_or_unavailable(tmp_path: Path) -> None:
    artifact = tmp_path / "sample.cdx.json"
    artifact.write_text('{"bomFormat":"CycloneDX","specVersion":"1.7"}\n', encoding="utf-8")
    sig_file = tmp_path / "sample.cdx.json.mldsa65.json"

    try:
        pub, sec = generate_keypair_mldsa65()
        env = sign_artifact_mldsa65(artifact, secret_key=sec, public_key=pub)
        write_signature_envelope(sig_file, env)
        loaded = read_signature_envelope(sig_file)
        assert isinstance(loaded, PQCSignatureEnvelope)
        assert verify_artifact_mldsa65(artifact, loaded) is True
    except PQCUnavailableError:
        assert True
