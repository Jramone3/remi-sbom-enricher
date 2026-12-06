from pathlib import Path
from types import SimpleNamespace
from remi_sbom_enricher.analyzers import analyze_repository, analyze_runtime_drift
from remi_sbom_enricher.analyzers import rea_bridge as rea_bridge_mod
from remi_sbom_enricher.analyzers import repo_ast as repo_ast_mod

META_HASH = "a" * 64
BIN_HASH = "b" * 64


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
            "distribution_metadata_sha256": META_HASH,
            "binary_sha256": BIN_HASH,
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
    assert rea_props["pkg:pypi/requests@2.32.3"]["rea:distribution-metadata-sha256"] == META_HASH
    assert rea_props["pkg:pypi/requests@2.32.3"]["rea:binary-sha256"] == BIN_HASH
    assert rea_props["pkg:pypi/httpx@0.26.0"]["rea:drift-status"] == "version-mismatch"
    assert rea_props["pkg:pypi/httpx@0.26.0"]["rea:observed-version"] == "0.27.2"
    assert rea_props["pkg:pypi/cryptography@43.0.1"]["rea:drift-status"] == "unused-in-runtime"
    assert len(undeclared) == 1
    assert undeclared[0]["name"] == "psutil"


def test_pyproject_parsing_with_custom_toml_parser(tmp_path: Path, monkeypatch):
    class FakeToml:
        @staticmethod
        def loads(_text: str):
            return {"project": {"dependencies": ["fastapi>=0.115.0"]}}

    monkeypatch.setattr(repo_ast_mod, "tomllib", FakeToml)
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["fastapi>=0.115.0"]\n',
        encoding="utf-8",
    )
    base_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "components": [{"name": "fastapi", "version": "0.115.0", "purl": "pkg:pypi/fastapi@0.115.0"}],
    }
    props = analyze_repository(tmp_path, base_bom)
    assert props["pkg:pypi/fastapi@0.115.0"]["remi:source-manifest"] == "pyproject.toml"
    assert props["pkg:pypi/fastapi@0.115.0"]["remi:constraint"] == ">=0.115.0"


def test_hash_compiled_binary_returns_empty_when_all_reads_fail(tmp_path: Path, monkeypatch):
    so_file = tmp_path / "module.cpython-310-x86_64-linux-gnu.so"
    so_file.write_bytes(b"\x7fELF")

    def boom_read_bytes(self: Path) -> bytes:
        raise OSError("permission denied")

    monkeypatch.setattr(Path, "read_bytes", boom_read_bytes)

    fake_dist = SimpleNamespace(
        files=["module.cpython-310-x86_64-linux-gnu.so"],
        locate_file=lambda _rel: so_file,
    )
    assert rea_bridge_mod._hash_compiled_binary(fake_dist) == ""
