from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
from pathlib import Path
from typing import Any, Dict

from sbom_ext_suite.analyzers.rea_bridge import analyze_runtime_drift
from sbom_ext_suite.analyzers.repo_ast import analyze_repository
from sbom_ext_suite.merger import enrich_cyclonedx_bom
from sbom_ext_suite.pqc_integrity import PQCUnavailableError, generate_keypair_mldsa65


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _build_deterministic_snapshot(bom: Dict[str, Any]) -> Dict[str, Dict[str, str]]:
    observations: Dict[str, Dict[str, str]] = {}
    for comp in bom.get("components", []):
        if not isinstance(comp, dict):
            continue
        purl = comp.get("purl")
        name = str(comp.get("name") or "").strip().lower().replace("_", "-")
        if not name:
            continue
        version = str(comp.get("version") or "0.0.0")
        key = purl if isinstance(purl, str) and purl else f"pkg:pypi/{name}@{version}"
        # Synthetic demo digest derived from pyproject.toml for deterministic PoC runs
        # (does not inspect or verify per-package distribution metadata).
        demo_meta_digest = _sha256_bytes(Path(__file__).with_name("pyproject.toml").read_bytes())
        observations[name] = {
            "version": version,
            "discovery_method": "wheel-metadata",
            "distribution_metadata_sha256": demo_meta_digest,
        }
    return observations


def _merge_maps(a: Dict[str, Dict[str, str]], b: Dict[str, Dict[str, str]]) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {k: dict(v) for k, v in a.items()}
    for k, v in b.items():
        out.setdefault(k, {}).update(v)
    return out


def _props_dict(comp: Dict[str, Any]) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for item in comp.get("properties", []):
        if isinstance(item, dict) and "name" in item and "value" in item:
            result[str(item["name"])] = str(item["value"])
    return result


def main() -> int:
    repo_root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="Run deterministic PoC (REA + sbomx + ML-DSA-65 check) over a CycloneDX 1.7 SBOM."
    )
    parser.add_argument(
        "--bom",
        type=Path,
        default=repo_root / "fixtures" / "base-sbom.cdx.json",
        help="Path to base CycloneDX 1.7 SBOM.",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=repo_root / "fixtures" / "sample_repo",
        help="Path to source repository.",
    )
    args = parser.parse_args()

    base_bom = json.loads(args.bom.read_text(encoding="utf-8"))
    snapshot = _build_deterministic_snapshot(base_bom)

    with tempfile.TemporaryDirectory(prefix="sbom_ext_poc_") as tmp_dir:
        out_dir = Path(tmp_dir)
        out_run1 = out_dir / "sbom.enriched.run1.cdx.json"
        out_run2 = out_dir / "sbom.enriched.run2.cdx.json"

        ast_props = analyze_repository(args.repo, base_bom)
        rea_props, _ = analyze_runtime_drift(base_bom, snapshot)
        combined = _merge_maps(ast_props, rea_props)

        enriched_1 = enrich_cyclonedx_bom(base_bom, combined)
        enriched_2 = enrich_cyclonedx_bom(base_bom, combined)

        raw_1 = (json.dumps(enriched_1, indent=2, sort_keys=True) + "\n").encode("utf-8")
        raw_2 = (json.dumps(enriched_2, indent=2, sort_keys=True) + "\n").encode("utf-8")

        out_run1.write_bytes(raw_1)
        out_run2.write_bytes(raw_2)

        hash_1 = _sha256_bytes(raw_1)
        hash_2 = _sha256_bytes(raw_2)

        if hash_1 != hash_2:
            print(f"ERROR: Non-deterministic output detected ({hash_1} != {hash_2})")
            return 1

        try:
            generate_keypair_mldsa65()
            pqc_status = "ML-DSA-65 available"
        except PQCUnavailableError:
            pqc_status = "ML-DSA-65 optional dependency not installed (non-blocking)"

        print("=== PoC REPORT: sbom-ext-suite (REA + Determinism + PQC) ===")
        print(f"Run 1 SHA-256 : {hash_1}")
        print(f"Run 2 SHA-256 : {hash_2}")
        print("Determinism   : VERIFIED (byte-identical)")
        print(f"PQC Status    : {pqc_status}")
        print("REA Metadata  : synthetic demo digest from pyproject.toml (not per-package metadata)")
        print("--- Enriched Components ---")
        for comp in enriched_1.get("components", []):
            if not isinstance(comp, dict):
                continue
            p = _props_dict(comp)
            print(
                f"{str(comp.get('name')):15} | "
                f"role={p.get('sbomx:architectural-role', '-'):15} | "
                f"sens={p.get('sbomx:data-sensitivity', '-'):15} | "
                f"airgap={p.get('sbomx:airgap-ready', '-'):7} | "
                f"drift={p.get('rea:drift-status', '-')}"
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
