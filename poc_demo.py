from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from remi_sbom_enricher.analyzers.rea_bridge import (
    analyze_runtime_drift,
    collect_local_environment_snapshot,
)
from remi_sbom_enricher.analyzers.repo_ast import analyze_repository
from remi_sbom_enricher.merger import enrich_cyclonedx_bom


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Ejecuta el PoC determinista de remi-sbom-enricher usando fixtures por defecto."
    )
    parser.add_argument(
        "--bom",
        type=Path,
        default=None,
        help="Ruta opcional a un SBOM CycloneDX 1.7 base (por defecto usa fixtures/base-sbom.cdx.json).",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=None,
        help="Ruta opcional a un repositorio objetivo (por defecto usa fixtures/sample_repo).",
    )
    return parser.parse_args()


def run_poc(bom_override: Path | None = None, repo_override: Path | None = None) -> None:
    root = Path(__file__).resolve().parent
    fixture_bom = root / "fixtures/base-sbom.cdx.json"
    fixture_repo = root / "fixtures/sample_repo"

    base_bom_path = bom_override if bom_override is not None else fixture_bom
    repo_path = repo_override if repo_override is not None else fixture_repo

    out_dir = root / "workspace_test/poc_output"
    out_dir.mkdir(parents=True, exist_ok=True)

    out_run1 = out_dir / "remi-sbom.enriched.run1.cdx.json"
    out_run2 = out_dir / "remi-sbom.enriched.run2.cdx.json"

    base_bom = json.loads(base_bom_path.read_text(encoding="utf-8"))
    rea_snapshot = collect_local_environment_snapshot()

    annotations: dict[str, dict[str, str]] = {}
    for ref, props in analyze_repository(repo_path, base_bom).items():
        annotations.setdefault(ref, {}).update(props)

    rea_props, undeclared = analyze_runtime_drift(base_bom, rea_snapshot)
    for ref, props in rea_props.items():
        annotations.setdefault(ref, {}).update(props)

    enriched_1 = enrich_cyclonedx_bom(base_bom=base_bom, enrichment_by_ref=annotations)
    enriched_2 = enrich_cyclonedx_bom(base_bom=base_bom, enrichment_by_ref=annotations)

    serialized_1 = json.dumps(enriched_1, indent=2, ensure_ascii=False) + "\n"
    serialized_2 = json.dumps(enriched_2, indent=2, ensure_ascii=False) + "\n"

    out_run1.write_text(serialized_1, encoding="utf-8")
    out_run2.write_text(serialized_2, encoding="utf-8")

    hash_1 = sha256_file(out_run1)
    hash_2 = sha256_file(out_run2)
    is_deterministic = hash_1 == hash_2

    tools = [
        f"{t.get('name')}@{t.get('version')}"
        for t in enriched_1.get("metadata", {}).get("tools", {}).get("components", [])
        if isinstance(t, dict)
    ]

    bom_label = str(base_bom_path.relative_to(root)) if base_bom_path.is_relative_to(root) else str(base_bom_path)
    repo_label = str(repo_path.relative_to(root)) if repo_path.is_relative_to(root) else str(repo_path)

    print("=== REPORTE DE PoC: remi-sbom-enricher ===")
    print(f"SBOM base:          {bom_label}")
    print(f"Repo analizado:     {repo_label}")
    print(f"Formato / Spec:     {enriched_1.get('bomFormat')} {enriched_1.get('specVersion')}")
    print(f"Herramientas:       {', '.join(tools)}")
    print(f"Componentes base:   {len(base_bom.get('components', []))}")
    print(f"No declarados (Rea):{len(undeclared)}")
    print("Alcance det.:       mismo snapshot local entre run1 y run2")
    print(f"Determinismo (SHA): {'OK (idéntico)' if is_deterministic else 'FALLO (difiere)'}")
    if not is_deterministic:
        raise SystemExit(1)
    print(f"SHA-256 salida:     {hash_1}")
    print("\nDetalle por componente:")

    for comp in enriched_1.get("components", []):
        props = {p["name"]: p["value"] for p in comp.get("properties", [])}
        print(
            f"  - {comp.get('name'):15} | "
            f"role={props.get('remi:architectural-role', '-'):15} | "
            f"sens={props.get('remi:data-sensitivity', '-'):15} | "
            f"airgap={props.get('remi:airgap-ready', '-'):7} | "
            f"drift={props.get('rea:drift-status', '-')}"
        )


if __name__ == "__main__":
    args = parse_args()
    run_poc(bom_override=args.bom, repo_override=args.repo)
