from __future__ import annotations

import argparse
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .analyzers.rea_bridge import (
    analyze_runtime_drift,
    collect_local_environment_snapshot,
    normalize_rea_report,
)
from .analyzers.repo_ast import analyze_repository
from .merger import enrich_cyclonedx_bom, get_enricher_version
from .schema_registry import validate_property


def _load_roles_file(roles_path: Path) -> dict[str, tuple[str, str, str]]:
    raw = json.loads(roles_path.read_text(encoding="utf-8"))
    parsed: dict[str, tuple[str, str, str]] = {}
    for pkg, spec in raw.items():
        if isinstance(spec, (list, tuple)) and len(spec) == 3:
            parsed[str(pkg)] = (str(spec[0]), str(spec[1]), str(spec[2]))
        elif isinstance(spec, dict):
            parsed[str(pkg)] = (
                str(spec.get("architectural-role", "unclassified")),
                str(spec.get("data-sensitivity", "none")),
                str(spec.get("airgap-ready", "unknown")),
            )
    return parsed


def _validate_undeclared_components(components: list[dict[str, Any]]) -> list[dict[str, Any]]:
    validated_components: list[dict[str, Any]] = []
    for comp in components:
        copied = dict(comp)
        raw_props = copied.get("properties", [])
        checked: list[dict[str, str]] = []
        for prop in raw_props:
            p_name, p_val = validate_property(str(prop.get("name", "")), str(prop.get("value", "")))
            checked.append({"name": p_name, "value": p_val})
        copied["properties"] = sorted(checked, key=lambda x: x["name"])
        validated_components.append(copied)
    return validated_components


def _write_json_atomic(output_path: Path, payload: dict[str, Any]) -> None:
    parent = output_path.parent if str(output_path.parent) else Path(".")
    parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=parent,
            prefix=f".{output_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(serialized)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, output_path)
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def main() -> int:
    ver = get_enricher_version()
    parser = argparse.ArgumentParser(
        description="Enriquece un SBOM CycloneDX 1.7 con propiedades remi:* y rea:*."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {ver}")
    parser.add_argument("--input", required=True, type=Path, help="Ruta al SBOM base (.cdx.json)")
    parser.add_argument("--output", required=True, type=Path, help="Ruta del SBOM enriquecido")
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path("."),
        help="Ruta al repositorio a analizar estáticamente (por defecto: .)",
    )
    parser.add_argument(
        "--roles-file",
        type=Path,
        help="JSON opcional para ampliar o sobrescribir la taxonomía de roles REMI",
    )
    parser.add_argument(
        "--rea-report",
        type=Path,
        help="JSON de hallazgos de Rea (procesos/binarios/sistema de archivos)",
    )
    parser.add_argument(
        "--probe-local",
        action="store_true",
        help="Ejecuta la sonda local de entorno compatible con Rea",
    )
    parser.add_argument(
        "--include-undeclared",
        action="store_true",
        help="Añade al SBOM los paquetes descubiertos por Rea que no estaban declarados en el repo",
    )
    parser.add_argument(
        "--annotations",
        type=Path,
        help="JSON manual opcional con anotaciones adicionales por purl/bom-ref",
    )
    args = parser.parse_args()

    if not args.input.is_file():
        raise FileNotFoundError(f"No existe el archivo SBOM de entrada: {args.input}")
    if args.repo and not args.repo.exists():
        raise FileNotFoundError(f"No existe la ruta del repositorio: {args.repo}")
    for opt_path in (args.roles_file, args.rea_report, args.annotations):
        if opt_path is not None and not opt_path.is_file():
            raise FileNotFoundError(f"No existe el archivo indicado: {opt_path}")

    base_bom = json.loads(args.input.read_text(encoding="utf-8"))
    merged_annotations: dict[str, dict[str, str]] = {}
    undeclared_components: list[dict[str, Any]] = []
    extra_roles = _load_roles_file(args.roles_file) if args.roles_file else None

    if args.repo:
        for ref, props in analyze_repository(args.repo, base_bom, extra_role_hints=extra_roles).items():
            merged_annotations.setdefault(ref, {}).update(props)

    rea_data = None
    if args.rea_report:
        raw_rea = json.loads(args.rea_report.read_text(encoding="utf-8"))
        rea_data = normalize_rea_report(raw_rea)
    elif args.probe_local:
        rea_data = collect_local_environment_snapshot()

    if rea_data is not None:
        rea_props_map, undeclared_components = analyze_runtime_drift(base_bom, rea_data)
        for ref, props in rea_props_map.items():
            merged_annotations.setdefault(ref, {}).update(props)

    if args.annotations:
        manual = json.loads(args.annotations.read_text(encoding="utf-8"))
        for ref, props in manual.items():
            merged_annotations.setdefault(ref, {}).update(props)

    enriched = enrich_cyclonedx_bom(
        base_bom=base_bom,
        enrichment_by_ref=merged_annotations,
        enricher_version=ver,
    )

    if args.include_undeclared and undeclared_components:
        enriched.setdefault("components", []).extend(
            _validate_undeclared_components(undeclared_components)
        )

    _write_json_atomic(args.output, enriched)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
