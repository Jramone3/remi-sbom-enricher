from __future__ import annotations

import copy
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as pkg_version
from typing import Any

from .schema_registry import validate_property


def get_enricher_version() -> str:
    try:
        return pkg_version("remi-sbom-enricher")
    except PackageNotFoundError:
        return "0.1.0"


def validate_cyclonedx_17(bom: dict[str, Any]) -> None:
    if not isinstance(bom, dict):
        raise ValueError("El documento SBOM debe ser un objeto JSON válido.")
    bom_format = bom.get("bomFormat")
    spec_version = bom.get("specVersion")
    if bom_format != "CycloneDX" or spec_version != "1.7":
        raise ValueError(
            f"Se requiere CycloneDX 1.7; recibido bomFormat={bom_format!r}, specVersion={spec_version!r}."
        )


def _sort_properties(props: list[dict[str, str]]) -> list[dict[str, str]]:
    dedup: dict[str, str] = {}
    for item in props:
        name = item["name"]
        val = item["value"]
        dedup[name] = val
    return [{"name": k, "value": dedup[k]} for k in sorted(dedup.keys())]


def enrich_cyclonedx_bom(
    base_bom: dict[str, Any],
    enrichment_by_ref: dict[str, dict[str, str]],
    enricher_version: str | None = None,
    strict_spec: bool = True,
) -> dict[str, Any]:
    """
    Devuelve una copia enriquecida de un SBOM CycloneDX 1.7.
    `enrichment_by_ref` mapea `purl` o `bom-ref` -> { "remi:...": "valor", ... }.
    """
    if strict_spec:
        validate_cyclonedx_17(base_bom)

    resolved_version = enricher_version or get_enricher_version()
    bom = copy.deepcopy(base_bom)
    components = bom.get("components", [])

    for comp in components:
        key = comp.get("purl") or comp.get("bom-ref")
        updates = enrichment_by_ref.get(key) if key else None
        if not updates:
            continue

        existing_props = comp.get("properties", [])
        merged_map = {p["name"]: p["value"] for p in existing_props if "name" in p and "value" in p}

        for raw_name, raw_val in updates.items():
            prop_name, prop_val = validate_property(raw_name, raw_val)
            merged_map[prop_name] = prop_val

        comp["properties"] = _sort_properties(
            [{"name": k, "value": v} for k, v in merged_map.items()]
        )

    metadata = bom.setdefault("metadata", {})
    tools = metadata.setdefault("tools", {})
    if isinstance(tools, dict):
        tool_components = tools.setdefault("components", [])
        tool_entry = {
            "type": "application",
            "name": "remi-sbom-enricher",
            "version": resolved_version,
        }
        already_present = any(
            isinstance(t, dict)
            and t.get("name") == "remi-sbom-enricher"
            and t.get("version") == resolved_version
            for t in tool_components
        )
        if not already_present:
            tool_components.append(tool_entry)

    return bom
