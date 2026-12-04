from __future__ import annotations

import copy
from typing import Any

from .schema_registry import validate_property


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
    enricher_version: str = "0.1.0",
) -> dict[str, Any]:
    """
    Devuelve una copia enriquecida de un SBOM CycloneDX 1.7.
    `enrichment_by_ref` mapea `purl` o `bom-ref` -> { "remi:...": "valor", ... }.
    """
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
            "version": enricher_version,
        }
        if not any(
            isinstance(t, dict) and t.get("name") == "remi-sbom-enricher"
            for t in tool_components
        ):
            tool_components.append(tool_entry)

    return bom
