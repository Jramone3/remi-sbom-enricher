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

def _iter_components_recursive(components: list[Any]):
    for comp in components:
        yield comp
        if isinstance(comp, dict) and isinstance(comp.get("components"), list):
            yield from _iter_components_recursive(comp["components"])

def validate_cyclonedx_17(bom: dict[str, Any]) -> None:
    if not isinstance(bom, dict):
        raise ValueError("El documento SBOM debe ser un objeto JSON válido.")
    bom_format = bom.get("bomFormat")
    spec_version = bom.get("specVersion")
    if bom_format != "CycloneDX" or spec_version != "1.7":
        raise ValueError(
            f"Se requiere CycloneDX 1.7; recibido bomFormat={bom_format!r}, specVersion={spec_version!r}."
        )
    components = bom.get("components")
    if components is not None:
        if not isinstance(components, list):
            raise ValueError("El campo 'components' debe ser una lista.")
        for comp in _iter_components_recursive(components):
            if not isinstance(comp, dict):
                raise ValueError("Cada componente en 'components' debe ser un objeto JSON.")
            nested = comp.get("components")
            if nested is not None and not isinstance(nested, list):
                raise ValueError("El campo 'components' anidado debe ser una lista.")
            props = comp.get("properties")
            if props is not None:
                if not isinstance(props, list):
                    raise ValueError("El campo 'properties' de un componente debe ser una lista.")
                for p in props:
                    if (
                        not isinstance(p, dict)
                        or not isinstance(p.get("name"), str)
                        or not isinstance(p.get("value"), str)
                    ):
                        raise ValueError("Cada propiedad debe tener 'name' y 'value' de tipo texto.")

def _sort_properties(props: list[dict[str, str]]) -> list[dict[str, str]]:
    dedup: dict[str, str] = {}
    for item in props:
        name = item["name"]
        val = item["value"]
        dedup[name] = val
    return [{"name": k, "value": dedup[k]} for k in sorted(dedup.keys())]


def _dedup_tool_components(
    tool_components: list[Any],
    enricher_name: str,
    resolved_version: str,
) -> list[Any]:
    seen_keys: set[tuple[str, str]] = set()
    normalized: list[Any] = []

    for item in tool_components:
        if not isinstance(item, dict):
            normalized.append(item)
            continue
        name = item.get("name")
        version = item.get("version")
        if isinstance(name, str) and isinstance(version, str):
            if name == enricher_name and version != resolved_version:
                continue
            key = (name, version)
            if key in seen_keys:
                continue
            seen_keys.add(key)
        normalized.append(copy.deepcopy(item))

    enricher_key = (enricher_name, resolved_version)
    if enricher_key not in seen_keys:
        normalized.append(
            {
                "type": "application",
                "name": enricher_name,
                "version": resolved_version,
            }
        )

    return normalized


def enrich_cyclonedx_bom(
    base_bom: dict[str, Any],
    enrichment_by_ref: dict[str, dict[str, str]],
    enricher_version: str | None = None,
    strict_spec: bool = True,
) -> dict[str, Any]:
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
        tools["components"] = _dedup_tool_components(
            tool_components=tool_components,
            enricher_name="remi-sbom-enricher",
            resolved_version=resolved_version,
        )

    return bom
