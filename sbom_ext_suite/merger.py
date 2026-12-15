from __future__ import annotations

import copy
from importlib.metadata import PackageNotFoundError, version as pkg_version
from typing import Any, Dict, List, Optional, Set, Tuple

from .schema_registry import validate_property


def get_enricher_version() -> str:
    try:
        return pkg_version("sbom-ext-suite")
    except PackageNotFoundError:
        return "0.1.0"


def _normalize_properties(raw_props: Any) -> List[Dict[str, str]]:
    if not isinstance(raw_props, list):
        return []
    normalized: List[Dict[str, str]] = []
    for item in raw_props:
        if isinstance(item, dict) and "name" in item and "value" in item:
            normalized.append({"name": str(item["name"]), "value": str(item["value"])})
    return normalized


def _merge_component_properties(
    existing_props: Any,
    incoming_map: Dict[str, str],
    extra_roles: Optional[Set[str]] = None,
) -> List[Dict[str, str]]:
    for k, v in incoming_map.items():
        validate_property(k, v, extra_roles=extra_roles)

    merged: Dict[str, str] = {}
    for entry in _normalize_properties(existing_props):
        merged[entry["name"]] = entry["value"]

    for k, v in incoming_map.items():
        merged[k] = v

    return [{"name": k, "value": merged[k]} for k in sorted(merged.keys())]


def _upsert_tool_component(
    bom: Dict[str, Any],
    enricher_name: str,
    enricher_version: str,
) -> None:
    metadata = bom.setdefault("metadata", {})
    if not isinstance(metadata, dict):
        metadata = {}
        bom["metadata"] = metadata

    tools = metadata.get("tools")
    if isinstance(tools, list):
        tool_components = tools
    elif isinstance(tools, dict):
        comps = tools.get("components")
        if not isinstance(comps, list):
            comps = []
            tools["components"] = comps
        tool_components = comps
    else:
        tools_dict: Dict[str, Any] = {"components": []}
        metadata["tools"] = tools_dict
        tool_components = tools_dict["components"]

    filtered: List[Any] = []
    for item in tool_components:
        if isinstance(item, dict) and item.get("name") == enricher_name:
            continue
        filtered.append(item)

    new_entry = {
        "type": "application",
        "name": enricher_name,
        "version": enricher_version,
    }

    seen_keys: Set[Tuple[str, str]] = set()
    deduped: List[Any] = []
    for item in filtered:
        if isinstance(item, dict):
            key = (str(item.get("name", "")), str(item.get("version", "")))
            if key in seen_keys:
                continue
            seen_keys.add(key)
        deduped.append(item)

    deduped.append(new_entry)
    deduped.sort(key=lambda x: (str(x.get("name", "")), str(x.get("version", ""))) if isinstance(x, dict) else ("", ""))

    if isinstance(metadata.get("tools"), dict):
        metadata["tools"]["components"] = deduped
    else:
        metadata["tools"] = deduped


def enrich_cyclonedx_bom(
    base_bom: Dict[str, Any],
    component_properties: Dict[str, Dict[str, str]],
    extra_roles: Optional[Set[str]] = None,
    annotations: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    if base_bom.get("bomFormat") != "CycloneDX" or str(base_bom.get("specVersion")) != "1.7":
        raise ValueError("Input SBOM must be CycloneDX format with specVersion '1.7'.")

    bom_copy = copy.deepcopy(base_bom)
    components = bom_copy.get("components")
    if isinstance(components, list):
        for comp in components:
            if not isinstance(comp, dict):
                continue
            purl = comp.get("purl")
            name = comp.get("name")
            lookup_keys: List[str] = []
            if isinstance(purl, str) and purl:
                lookup_keys.append(purl)
                pkg_part = purl.split("@", 1)[0]
                if pkg_part not in lookup_keys:
                    lookup_keys.append(pkg_part)
            if isinstance(name, str) and name:
                pkg_purl = f"pkg:pypi/{name.lower()}"
                if pkg_purl not in lookup_keys:
                    lookup_keys.append(pkg_purl)

            incoming: Dict[str, str] = {}
            for key in lookup_keys:
                if key in component_properties:
                    incoming.update(component_properties[key])

            if incoming:
                comp["properties"] = _merge_component_properties(
                    comp.get("properties"),
                    incoming,
                    extra_roles=extra_roles,
                )

    if annotations:
        existing_annotations = bom_copy.get("annotations")
        if not isinstance(existing_annotations, list):
            existing_annotations = []
        bom_copy["annotations"] = existing_annotations + copy.deepcopy(annotations)

    _upsert_tool_component(
        bom_copy,
        enricher_name="sbom-ext-suite",
        enricher_version=get_enricher_version(),
    )

    return bom_copy
