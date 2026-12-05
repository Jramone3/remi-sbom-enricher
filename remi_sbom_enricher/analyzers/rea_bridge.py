from __future__ import annotations

import hashlib
import importlib.metadata
import re
import sys
from pathlib import Path
from typing import Any


def _norm_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _hash_distribution_metadata(dist: importlib.metadata.Distribution) -> str:
    for candidate in ("METADATA", "RECORD", "PKG-INFO"):
        try:
            content = dist.read_text(candidate)
            if content:
                return hashlib.sha256(content.encode("utf-8")).hexdigest()
        except Exception:
            continue
    return ""


def _is_in_active_prefix(dist: importlib.metadata.Distribution) -> bool:
    """
    Evita capturar cientos de paquetes del sistema fuera del prefijo activo
    (por ejemplo /usr/lib/python3/dist-packages cuando se trabaja en un venv).
    """
    try:
        loc = Path(str(dist._path)).resolve()  # type: ignore[attr-defined]
        prefix = Path(sys.prefix).resolve()
        return prefix == loc or prefix in loc.parents
    except Exception:
        return True


def collect_local_environment_snapshot(scope_to_prefix: bool = True) -> dict[str, dict[str, str]]:
    snapshot: dict[str, dict[str, str]] = {}
    for dist in importlib.metadata.distributions():
        if scope_to_prefix and not _is_in_active_prefix(dist):
            continue
        raw_name = dist.metadata.get("Name")
        if not raw_name:
            continue
        pkg_norm = _norm_pkg(raw_name)
        meta_sha256_hex = _hash_distribution_metadata(dist)

        entry: dict[str, str] = {
            "name": raw_name,
            "version": dist.version or "unknown",
            "discovery_method": "wheel-metadata",
        }
        if meta_sha256_hex:
            entry["distribution_metadata_sha256"] = meta_sha256_hex
            entry["binary_sha256"] = meta_sha256_hex
        snapshot[pkg_norm] = entry

    return snapshot


def normalize_rea_report(raw_report: dict[str, Any]) -> dict[str, dict[str, str]]:
    if "discovered_artifacts" in raw_report and isinstance(raw_report["discovered_artifacts"], list):
        normalized: dict[str, dict[str, str]] = {}
        for item in raw_report["discovered_artifacts"]:
            name = item.get("name")
            if not name:
                continue
            pkg_norm = _norm_pkg(name)
            entry: dict[str, str] = {
                "name": name,
                "version": str(item.get("version", "unknown")),
                "discovery_method": str(item.get("method") or item.get("discovery_method") or "fs-scan"),
            }
            meta_sha = item.get("distribution_metadata_sha256")
            bin_sha = item.get("sha256") or item.get("binary_sha256")
            if meta_sha:
                entry["distribution_metadata_sha256"] = str(meta_sha)
            if bin_sha:
                entry["binary_sha256"] = str(bin_sha)
            normalized[pkg_norm] = entry
        return normalized

    return {_norm_pkg(k): v for k, v in raw_report.items() if isinstance(v, dict)}


def analyze_runtime_drift(
    base_bom: dict[str, Any],
    rea_observations: dict[str, dict[str, str]],
) -> tuple[dict[str, dict[str, str]], list[dict[str, Any]]]:
    annotations: dict[str, dict[str, str]] = {}
    declared_norms: set[str] = set()

    for comp in base_bom.get("components", []):
        ref = comp.get("purl") or comp.get("bom-ref")
        name = comp.get("name", "")
        if not ref or not name:
            continue

        pkg_norm = _norm_pkg(name)
        declared_norms.add(pkg_norm)
        obs = rea_observations.get(pkg_norm)

        if obs is not None:
            props: dict[str, str] = {
                "rea:runtime-observed": "true",
                "rea:discovery-method": obs.get("discovery_method", "wheel-metadata"),
                "rea:drift-status": "matched",
            }
            if obs.get("distribution_metadata_sha256"):
                props["rea:distribution-metadata-sha256"] = obs["distribution_metadata_sha256"]
            if obs.get("binary_sha256"):
                props["rea:binary-sha256"] = obs["binary_sha256"]
        else:
            props = {
                "rea:runtime-observed": "false",
                "rea:discovery-method": "none",
                "rea:drift-status": "unused-in-runtime",
            }

        annotations[ref] = props

    undeclared_components: list[dict[str, Any]] = []
    for pkg_norm, obs in sorted(rea_observations.items()):
        if pkg_norm in declared_norms:
            continue
        raw_name = obs.get("name", pkg_norm)
        version = obs.get("version", "unknown")
        purl = f"pkg:pypi/{pkg_norm}@{version}" if version != "unknown" else f"pkg:pypi/{pkg_norm}"
        props_list = [
            {"name": "rea:discovery-method", "value": obs.get("discovery_method", "fs-scan")},
            {"name": "rea:drift-status", "value": "undeclared-in-repo"},
            {"name": "rea:runtime-observed", "value": "true"},
        ]
        if obs.get("distribution_metadata_sha256"):
            props_list.append({"name": "rea:distribution-metadata-sha256", "value": obs["distribution_metadata_sha256"]})
        if obs.get("binary_sha256"):
            props_list.append({"name": "rea:binary-sha256", "value": obs["binary_sha256"]})

        undeclared_components.append(
            {
                "type": "library",
                "bom-ref": purl,
                "name": raw_name,
                "version": version,
                "purl": purl,
                "properties": sorted(props_list, key=lambda x: x["name"]),
            }
        )

    return annotations, undeclared_components
