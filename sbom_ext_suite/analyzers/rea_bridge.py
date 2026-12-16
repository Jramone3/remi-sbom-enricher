from __future__ import annotations

import hashlib
import importlib.metadata
import re
import sys
from pathlib import Path
from typing import Any

from ..schema_registry import validate_property

BINARY_SUFFIXES = {".so", ".pyd", ".dylib", ".dll", ".exe"}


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

def _hash_file_chunks(
    path: Path,
    hasher: hashlib._Hash,
    chunk_size: int = 65536,
    max_bytes: int | None = None,
) -> bool:
    total = 0
    try:
        with path.open("rb") as fh:
            while True:
                to_read = chunk_size if max_bytes is None else min(chunk_size, max_bytes - total)
                if to_read <= 0:
                    break
                chunk = fh.read(to_read)
                if not chunk:
                    break
                hasher.update(chunk)
                total += len(chunk)
    except Exception:
        return False
    return total > 0


def _hash_compiled_binary(dist: importlib.metadata.Distribution) -> str:
    try:
        files = dist.files or []
    except Exception:
        return ""

    binary_paths: list[Path] = []
    for rel_file in files:
        p = Path(str(dist.locate_file(rel_file)))
        if p.is_file() and p.suffix.lower() in BINARY_SUFFIXES:
            binary_paths.append(p)

    if not binary_paths:
        return ""

    hasher = hashlib.sha256()
    read_count = 0
    for bp in sorted(binary_paths, key=lambda x: str(x)):
        try:
            if _hash_file_chunks(bp, hasher):
                read_count += 1
        except Exception:
            continue

    return hasher.hexdigest() if read_count > 0 else ""

def _is_in_active_prefix(dist: importlib.metadata.Distribution) -> bool:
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
        bin_sha256_hex = _hash_compiled_binary(dist)

        entry: dict[str, str] = {
            "name": raw_name,
            "version": dist.version or "unknown",
            "discovery_method": "wheel-metadata",
        }
        if meta_sha256_hex:
            entry["distribution_metadata_sha256"] = meta_sha256_hex
        if bin_sha256_hex:
            entry["binary_sha256"] = bin_sha256_hex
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
            obs_ver = str(obs.get("version", "")).strip()
            comp_ver = str(comp.get("version", "")).strip()
            has_obs_ver = bool(obs_ver) and obs_ver.lower() != "unknown"
            has_comp_ver = bool(comp_ver) and comp_ver.lower() != "unknown"

            if has_obs_ver and has_comp_ver and obs_ver != comp_ver:
                drift_status = "version-mismatch"
            else:
                drift_status = "matched"

            props: dict[str, str] = {
                "rea:runtime-observed": "true",
                "rea:discovery-method": obs.get("discovery_method", "wheel-metadata"),
                "rea:drift-status": drift_status,
            }
            if has_obs_ver:
                props["rea:observed-version"] = obs_ver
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
        version = str(obs.get("version", "unknown")).strip() or "unknown"
        purl = f"pkg:pypi/{pkg_norm}@{version}" if version != "unknown" else f"pkg:pypi/{pkg_norm}"
        raw_props: dict[str, str] = {
            "rea:discovery-method": obs.get("discovery_method", "fs-scan"),
            "rea:drift-status": "undeclared-in-repo",
            "rea:runtime-observed": "true",
        }
        if version != "unknown":
            raw_props["rea:observed-version"] = version
        if obs.get("distribution_metadata_sha256"):
            raw_props["rea:distribution-metadata-sha256"] = obs["distribution_metadata_sha256"]
        if obs.get("binary_sha256"):
            raw_props["rea:binary-sha256"] = obs["binary_sha256"]

        validated_list: list[dict[str, str]] = []
        for pk, pv in sorted(raw_props.items()):
            validate_property(pk, pv)
            validated_list.append({"name": pk, "value": pv})

        undeclared_components.append(
            {
                "type": "library",
                "bom-ref": purl,
                "name": raw_name,
                "version": version,
                "purl": purl,
                "properties": sorted(validated_list, key=lambda x: x["name"]),
            }
        )

    return annotations, undeclared_components
