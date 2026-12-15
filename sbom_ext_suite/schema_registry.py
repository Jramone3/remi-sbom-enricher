from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Set


@dataclass(frozen=True)
class PropertySpec:
    name: str
    allowed_values: Optional[Set[str]]
    description: str


DEFAULT_ROLES: List[str] = [
    "core-inference",
    "network-io",
    "web-ui",
    "crypto-auth",
    "storage-db",
    "data-processing",
    "cli-tooling",
    "dev-only",
    "unclassified",
]

DEFAULT_SENSITIVITIES: List[str] = [
    "none",
    "internal",
    "pii",
    "credentials-keys",
]

PROPERTY_REGISTRY: Dict[str, PropertySpec] = {
    "sbomx:source-manifest": PropertySpec(
        name="sbomx:source-manifest",
        allowed_values={"requirements.txt", "pyproject.toml", "setup.cfg", "transitive", "unknown"},
        description="Manifest or dependency discovery source when not duplicated in native CycloneDX evidence.",
    ),
    "sbomx:constraint": PropertySpec(
        name="sbomx:constraint",
        allowed_values=None,
        description="Declared version constraint string or 'unpinned'.",
    ),
    "sbomx:architectural-role": PropertySpec(
        name="sbomx:architectural-role",
        allowed_values=set(DEFAULT_ROLES),
        description="Functional role classification for downstream review.",
    ),
    "sbomx:data-sensitivity": PropertySpec(
        name="sbomx:data-sensitivity",
        allowed_values=set(DEFAULT_SENSITIVITIES),
        description="Data handling sensitivity classification.",
    ),
    "sbomx:airgap-ready": PropertySpec(
        name="sbomx:airgap-ready",
        allowed_values={"true", "false", "unknown"},
        description="Whether the package can operate offline without outbound network access.",
    ),
    "rea:drift-status": PropertySpec(
        name="rea:drift-status",
        allowed_values={"matched", "version-mismatch", "unused-in-runtime", "undeclared-in-repo", "unverified"},
        description="Drift comparison status between declared/SBOM component and observed environment.",
    ),
    "rea:runtime-observed": PropertySpec(
        name="rea:runtime-observed",
        allowed_values={"true", "false"},
        description="Whether the component was observed in the inspected runtime snapshot or environment.",
    ),
    "rea:observed-version": PropertySpec(
        name="rea:observed-version",
        allowed_values=None,
        description="Observed package version string when available.",
    ),
    "rea:discovery-method": PropertySpec(
        name="rea:discovery-method",
        allowed_values={"binary-strings", "process-map", "fs-scan", "wheel-metadata", "none"},
        description="Method used to observe runtime or artifact state.",
    ),
    "rea:distribution-metadata-sha256": PropertySpec(
        name="rea:distribution-metadata-sha256",
        allowed_values=None,
        description="SHA-256 hex digest of installed distribution metadata.",
    ),
    "rea:binary-sha256": PropertySpec(
        name="rea:binary-sha256",
        allowed_values=None,
        description="SHA-256 hex digest of inspected compiled or binary artifact when present.",
    ),
}


def validate_property(name: str, value: str, extra_roles: Optional[Set[str]] = None) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Property '{name}' requires a non-empty string value.")

    spec = PROPERTY_REGISTRY.get(name)
    if spec is None:
        raise ValueError(f"Unregistered property name: '{name}'.")

    if name == "sbomx:source-manifest":
        if value not in spec.allowed_values:
            raise ValueError(f"Invalid value '{value}' for '{name}'.")
        return

    if name == "sbomx:architectural-role":
        allowed = set(spec.allowed_values or set())
        if extra_roles:
            allowed.update(extra_roles)
        if value not in allowed:
            raise ValueError(f"Invalid value '{value}' for '{name}'.")
        return

    if spec.allowed_values is not None and value not in spec.allowed_values:
        raise ValueError(f"Invalid value '{value}' for '{name}'.")
