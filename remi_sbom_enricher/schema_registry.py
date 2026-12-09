from __future__ import annotations

import re
from dataclasses import dataclass

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


@dataclass(frozen=True)
class PropertySpec:
    name: str
    allowed_values: tuple[str, ...] | None = None
    pattern: re.Pattern[str] | None = None
    description: str = ""


PROPERTY_SPECS: dict[str, PropertySpec] = {
    "remi:source-manifest": PropertySpec(
        name="remi:source-manifest",
        allowed_values=("requirements.txt", "pyproject.toml", "setup.cfg", "transitive", "unknown"),
        description="Manifiesto o canal de origen de la dependencia.",
    ),
    "remi:constraint": PropertySpec(
        name="remi:constraint",
        description="Restricción de versión declarada o 'unpinned'.",
    ),
    "remi:architectural-role": PropertySpec(
        name="remi:architectural-role",
        allowed_values=(
            "core-inference",
            "network-io",
            "web-ui",
            "crypto-auth",
            "storage-db",
            "data-processing",
            "cli-tooling",
            "dev-only",
            "unclassified",
        ),
        description="Rol funcional dentro de la arquitectura de REMI.",
    ),
    "remi:data-sensitivity": PropertySpec(
        name="remi:data-sensitivity",
        allowed_values=("none", "internal", "pii", "credentials-keys"),
        description="Nivel de sensibilidad de datos que manipula el componente.",
    ),
    "remi:airgap-ready": PropertySpec(
        name="remi:airgap-ready",
        allowed_values=("true", "false", "unknown"),
        description="Indica si opera sin conectividad externa.",
    ),
    "rea:runtime-observed": PropertySpec(
        name="rea:runtime-observed",
        allowed_values=("true", "false"),
        description="Evidencia de uso o presencia observada por Rea en el entorno.",
    ),
    "rea:observed-version": PropertySpec(
        name="rea:observed-version",
        description="Versión del paquete observada en tiempo de ejecución o en snapshot.",
    ),
    "rea:discovery-method": PropertySpec(
        name="rea:discovery-method",
        allowed_values=("binary-strings", "process-map", "fs-scan", "wheel-metadata", "none"),
        description="Método de observación o ingeniería inversa empleado por Rea.",
    ),
    "rea:distribution-metadata-sha256": PropertySpec(
        name="rea:distribution-metadata-sha256",
        pattern=SHA256_RE,
        description="Hash SHA-256 de los metadatos de distribución (METADATA/RECORD/PKG-INFO).",
    ),
    "rea:binary-sha256": PropertySpec(
        name="rea:binary-sha256",
        pattern=SHA256_RE,
        description="Hash SHA-256 de un artefacto binario/compilado real inspeccionado por Rea.",
    ),
    "rea:drift-status": PropertySpec(
        name="rea:drift-status",
        allowed_values=(
            "matched",
            "version-mismatch",
            "unused-in-runtime",
            "undeclared-in-repo",
            "unverified",
        ),
        description="Comparativa entre declaración en repo/SBOM y observación en ejecución.",
    ),
}


def validate_property(name: str, value: str) -> tuple[str, str]:
    if not isinstance(name, str) or name not in PROPERTY_SPECS:
        raise ValueError(f"Propiedad no registrada o no permitida en el esquema: {name!r}")
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"La propiedad '{name}' requiere un valor de texto no vacío.")

    spec = PROPERTY_SPECS[name]
    cleaned = value.strip()
    if name == "remi:source-manifest":
        is_req_variant = re.fullmatch(r"requirements[A-Za-z0-9_.-]*\.txt", cleaned) is not None
        if not is_req_variant and spec.allowed_values is not None and cleaned not in spec.allowed_values:
            raise ValueError(
                f"Valor '{cleaned}' no válido para '{name}'. Permitidos: {', '.join(spec.allowed_values)} o requirements*.txt"
            )
    elif spec.allowed_values is not None and cleaned not in spec.allowed_values:
        raise ValueError(
            f"Valor '{cleaned}' no válido para '{name}'. Permitidos: {', '.join(spec.allowed_values)}"
        )
    if spec.pattern is not None and not spec.pattern.match(cleaned):
        raise ValueError(
            f"Formato no válido para '{name}': se espera un hash SHA-256 hexadecimal de 64 caracteres."
        )
    return name, cleaned
