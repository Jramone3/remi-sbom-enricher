from .merger import enrich_cyclonedx_bom
from .schema_registry import PROPERTY_REGISTRY, PropertySpec, validate_property

PROPERTY_SPECS = PROPERTY_REGISTRY

__all__ = [
    "PROPERTY_REGISTRY",
    "PROPERTY_SPECS",
    "PropertySpec",
    "enrich_cyclonedx_bom",
    "validate_property",
]
