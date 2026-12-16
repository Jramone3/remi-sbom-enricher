from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .analyzers.rea_bridge import (
    analyze_runtime_drift,
    collect_local_environment_snapshot,
    normalize_rea_report,
)
from .analyzers.repo_ast import analyze_repository, load_roles_file
from .merger import enrich_cyclonedx_bom, get_enricher_version
from .pqc_integrity import (
    PQCUnavailableError,
    generate_keypair_mldsa65,
    read_signature_envelope,
    sign_artifact_mldsa65,
    verify_artifact_mldsa65,
    write_signature_envelope,
)
from .schema_registry import DEFAULT_ROLES


def _load_json_file(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _merge_property_maps(
    base_map: Dict[str, Dict[str, str]],
    extra_map: Dict[str, Dict[str, str]],
) -> Dict[str, Dict[str, str]]:
    merged: Dict[str, Dict[str, str]] = {k: dict(v) for k, v in base_map.items()}
    for key, props in extra_map.items():
        merged.setdefault(key, {}).update(props)
    return merged


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sbom-ext",
        description="Modular CycloneDX 1.7 SBOM extensions (REA drift/attestation, PoC checks, and ML-DSA-65 PQC).",
    )
    parser.add_argument("--input", required=True, type=Path, help="Input CycloneDX 1.7 JSON SBOM.")
    parser.add_argument("--output", required=True, type=Path, help="Output path for enriched CycloneDX 1.7 JSON.")
    parser.add_argument("--repo", type=Path, default=Path("."), help="Source repository path (default: .).")
    parser.add_argument("--probe-local", action="store_true", help="Inspect local Python environment via REA bridge.")
    parser.add_argument("--rea-report", type=Path, default=None, help="Path to an external REA/runtime snapshot JSON.")
    parser.add_argument("--roles-file", type=Path, default=None, help="Optional JSON role overrides {\"pkg\": [role, sens, airgap]}.")
    parser.add_argument("--include-undeclared", action="store_true", help="Include undeclared runtime packages in drift output.")
    parser.add_argument("--annotations", type=Path, default=None, help="Optional JSON file with CycloneDX annotations.")
    parser.add_argument("--pqc-sign-out", type=Path, default=None, help="Write ML-DSA-65 signature envelope for output SBOM.")
    parser.add_argument("--pqc-verify", type=Path, default=None, help="Verify ML-DSA-65 signature envelope against output SBOM.")
    parser.add_argument("--version", action="store_true", help="Print sbom-ext version and exit.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else argv
    if "--version" in raw_argv:
        print(f"sbom-ext {get_enricher_version()}")
        return 0

    parser = build_parser()
    args = parser.parse_args(raw_argv)

    bom = _load_json_file(args.input)

    roles_override = None
    extra_roles: Set[str] = set()
    if args.roles_file is not None:
        roles_override = load_roles_file(args.roles_file)
        for role_val, _, _ in roles_override.values():
            if role_val not in DEFAULT_ROLES:
                extra_roles.add(role_val)

    ast_props = analyze_repository(args.repo, bom, roles_override=roles_override)
    rea_observations: Dict[str, Dict[str, str]] = {}
    if args.probe_local:
        rea_observations.update(collect_local_environment_snapshot())
    if args.rea_report is not None:
        rea_observations.update(normalize_rea_report(_load_json_file(args.rea_report)))
    rea_props, undeclared_components = analyze_runtime_drift(bom, rea_observations)
    if args.include_undeclared and undeclared_components:
        existing_comps = bom.setdefault("components", [])
        if isinstance(existing_comps, list):
            seen_refs = {
                c.get("purl") or c.get("bom-ref")
                for c in existing_comps
                if isinstance(c, dict) and (c.get("purl") or c.get("bom-ref"))
            }
            for comp in undeclared_components:
                ref = comp.get("purl") or comp.get("bom-ref")
                if ref and ref not in seen_refs:
                    existing_comps.append(comp)
                    seen_refs.add(ref)
    combined_props = _merge_property_maps(ast_props, rea_props)

    annotations: Optional[List[Dict[str, Any]]] = None
    if args.annotations is not None:
        raw_ann = _load_json_file(args.annotations)
        if not isinstance(raw_ann, list):
            raise ValueError("Annotations file must contain a JSON list.")
        annotations = raw_ann

    enriched = enrich_cyclonedx_bom(
        base_bom=bom,
        component_properties=combined_props,
        extra_roles=extra_roles if extra_roles else None,
        annotations=annotations,
    )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(enriched, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.pqc_sign_out is not None:
        try:
            pub_key, sec_key = generate_keypair_mldsa65()
            envelope = sign_artifact_mldsa65(args.output, secret_key=sec_key, public_key=pub_key)
            write_signature_envelope(args.pqc_sign_out, envelope)
        except PQCUnavailableError as exc:
            print(f"PQC warning: {exc}", file=sys.stderr)
            return 2

    if args.pqc_verify is not None:
        try:
            envelope = read_signature_envelope(args.pqc_verify)
            valid = verify_artifact_mldsa65(args.output, envelope)
            if not valid:
                print("PQC verification failed: artifact digest or ML-DSA-65 signature invalid.", file=sys.stderr)
                return 3
        except PQCUnavailableError as exc:
            print(f"PQC warning: {exc}", file=sys.stderr)
            return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
