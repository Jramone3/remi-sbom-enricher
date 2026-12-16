# sbom-ext-suite

**Modular CycloneDX 1.7 Extensions (REA, PoC, and ML-DSA-65 PQC)** — Non-destructive companion modules for CycloneDX 1.7 SBOM workflows (`sbom4python`, `sbom4js`, `sbom4runtime`, and `lib4sbom`).

## Overview

`sbom-ext-suite` adds optional, decoupled capabilities without replacing base SBOM generators or duplicating standard CycloneDX 1.7 fields such as `evidence`:

* **REA (Runtime & Environment Attestation / Drift):** Correlates declared/SBOM components against runtime or snapshot observations, checking SHA-256 digests and reporting drift status.
* **PoC (Reproducible & Deterministic Verification PoC):** Runs repeatable checks to verify deterministic output and cross-state consistency (`poc_demo.py`).
* **PQC (`ML-DSA-65` / FIPS 204):** Optional post-quantum signing and verification (`sbom_ext_suite/pqc_integrity.py`) when a compatible `ML-DSA-65` backend (`liboqs-python`) is installed.

## Repository Structure

```text
sbom-ext-suite/
├── .github/workflows/ci.yml          # GitHub Actions CI workflow
├── .gitignore                        # Git ignore rules
├── fixtures/
│   ├── base-sbom.cdx.json            # Sample CycloneDX 1.7 base SBOM
│   └── sample_repo/
│       ├── requirements.txt          # Sample dependency manifest
│       └── service.py                # Sample Python source for AST inspection
├── sbom_ext_suite/
│   ├── __init__.py                   # Package metadata
│   ├── cli.py                        # `sbom-ext` CLI entrypoint
│   ├── merger.py                     # Deterministic CycloneDX 1.7 merger & tool deduplicator
│   ├── pqc_integrity.py              # Optional ML-DSA-65 signing & verification module
│   ├── schema_registry.py            # Controlled `sbomx:*` and `rea:*` property validator
│   └── analyzers/
│       ├── __init__.py
│       ├── repo_ast.py               # AST import & manifest parser
│       └── rea_bridge.py             # Runtime / snapshot observer & SHA-256 artifact hasher
├── tests/
│   ├── test_analyzers.py             # Unit tests for AST and REA analyzers
│   └── test_merger.py                # Merger, CLI, schema, and PQC envelope tests
├── poc_demo.py                       # Deterministic PoC runner
├── pyproject.toml                    # Package & `sbom-ext` console script configuration
└── LICENSE                           # Apache-2.0 license

```

---

## Controlled Property Vocabulary

Every injected property is validated against `sbom_ext_suite/schema_registry.py` without duplicating native CycloneDX `evidence` structures:

|    Property                    | Allowed Values / Format |
| :--- | :--- |
| **`sbomx:architectural-role`** | `core-inference`, `network-io`, `web-ui`, `crypto-auth`, `storage-db`, `data-processing`, `cli-tooling`, `dev-only`, `unclassified` |
| **`sbomx:data-sensitivity`** | `none`, `internal`, `pii`, `credentials-keys` |
| **`sbomx:airgap-ready`** | `true`, `false`, `unknown` |
| **`sbomx:source-manifest`** | `requirements.txt`, `pyproject.toml`, `setup.cfg`, `transitive`, `unknown` |
| **`sbomx:constraint`** | Version constraint string or `unpinned` |
| **`rea:drift-status`** | `matched`, `version-mismatch`, `unused-in-runtime`, `undeclared-in-repo`, `unverified` |
| **`rea:runtime-observed`** | `true`, `false` |
| **`rea:observed-version`** | Observed package version string (when known) |
| **`rea:discovery-method`** | `binary-strings`, `process-map`, `fs-scan`, `wheel-metadata`, `none` |
| **`rea:distribution-metadata-sha256`** | SHA-256 hex digest of installed distribution metadata |
| **`rea:binary-sha256`** | SHA-256 hex digest of inspected compiled/binary artifact (when present) |

---

## Example Workflow & Downstream Verification

Verified end-to-end using `sbom4python` to generate a CycloneDX 1.7 base SBOM and `lib4sbom` to parse and preserve extended properties:

| Verification Stage | Result |
| :--- | :--- |
| **Base SBOM Generator** | `sbom4python` (CycloneDX 1.7 sample SBOM) |
| **Enriched Metadata** | Deterministic `sbomx:*` and `rea:*` properties per component |
| **Runtime Artifact Hashing** | `rea:distribution-metadata-sha256` & `rea:binary-sha256` on observed artifacts |
| **Cryptographic Determinism** | Byte-identical SHA-256 output across repeated runs |
| **Downstream Compatibility** | `lib4sbom` (`SBOMParser(sbom_type="cyclonedx")`) parses components and preserves custom properties |

---

### Sample Enriched Component Output

| Component | `sbomx:architectural-role` | `sbomx:data-sensitivity` | `sbomx:airgap-ready` | `rea:drift-status` |
| :--- | :--- | :--- | :--- | :--- |
| `fastapi` | `network-io` | `internal` | `false` | `unused-in-runtime` |
| `ollama` | `core-inference` | `internal` | `true` | `unused-in-runtime` |
| `web3` | `network-io` | `internal` | `false` | `unused-in-runtime` |
| `gTTS` | `network-io` | `internal` | `false` | `unused-in-runtime` |
| `pymongo` | `storage-db` | `internal` | `true` | `matched` |
| `requests` | `network-io` | `internal` | `false` | `matched` |

---

## Installation & Quickstart

```bash
git clone <repository-url> sbom-ext-suite
cd sbom-ext-suite
git checkout v0.1.0
pip install --no-build-isolation -e .

```

Optional PQC (ML-DSA-65) support:

```bash
pip install --no-build-isolation -e ".[pqc]"

```

## CLI Usage (sbom-ext)

```bash
sbom-ext \
  --input <path/to/base-sbom.cdx.json> \
  --output <path/to/enriched-sbom.cdx.json> \
  --repo <path/to/repo> \
  --roles-file examples/roles-override.example.json

```

## Run Unit Tests & PoC

```bash
pytest -v
python3 poc_demo.py

```
## Versioning & Team Operations

* **Current Release:** `v0.1.0`
* **Operational Guide:** See `OPERATIONS.md` for versioning rules, pinned installation, and CI verification.
* **Role Overrides:** See `examples/roles-override.example.json` for custom package classifications.


## License

See LICENSE for details.



