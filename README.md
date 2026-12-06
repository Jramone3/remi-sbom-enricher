# remi-sbom-enricher

**Semantic & Runtime SBOM Enrichment for CycloneDX 1.7** — Bridging static SBOM generation (`sbom4python` / `lib4sbom`) with **REMI**'s architectural AST inspection and **Rea** runtime environment verification.

---

## Why This Exists

- **Architectural role:** Identifies what role each dependency plays (`core-inference`, `network-io`, `storage-db`, `crypto-auth`, etc.).
- **Air-gap readiness:** Indicates whether a package can operate offline or requires outbound network calls.
- **Runtime drift:** Compares declared SBOM components against the live Python environment or a Rea snapshot.

`remi-sbom-enricher` works as a **non-destructive post-processor** on CycloneDX 1.7 JSON files, preserving upstream components, BOM references, and existing tool entries while adding deterministic `remi:*` and `rea:*` properties compatible with `lib4sbom`.

## Repository Structure

```text
remi-sbom-enricher/
├── .github/workflows/ci.yml          # GitHub Actions CI matrix (Python 3.10, 3.11, 3.12)
├── .gitignore                        # Git ignore rules
├── fixtures/
│   ├── base-sbom.cdx.json            # Sample CycloneDX 1.7 base SBOM
│   └── sample_repo/
│       ├── requirements.txt          # Sample dependency manifest
│       └── service.py                # Sample Python source for AST import inspection
├── remi_sbom_enricher/
│   ├── __init__.py                   # Package version & metadata
│   ├── cli.py                        # `remi-enrich` CLI entrypoint
│   ├── merger.py                     # Deterministic CycloneDX 1.7 merger & tool deduplicator
│   ├── schema_registry.py            # Controlled vocabulary & strict property validator
│   └── analyzers/
│       ├── __init__.py
│       ├── repo_ast.py               # AST import & manifest parser (pyproject.toml / requirements.txt / setup.cfg)
│       └── rea_bridge.py             # Live runtime / snapshot observer & SHA-256 artifact hasher
├── tests/
│   ├── test_analyzers.py             # Unit tests for AST analysis & Rea runtime/snapshot bridge
│   └── test_merger.py                # End-to-end CLI, schema validation, deduplication & determinism tests
├── poc_demo.py                       # Self-contained PoC with local-snapshot SHA-256 determinism check
├── pyproject.toml                    # Build configuration & `remi-enrich` console script
├── LICENSE                           # Repository license
└── README.md                         # Project documentation

```

## Architecture & Enrichment Pipeline

```text
[Source Repo] ──► sbom4python (CycloneDX 1.7 base SBOM)
                          │
        ┌─────────────────┴─────────────────┐
        ▼                                   ▼
    REMI AST Analyzer               Rea Runtime Bridge
  (remi:* properties)             (rea:* properties)
  • architectural-role            • drift-status
  • data-sensitivity              • runtime-observed
  • airgap-ready                  • observed-version
  • source-manifest               • discovery-method
  • constraint                    • distribution-metadata-sha256
                                  • binary-sha256 (when binary present)
        │                                   │
        └─────────────────┬─────────────────┘
                          ▼
             Deterministic Merger (CycloneDX 1.7)
             • Strict schema registry validation
             • Canonical property sorting
             • Deduplicates metadata.tools.components by (name, version)
             • Byte-identical SHA-256 across runs
                          │
                          ▼
             lib4sbom / Downstream Security Tooling

```

## Controlled Property Vocabulary

Every injected property is validated against `remi_sbom_enricher/schema_registry.py`:

| Property | Allowed Values / Format |
| :--- | :--- |
| **`remi:architectural-role`** | `core-inference`, `network-io`, `web-ui`, `crypto-auth`, `storage-db`, `data-processing`, `cli-tooling`, `dev-only`, `unclassified` |
| **`remi:data-sensitivity`** | `none`, `internal`, `pii`, `credentials-keys` |
| **`remi:airgap-ready`** | `true`, `false`, `unknown` |
| **`remi:source-manifest`** | `requirements.txt`, `pyproject.toml`, `setup.cfg`, `transitive`, `unknown` |
| **`remi:constraint`** | Version constraint string or `unpinned` |
| **`rea:drift-status`** | `matched`, `version-mismatch`, `unused-in-runtime`, `undeclared-in-repo`, `unverified` |
| **`rea:runtime-observed`** | `true`, `false` |
| **`rea:observed-version`** | Observed package version string (when known) |
| **`rea:discovery-method`** | `binary-strings`, `process-map`, `fs-scan`, `wheel-metadata`, `none` |
| **`rea:distribution-metadata-sha256`** | SHA-256 hex digest of installed distribution metadata |
| **`rea:binary-sha256`** | SHA-256 hex digest of inspected compiled/binary artifacts (when present) |

---

## Validated Benchmark (REMI_IA_Core)

Tested end-to-end on `REMI_IA_Core` using `sbom4python` as the base generator and `lib4sbom` as the downstream consumer:

| Verification Stage | Result |
| :--- | :--- |
| **Base SBOM Generator** | `sbom4python@0.12.6` (CycloneDX 1.7, 9 core components) |
| **Enriched Metadata** | Deterministic `remi:*` and `rea:*` properties per component |
| **Runtime Artifact Hashing** | `rea:distribution-metadata-sha256` & `rea:binary-sha256` verified on active runtime packages |
| **Cryptographic Determinism** | Byte-identical SHA-256 output across repeated runs |
| **Downstream Compatibility** | `lib4sbom` (`SBOMParser(sbom_type="cyclonedx")`) parses components and preserves custom properties |

---

### Sample Enriched Component Output

| Component | `remi:architectural-role` | `remi:data-sensitivity` | `remi:airgap-ready` | `rea:drift-status` |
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
git clone https://github.com/Jramone3/remi-sbom-enricher.git
cd remi-sbom-enricher
pip install -e .
```
## Run Unit Tests

```bash
pytest -v
```
### Run the Built-In Proof of Concept (`poc_demo.py`)

Runs two consecutive enrichment passes over `fixtures/base-sbom.cdx.json` and `fixtures/sample_repo` using the same local runtime snapshot (`run1` vs. `run2`), verifies an identical SHA-256 output, and exits with code `1` if any discrepancy is detected:

```bash
python3 poc_demo.py
python3 poc_demo.py --bom <path/to/base-sbom.cdx.json> --repo <path/to/repo>
```
### Enrich an Existing CycloneDX 1.7 SBOM (`remi-enrich`)

```bash
remi-enrich \
  --input <path/to/base-sbom.cdx.json> \
  --repo <path/to/repo> \
  --probe-local \
  --output <path/to/enriched-sbom.cdx.json>
```

#### Available CLI Flags (`remi-enrich --help`)

| Flag | Required | Description |
| :--- | :---: | :--- |
| **`--input`** | Yes | Input CycloneDX 1.7 JSON SBOM (`bomFormat == "CycloneDX"`, `specVersion == "1.7"`). |
| **`--output`** | Yes | Destination path for the enriched CycloneDX 1.7 JSON document. |
| **`--repo`** | No | Source repository path to inspect (defaults to `.`). |
| **`--probe-local`** | No | Inspect active Python environment via `importlib.metadata` for drift and SHA-256 hashing. |
| **`--rea-report`** | No | Path to an external Rea runtime report JSON file. |
| **`--roles-file`** | No | Path to a JSON mapping of package roles (`{"pkg": ["role", "sensitivity", "airgap"]}`). |
| **`--include-undeclared`** | No | Include runtime packages not declared in the base SBOM. |
| **`--annotations`** | No | Path to a JSON file with CycloneDX annotations. |
| **`--version`** | No | Print `remi-enrich` version and exit. |

---

## Design Guarantees

- **Zero Upstream Mutation:** Existing component fields, BOM references (`bom-ref`), and original `metadata.tools` entries remain intact.
- **Idempotent Tool Deduplication:** `metadata.tools.components` is normalized and deduplicated by `(name, version)`, replacing older `remi-sbom-enricher` entries on re-enrichment.
- **Strict Determinism:** All injected properties are canonically ordered so identical inputs over the same snapshot always yield the exact same SHA-256 digest.
- **Standard Compliance:** Rejects non-CycloneDX 1.7 inputs early and emits native CycloneDX `properties` (`remi:*`, `rea:*`) compatible with `lib4sbom` and CycloneDX-compliant security tools.

## License

See [LICENSE](LICENSE) for details.
