# remi-sbom-enricher

**Semantic & Runtime SBOM Enrichment for CycloneDX 1.7** — Bridging static SBOM generation (`sbom4python` / `lib4sbom`) with **REMI**'s architectural AST inspection and **Rea** runtime environment verification.

---

## Why This Exists

Standard SBOM generators accurately inventory *what* packages are declared in a project, but leave critical operational questions unanswered:

- **What role** does each dependency actually play in the system architecture (API gateway, LLM runtime, blockchain bridge, UI)?
- **Is the package air-gap ready**, or does it require outbound network calls at runtime?
- **Does the live runtime environment match the declared SBOM**, or is there version drift and undeclared package injection?

`remi-sbom-enricher` solves this as a **non-destructive post-processor** on top of CycloneDX 1.7 JSON documents. It preserves every upstream component, PURL, tool metadata, and schema invariant while injecting deterministic `remi:*` and `rea:*` properties that remain 100% readable by `lib4sbom` and standard CycloneDX validators.

---

## Architecture & Enrichment Pipeline

```text
  [Source Repo] ──► sbom4python (CycloneDX 1.7 base SBOM)
                          │
        ┌─────────────────┴─────────────────┐
        ▼                                   ▼
    REMI AST Analyzer               Rea Runtime Bridge
  (remi:* properties)             (rea:* properties)
  • architectural-role            • drift-status (matched / unused-in-runtime / undeclared-in-repo)
  • data-sensitivity              • runtime-observed (true / false)
  • airgap-ready                  • discovery-method (wheel-metadata / fs-scan / ...)
  • source-manifest & constraint  • binary-sha256 (package artifact hash)
        │                                   │
        └─────────────────┬─────────────────┘
                          ▼
             Deterministic Merger (CycloneDX 1.7)
             • Canonical property sorting
             • Appends remi-sbom-enricher to metadata.tools
             • Byte-identical SHA-256 across runs
                          │
                          ▼
             lib4sbom / Downstream Security Tooling

```

## Validated Benchmark (REMI_IA_Core)

Tested end-to-end on REMI_IA_Core using sbom4python as the base generator and lib4sbom as the downstream consumer:

| Verification Stage | Result |
| :--- | :--- |
| **Base SBOM Generator** | `sbom4python@0.12.6` (CycloneDX 1.7, 9 core components) |
| **Enriched Metadata** | 9–10 deterministic properties per component (`remi:*` + `rea:*`) |
| **Runtime Artifact Hashing** | `rea:binary-sha256` verified on active runtime packages (`uvicorn`, `pymongo`, `requests`) |
| **Cryptographic Determinism** | Byte-identical SHA-256 output across repeated runs |
| **Downstream Compatibility** | `lib4sbom` (`SBOMParser(sbom_type="cyclonedx")`) parses all 9 components and preserves 100% of custom properties |

---

## Sample Enriched Component Output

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

### Run Unit Tests

```bash
pytest -v
```

### Enrich an Existing CycloneDX 1.7 SBOM

```bash
remi-enrich \
  --input path/to/base-sbom.cdx.json \
  --repo path/to/source-repo \
  --probe-local \
  --output path/to/enriched-sbom.cdx.json

```

## Design Guarantees

- **Zero Upstream Mutation:** Existing component fields, BOM references (`bom-ref`), and original `metadata.tools` entries remain intact.
- **Strict Determinism:** All injected properties are canonically ordered so identical inputs always yield the exact same SHA-256 digest—essential for reproducible builds and attestation pipelines.
- **Standard Compliance:** Uses native CycloneDX `properties` (`name`/`value` pairs) with namespaced prefixes (`remi:*`, `rea:*`), ensuring seamless ingestion by `lib4sbom` and CycloneDX-compliant tools.

---

