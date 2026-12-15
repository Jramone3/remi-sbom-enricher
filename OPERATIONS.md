# Operational Guide — `sbom-ext-suite`

## Versioning (SemVer)
* **PATCH (`v0.1.x`):** Bug fixes and non-breaking parser or schema adjustments.
* **MINOR (`v0.2.x`):** Backwards-compatible extensions to `sbomx:*` / `rea:*` properties or CLI flags.
* **MAJOR (`v1.0.0`):** Stable contract guarantees for schemas, CLI, and public Python APIs.

## Verification
```bash
pytest -c pyproject.toml --rootdir=. -v
python3 poc_demo.py
