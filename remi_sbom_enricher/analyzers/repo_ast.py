from __future__ import annotations

import ast
import configparser
import re
from pathlib import Path
from typing import Any

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:
    try:
        import tomli as tomllib  # type: ignore[import-not-found,no-redef]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]

REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*(?:\[[^\]]+\])?\s*(.*)$")

ROLE_HINTS: dict[str, tuple[str, str, str]] = {
    "openai": ("core-inference", "internal", "false"),
    "anthropic": ("core-inference", "internal", "false"),
    "google-generativeai": ("core-inference", "internal", "false"),
    "google-genai": ("core-inference", "internal", "false"),
    "torch": ("core-inference", "none", "true"),
    "transformers": ("core-inference", "none", "true"),
    "ollama": ("core-inference", "internal", "true"),
    "web3": ("network-io", "internal", "false"),
    "gtts": ("network-io", "internal", "false"),
    "requests": ("network-io", "internal", "false"),
    "httpx": ("network-io", "internal", "false"),
    "aiohttp": ("network-io", "internal", "false"),
    "fastapi": ("network-io", "internal", "false"),
    "uvicorn": ("network-io", "none", "false"),
    "websockets": ("network-io", "internal", "false"),
    "streamlit": ("web-ui", "internal", "true"),
    "gradio": ("web-ui", "internal", "true"),
    "cryptography": ("crypto-auth", "credentials-keys", "true"),
    "pyjwt": ("crypto-auth", "credentials-keys", "true"),
    "jwt": ("crypto-auth", "credentials-keys", "true"),
    "bcrypt": ("crypto-auth", "credentials-keys", "true"),
    "passlib": ("crypto-auth", "credentials-keys", "true"),
    "sqlalchemy": ("storage-db", "internal", "true"),
    "psycopg": ("storage-db", "internal", "true"),
    "pymongo": ("storage-db", "internal", "true"),
    "redis": ("storage-db", "internal", "true"),
    "pydantic": ("data-processing", "internal", "true"),
    "numpy": ("data-processing", "none", "true"),
    "pandas": ("data-processing", "internal", "true"),
    "pyyaml": ("data-processing", "none", "true"),
    "python-dotenv": ("data-processing", "credentials-keys", "true"),
    "psutil": ("cli-tooling", "internal", "true"),
    "click": ("cli-tooling", "none", "true"),
    "typer": ("cli-tooling", "none", "true"),
    "rich": ("cli-tooling", "none", "true"),
    "pytest": ("dev-only", "none", "true"),
    "mypy": ("dev-only", "none", "true"),
    "ruff": ("dev-only", "none", "true"),
    "black": ("dev-only", "none", "true"),
}

IMPORT_TO_DIST: dict[str, str] = {
    "yaml": "pyyaml",
    "cv2": "opencv-python",
    "PIL": "pillow",
    "sklearn": "scikit-learn",
    "bs4": "beautifulsoup4",
    "dotenv": "python-dotenv",
    "jwt": "pyjwt",
}


def _norm_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _parse_requirements(repo_root: Path) -> dict[str, tuple[str, str]]:
    declared: dict[str, tuple[str, str]] = {}

    for req_file in sorted(repo_root.glob("requirements*.txt")):
        for raw_line in req_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line or line.startswith(("-", "git+", "http://", "https://")):
                continue
            match = REQ_LINE_RE.match(line)
            if not match:
                continue
            pkg_norm = _norm_pkg(match.group(1))
            constraint = match.group(2).strip() or "unpinned"
            declared.setdefault(pkg_norm, (req_file.name, constraint))

    pyproject = repo_root / "pyproject.toml"
    if pyproject.exists() and tomllib is not None:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8", errors="ignore"))
        deps = data.get("project", {}).get("dependencies", [])
        for raw_dep in deps:
            match = REQ_LINE_RE.match(str(raw_dep))
            if match:
                pkg_norm = _norm_pkg(match.group(1))
                constraint = match.group(2).strip() or "unpinned"
                declared.setdefault(pkg_norm, ("pyproject.toml", constraint))

    setup_cfg = repo_root / "setup.cfg"
    if setup_cfg.exists():
        parser = configparser.ConfigParser()
        parser.read(setup_cfg, encoding="utf-8")
        raw_install_requires = parser.get("options", "install_requires", fallback="")
        for raw_line in raw_install_requires.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            match = REQ_LINE_RE.match(line)
            if match:
                pkg_norm = _norm_pkg(match.group(1))
                constraint = match.group(2).strip() or "unpinned"
                declared.setdefault(pkg_norm, ("setup.cfg", constraint))

    return declared


def _scan_python_imports(repo_root: Path) -> set[str]:
    imported: set[str] = set()
    skip_dirs = {".git", ".venv", "venv", "__pycache__", "node_modules", "build", "dist"}

    for py_file in repo_root.rglob("*.py"):
        if any(part in skip_dirs for part in py_file.parts):
            continue
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8", errors="ignore"), filename=str(py_file))
        except SyntaxError:
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    mapped = IMPORT_TO_DIST.get(top, top)
                    imported.add(_norm_pkg(mapped))
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".", 1)[0]
                mapped = IMPORT_TO_DIST.get(top, top)
                imported.add(_norm_pkg(mapped))

    return imported


def analyze_repository(
    repo_root: Path,
    base_bom: dict[str, Any],
    extra_role_hints: dict[str, tuple[str, str, str]] | None = None,
) -> dict[str, dict[str, str]]:
    declared = _parse_requirements(repo_root)
    imported = _scan_python_imports(repo_root)
    role_map = dict(ROLE_HINTS)
    if extra_role_hints:
        for k, v in extra_role_hints.items():
            role_map[_norm_pkg(k)] = v

    annotations: dict[str, dict[str, str]] = {}

    for comp in base_bom.get("components", []):
        ref = comp.get("purl") or comp.get("bom-ref")
        name = comp.get("name", "")
        if not ref or not name:
            continue

        pkg_norm = _norm_pkg(name)
        manifest, constraint = declared.get(pkg_norm, ("transitive", "unpinned"))
        role, sensitivity, airgap_ready = role_map.get(
            pkg_norm, ("unclassified", "none", "unknown")
        )

        if pkg_norm in imported and role == "unclassified":
            role = "cli-tooling" if "cli" in pkg_norm else "data-processing"

        annotations[ref] = {
            "remi:source-manifest": manifest if manifest in {
                "requirements.txt", "pyproject.toml", "setup.cfg", "transitive", "unknown"
            } else "requirements.txt",
            "remi:constraint": constraint,
            "remi:architectural-role": role,
            "remi:data-sensitivity": sensitivity,
            "remi:airgap-ready": airgap_ready,
        }

    return annotations
