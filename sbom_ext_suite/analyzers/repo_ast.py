from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import tomllib  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover
    import tomli as tomllib  # type: ignore[no-redef]


_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(.*)$")

_ROLE_HINTS: Dict[str, Tuple[str, str, str]] = {
    "fastapi": ("network-io", "internal", "false"),
    "uvicorn": ("network-io", "internal", "false"),
    "aiohttp": ("network-io", "internal", "false"),
    "httpx": ("network-io", "internal", "false"),
    "requests": ("network-io", "internal", "false"),
    "urllib3": ("network-io", "internal", "false"),
    "gtts": ("network-io", "internal", "false"),
    "web3": ("network-io", "internal", "false"),
    "pymongo": ("storage-db", "internal", "true"),
    "motor": ("storage-db", "internal", "true"),
    "psycopg": ("storage-db", "internal", "true"),
    "psycopg2": ("storage-db", "internal", "true"),
    "sqlalchemy": ("storage-db", "internal", "true"),
    "redis": ("storage-db", "internal", "true"),
    "ollama": ("core-inference", "internal", "true"),
    "torch": ("core-inference", "internal", "true"),
    "transformers": ("core-inference", "internal", "true"),
    "numpy": ("data-processing", "none", "true"),
    "pandas": ("data-processing", "internal", "true"),
    "cryptography": ("crypto-auth", "credentials-keys", "true"),
    "pyjwt": ("crypto-auth", "credentials-keys", "true"),
    "passlib": ("crypto-auth", "credentials-keys", "true"),
    "click": ("cli-tooling", "none", "true"),
    "typer": ("cli-tooling", "none", "true"),
    "pytest": ("dev-only", "none", "true"),
    "ruff": ("dev-only", "none", "true"),
    "mypy": ("dev-only", "none", "true"),
}


def _normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).strip().lower()


def _parse_requirements_txt(path: Path) -> Dict[str, str]:
    constraints: Dict[str, str] = {}
    if not path.is_file():
        return constraints
    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-r", "--requirement", "-c", "--constraint", "--index-url", "--extra-index-url", "--find-links")):
            continue
        match = _REQ_LINE_RE.match(line)
        if not match:
            continue
        pkg = _normalize_pkg_name(match.group(1))
        spec = match.group(2).split(";", 1)[0].strip()
        constraints[pkg] = spec if spec else "unpinned"
    return constraints


def _parse_pyproject_toml(path: Path) -> Dict[str, str]:
    constraints: Dict[str, str] = {}
    if not path.is_file():
        return constraints
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return constraints

    deps: List[str] = []
    project_cfg = data.get("project")
    if isinstance(project_cfg, dict):
        proj_deps = project_cfg.get("dependencies")
        if isinstance(proj_deps, list):
            deps.extend(str(item) for item in proj_deps)

    for item in deps:
        line = item.split(";", 1)[0].strip()
        match = _REQ_LINE_RE.match(line)
        if not match:
            continue
        pkg = _normalize_pkg_name(match.group(1))
        spec = match.group(2).strip()
        constraints[pkg] = spec if spec else "unpinned"
    return constraints


def _parse_setup_cfg(path: Path) -> Dict[str, str]:
    constraints: Dict[str, str] = {}
    if not path.is_file():
        return constraints
    in_options = False
    in_install_requires = False
    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1].strip().lower()
            in_options = section == "options"
            in_install_requires = False
            continue
        if not in_options:
            continue
        if raw_line.startswith((" ", "\t")) and in_install_requires:
            line = stripped.split("#", 1)[0].strip().rstrip(",")
            if not line:
                continue
            match = _REQ_LINE_RE.match(line)
            if match:
                pkg = _normalize_pkg_name(match.group(1))
                spec = match.group(2).split(";", 1)[0].strip()
                constraints[pkg] = spec if spec else "unpinned"
        elif stripped.lower().startswith("install_requires"):
            in_install_requires = True
            remainder = stripped.split("=", 1)[1].strip() if "=" in stripped else ""
            if remainder:
                match = _REQ_LINE_RE.match(remainder.rstrip(","))
                if match:
                    pkg = _normalize_pkg_name(match.group(1))
                    spec = match.group(2).split(";", 1)[0].strip()
                    constraints[pkg] = spec if spec else "unpinned"
        else:
            in_install_requires = False
    return constraints


def _collect_ast_imports(repo_path: Path) -> Set[str]:
    imported: Set[str] = set()
    if not repo_path.exists():
        return imported
    for py_file in sorted(repo_path.rglob("*.py")):
        if any(part.startswith(".") or part in {"venv", ".venv", "__pycache__", "build", "dist", "node_modules"} for part in py_file.parts):
            continue
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8", errors="ignore"), filename=str(py_file))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_pkg = _normalize_pkg_name(alias.name.split(".", 1)[0])
                    if root_pkg:
                        imported.add(root_pkg)
            elif isinstance(node, ast.ImportFrom) and node.module:
                root_pkg = _normalize_pkg_name(node.module.split(".", 1)[0])
                if root_pkg:
                    imported.add(root_pkg)
    return imported


def _extract_pkg_name_from_component(comp: Dict[str, Any]) -> Tuple[str, Optional[str]]:
    purl = comp.get("purl")
    if isinstance(purl, str) and purl.startswith("pkg:pypi/"):
        body = purl[len("pkg:pypi/"):]
        name_part, _, _ = body.partition("@")
        name_part = name_part.split("?", 1)[0].split("#", 1)[0]
        return _normalize_pkg_name(name_part), purl
    raw_name = str(comp.get("name") or "")
    return _normalize_pkg_name(raw_name), purl if isinstance(purl, str) else None


def _classify_package(
    pkg_name: str,
    imported_pkgs: Set[str],
    roles_override: Optional[Dict[str, Tuple[str, str, str]]] = None,
) -> Tuple[str, str, str]:
    if roles_override and pkg_name in roles_override:
        return roles_override[pkg_name]
    if pkg_name in _ROLE_HINTS:
        return _ROLE_HINTS[pkg_name]
    if pkg_name in imported_pkgs:
        return ("data-processing", "internal", "unknown")
    return ("unclassified", "none", "unknown")


def analyze_repository(
    repo_path: Path,
    bom: Dict[str, Any],
    roles_override: Optional[Dict[str, Tuple[str, str, str]]] = None,
) -> Dict[str, Dict[str, str]]:
    req_map = _parse_requirements_txt(repo_path / "requirements.txt")
    pyproject_map = _parse_pyproject_toml(repo_path / "pyproject.toml")
    setup_cfg_map = _parse_setup_cfg(repo_path / "setup.cfg")
    imported_pkgs = _collect_ast_imports(repo_path)

    props_by_key: Dict[str, Dict[str, str]] = {}
    components = bom.get("components")
    if not isinstance(components, list):
        return props_by_key

    for comp in components:
        if not isinstance(comp, dict):
            continue
        pkg_name, purl = _extract_pkg_name_from_component(comp)
        if not pkg_name:
            continue
        lookup_key = purl or f"pkg:pypi/{pkg_name}"

        if pkg_name in req_map:
            manifest = "requirements.txt"
            constraint = req_map[pkg_name]
        elif pkg_name in pyproject_map:
            manifest = "pyproject.toml"
            constraint = pyproject_map[pkg_name]
        elif pkg_name in setup_cfg_map:
            manifest = "setup.cfg"
            constraint = setup_cfg_map[pkg_name]
        else:
            manifest = "transitive"
            constraint = "unpinned"

        role, sensitivity, airgap_ready = _classify_package(pkg_name, imported_pkgs, roles_override)
        props_by_key[lookup_key] = {
            "sbomx:source-manifest": manifest,
            "sbomx:constraint": constraint,
            "sbomx:architectural-role": role,
            "sbomx:data-sensitivity": sensitivity,
            "sbomx:airgap-ready": airgap_ready,
        }

    return props_by_key


def load_roles_file(roles_file: Path) -> Dict[str, Tuple[str, str, str]]:
    raw = json.loads(roles_file.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Roles file must contain a JSON object.")
    parsed: Dict[str, Tuple[str, str, str]] = {}
    for pkg, spec in raw.items():
        if not isinstance(spec, list) or len(spec) != 3:
            raise ValueError(f"Role entry for '{pkg}' must be a 3-element list [role, sensitivity, airgap].")
        parsed[_normalize_pkg_name(str(pkg))] = (str(spec[0]), str(spec[1]), str(spec[2]))
    return parsed
