"""Pure manifest and SBOM parsers (zero network access)."""

from __future__ import annotations

import json
import re
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

from .models import Component

IGNORED_DIRS = {
    ".git",
    "node_modules",
    "target",
    "build",
    "dist",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    "cra-output",
}

PROP_RE = re.compile(r"\$\{([^}]+)\}")
REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=|<=)\s*([A-Za-z0-9_.\-+]+)")


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _find_child_text(elem: ET.Element, name: str) -> str:
    for child in elem:
        if _strip_ns(child.tag) == name and child.text:
            return child.text.strip()
    return ""


def _resolve_props(value: str, props: dict[str, str]) -> str:
    resolved = value.strip()
    for _ in range(3):
        if "${" not in resolved:
            break
        resolved = PROP_RE.sub(lambda m: props.get(m.group(1), m.group(0)), resolved)
    return resolved


def parse_pom_xml(path: Path) -> list[Component]:
    """Parse Maven pom.xml dependencies with simple ${property} resolution."""
    tree = ET.parse(path)
    root = tree.getroot()

    props: dict[str, str] = {}
    project_version = _find_child_text(root, "version")
    parent_version = ""

    for child in root:
        tag = _strip_ns(child.tag)
        if tag == "parent":
            parent_version = _find_child_text(child, "version")
            if parent_version:
                props.setdefault("project.parent.version", parent_version)
                if not project_version:
                    project_version = parent_version
        elif tag == "properties":
            for prop in child:
                if prop.text:
                    props[_strip_ns(prop.tag)] = prop.text.strip()

    if project_version:
        props.setdefault("project.version", project_version)
        props.setdefault("version", project_version)

    components: list[Component] = []
    for elem in root.iter():
        if _strip_ns(elem.tag) != "dependency":
            continue
        group_id = _resolve_props(_find_child_text(elem, "groupId"), props)
        artifact_id = _resolve_props(_find_child_text(elem, "artifactId"), props)
        version = _resolve_props(_find_child_text(elem, "version"), props)
        scope = _find_child_text(elem, "scope") or "required"
        if not group_id or not artifact_id or not version:
            continue
        if "${" in group_id or "${" in artifact_id or "${" in version:
            continue
        purl = f"pkg:maven/{group_id}/{artifact_id}@{version}"
        components.append(
            Component(
                name=f"{group_id}:{artifact_id}",
                version=version,
                ecosystem="Maven",
                purl=purl,
                scope="optional" if scope in ("test", "provided") else "required",
            )
        )
    return components


def _npm_purl(name: str, version: str) -> str:
    if name.startswith("@") and "/" in name:
        scope, pkg = name.split("/", 1)
        encoded_scope = urllib.parse.quote(scope, safe="")
        encoded_pkg = urllib.parse.quote(pkg, safe="")
        return f"pkg:npm/{encoded_scope}/{encoded_pkg}@{version}"
    return f"pkg:npm/{urllib.parse.quote(name, safe='')}@{version}"


def _extract_npm_deps_v1(deps: dict, out: list[Component]) -> None:
    for pkg_name, meta in deps.items():
        if not isinstance(meta, dict):
            continue
        version = str(meta.get("version", "")).strip()
        if version and not version.startswith(("file:", "git+", "http")):
            scope = "optional" if meta.get("dev") else "required"
            out.append(
                Component(
                    name=pkg_name,
                    version=version,
                    ecosystem="npm",
                    purl=_npm_purl(pkg_name, version),
                    scope=scope,
                )
            )
        nested = meta.get("dependencies")
        if isinstance(nested, dict):
            _extract_npm_deps_v1(nested, out)


def parse_package_lock_json(path: Path) -> list[Component]:
    """Parse npm package-lock.json (v1, v2, and v3)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    components: list[Component] = []
    packages = data.get("packages")
    if isinstance(packages, dict) and packages:
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            version = str(meta.get("version", "")).strip()
            if not version:
                continue
            if "node_modules/" in pkg_path:
                name = pkg_path.rsplit("node_modules/", 1)[1]
            else:
                name = str(meta.get("name", pkg_path)).strip()
            if not name:
                continue
            scope = "optional" if meta.get("dev") or meta.get("optional") else "required"
            license_val = meta.get("license")
            license_id = license_val if isinstance(license_val, str) else None
            components.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    purl=_npm_purl(name, version),
                    scope=scope,
                    license_id=license_id,
                )
            )
        return components

    deps = data.get("dependencies")
    if isinstance(deps, dict):
        _extract_npm_deps_v1(deps, components)
    return components


def parse_requirements_txt(path: Path) -> list[Component]:
    """Parse Python requirements.txt pinned/minimum versions."""
    components: list[Component] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = REQ_RE.match(line)
        if not match:
            continue
        name, version = match.group(1), match.group(2)
        norm_name = name.lower().replace("_", "-")
        components.append(
            Component(
                name=name,
                version=version,
                ecosystem="PyPI",
                purl=f"pkg:pypi/{norm_name}@{version}",
            )
        )
    return components


def parse_go_mod(path: Path) -> list[Component]:
    """Parse Go module dependencies from go.mod."""
    components: list[Component] = []
    in_block = False
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        candidate = line[len("require "):].strip() if line.startswith("require ") else (line if in_block else "")
        if not candidate:
            continue
        parts = candidate.split()
        if len(parts) < 2:
            continue
        mod_path, version = parts[0], parts[1]
        clean_ver = version.lstrip("v")
        purl = f"pkg:golang/{mod_path}@{version}"
        components.append(
            Component(
                name=mod_path,
                version=clean_ver,
                ecosystem="Go",
                purl=purl,
            )
        )
    return components


def _ecosystem_from_purl(purl: str) -> str:
    if purl.startswith("pkg:maven/"):
        return "Maven"
    if purl.startswith("pkg:npm/"):
        return "npm"
    if purl.startswith("pkg:pypi/"):
        return "PyPI"
    if purl.startswith("pkg:golang/"):
        return "Go"
    return "Generic"


def parse_cyclonedx_json(path: Path) -> list[Component]:
    """Parse an existing CycloneDX JSON SBOM."""
    data = json.loads(path.read_text(encoding="utf-8"))
    components: list[Component] = []
    for item in data.get("components", []):
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "")).strip()
        version = str(item.get("version", "")).strip()
        purl = str(item.get("purl", "")).strip()
        if not name or not version:
            continue
        if not purl:
            purl = f"pkg:generic/{urllib.parse.quote(name, safe='')}@{version}"
        group = str(item.get("group", "")).strip()
        full_name = f"{group}:{name}" if group and _ecosystem_from_purl(purl) == "Maven" else name
        lic = None
        licenses = item.get("licenses")
        if isinstance(licenses, list) and licenses and isinstance(licenses[0], dict):
            lic_obj = licenses[0].get("license") or {}
            lic = lic_obj.get("id") or lic_obj.get("name")
        components.append(
            Component(
                name=full_name,
                version=version,
                ecosystem=_ecosystem_from_purl(purl),
                purl=purl,
                scope=str(item.get("scope", "required")),
                license_id=lic,
            )
        )
    return components


def parse_spdx_json(path: Path) -> list[Component]:
    """Parse an existing SPDX JSON SBOM."""
    data = json.loads(path.read_text(encoding="utf-8"))
    components: list[Component] = []
    for pkg in data.get("packages", []):
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name", "")).strip()
        version = str(pkg.get("versionInfo", "")).strip()
        if not name or not version:
            continue
        purl = ""
        for ref in pkg.get("externalRefs", []):
            if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                purl = str(ref.get("referenceLocator", "")).strip()
                break
        if not purl:
            purl = f"pkg:generic/{urllib.parse.quote(name, safe='')}@{version}"
        license_id = pkg.get("licenseConcluded") or pkg.get("licenseDeclared")
        if license_id == "NOASSERTION":
            license_id = None
        components.append(
            Component(
                name=name,
                version=version,
                ecosystem=_ecosystem_from_purl(purl),
                purl=purl,
                license_id=license_id if isinstance(license_id, str) else None,
            )
        )
    return components


def _parse_sbom_file(path: Path) -> list[Component]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("bomFormat") == "CycloneDX":
        return parse_cyclonedx_json(path)
    if "spdxVersion" in data or "SPDXID" in data:
        return parse_spdx_json(path)
    raise ValueError(f"Unsupported SBOM JSON format in {path}")


def discover_and_parse(
    root: Path, sbom_path: Path | None = None
) -> tuple[list[Component], list[str]]:
    """Discover dependency manifests (root + level 1 subdirs) or parse a provided SBOM."""
    sources: list[str] = []
    collected: list[Component] = []

    if sbom_path is not None:
        collected.extend(_parse_sbom_file(sbom_path))
        sources.append(str(sbom_path))
    else:
        candidate_dirs = [root]
        if root.is_dir():
            for child in sorted(root.iterdir()):
                if child.is_dir() and child.name not in IGNORED_DIRS and not child.name.startswith("."):
                    candidate_dirs.append(child)

        parser_map = {
            "pom.xml": parse_pom_xml,
            "package-lock.json": parse_package_lock_json,
            "requirements.txt": parse_requirements_txt,
            "go.mod": parse_go_mod,
        }
        for directory in candidate_dirs:
            for filename, fn in parser_map.items():
                manifest = directory / filename
                if manifest.is_file():
                    try:
                        collected.extend(fn(manifest))
                        sources.append(str(manifest))
                    except (ET.ParseError, json.JSONDecodeError, OSError):
                        continue

    # Deduplicate by purl while preserving order
    seen: set[str] = set()
    unique: list[Component] = []
    for comp in collected:
        if comp.purl in seen:
            continue
        seen.add(comp.purl)
        unique.append(comp)
    return unique, sources
