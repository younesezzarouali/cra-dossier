"""External intelligence feed adapters (CISA KEV and OSV.dev) with caching."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .models import Component, Vulnerability

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
USER_AGENT = "cra-dossier/0.1.0 (+https://ezzium.fr)"
MAX_OSV_DETAIL_FETCHES = 40
BATCH_SIZE = 100


def _default_get_json(url: str, timeout: float = 10.0) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _default_post_json(url: str, payload: dict[str, Any], timeout: float = 12.0) -> dict[str, Any]:
    raw = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=raw,
        headers={
            "User-Agent": USER_AGENT,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def load_cisa_kev(
    cache_dir: Path,
    ttl_hours: int = 6,
    offline: bool = False,
    fetcher: Callable[[str], dict[str, Any]] | None = None,
) -> tuple[dict[str, dict[str, Any]], str | None, str | None]:
    """Load CISA KEV catalog indexed by CVE ID.

    Returns (kev_index, catalog_version, warning).
    """
    cache_file = cache_dir / "cisa_kev.json"
    data: dict[str, Any] | None = None
    warning: str | None = None

    cache_fresh = False
    if cache_file.is_file():
        age_seconds = time.time() - cache_file.stat().st_mtime
        cache_fresh = age_seconds < ttl_hours * 3600

    if cache_file.is_file() and (offline or cache_fresh):
        try:
            data = json.loads(cache_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            warning = f"KEV cache unreadable: {exc}"
    elif offline:
        warning = "Offline mode active and no local CISA KEV cache found; Article 14 KEV matching skipped."
    else:
        get_fn = fetcher or _default_get_json
        try:
            data = get_fn(CISA_KEV_URL)
            cache_dir.mkdir(parents=True, exist_ok=True)
            cache_file.write_text(json.dumps(data), encoding="utf-8")
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            if cache_file.is_file():
                try:
                    data = json.loads(cache_file.read_text(encoding="utf-8"))
                    warning = f"CISA KEV live fetch failed ({exc}); using stale local cache."
                except (OSError, json.JSONDecodeError):
                    warning = f"CISA KEV fetch failed: {exc}"
            else:
                warning = f"CISA KEV fetch failed: {exc}"

    if not isinstance(data, dict):
        return {}, None, warning

    index: dict[str, dict[str, Any]] = {}
    for entry in data.get("vulnerabilities", []):
        if isinstance(entry, dict) and entry.get("cveID"):
            index[str(entry["cveID"]).strip().upper()] = entry

    version = str(data.get("catalogVersion")) if data.get("catalogVersion") else None
    return index, version, warning


def _extract_fixed_version(detail: dict[str, Any], target_ecosystem: str) -> str | None:
    for affected in detail.get("affected", []):
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package") or {}
        eco = str(pkg.get("ecosystem", "")).lower()
        if eco and target_ecosystem.lower() not in eco and eco not in target_ecosystem.lower():
            continue
        for rng in affected.get("ranges", []):
            if not isinstance(rng, dict):
                continue
            for ev in rng.get("events", []):
                if isinstance(ev, dict) and ev.get("fixed"):
                    return str(ev["fixed"])
    return None


def _extract_severity(detail: dict[str, Any]) -> str:
    db_spec = detail.get("database_specific")
    if isinstance(db_spec, dict) and db_spec.get("severity"):
        return str(db_spec["severity"]).upper()
    severities = detail.get("severity")
    if isinstance(severities, list) and severities and isinstance(severities[0], dict):
        return str(severities[0].get("type", "UNKNOWN"))
    return "UNKNOWN"


def query_osv_batch(
    components: list[Component],
    offline: bool = False,
    poster: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
    fetcher: Callable[[str], dict[str, Any]] | None = None,
) -> tuple[dict[str, list[Vulnerability]], list[str]]:
    """Query OSV.dev batch API for a list of components.

    Returns (vulns_by_purl, warnings).
    """
    if offline or not components:
        return {}, (["Offline mode active; OSV.dev live query skipped."] if offline and components else [])

    post_fn = poster or _default_post_json
    get_fn = fetcher or _default_get_json
    warnings: list[str] = []
    raw_ids_by_purl: dict[str, list[str]] = {}
    unique_ids: list[str] = []
    seen_ids: set[str] = set()

    for idx in range(0, len(components), BATCH_SIZE):
        chunk = components[idx : idx + BATCH_SIZE]
        payload = {"queries": [{"package": {"purl": comp.purl}} for comp in chunk]}
        try:
            resp = post_fn(OSV_BATCH_URL, payload)
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            warnings.append(f"OSV.dev batch query failed for chunk {idx // BATCH_SIZE + 1}: {exc}")
            continue

        results = resp.get("results", [])
        for comp, entry in zip(chunk, results):
            if not isinstance(entry, dict):
                continue
            vulns = entry.get("vulns") or []
            if not vulns:
                continue
            ids_for_comp: list[str] = []
            for v in vulns:
                if isinstance(v, dict) and v.get("id"):
                    vid = str(v["id"])
                    ids_for_comp.append(vid)
                    if vid not in seen_ids:
                        seen_ids.add(vid)
                        unique_ids.append(vid)
            if ids_for_comp:
                raw_ids_by_purl[comp.purl] = ids_for_comp

    # Enrich up to MAX_OSV_DETAIL_FETCHES unique advisories
    details_cache: dict[str, dict[str, Any]] = {}
    for vid in unique_ids[:MAX_OSV_DETAIL_FETCHES]:
        try:
            details_cache[vid] = get_fn(f"{OSV_VULN_URL}{vid}")
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
            details_cache[vid] = {}

    if len(unique_ids) > MAX_OSV_DETAIL_FETCHES:
        warnings.append(
            f"OSV detail enrichment capped at {MAX_OSV_DETAIL_FETCHES} of {len(unique_ids)} unique advisories."
        )

    comp_map = {c.purl: c for c in components}
    out: dict[str, list[Vulnerability]] = {}
    for purl, vids in raw_ids_by_purl.items():
        eco = comp_map[purl].ecosystem if purl in comp_map else ""
        vuln_objs: list[Vulnerability] = []
        for vid in vids:
            detail = details_cache.get(vid) or {}
            aliases = tuple(str(a) for a in detail.get("aliases", []) if isinstance(a, str))
            summary = str(detail.get("summary") or detail.get("details") or "").strip().splitlines()[0][:200] if (detail.get("summary") or detail.get("details")) else ""
            severity = _extract_severity(detail) if detail else "UNKNOWN"
            fixed = _extract_fixed_version(detail, eco) if detail else None
            vuln_objs.append(
                Vulnerability(
                    vuln_id=vid,
                    aliases=aliases,
                    summary=summary,
                    severity=severity,
                    fixed_version=fixed,
                )
            )
        out[purl] = vuln_objs

    return out, warnings
