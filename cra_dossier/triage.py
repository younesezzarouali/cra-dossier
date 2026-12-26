"""Pure vulnerability triage against CISA KEV and OpenVEX suppression rules."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import Component, ProductManifest, TriageFinding, Vulnerability


def load_vex_rules(path: Path | None) -> dict[str, dict[str, Any]]:
    """Load optional .cra-vex.json rules keyed by `vuln_id` or `purl#vuln_id`."""
    if path is None or not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"VEX rules file must be a JSON object: {path}")
    return {str(k): v for k, v in data.items() if isinstance(v, dict)}


def _match_kev(vuln: Vulnerability, kev_index: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    candidates = [vuln.vuln_id, *vuln.aliases]
    for cid in candidates:
        entry = kev_index.get(cid.upper())
        if entry is not None:
            return entry
    return None


def _match_vex(
    component: Component, vuln: Vulnerability, vex_rules: dict[str, dict[str, Any]]
) -> dict[str, Any] | None:
    keys = [f"{component.purl}#{vuln.vuln_id}", vuln.vuln_id]
    for alias in vuln.aliases:
        keys.append(f"{component.purl}#{alias}")
        keys.append(alias)
    for key in keys:
        if key in vex_rules:
            return vex_rules[key]
    return None


def triage_findings(
    components: list[Component],
    vulns_by_purl: dict[str, list[Vulnerability]],
    kev_index: dict[str, dict[str, Any]],
    vex_rules: dict[str, dict[str, Any]] | None = None,
    manifest: ProductManifest | None = None,
) -> tuple[list[TriageFinding], int]:
    """Classify findings into Article 14 24h, Action Required, or VEX-suppressed."""
    rules = vex_rules or {}
    findings: list[TriageFinding] = []

    for comp in components:
        for vuln in vulns_by_purl.get(comp.purl, []):
            kev_entry = _match_kev(vuln, kev_index)
            if kev_entry is not None:
                enriched = Vulnerability(
                    vuln_id=vuln.vuln_id,
                    aliases=vuln.aliases,
                    summary=vuln.summary or str(kev_entry.get("shortDescription", "")),
                    severity="CRITICAL",
                    fixed_version=vuln.fixed_version,
                    in_kev=True,
                    kev_due_date=str(kev_entry.get("dueDate")) if kev_entry.get("dueDate") else None,
                    kev_ransomware=str(kev_entry.get("knownRansomwareCampaignUse"))
                    if kev_entry.get("knownRansomwareCampaignUse")
                    else None,
                )
            else:
                enriched = vuln

            vex_rule = _match_vex(comp, enriched, rules)
            if vex_rule and vex_rule.get("status") == "not_affected":
                findings.append(
                    TriageFinding(
                        component=comp,
                        vulnerability=enriched,
                        category="SUPPRESSED_VEX",
                        vex_status="not_affected",
                        vex_justification=str(vex_rule.get("justification", "vulnerable_code_not_present")),
                        impact_statement=str(
                            vex_rule.get("impact_statement", "Marked not affected via .cra-vex.json.")
                        ),
                    )
                )
                continue

            if enriched.in_kev:
                findings.append(
                    TriageFinding(
                        component=comp,
                        vulnerability=enriched,
                        category="ARTICLE_14_24H",
                        vex_status="affected",
                        impact_statement=(
                            "Actively exploited vulnerability listed in CISA KEV. "
                            "Evaluate EU CRA Article 14 24-hour early warning obligation immediately."
                        ),
                    )
                )
            else:
                findings.append(
                    TriageFinding(
                        component=comp,
                        vulnerability=enriched,
                        category="ACTION_REQUIRED",
                        vex_status="under_investigation",
                    )
                )

    order = {"ARTICLE_14_24H": 0, "ACTION_REQUIRED": 1, "SUPPRESSED_VEX": 2}
    findings.sort(key=lambda f: (order.get(f.category, 9), f.component.purl, f.vulnerability.vuln_id))

    kev_count = sum(1 for f in findings if f.category == "ARTICLE_14_24H")
    action_count = sum(1 for f in findings if f.category == "ACTION_REQUIRED")

    score = 100
    if not components:
        score -= 15
    score -= min(70, 35 * kev_count)
    score -= min(40, 8 * action_count)
    if manifest is not None:
        if manifest.manufacturer.startswith("TODO") or manifest.security_contact.startswith("TODO"):
            score -= 10
    return findings, max(0, min(100, score))
