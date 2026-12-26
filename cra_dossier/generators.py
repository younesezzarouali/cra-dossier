"""Pure artifact generators: CycloneDX 1.5, OpenVEX v0.2.0, ENISA Article 14, Annex VII."""

from __future__ import annotations

import uuid
from typing import Any

from . import __version__
from .models import ComplianceReport


def generate_cyclonedx_sbom(report: ComplianceReport) -> dict[str, Any]:
    """Build a CycloneDX 1.5 JSON SBOM."""
    components_out: list[dict[str, Any]] = []
    for comp in report.components:
        entry: dict[str, Any] = {
            "type": "library",
            "bom-ref": comp.purl,
            "name": comp.name,
            "version": comp.version,
            "purl": comp.purl,
            "scope": comp.scope if comp.scope in ("required", "optional", "excluded") else "required",
        }
        if comp.license_id:
            entry["licenses"] = [{"license": {"id": comp.license_id}}]
        components_out.append(entry)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": report.generated_at,
            "tools": [
                {
                    "vendor": "EZZIUM Consulting",
                    "name": "cra-dossier",
                    "version": __version__,
                }
            ],
            "component": {
                "type": "application",
                "name": report.manifest.product_name,
                "version": report.manifest.product_version,
            },
        },
        "components": components_out,
    }


def generate_openvex(report: ComplianceReport) -> dict[str, Any]:
    """Build an OpenVEX v0.2.0 JSON document."""
    statements: list[dict[str, Any]] = []
    for finding in report.findings:
        vuln_obj: dict[str, Any] = {"name": finding.vulnerability.vuln_id}
        if finding.vulnerability.aliases:
            vuln_obj["aliases"] = list(finding.vulnerability.aliases)
        if finding.vulnerability.summary:
            vuln_obj["description"] = finding.vulnerability.summary

        statement: dict[str, Any] = {
            "vulnerability": vuln_obj,
            "products": [{"@id": finding.component.purl}],
            "status": finding.vex_status,
        }
        if finding.vex_justification:
            statement["justification"] = finding.vex_justification
        if finding.impact_statement:
            statement["impact_statement"] = finding.impact_statement
        statements.append(statement)

    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"urn:uuid:{uuid.uuid4()}",
        "author": report.manifest.manufacturer,
        "timestamp": report.generated_at,
        "version": 1,
        "statements": statements,
    }


def generate_enisa_article14_draft(report: ComplianceReport) -> str:
    """Draft the ENISA Single Reporting Platform / CSIRT Article 14 notification."""
    m = report.manifest
    kev = report.kev_findings
    lines = [
        f"# EU CRA Article 14 Notification Draft: {m.product_name} ({m.product_version})",
        "",
        f"Generated at: `{report.generated_at}`",
        f"Manufacturer: {m.manufacturer}",
        f"Security contact: `{m.security_contact}`",
        f"CISA KEV catalog version: `{report.kev_catalog_version or 'N/A'}`",
        "",
    ]

    if not kev:
        lines.extend(
            [
                "## Status: No actively exploited (KEV) vulnerability detected",
                "",
                "No component in the scanned inventory matched the CISA Known Exploited Vulnerabilities catalog.",
                "No 24-hour early warning filing is triggered by this automated scan.",
                "",
                f"- Components scanned: **{len(report.components)}**",
                f"- Standard advisories under investigation: **{len(report.action_findings)}**",
                f"- Suppressed via OpenVEX: **{len(report.suppressed_findings)}**",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "## URGENT: 24-Hour Early Warning Required (Article 14(2)(a))",
                "",
                f"**{len(kev)} actively exploited vulnerability finding(s)** matched CISA KEV.",
                "Verify exploitability in your runtime environment immediately and submit through the ENISA Single Reporting Platform / national CSIRT within 24 hours of becoming aware.",
                "",
                "### Section 1: Early Warning (Within 24 Hours)",
                "",
                "- Product: " + f"{m.product_name} `{m.product_version}`",
                "- Affected across Member States: `[Confirm EU countries where distributed]`",
                "- Suspected unlawful or malicious act: `[Yes / No / Unknown]`",
                "",
                "### Section 2: Vulnerability Notification (Within 72 Hours)",
                "",
                "| Component | Installed Version | Vulnerability | Aliases | Fixed Version | KEV Due Date | Ransomware |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for item in kev:
            aliases = ", ".join(item.vulnerability.aliases[:3]) or "-"
            fixed = item.vulnerability.fixed_version or "Verify upstream"
            due = item.vulnerability.kev_due_date or "-"
            rw = item.vulnerability.kev_ransomware or "Unknown"
            lines.append(
                f"| `{item.component.name}` | `{item.component.version}` | `{item.vulnerability.vuln_id}` | {aliases} | `{fixed}` | {due} | {rw} |"
            )

        lines.extend(
            [
                "",
                "### Section 3: Mitigation & User Advisory Checklist",
                "",
                "- [ ] Confirm reachability in production (or document `not_affected` in `.cra-vex.json`).",
                "- [ ] Prepare patched release or compensating control.",
                "- [ ] Publish user security advisory and update OpenVEX statement (`fixed` / `not_affected`).",
                "- [ ] Submit final report within 14 days of corrective measure availability (Article 14(2)(c)).",
                "",
            ]
        )

    lines.extend(
        [
            "---",
            "*Automated technical draft generated by `cra-dossier`. This output supports engineering triage and does not constitute legal advice.*",
            "",
        ]
    )
    return "\n".join(lines)


def generate_annex_vii_dossier(report: ComplianceReport) -> str:
    """Generate the EU CRA Annex VII Technical Documentation skeleton and Module A declaration."""
    m = report.manifest
    ecosystems = sorted({c.ecosystem for c in report.components})
    eco_summary = ", ".join(ecosystems) if ecosystems else "None detected"
    sources_md = "\n".join(f"- `{src}`" for src in report.sources_scanned) or "- None"

    lines = [
        f"# EU CRA Technical Documentation (Annex VII): {m.product_name}",
        "",
        f"Generated at: `{report.generated_at}` | CRA Readiness Score: **`{report.readiness_score}/100`**",
        "",
        "## 1. General Description & Product Identification",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Product name | {m.product_name} |",
        f"| Version / Release | `{m.product_version}` |",
        f"| Manufacturer | {m.manufacturer} |",
        f"| Registered address | {m.manufacturer_address} |",
        f"| Vulnerability contact | `{m.security_contact}` |",
        f"| Support period end | `{m.support_end_date}` |",
        f"| CRA product category | `{m.product_category}` |",
        f"| Detected ecosystems | {eco_summary} |",
        "",
        "## 2. Software Bill of Materials (SBOM) & Vulnerability Posture",
        "",
        "- Machine-readable SBOM: `sbom.cdx.json` (CycloneDX 1.5)",
        "- Exploitability statements: `vex.openvex.json` (OpenVEX v0.2.0)",
        "- Article 14 draft: `ENISA_ARTICLE14_ALERT.md`",
        f"- Total unique components: **{len(report.components)}**",
        f"- Actively exploited (KEV / Article 14 24h): **{len(report.kev_findings)}**",
        f"- Standard advisories under investigation: **{len(report.action_findings)}**",
        f"- Suppressed via OpenVEX: **{len(report.suppressed_findings)}**",
        "",
        "Scanned sources:",
        sources_md,
        "",
        "## 3. Essential Cybersecurity Requirements Checklist (Annex I)",
        "",
        "- [ ] Secure-by-default configuration documented and verified.",
        "- [ ] Authentication, access control, and least privilege enforced.",
        "- [ ] Data confidentiality and integrity at rest and in transit verified.",
        "- [ ] Attack surface minimization and unused endpoints disabled.",
        "- [ ] Coordinated Vulnerability Disclosure (CVD) policy published.",
        "- [ ] Automated security update delivery mechanism documented.",
        "",
        "## 4. EU Declaration of Conformity Skeleton (Module A — Internal Control)",
        "",
        f"We, **{m.manufacturer}**, located at {m.manufacturer_address}, declare under our sole responsibility that the product **{m.product_name}** (version `{m.product_version}`) is in conformity with Regulation (EU) 2024/2847 (Cyber Resilience Act).",
        "",
        "- Signed for and on behalf of: `[Authorized Signatory Name & Title]`",
        "- Place and date: `[City, YYYY-MM-DD]`",
        "- Signature: `________________________`",
        "",
        "---",
        "*Generated by `cra-dossier`. Complete all `[...]` and `TODO` sections and confirm legal applicability with qualified counsel before CE marking.*",
        "",
    ]
    return "\n".join(lines)


def generate_github_summary(report: ComplianceReport) -> str:
    """Concise Markdown summary suitable for GITHUB_STEP_SUMMARY."""
    status = "URGENT (Article 14 24h)" if report.kev_findings else "OK (No KEV Match)"
    lines = [
        f"### CRA Readiness Report: `{report.manifest.product_name}` (`{report.manifest.product_version}`)",
        "",
        f"**Status:** {status} | **Score:** `{report.readiness_score}/100`",
        "",
        "| Metric | Count |",
        "| --- | --- |",
        f"| Components (CycloneDX 1.5) | {len(report.components)} |",
        f"| Actively Exploited (CISA KEV / Art. 14) | {len(report.kev_findings)} |",
        f"| Advisories Under Investigation | {len(report.action_findings)} |",
        f"| Suppressed via OpenVEX | {len(report.suppressed_findings)} |",
        "",
    ]
    if report.warnings:
        lines.append("> **Warnings:** " + " | ".join(report.warnings))
        lines.append("")
    return "\n".join(lines)
