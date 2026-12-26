"""CLI interface for cra-dossier."""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import json
import os
import sys
from pathlib import Path

from .feeds import load_cisa_kev, query_osv_batch
from .generators import (
    generate_annex_vii_dossier,
    generate_cyclonedx_sbom,
    generate_enisa_article14_draft,
    generate_github_summary,
    generate_openvex,
)
from .models import ComplianceReport, ProductManifest
from .parsers import discover_and_parse
from .triage import load_vex_rules, triage_findings


def _default_cache_dir() -> Path:
    return Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "cra-dossier"


def _load_manifest(manifest_path: Path | None, target_dir: Path) -> ProductManifest:
    candidate = manifest_path or (target_dir / "cra.json")
    if candidate.is_file():
        data = json.loads(candidate.read_text(encoding="utf-8"))
        return ProductManifest(
            product_name=str(data.get("product_name", target_dir.name)),
            product_version=str(data.get("product_version", "0.1.0")),
            manufacturer=str(data.get("manufacturer", "TODO: Manufacturer legal name")),
            manufacturer_address=str(data.get("manufacturer_address", "TODO: Registered EU address")),
            security_contact=str(data.get("security_contact", "TODO: security@example.com")),
            support_end_date=str(data.get("support_end_date", "TODO: YYYY-MM-DD")),
            product_category=str(data.get("product_category", "default")),
        )
    return ProductManifest(product_name=target_dir.resolve().name or "Unnamed Product")


def _write_github_env(report: ComplianceReport) -> None:
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with Path(gh_out).open("a", encoding="utf-8") as fh:
            fh.write(f"readiness_score={report.readiness_score}\n")
            fh.write(f"kev_count={len(report.kev_findings)}\n")
            fh.write(f"vuln_count={len(report.action_findings)}\n")
            fh.write(f"component_count={len(report.components)}\n")
    gh_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if gh_summary:
        with Path(gh_summary).open("a", encoding="utf-8") as fh:
            fh.write(generate_github_summary(report) + "\n")


def cmd_init(out_path: Path) -> int:
    template = {
        "product_name": "my-product",
        "product_version": "1.0.0",
        "manufacturer": "Your Company SAS",
        "manufacturer_address": "1 Rue Exemple, 75001 Paris, France",
        "security_contact": "security@yourcompany.eu",
        "support_end_date": "2031-12-31",
        "product_category": "default",
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(template, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Created manifest template: {out_path}")
    return 0


def run_scan(
    target_dir: Path,
    manifest_path: Path | None = None,
    sbom_path: Path | None = None,
    vex_path: Path | None = None,
    out_dir: Path = Path("cra-output"),
    offline: bool = False,
    cache_dir: Path | None = None,
    fail_on_kev: bool = False,
    fail_on_vuln: bool = False,
    kev_fetcher=None,
    osv_poster=None,
    osv_fetcher=None,
) -> tuple[ComplianceReport, int]:
    """Execute end-to-end CRA scan and write compliance artifacts."""
    manifest = _load_manifest(manifest_path, target_dir)
    components, sources = discover_and_parse(target_dir, sbom_path=sbom_path)

    effective_vex = vex_path or (target_dir / ".cra-vex.json")
    vex_rules = load_vex_rules(effective_vex if effective_vex.is_file() else None)

    warnings: list[str] = []
    kev_index, kev_version, kev_warning = load_cisa_kev(
        cache_dir=cache_dir or _default_cache_dir(),
        offline=offline,
        fetcher=kev_fetcher,
    )
    if kev_warning:
        warnings.append(kev_warning)

    vulns_by_purl, osv_warnings = query_osv_batch(
        components=components,
        offline=offline,
        poster=osv_poster,
        fetcher=osv_fetcher,
    )
    warnings.extend(osv_warnings)

    findings, score = triage_findings(
        components=components,
        vulns_by_purl=vulns_by_purl,
        kev_index=kev_index,
        vex_rules=vex_rules,
        manifest=manifest,
    )

    generated_at = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
    report = ComplianceReport(
        manifest=manifest,
        components=components,
        findings=findings,
        readiness_score=score,
        generated_at=generated_at,
        sources_scanned=sources,
        kev_catalog_version=kev_version,
        warnings=warnings,
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "sbom.cdx.json").write_text(
        json.dumps(generate_cyclonedx_sbom(report), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (out_dir / "vex.openvex.json").write_text(
        json.dumps(generate_openvex(report), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (out_dir / "ENISA_ARTICLE14_ALERT.md").write_text(
        generate_enisa_article14_draft(report), encoding="utf-8"
    )
    (out_dir / "ANNEX_VII_DOSSIER.md").write_text(
        generate_annex_vii_dossier(report), encoding="utf-8"
    )
    (out_dir / "CRA_REPORT.json").write_text(
        json.dumps(
            {
                "manifest": dataclasses.asdict(report.manifest),
                "generated_at": report.generated_at,
                "readiness_score": report.readiness_score,
                "kev_catalog_version": report.kev_catalog_version,
                "sources_scanned": report.sources_scanned,
                "counts": {
                    "components": len(report.components),
                    "article_14_kev": len(report.kev_findings),
                    "action_required": len(report.action_findings),
                    "suppressed_vex": len(report.suppressed_findings),
                },
                "findings": [dataclasses.asdict(f) for f in report.findings],
                "warnings": report.warnings,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    _write_github_env(report)

    exit_code = 0
    if fail_on_kev and report.kev_findings:
        exit_code = 2
    elif fail_on_vuln and report.action_findings:
        exit_code = 3
    return report, exit_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cra-dossier",
        description="Generate EU Cyber Resilience Act (CRA) SBOM, OpenVEX, Annex VII, and Article 14 dossiers.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Create a starter cra.json manifest")
    p_init.add_argument("--out", default="cra.json", help="Output path for cra.json")

    p_scan = sub.add_parser("scan", help="Scan manifests or an SBOM and generate CRA artifacts")
    p_scan.add_argument("target_dir", nargs="?", default=".", help="Repository directory to scan")
    p_scan.add_argument("--manifest", help="Path to cra.json manifest")
    p_scan.add_argument("--sbom", help="Path to an existing CycloneDX or SPDX JSON SBOM")
    p_scan.add_argument("--vex", help="Path to optional .cra-vex.json suppression rules")
    p_scan.add_argument("--out", default="./cra-output", help="Output directory for CRA artifacts")
    p_scan.add_argument("--offline", action="store_true", help="Skip live HTTP calls (use local cache only)")
    p_scan.add_argument("--fail-on-kev", action="store_true", help="Exit 2 if any CISA KEV finding is active")
    p_scan.add_argument("--fail-on-vuln", action="store_true", help="Exit 3 if any unresolved advisory exists")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "init":
        return cmd_init(Path(args.out))

    if args.command == "scan":
        report, code = run_scan(
            target_dir=Path(args.target_dir),
            manifest_path=Path(args.manifest) if args.manifest else None,
            sbom_path=Path(args.sbom) if args.sbom else None,
            vex_path=Path(args.vex) if args.vex else None,
            out_dir=Path(args.out),
            offline=args.offline,
            fail_on_kev=args.fail_on_kev,
            fail_on_vuln=args.fail_on_vuln,
        )
        print(
            f"cra-dossier: {len(report.components)} components | "
            f"KEV/Art.14={len(report.kev_findings)} | "
            f"Action={len(report.action_findings)} | "
            f"VEX-suppressed={len(report.suppressed_findings)} | "
            f"Score={report.readiness_score}/100"
        )
        print(f"Artifacts written to: {Path(args.out).resolve()}")
        for warning in report.warnings:
            print(f"warning: {warning}", file=sys.stderr)
        return code

    parser.error("Unknown command")
    return 1
