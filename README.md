# cra-dossier

[![CI](https://github.com/younesezzarouali/cra-dossier/actions/workflows/ci.yml/badge.svg)](https://github.com/younesezzarouali/cra-dossier/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](pyproject.toml)

Zero-dependency CLI and GitHub Action that turns software manifests or an existing SBOM into **EU Cyber Resilience Act (Regulation (EU) 2024/2847)** compliance artifacts in seconds.

## Why this exists

Since September 2026, **Article 14** of the EU CRA requires manufacturers to notify ENISA / national CSIRTs within **24 hours** when an actively exploited vulnerability affects a product distributed in the EU. Full CE marking and **Annex VII** technical documentation obligations apply in December 2027.

Existing tools either stop at a raw CVE dump (alert fatigue) or cost enterprise budgets:

| Tool | License / Cost | Generates Annex VII & Art. 14 draft | CISA KEV 24h triage | Zero-infra CI Action |
| --- | --- | --- | --- | --- |
| **cra-dossier** | MIT (open source) | Yes | Yes (OSV.dev + CISA KEV) | Yes (Python stdlib) |
| OWASP Dependency-Track | Free (self-hosted infra/ops) | No | Partial (requires setup) | No (server required) |
| sbomify | Free tier / ~$159-$199/mo | Partial (wizard) | Hub-based | Yes |
| CRACI | ~€1,999/mo flat | Build provenance only | Build-time focus | Runner replacement |
| Snyk Enterprise | Custom enterprise contract | No | Yes | Yes |

`cra-dossier` closes the gap for European SMEs, SaaS teams, and independent software vendors: **one command, zero pip dependencies, ready-to-archive artifacts.**

## What it generates

Every `scan` run outputs five deterministic files inside `--out` (default `./cra-output`):

1. `sbom.cdx.json` — machine-readable **CycloneDX 1.5** SBOM.
2. `vex.openvex.json` — **OpenVEX v0.2.0** exploitability statements (respects `.cra-vex.json` suppressions).
3. `ENISA_ARTICLE14_ALERT.md` — ready-to-file **24h early-warning / 72h notification draft** listing only actively exploited (CISA KEV) matches.
4. `ANNEX_VII_DOSSIER.md` — **Annex VII** technical documentation skeleton, Annex I checklist, and **Module A EU Declaration of Conformity** template.
5. `CRA_REPORT.json` — machine-readable summary for downstream dashboards or archiving.

Supported inputs: `pom.xml` (Maven, with `${property}` resolution; for BOM-managed parent projects like Spring Boot where `<version>` is omitted, pass `--sbom` from `cyclonedx-maven-plugin`), `package-lock.json` (npm v1/v2/v3), `requirements.txt` (PyPI), `go.mod` (Go), plus existing **CycloneDX** and **SPDX** JSON SBOMs.

## Quickstart (30 seconds)

```bash
# Install from GitHub (zero external dependencies)
pip install git+https://github.com/younesezzarouali/cra-dossier.git

# Try it on the bundled demo app
cra-dossier scan examples/demo-app --manifest examples/demo-app/cra.json --out cra-output

# Or initialize metadata inside your own repository
cra-dossier init --out cra.json
cra-dossier scan . --manifest cra.json --out cra-output --fail-on-kev

# Optional offline run (uses local KEV cache only)
cra-dossier scan . --manifest cra.json --offline --out cra-output
```

Exit codes: `0` clean, `2` when `--fail-on-kev` finds an actively exploited CISA KEV vulnerability, `3` when `--fail-on-vuln` finds unresolved advisories.

## GitHub Actions workflow

```yaml
name: EU CRA Gate
on:
  push:
    branches: [main]
  release:
    types: [published]

jobs:
  cra:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: younesezzarouali/cra-dossier@v0.1.0
        with:
          target-dir: "."
          manifest: "cra.json"
          output-dir: "cra-output"
          fail-on-kev: "true"
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: cra-compliance-dossier
          path: cra-output/
```

## Suppressing unreachable CVEs (`.cra-vex.json`)

```json
{
  "CVE-2024-12345": {
    "status": "not_affected",
    "justification": "vulnerable_code_not_in_execute_path",
    "impact_statement": "Affected optional parser is disabled in production builds."
  }
}
```

## Roadmap: Hosted Continuous Release Watch (Commercial Tier)

The CLI and GitHub Action stay MIT open source. A planned commercial tier (**79 € to 199 € HT/month** per GitHub organization, EU-hosted, billed via GitHub Marketplace or Polar.sh) will monitor **archived past releases** continuously so teams receive an alert within minutes when a newly exploited KEV CVE hits an older version still running in customer environments, with immutable 10-year audit trails and automated Article 14 filing logs.

Early access & questions: [ezzium.fr](https://ezzium.fr) · [Request early access](mailto:youness.ezzarouali@gmail.com?subject=CRA%20Release%20Watch%20Early%20Access)

## Legal disclaimer

`cra-dossier` accelerates technical documentation and vulnerability triage. Its outputs do not constitute legal advice and do not guarantee regulatory conformity without review by qualified counsel.
