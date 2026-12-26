"""Domain models for EU Cyber Resilience Act (CRA) compliance analysis."""

from __future__ import annotations

import dataclasses


@dataclasses.dataclass(frozen=True)
class Component:
    name: str
    version: str
    ecosystem: str
    purl: str
    scope: str = "required"
    license_id: str | None = None


@dataclasses.dataclass(frozen=True)
class Vulnerability:
    vuln_id: str
    aliases: tuple[str, ...] = ()
    summary: str = ""
    severity: str = "UNKNOWN"
    fixed_version: str | None = None
    in_kev: bool = False
    kev_due_date: str | None = None
    kev_ransomware: str | None = None


@dataclasses.dataclass(frozen=True)
class TriageFinding:
    component: Component
    vulnerability: Vulnerability
    category: str  # "ARTICLE_14_24H" | "ACTION_REQUIRED" | "SUPPRESSED_VEX"
    vex_status: str  # "affected" | "under_investigation" | "not_affected"
    vex_justification: str | None = None
    impact_statement: str | None = None


@dataclasses.dataclass(frozen=True)
class ProductManifest:
    product_name: str = "Unnamed Product"
    product_version: str = "0.1.0"
    manufacturer: str = "TODO: Manufacturer legal name"
    manufacturer_address: str = "TODO: Registered EU address"
    security_contact: str = "TODO: security@example.com"
    support_end_date: str = "TODO: YYYY-MM-DD (minimum 5 years recommended)"
    product_category: str = "default"


@dataclasses.dataclass
class ComplianceReport:
    manifest: ProductManifest
    components: list[Component]
    findings: list[TriageFinding]
    readiness_score: int
    generated_at: str
    sources_scanned: list[str] = dataclasses.field(default_factory=list)
    kev_catalog_version: str | None = None
    warnings: list[str] = dataclasses.field(default_factory=list)

    @property
    def kev_findings(self) -> list[TriageFinding]:
        return [f for f in self.findings if f.category == "ARTICLE_14_24H"]

    @property
    def action_findings(self) -> list[TriageFinding]:
        return [f for f in self.findings if f.category == "ACTION_REQUIRED"]

    @property
    def suppressed_findings(self) -> list[TriageFinding]:
        return [f for f in self.findings if f.category == "SUPPRESSED_VEX"]
