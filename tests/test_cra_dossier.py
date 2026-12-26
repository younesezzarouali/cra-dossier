#!/opt/homebrew/bin/python3
"""Offline unit and end-to-end CLI tests for cra-dossier."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cra_dossier import cli, feeds, generators, parsers, triage  # noqa: E402
from cra_dossier.models import Component, ComplianceReport, ProductManifest, Vulnerability  # noqa: E402


class TestParsers(unittest.TestCase):
    def test_parse_pom_xml_resolves_properties(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <project xmlns="http://maven.apache.org/POM/4.0.0">
          <parent>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-parent</artifactId>
            <version>3.4.0</version>
          </parent>
          <properties>
            <kafka.version>3.9.0</kafka.version>
          </properties>
          <dependencies>
            <dependency>
              <groupId>org.apache.kafka</groupId>
              <artifactId>kafka-clients</artifactId>
              <version>${kafka.version}</version>
            </dependency>
            <dependency>
              <groupId>org.springframework.boot</groupId>
              <artifactId>spring-boot-starter-web</artifactId>
              <version>${project.parent.version}</version>
            </dependency>
            <dependency>
              <groupId>org.junit.jupiter</groupId>
              <artifactId>junit-jupiter</artifactId>
              <version>5.11.0</version>
              <scope>test</scope>
            </dependency>
          </dependencies>
        </project>
        """
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "pom.xml"
            p.write_text(xml, encoding="utf-8")
            comps = parsers.parse_pom_xml(p)
        purls = {c.purl: c for c in comps}
        self.assertIn("pkg:maven/org.apache.kafka/kafka-clients@3.9.0", purls)
        self.assertIn("pkg:maven/org.springframework.boot/spring-boot-starter-web@3.4.0", purls)
        self.assertEqual(purls["pkg:maven/org.junit.jupiter/junit-jupiter@5.11.0"].scope, "optional")

    def test_parse_package_lock_v3_and_scoped_pkg(self) -> None:
        lock = {
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo", "version": "1.0.0"},
                "node_modules/lodash": {"version": "4.17.20", "license": "MIT"},
                "node_modules/@types/node": {"version": "22.0.0", "dev": True},
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "package-lock.json"
            p.write_text(json.dumps(lock), encoding="utf-8")
            comps = parsers.parse_package_lock_json(p)
        by_name = {c.name: c for c in comps}
        self.assertEqual(by_name["lodash"].purl, "pkg:npm/lodash@4.17.20")
        self.assertEqual(by_name["lodash"].license_id, "MIT")
        self.assertEqual(by_name["@types/node"].scope, "optional")
        self.assertIn("%40types/node@22.0.0", by_name["@types/node"].purl)

    def test_parse_requirements_and_go_mod(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text("# comment\nrequests==2.31.0\nFlask>=3.0.0\n-r base.txt\n", encoding="utf-8")
            py_comps = parsers.parse_requirements_txt(req)
            self.assertEqual([c.purl for c in py_comps], ["pkg:pypi/requests@2.31.0", "pkg:pypi/flask@3.0.0"])

            gomod = Path(tmp) / "go.mod"
            gomod.write_text(
                "module example.com/app\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0 // indirect\n)\n",
                encoding="utf-8",
            )
            go_comps = parsers.parse_go_mod(gomod)
            self.assertEqual(go_comps[0].purl, "pkg:golang/github.com/gin-gonic/gin@v1.10.0")

    def test_parse_cyclonedx_and_spdx_sbom(self) -> None:
        cdx = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {
                    "name": "log4j-core",
                    "group": "org.apache.logging.log4j",
                    "version": "2.14.1",
                    "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                }
            ],
        }
        spdx = {
            "spdxVersion": "SPDX-2.3",
            "packages": [
                {
                    "name": "openssl",
                    "versionInfo": "3.0.2",
                    "externalRefs": [
                        {"referenceType": "purl", "referenceLocator": "pkg:deb/debian/openssl@3.0.2"}
                    ],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            cdx_path = Path(tmp) / "sbom.cdx.json"
            cdx_path.write_text(json.dumps(cdx), encoding="utf-8")
            spdx_path = Path(tmp) / "sbom.spdx.json"
            spdx_path.write_text(json.dumps(spdx), encoding="utf-8")
            self.assertEqual(len(parsers.parse_cyclonedx_json(cdx_path)), 1)
            self.assertEqual(parsers.parse_spdx_json(spdx_path)[0].name, "openssl")


class TestTriageAndGenerators(unittest.TestCase):
    def test_triage_kev_action_and_vex_suppression(self) -> None:
        c1 = Component("log4j-core", "2.14.1", "Maven", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
        c2 = Component("lodash", "4.17.20", "npm", "pkg:npm/lodash@4.17.20")
        c3 = Component("urllib3", "1.26.4", "PyPI", "pkg:pypi/urllib3@1.26.4")

        vulns = {
            c1.purl: [Vulnerability("GHSA-jfh8-c2jp-5v3q", ("CVE-2021-44228",), "RCE", "CRITICAL", "2.17.0")],
            c2.purl: [Vulnerability("GHSA-35jh-r3h4-6jhm", ("CVE-2021-23337",), "Command injection", "HIGH", "4.17.21")],
            c3.purl: [Vulnerability("GHSA-q2q7-5pp4-w6pg", ("CVE-2021-33503",), "ReDoS", "HIGH", "1.26.5")],
        }
        kev_index = {"CVE-2021-44228": {"cveID": "CVE-2021-44228", "dueDate": "2021-12-24", "knownRansomwareCampaignUse": "Known"}}
        vex_rules = {"CVE-2021-33503": {"status": "not_affected", "justification": "vulnerable_code_not_in_execute_path"}}
        manifest = ProductManifest("demo-app", "1.0.0", "EZZIUM SAS", "Colombes", "sec@ezzium.fr", "2031-12-31")

        findings, score = triage.triage_findings([c1, c2, c3], vulns, kev_index, vex_rules, manifest)
        self.assertEqual([f.category for f in findings], ["ARTICLE_14_24H", "ACTION_REQUIRED", "SUPPRESSED_VEX"])
        self.assertEqual(score, 57)  # 100 - 35 (KEV) - 8 (ACTION)

        report = ComplianceReport(manifest, [c1, c2, c3], findings, score, "2026-12-26T16:00:00+00:00", ["pom.xml"], "2026.12.26")
        cdx = generators.generate_cyclonedx_sbom(report)
        self.assertEqual(cdx["bomFormat"], "CycloneDX")
        self.assertEqual(cdx["specVersion"], "1.5")
        self.assertEqual(len(cdx["components"]), 3)

        vex = generators.generate_openvex(report)
        self.assertEqual(vex["@context"], "https://openvex.dev/ns/v0.2.0")
        self.assertEqual(len(vex["statements"]), 3)

        alert = generators.generate_enisa_article14_draft(report)
        self.assertIn("URGENT: 24-Hour Early Warning Required", alert)
        self.assertIn("CVE-2021-44228", alert)

        dossier = generators.generate_annex_vii_dossier(report)
        self.assertIn("EU CRA Technical Documentation (Annex VII)", dossier)
        self.assertIn("Module A", dossier)

    def test_clean_article14_draft_when_no_kev(self) -> None:
        manifest = ProductManifest("clean-api", "2.0.0", "EZZIUM SAS", "Colombes", "sec@ezzium.fr", "2031-12-31")
        report = ComplianceReport(manifest, [], [], 85, "2026-12-26T16:00:00+00:00", [], "2026.12.26")
        alert = generators.generate_enisa_article14_draft(report)
        self.assertIn("No actively exploited (KEV) vulnerability detected", alert)


class TestEndToEndCLI(unittest.TestCase):
    def test_init_and_scan_with_mocked_feeds_exits_2_on_kev(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_path = root / "cra.json"
            self.assertEqual(cli.cmd_init(manifest_path), 0)
            (root / "requirements.txt").write_text("log4j-demo==1.0.0\n", encoding="utf-8")

            out_dir = root / "out"
            kev_cache = root / "cache"
            kev_payload = {
                "catalogVersion": "2026.12.26",
                "vulnerabilities": [{"cveID": "CVE-2025-99999", "shortDescription": "Demo KEV"}],
            }

            def fake_post(url: str, payload: dict) -> dict:
                return {"results": [{"vulns": [{"id": "CVE-2025-99999"}]}]}

            def fake_get(url: str) -> dict:
                return {"id": "CVE-2025-99999", "aliases": [], "summary": "Demo actively exploited bug", "affected": []}

            report, code = cli.run_scan(
                target_dir=root,
                manifest_path=manifest_path,
                out_dir=out_dir,
                cache_dir=kev_cache,
                fail_on_kev=True,
                kev_fetcher=lambda _u: kev_payload,
                osv_poster=fake_post,
                osv_fetcher=fake_get,
            )
            self.assertEqual(code, 2)
            self.assertEqual(len(report.kev_findings), 1)
            for fname in (
                "sbom.cdx.json",
                "vex.openvex.json",
                "ENISA_ARTICLE14_ALERT.md",
                "ANNEX_VII_DOSSIER.md",
                "CRA_REPORT.json",
            ):
                self.assertTrue((out_dir / fname).is_file(), f"Missing {fname}")

    def test_offline_scan_without_cache_graceful(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text("requests==2.32.0\n", encoding="utf-8")
            report, code = cli.run_scan(
                target_dir=root,
                out_dir=root / "out",
                cache_dir=root / "empty-cache",
                offline=True,
                fail_on_kev=True,
            )
            self.assertEqual(code, 0)
            self.assertEqual(len(report.components), 1)
            self.assertTrue(any("Offline" in w for w in report.warnings))

    def test_kev_cache_read_reuses_fresh_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp)
            called = {"count": 0}

            def fetcher(_u: str) -> dict:
                called["count"] += 1
                return {"catalogVersion": "v1", "vulnerabilities": [{"cveID": "CVE-2024-0001"}]}

            idx1, ver1, _ = feeds.load_cisa_kev(cache_dir, ttl_hours=6, fetcher=fetcher)
            idx2, ver2, _ = feeds.load_cisa_kev(cache_dir, ttl_hours=6, fetcher=fetcher)
            self.assertEqual(called["count"], 1)
            self.assertIn("CVE-2024-0001", idx1)
            self.assertIn("CVE-2024-0001", idx2)
            self.assertEqual(ver1, ver2)


if __name__ == "__main__":
    unittest.main()
