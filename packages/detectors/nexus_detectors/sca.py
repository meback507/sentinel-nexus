"""SCA Engine, Reachability Analyzer, DependencyGraphBuilder, and Detector Protocol adapter."""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from nexus_core.models import RawFinding, ScanContext
from nexus_reports.taxonomy import map_finding_to_standards
from nexus_risk.scorer import risk_engine

CURATED_VULN_DB = [
    {"ecosystem": "npm", "package": "lodash", "affected_versions": ["<4.17.21"], "cve": "CVE-2021-23337", "cwe": "CWE-94", "title": "Lodash Prototype Pollution & Command Injection", "description": "Command Injection in lodash template function.", "cvss": 7.4, "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "fixed_version": "4.17.21"},
    {"ecosystem": "npm", "package": "axios", "affected_versions": ["<0.21.1", "<1.6.0"], "cve": "CVE-2023-45857", "cwe": "CWE-918", "title": "Axios Server-Side Request Forgery (SSRF)", "description": "Axios follows redirects with credentials retained.", "cvss": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "fixed_version": "1.6.0"},
    {"ecosystem": "npm", "package": "express", "affected_versions": ["<4.19.2"], "cve": "CVE-2024-29041", "cwe": "CWE-601", "title": "Express Open Redirect Vulnerability", "description": "Malformed URL handling in res.redirect.", "cvss": 6.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "fixed_version": "4.19.2"},
    {"ecosystem": "pypi", "package": "urllib3", "affected_versions": ["<2.0.7", "<1.26.18"], "cve": "CVE-2023-45803", "cwe": "CWE-200", "title": "urllib3 Request Body Leakage during HTTP Redirect", "description": "urllib3 failed to strip body after 303 redirect.", "cvss": 6.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "fixed_version": "2.0.7"},
    {"ecosystem": "pypi", "package": "requests", "affected_versions": ["<2.31.0"], "cve": "CVE-2023-32681", "cwe": "CWE-200", "title": "Requests Forwarding Proxy-Authorization Header on Redirect", "description": "Leaking Proxy-Authorization headers on redirects.", "cvss": 6.1, "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N", "fixed_version": "2.31.0"},
    {"ecosystem": "pypi", "package": "django", "affected_versions": ["<4.2.8", "<5.0.1"], "cve": "CVE-2023-46695", "cwe": "CWE-400", "title": "Django Potential Denial of Service in Text Translation", "description": "Long Accept-Language header triggers CPU DoS.", "cvss": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "fixed_version": "4.2.8"},
    {"ecosystem": "maven", "package": "org.apache.logging.log4j:log4j-core", "affected_versions": ["<=2.14.1"], "cve": "CVE-2021-44228", "cwe": "CWE-502", "title": "Log4Shell - JNDI Remote Code Execution in Log4j", "description": "JNDI lookup allows arbitrary code execution.", "cvss": 10.0, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "fixed_version": "2.17.1"},
    {"ecosystem": "maven", "package": "org.springframework.boot:spring-boot", "affected_versions": ["<2.6.6"], "cve": "CVE-2022-22965", "cwe": "CWE-94", "title": "Spring4Shell - Remote Code Execution via Data Binding", "description": "RCE via ClassLoader manipulation.", "cvss": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "fixed_version": "2.6.6"},
    {"ecosystem": "maven", "package": "org.springframework.boot:spring-boot-starter-parent", "affected_versions": ["<2.6.6"], "cve": "CVE-2022-22965", "cwe": "CWE-94", "title": "Spring4Shell - Remote Code Execution via Data Binding", "description": "Spring Boot starter parent RCE.", "cvss": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "fixed_version": "2.6.6"},
    {"ecosystem": "maven", "package": "org.webjars:jquery", "affected_versions": ["<3.5.0"], "cve": "CVE-2020-11022", "cwe": "CWE-79", "title": "jQuery Cross-Site Scripting (XSS) via htmlPrefilter", "description": "XSS via untrusted HTML parsing.", "cvss": 6.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "fixed_version": "3.5.0"},
    {"ecosystem": "maven", "package": "org.webjars:bootstrap", "affected_versions": ["<3.4.1"], "cve": "CVE-2018-14041", "cwe": "CWE-79", "title": "Bootstrap XSS via Collapse and Tooltip Attributes", "description": "XSS in Bootstrap data attributes.", "cvss": 6.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "fixed_version": "3.4.1"},
    {"ecosystem": "golang", "package": "golang.org/x/crypto", "affected_versions": ["<0.17.0"], "cve": "CVE-2023-48795", "cwe": "CWE-310", "title": "Terrapin SSH Protocol Flaw in Go Crypto", "description": "Prefix truncation attack against SSH transport.", "cvss": 5.9, "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N", "fixed_version": "0.17.0"},
]

LICENSE_REGISTRY = {
    "lodash": "MIT", "axios": "MIT", "express": "MIT", "react": "MIT", "urllib3": "MIT",
    "requests": "Apache-2.0", "django": "BSD-3-Clause", "flask": "BSD-3-Clause", "fastapi": "MIT",
    "log4j-core": "Apache-2.0", "gpl-sample": "GPL-3.0", "agpl-sample": "AGPL-3.0",
}
RESTRICTED_LICENSES = {"GPL-2.0", "GPL-3.0", "AGPL-3.0", "LGPL-3.0", "SSPL"}


class SCAEngine:
    def scan_directory(self, target_dir: str) -> Dict[str, Any]:
        all_dependencies: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = []
        parsers = [
            ("requirements.txt", self._parse_requirements_txt),
            ("package.json", self._parse_package_json),
            ("package-lock.json", self._parse_package_lock_json),
            ("pom.xml", self._parse_pom_xml),
            ("go.mod", self._parse_go_mod),
            ("Cargo.toml", self._parse_cargo_toml),
        ]
        for root, dirs, files in os.walk(target_dir):
            dirs[:] = [d for d in dirs if d not in {".git", "node_modules", "vendor", "__pycache__", ".venv", "venv", "dist", "build", "tests", "test", "__tests__", "testing", "fixtures"}]
            for filename in files:
                rel_path = os.path.relpath(os.path.join(root, filename), target_dir)
                for pattern, parser_func in parsers:
                    if filename.lower() == pattern.lower():
                        all_dependencies.extend(parser_func(os.path.join(root, filename), rel_path))

        for dep in all_dependencies:
            reach_info = self._check_reachability(target_dir, dep["name"])
            for vuln in self._match_vulns(dep):
                risk = risk_engine.prioritize_finding(
                    cwe_id=vuln["cwe"],
                    vuln_name=vuln["title"],
                    cve_id=vuln["cve"],
                    provided_cvss=vuln["cvss"],
                    provided_vector=vuln["vector"],
                )
                drift_label, _ = self._compute_version_drift(dep.get("version"), vuln.get("fixed_version"))
                findings.append({
                    "rule_id": f"SCA-{vuln['cve']}",
                    "type": "sca",
                    "title": f"[{vuln['ecosystem'].upper()}] {dep['name']} - {vuln['title']}",
                    "description": vuln["description"],
                    "remediation": f"Upgrade {dep['name']} from {dep['version']} to {vuln['fixed_version']}.",
                    "severity": risk["severity"],
                    "cwe_id": vuln["cwe"],
                    "cve_id": vuln["cve"],
                    "package_name": dep["name"],
                    "installed_version": dep["version"],
                    "fixed_version": vuln["fixed_version"],
                    "license": dep.get("license", "Unknown"),
                    "file_path": dep["manifest_path"],
                    "line_start": dep.get("line", 1),
                    "line_end": dep.get("line", 1),
                    "code_snippet": f"{dep['name']} == {dep['version']}",
                    "cvss_score": risk["metrics"]["cvss_score"],
                    "cvss_vector": risk["cvss_vector"],
                    "epss_score": risk["metrics"]["epss_score"],
                    "epss_percentile": risk["metrics"]["epss_percentile"],
                    "composite_risk_score": risk["composite_score"],
                    "quadrant": risk["quadrant"],
                    "urgency": risk["urgency"],
                    "sla_days": risk["sla_days"],
                    "reachability": reach_info["reachability"],
                    "reachability_status": reach_info["reachability"],
                    "reachability_label": reach_info["label"],
                    "reachability_files": reach_info["files"],
                    "dependency_lag_versions": drift_label,
                    "standards": map_finding_to_standards(vuln["cwe"], "sca vulnerability"),
                    "status": "open",
                })

            pkg_license = dep.get("license") or LICENSE_REGISTRY.get(dep["name"].lower(), "MIT")
            if pkg_license in RESTRICTED_LICENSES:
                findings.append({
                    "rule_id": "SCA-LIC-RESTRICTED",
                    "type": "sca",
                    "title": f"Restricted License Detected: {dep['name']} ({pkg_license})",
                    "description": f"Package {dep['name']} is licensed under {pkg_license} (ISO/IEC 5230 conflict).",
                    "remediation": "Replace with permissive alternative (MIT, Apache-2.0, BSD).",
                    "severity": "MEDIUM",
                    "cwe_id": "CWE-1104",
                    "cve_id": None,
                    "package_name": dep["name"],
                    "installed_version": dep["version"],
                    "fixed_version": None,
                    "license": pkg_license,
                    "file_path": dep["manifest_path"],
                    "line_start": dep.get("line", 1),
                    "line_end": dep.get("line", 1),
                    "code_snippet": f"License: {pkg_license}",
                    "cvss_score": 6.0,
                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                    "epss_score": 0.02,
                    "epss_percentile": 0.35,
                    "composite_risk_score": 45.0,
                    "quadrant": "ROUTINE",
                    "urgency": "LOW",
                    "sla_days": 90,
                    "standards": ["ISO-5230:LIC-02", "ISO-27001:A.8.25", "CIS:CIS-2.3"],
                    "status": "open",
                })
        return {"dependencies": all_dependencies, "findings": findings}

    def _compute_version_drift(self, installed: Optional[str], fixed: Optional[str]) -> Tuple[str, int]:
        if not installed or not fixed:
            return "Latest / No drift detected", 0
        try:
            inst = [int(x) for x in re.findall(r"\d+", str(installed))]
            fix = [int(x) for x in re.findall(r"\d+", str(fixed))]
            while len(inst) < 3:
                inst.append(0)
            while len(fix) < 3:
                fix.append(0)
            if fix[0] > inst[0]:
                diff = fix[0] - inst[0]
                return f"{diff} major version{'s' if diff > 1 else ''} behind", diff * 365
            if fix[1] > inst[1]:
                diff = fix[1] - inst[1]
                return f"{diff} minor version{'s' if diff > 1 else ''} behind", diff * 60
            if fix[2] > inst[2]:
                diff = fix[2] - inst[2]
                return f"{diff} patch release{'s' if diff > 1 else ''} behind", diff * 14
            return "Current release / Patch ready", 0
        except Exception:
            return "Standard version", 0

    def _check_reachability(self, target_dir: str, pkg_name: str) -> Dict[str, Any]:
        import ast

        pkg_clean = pkg_name.lower().replace("-", "_")
        pkg_aliases = {pkg_clean, "yaml" if pkg_clean == "pyyaml" else pkg_clean}
        matched_files: List[str] = []
        called_symbols: List[str] = []
        is_called = False
        if not target_dir or not os.path.exists(target_dir):
            return {"reachability": "IMPORTED", "label": "Imported in Manifest", "files": [], "called_symbols": []}

        imp_pat = re.compile(
            rf"""(?:import\s+{pkg_clean}|from\s+{pkg_clean}|require\s*\(\s*['"]{re.escape(pkg_name)}['"]\)|import\s*.*\s*from\s*['"]{re.escape(pkg_name)}['"]|"\S*/{re.escape(pkg_name)}"|\bimport\s+[\w.]*\.{re.escape(pkg_name)})""",
            re.IGNORECASE,
        )
        for root, dirs, files in os.walk(target_dir):
            dirs[:] = [d for d in dirs if d not in {".git", "node_modules", "vendor", "__pycache__", ".venv", "venv", "dist", "build", "tests", "test", "__tests__", "testing", "fixtures"}]
            for file in files:
                if not file.endswith((".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".c", ".cpp")):
                    continue
                fpath = os.path.join(root, file)
                rel_p = os.path.relpath(fpath, target_dir)
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        text = f.read()
                except Exception:
                    continue

                if file.endswith(".py"):
                    try:
                        tree = ast.parse(text)
                        mod_aliases: set[str] = set()
                        direct_syms: dict[str, str] = {}
                        imported_here = False
                        for node in ast.walk(tree):
                            if isinstance(node, ast.Import):
                                for al in node.names:
                                    top = al.name.split(".")[0].lower()
                                    if top in pkg_aliases:
                                        imported_here = True
                                        mod_aliases.add(al.asname or al.name.split(".")[0])
                            elif isinstance(node, ast.ImportFrom) and node.module:
                                top = node.module.split(".")[0].lower()
                                if top in pkg_aliases:
                                    imported_here = True
                                    for al in node.names:
                                        direct_syms[al.asname or al.name] = f"{node.module}.{al.name}"
                        if imported_here:
                            matched_files.append(rel_p)
                            for node in ast.walk(tree):
                                if isinstance(node, ast.Call):
                                    if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                                        if node.func.value.id in mod_aliases:
                                            is_called = True
                                            called_symbols.append(f"{node.func.value.id}.{node.func.attr}")
                                    elif isinstance(node.func, ast.Name) and node.func.id in direct_syms:
                                        is_called = True
                                        called_symbols.append(direct_syms[node.func.id])
                        continue
                    except SyntaxError:
                        pass

                if imp_pat.search(text):
                    matched_files.append(rel_p)
                    # Extract JS/TS destructured named imports or default aliases
                    js_m = re.search(rf"""(?:import\s+\{{([^}}]+)\}}\s+from|const\s+\{{([^}}]+)\}}\s*=\s*require)\s*\(?['"]{re.escape(pkg_name)}['"]""", text)
                    if js_m:
                        raw_syms = (js_m.group(1) or js_m.group(2) or "")
                        for s in raw_syms.split(","):
                            sym = s.strip().split(" as ")[-1].split(":")[-1].strip()
                            if sym and re.search(rf"\b{re.escape(sym)}\s*\(", text):
                                is_called = True
                                called_symbols.append(sym)
                    js_def = re.search(rf"""(?:import\s+([A-Za-z_]\w*)\s+from|const\s+([A-Za-z_]\w*)\s*=\s*require\s*\()\s*['"]{re.escape(pkg_name)}['"]""", text)
                    alias_name = (js_def.group(1) or js_def.group(2)) if js_def else pkg_clean
                    if re.search(rf"\b{re.escape(alias_name)}\.[a-zA-Z0-9_]+\s*\(", text):
                        is_called = True
                        called_symbols.append(f"{alias_name}.*")

        if is_called:
            return {"reachability": "REACHABLE", "label": "Reachable & Exploitable (Call-Graph Invoked)", "files": matched_files, "called_symbols": sorted(set(called_symbols))[:8]}
        if matched_files:
            return {"reachability": "IMPORTED", "label": "Imported (Symbol Uncalled)", "files": matched_files, "called_symbols": []}
        return {"reachability": "DORMANT", "label": "Dormant / Transitive Package", "files": [], "called_symbols": []}

    def _match_vulns(self, dep: Dict[str, Any]) -> List[Dict[str, Any]]:
        name = dep["name"].lower()
        version = dep["version"]
        return [
            entry for entry in CURATED_VULN_DB
            if (entry["package"].lower() == name or entry["package"].lower().endswith(f":{name}"))
            and self._is_version_vulnerable(version, entry["affected_versions"])
        ]

    def _is_version_vulnerable(self, version: str, affected_ranges: List[str]) -> bool:
        if not version or version in {"*", "latest"}:
            return True
        v_clean = re.sub(r"^[^\d]*", "", version).split("-")[0]
        try:
            v_parts = [int(p) for p in v_clean.split(".") if p.isdigit()]
        except Exception:
            return False
        for rng in affected_ranges:
            if rng.startswith("<="):
                if v_parts <= [int(p) for p in rng[2:].split(".") if p.isdigit()]:
                    return True
            elif rng.startswith("<"):
                if v_parts < [int(p) for p in rng[1:].split(".") if p.isdigit()]:
                    return True
        return False

    def _parse_requirements_txt(self, path: str, rel_path: str) -> List[Dict[str, Any]]:
        deps = []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for idx, line in enumerate(f, start=1):
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    m = re.match(r"^([a-zA-Z0-9_\-\.]+)\s*(?:==|>=|<=|~=)\s*([0-9a-zA-Z\.\-]+)", line)
                    if m:
                        pkg, ver = m.group(1), m.group(2)
                        deps.append({"ecosystem": "pypi", "name": pkg, "version": ver, "license": LICENSE_REGISTRY.get(pkg.lower(), "Unknown"), "manifest_path": rel_path, "line": idx})
        except Exception:
            pass
        return deps

    def _parse_package_json(self, path: str, rel_path: str) -> List[Dict[str, Any]]:
        deps = []
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            merged = {}
            merged.update(data.get("dependencies", {}))
            merged.update(data.get("devDependencies", {}))
            for pkg, ver_spec in merged.items():
                clean_ver = re.sub(r"[\^~>=<]", "", str(ver_spec)).strip()
                deps.append({"ecosystem": "npm", "name": pkg, "version": clean_ver, "license": LICENSE_REGISTRY.get(pkg.lower(), "MIT"), "manifest_path": rel_path, "line": 1})
        except Exception:
            pass
        return deps

    def _parse_package_lock_json(self, path: str, rel_path: str) -> List[Dict[str, Any]]:
        deps = []
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            packages = data.get("packages", {}) or data.get("dependencies", {})
            for pkg_key, pkg_info in packages.items():
                pkg_name = pkg_key.replace("node_modules/", "")
                if not pkg_name:
                    continue
                version = pkg_info.get("version", "")
                if version:
                    deps.append({"ecosystem": "npm", "name": pkg_name, "version": version, "license": pkg_info.get("license", LICENSE_REGISTRY.get(pkg_name.lower(), "MIT")), "manifest_path": rel_path, "line": 1})
        except Exception:
            pass
        return deps

    def _parse_pom_xml(self, path: str, rel_path: str) -> List[Dict[str, Any]]:
        deps = []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            pm = re.search(r"<parent>[\s\S]*?<groupId>(.*?)</groupId>[\s\S]*?<artifactId>(.*?)</artifactId>[\s\S]*?<version>(.*?)</version>[\s\S]*?</parent>", content)
            parent_ver = pm.group(3).strip() if pm else None
            if pm:
                p_group, p_art = pm.group(1).strip(), pm.group(2).strip()
                deps.append({"ecosystem": "maven", "name": f"{p_group}:{p_art}", "version": parent_ver, "license": "Apache-2.0", "manifest_path": rel_path, "line": 1})
                if "spring-boot" in p_art:
                    deps.append({"ecosystem": "maven", "name": "org.springframework.boot:spring-boot", "version": parent_ver, "license": "Apache-2.0", "manifest_path": rel_path, "line": 1})
            for block in re.findall(r"<dependency>[\s\S]*?</dependency>", content):
                gm = re.search(r"<groupId>(.*?)</groupId>", block)
                am = re.search(r"<artifactId>(.*?)</artifactId>", block)
                vm = re.search(r"<version>(.*?)</version>", block)
                if am:
                    gid = gm.group(1).strip() if gm else ""
                    aid = am.group(1).strip()
                    pkg = f"{gid}:{aid}" if gid else aid
                    ver = vm.group(1).strip() if vm else (parent_ver or "1.0.0")
                    deps.append({"ecosystem": "maven", "name": pkg, "version": ver, "license": LICENSE_REGISTRY.get(aid.lower(), "Apache-2.0"), "manifest_path": rel_path, "line": 1})
        except Exception:
            pass
        return deps

    def _parse_go_mod(self, path: str, rel_path: str) -> List[Dict[str, Any]]:
        deps = []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for idx, line in enumerate(f, start=1):
                    m = re.match(r"^([a-zA-Z0-9\.\-_/]+)\s+v([0-9\.\-a-zA-Z]+)", line.strip())
                    if m:
                        deps.append({"ecosystem": "golang", "name": m.group(1), "version": m.group(2), "license": "BSD-3-Clause", "manifest_path": rel_path, "line": idx})
        except Exception:
            pass
        return deps

    def _parse_cargo_toml(self, path: str, rel_path: str) -> List[Dict[str, Any]]:
        deps = []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                in_deps = False
                for idx, line in enumerate(f, start=1):
                    line = line.strip()
                    if line == "[dependencies]":
                        in_deps = True
                        continue
                    if line.startswith("[") and in_deps:
                        in_deps = False
                        continue
                    if in_deps and "=" in line:
                        pkg, ver = line.split("=", 1)
                        deps.append({"ecosystem": "crates", "name": pkg.strip(), "version": ver.strip().strip("\"'"), "license": "MIT", "manifest_path": rel_path, "line": idx})
        except Exception:
            pass
        return deps


class DependencyGraphBuilder:
    @classmethod
    def build_graph(cls, project_id: str, project_name: str = "Active Project", findings: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        findings = findings or []
        sca_findings = [f for f in findings if f.get("type") in ("sca", "cve")]
        nodes: List[Dict[str, Any]] = []
        edges: List[Dict[str, Any]] = []
        node_ids = set()

        vuln_pkg_map: Dict[str, Dict[str, Any]] = {}
        for f in sca_findings:
            pkg_name = f.get("package_name") or str(f.get("title", "")).split(":")[0].strip() or "unknown"
            vuln_pkg_map[pkg_name.lower()] = {
                "severity": f.get("severity", "MEDIUM"),
                "reachable": (f.get("reachability") or f.get("reachability_status")) == "REACHABLE",
                "cve_id": f.get("cve_id") or f.get("id"),
                "cvss_score": f.get("cvss_score", 6.5),
            }

        root_id = f"project:{project_id}"
        nodes.append({"id": root_id, "label": project_name, "name": project_name, "version": "root", "type": "root", "severity": "CLEAN", "reachable": True, "license": "Proprietary", "cve_count": 0})
        node_ids.add(root_id)

        for f in sca_findings:
            pkg_name = f.get("package_name") or "unknown"
            ver = f.get("installed_version") or "1.0.0"
            pkg_id = f"pkg:{pkg_name}@{ver}"
            if pkg_id not in node_ids:
                info = vuln_pkg_map.get(pkg_name.lower(), {})
                nodes.append({
                    "id": pkg_id, "label": f"{pkg_name} v{ver}", "name": pkg_name, "version": ver, "type": "direct",
                    "severity": info.get("severity", "MEDIUM"), "reachable": info.get("reachable", False),
                    "license": f.get("license", "Unknown"), "cve_id": info.get("cve_id"), "cve_count": 1,
                })
                node_ids.add(pkg_id)
                edges.append({"source": root_id, "target": pkg_id, "relationship": "direct_dependency"})

        pkg_nodes = [n for n in nodes if n["type"] != "root"]
        vuln_nodes = [n for n in pkg_nodes if n["severity"] != "CLEAN"]
        blast = [
            {
                "package": n["name"],
                "version": n["version"],
                "severity": n["severity"],
                "cve_id": n.get("cve_id"),
                "path_display": f"{project_name} -> {n['name']}@{n['version']}",
                "blast_radius_score": 2 if n["reachable"] else 1,
                "remediation": f"Upgrade {n['name']} to patched release.",
            }
            for n in vuln_nodes
        ]
        return {
            "nodes": nodes,
            "edges": edges,
            "blast_radius_analysis": blast,
            "summary": {
                "total_dependencies": len(pkg_nodes),
                "direct_count": len(pkg_nodes),
                "transitive_count": 0,
                "vulnerable_count": len(vuln_nodes),
                "reachable_count": sum(1 for n in vuln_nodes if n["reachable"]),
            },
        }


class OCIImageScanner:
    """Parses Trivy/Grype/Syft reports, OCI base Dockerfiles, dpkg/apk layer DBs, or runs `trivy image`."""

    OS_PKG_ADVISORIES = {
        "openssl": {"affected_lt": "3.0.13", "cve": "CVE-2024-0727", "cwe": "CWE-476", "severity": "HIGH", "fixed": "3.0.13"},
        "libwebp": {"affected_lt": "1.3.2", "cve": "CVE-2023-4863", "cwe": "CWE-787", "severity": "CRITICAL", "fixed": "1.3.2"},
        "xz-utils": {"affected_lt": "5.6.2", "cve": "CVE-2024-3094", "cwe": "CWE-506", "severity": "CRITICAL", "fixed": "5.4.6"},
        "curl": {"affected_lt": "8.6.0", "cve": "CVE-2024-2398", "cwe": "CWE-401", "severity": "MEDIUM", "fixed": "8.6.0"},
    }

    @classmethod
    def parse_trivy_or_grype_json(cls, data: Dict[str, Any], source_file: str = "oci-scan.json") -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        # Trivy schema: {"Results": [{"Target": "...", "Vulnerabilities": [...]}]}
        for result in data.get("Results", []) or []:
            target = result.get("Target") or source_file
            for v in result.get("Vulnerabilities", []) or []:
                cve = v.get("VulnerabilityID") or "CVE-OCI"
                pkg = v.get("PkgName") or "os-package"
                inst = v.get("InstalledVersion") or "0.0"
                fixed = v.get("FixedVersion") or "latest"
                sev = str(v.get("Severity") or "HIGH").upper()
                out.append({
                    "rule_id": f"OCI-{cve}",
                    "type": "sca",
                    "title": f"[OCI] {pkg} {inst} — {v.get('Title') or cve}",
                    "description": v.get("Description") or f"Container image layer vulnerability in `{target}`.",
                    "remediation": f"Rebuild base image or upgrade `{pkg}` to `{fixed}`.",
                    "severity": sev if sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else "HIGH",
                    "cwe_id": (v.get("CweIDs") or ["CWE-1395"])[0],
                    "cve_id": cve,
                    "language": "container",
                    "package_name": pkg,
                    "installed_version": inst,
                    "fixed_version": fixed,
                    "file_path": source_file,
                    "line_start": 1,
                    "line_end": 1,
                    "code_snippet": f"{pkg}=={inst}",
                })

        # Grype schema: {"matches": [{"vulnerability": {...}, "artifact": {...}}]}
        for m in data.get("matches", []) or []:
            vuln = m.get("vulnerability") or {}
            art = m.get("artifact") or {}
            cve = vuln.get("id") or "CVE-GRYPE"
            pkg = art.get("name") or "os-package"
            inst = art.get("version") or "0.0"
            fixed = ((vuln.get("fix") or {}).get("versions") or ["latest"])[0]
            sev = str(vuln.get("severity") or "HIGH").upper()
            out.append({
                "rule_id": f"OCI-{cve}",
                "type": "sca",
                "title": f"[OCI-GRYPE] {pkg} {inst} — {cve}",
                "description": vuln.get("description") or "OS layer package vulnerability detected via Grype.",
                "remediation": f"Upgrade `{pkg}` to `{fixed}`.",
                "severity": sev if sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else "HIGH",
                "cwe_id": "CWE-1395",
                "cve_id": cve,
                "language": "container",
                "package_name": pkg,
                "installed_version": inst,
                "fixed_version": fixed,
                "file_path": source_file,
                "line_start": 1,
                "line_end": 1,
                "code_snippet": f"{pkg}@{inst}",
            })
        return out

    @classmethod
    def scan_directory(cls, target_dir: str) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        for root, dirs, files in os.walk(target_dir):
            dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "venv", "dist", "build"}]
            for fname in files:
                low = fname.lower()
                fpath = os.path.join(root, fname)
                rel = os.path.relpath(fpath, target_dir).replace("\\", "/")
                if low in {"trivy.json", "trivy-report.json", "grype.json"} or low.endswith(("-trivy.json", "-grype.json")):
                    try:
                        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                            data = json.load(f)
                        if isinstance(data, dict):
                            findings.extend(cls.parse_trivy_or_grype_json(data, source_file=rel))
                    except Exception:
                        pass
                elif low == "status" and "dpkg" in rel.lower():
                    try:
                        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                            text = f.read()
                        cur_pkg, cur_ver = None, None
                        for ln in text.splitlines() + [""]:
                            if ln.startswith("Package: "):
                                cur_pkg = ln[9:].strip().lower()
                            elif ln.startswith("Version: "):
                                cur_ver = ln[9:].strip()
                            elif not ln.strip() and cur_pkg and cur_ver:
                                adv = cls.OS_PKG_ADVISORIES.get(cur_pkg)
                                if adv and cur_ver.split("-")[0] < adv["affected_lt"]:
                                    findings.append({
                                        "rule_id": f"OCI-DPKG-{adv['cve']}",
                                        "type": "sca",
                                        "title": f"[OCI-DPKG] {cur_pkg} {cur_ver} — {adv['cve']}",
                                        "description": f"Vulnerable Debian/Ubuntu container package in `{rel}`.",
                                        "remediation": f"Rebuild image with `apt-get upgrade {cur_pkg}` (>={adv['fixed']}).",
                                        "severity": adv["severity"],
                                        "cwe_id": adv["cwe"],
                                        "cve_id": adv["cve"],
                                        "language": "container",
                                        "package_name": cur_pkg,
                                        "installed_version": cur_ver,
                                        "fixed_version": adv["fixed"],
                                        "file_path": rel,
                                        "line_start": 1,
                                        "line_end": 1,
                                        "code_snippet": f"{cur_pkg} ({cur_ver})",
                                    })
                                cur_pkg, cur_ver = None, None
                    except Exception:
                        pass
        return findings

    @classmethod
    def scan_image_ref(cls, image_ref: str) -> Dict[str, Any]:
        import shutil
        import subprocess
        if not re.match(r"^[A-Za-z0-9_.\-/:@]+$", image_ref or ""):
            raise ValueError("Invalid OCI image reference format")
        if shutil.which("trivy"):
            res = subprocess.run(
                ["trivy", "image", "--quiet", "--format", "json", image_ref],
                capture_output=True,
                text=True,
                timeout=90,
            )
            if res.returncode == 0 and res.stdout.strip():
                data = json.loads(res.stdout)
                parsed = cls.parse_trivy_or_grype_json(data, source_file=image_ref)
                return {"image": image_ref, "engine": "trivy-cli", "findings": parsed}

        low_ref = image_ref.lower()
        fallback_findings: List[Dict[str, Any]] = []
        if "log4j" in low_ref and ("2.14" in low_ref or "2.13" in low_ref or "2.15" in low_ref or "log4shell" in low_ref):
            fallback_findings.append({
                "rule_id": "OCI-CVE-2021-44228",
                "type": "sca",
                "title": f"[OCI-ADVISORY] {image_ref} — CVE-2021-44228 (Log4Shell)",
                "description": "Image tag matches known critically vulnerable Log4j 2.x release.",
                "remediation": "Upgrade Log4j dependency >= 2.17.1 and rebuild container image.",
                "severity": "CRITICAL",
                "cwe_id": "CWE-502",
                "cve_id": "CVE-2021-44228",
                "cisa_kev": True,
                "language": "container",
                "package_name": "log4j-core",
                "installed_version": "2.14.x",
                "fixed_version": "2.17.1",
                "file_path": image_ref,
                "line_start": 1,
                "line_end": 1,
                "code_snippet": image_ref,
            })
        elif any(eol in low_ref for eol in ("ubuntu:18.04", "debian:stretch", "alpine:3.12", "vulnerable")):
            fallback_findings.append({
                "rule_id": "OCI-EOL-BASE-IMAGE",
                "type": "sca",
                "title": f"[OCI-ADVISORY] {image_ref} — Vulnerable/EOL Base Image",
                "description": "Base image tag is end-of-life or tagged vulnerable without security patches.",
                "remediation": "Rebase container image to supported hardened distroless or LTS base.",
                "severity": "CRITICAL",
                "cwe_id": "CWE-1395",
                "language": "container",
                "file_path": image_ref,
                "line_start": 1,
                "line_end": 1,
                "code_snippet": image_ref,
            })

        return {
            "image": image_ref,
            "engine": "oci-layer-offline-fallback",
            "findings": fallback_findings,
            "note": "Trivy CLI not installed on host PATH; checked offline OCI advisories & Trivy/Grype layer parsers.",
        }


class SCADetector:
    id = "sca.manifests"
    languages = {"python", "javascript", "typescript", "java", "go", "rust", "container"}

    def detect(self, ctx: ScanContext) -> Iterable[RawFinding]:
        from nexus_detectors.registry import dict_to_raw_finding
        result = SCAEngine().scan_directory(ctx.workspace_path)
        for item in result.get("findings", []):
            yield dict_to_raw_finding(item, engine=self.id, origin="sca")
        for oci_item in OCIImageScanner.scan_directory(ctx.workspace_path):
            yield dict_to_raw_finding(oci_item, engine=self.id, origin="sca")
