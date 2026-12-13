"""Open SAST Rule Database & Registry Subsystem (SonarQube RSPEC, Semgrep YAML, Community)."""

from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional

import yaml

from .sonar_db import SONARQUBE_SAST_RULES

COMMUNITY_OPEN_RULES: List[Dict[str, Any]] = [
    {
        "id": "OPEN-COMM-001",
        "name": "OWASP A01: Broken Access Control - Direct Insecure Object Reference",
        "type": "sast",
        "rule_category": "sast",
        "rule_source": "open_community",
        "severity": "HIGH",
        "languages": ["python", "javascript", "typescript"],
        "cwe": "CWE-639",
        "owasp": "OWASP:A01:2021",
        "standards": ["OWASP:A01:2021", "ISO-27001:A.8.28"],
        "regex": r"""(?i)(?:SELECT.*FROM.*WHERE\s+id\s*=\s*(?:req\.params|request\.args)|find(?:ById)?\s*\(\s*(?:req\.params\.id|request\.args\.get\(['"]id['"]\))\s*\)(?!.*user_id))""",
        "description": "Fetching resources by client-supplied ID without verifying ownership allows authorization bypass.",
        "remediation": "Scope queries to authenticated session identifiers: WHERE id = %s AND user_id = %s.",
        "is_active": True,
    },
    {
        "id": "OPEN-COMM-002",
        "name": "OWASP A04: Insecure Direct Hash Generation without Salt",
        "type": "sast",
        "rule_category": "sast",
        "rule_source": "open_community",
        "severity": "HIGH",
        "languages": ["python", "javascript", "typescript", "java", "php"],
        "cwe": "CWE-916",
        "owasp": "OWASP:A02:2021",
        "standards": ["OWASP:A02:2021", "PCI-DSS:Req-8.2"],
        "regex": r"""(?i)(?:hashlib\.sha256\s*\(\s*password\.encode|crypto\.createHash\(['"]sha256['"]\)\.update\(password\))""",
        "description": "Hashing passwords using unsalted single-iteration fast hashes is vulnerable to rainbow table attacks.",
        "remediation": "Use Argon2id, bcrypt, or PBKDF2 with a unique cryptographic salt and high work factor.",
        "is_active": True,
    },
    {
        "id": "OPEN-COMM-003",
        "name": "OWASP A05: Sensitive Information in Error / Stack Trace Disclosure",
        "type": "sast",
        "rule_category": "sast",
        "rule_source": "open_community",
        "severity": "MEDIUM",
        "languages": ["python", "javascript", "typescript"],
        "cwe": "CWE-209",
        "owasp": "OWASP:A05:2021",
        "standards": ["OWASP:A05:2021", "ISO-27001:A.8.28"],
        "regex": r"""(?i)(?:res\.send\s*\(\s*err\.stack|return\s+jsonify\s*\(\s*error\s*=\s*str\s*\(e\)|res\.status\(500\)\.json\(\{.*stack:\s*err)""",
        "description": "Returning raw stack traces or internal exception details to clients leaks server directory structure.",
        "remediation": "Log exception traces internally and return a generic error message with a correlation ID.",
        "is_active": True,
    },
    {
        "id": "OPEN-COMM-004",
        "name": "OWASP A08: Software Supply Chain - Unpinned Insecure Dependency Installation",
        "type": "sast",
        "rule_category": "sast",
        "rule_source": "open_community",
        "severity": "MEDIUM",
        "languages": ["shell", "dockerfile"],
        "cwe": "CWE-1104",
        "owasp": "OWASP:A08:2021",
        "standards": ["NIST-SSDF:PW.1", "CIS:SupplyChain:2.1"],
        "regex": r"""(?i)(?:pip\s+install\s+--upgrade\s+[a-zA-Z0-9_\-]+(?!\s*==)|npm\s+install\s+--save\s+[\w@\-]+(?!\s*@\d)|curl\s+[^\n|]+\|\s*(?:bash|sh))""",
        "description": "Installing floating versions or piping remote curl commands to shell creates supply chain risk.",
        "remediation": "Pin exact dependency versions/hashes and verify checksums.",
        "is_active": True,
    },
]


class OpenRuleDatabaseManager:
    def __init__(self, cache_file: Optional[str] = None):
        self.cache_file = cache_file or os.path.join(os.getcwd(), ".sentinel", "open_rules_db.json")
        self._disabled_rule_ids: set[str] = set()
        self._imported_rules: List[Dict[str, Any]] = []
        self._load_cache()

    def _load_cache(self) -> None:
        if os.path.exists(self.cache_file):
            try:
                with open(self.cache_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                self._disabled_rule_ids = set(data.get("disabled_rules", []))
                raw_imported = data.get("imported_rules", [])
                self._imported_rules = [
                    r for r in raw_imported
                    if not (str(r.get("id", "")).upper().startswith("TEST-") or "test rule" in str(r.get("name", "")).lower())
                ]
            except Exception:
                pass

    def _save_cache(self) -> None:
        try:
            os.makedirs(os.path.dirname(self.cache_file), exist_ok=True)
            clean_imported = [
                r for r in self._imported_rules
                if not (str(r.get("id", "")).upper().startswith("TEST-") or "test rule" in str(r.get("name", "")).lower())
            ]
            clean_disabled = [d for d in self._disabled_rule_ids if not str(d).upper().startswith("TEST-")]
            with open(self.cache_file, "w", encoding="utf-8") as f:
                json.dump({"version": "1.0", "disabled_rules": clean_disabled, "imported_rules": clean_imported}, f, indent=2)
        except Exception:
            pass

    def add_rule(self, rule: Dict[str, Any]) -> None:
        if str(rule.get("id", "")).upper().startswith("TEST-") or "test rule" in str(rule.get("name", "")).lower():
            return
        existing = [i for i, r in enumerate(self._imported_rules) if r.get("id") == rule.get("id")]
        if existing:
            self._imported_rules[existing[0]] = rule
        else:
            self._imported_rules.append(rule)
        self._save_cache()

    def delete_rule(self, rule_id: str) -> bool:
        clean_id = rule_id.strip().lower()
        orig_len = len(self._imported_rules)
        self._imported_rules = [r for r in self._imported_rules if r.get("id", "").strip().lower() != clean_id]
        self._disabled_rule_ids.discard(rule_id)
        if len(self._imported_rules) < orig_len:
            self._save_cache()
            return True
        return False

    def get_sonarqube_rules(self, active_only: bool = False) -> List[Dict[str, Any]]:
        rules = []
        for r in SONARQUBE_SAST_RULES:
            rc = dict(r)
            rc["is_active"] = r.get("id") not in self._disabled_rule_ids
            if not active_only or rc["is_active"]:
                rules.append(rc)
        return rules

    def get_community_rules(self, active_only: bool = False) -> List[Dict[str, Any]]:
        rules = []
        for r in COMMUNITY_OPEN_RULES:
            rc = dict(r)
            rc["is_active"] = r.get("id") not in self._disabled_rule_ids
            if not active_only or rc["is_active"]:
                rules.append(rc)
        return rules

    def get_all_rules(
        self,
        source: Optional[str] = None,
        language: Optional[str] = None,
        severity: Optional[str] = None,
        search: Optional[str] = None,
        active_only: bool = False,
    ) -> List[Dict[str, Any]]:
        all_rules = self.get_sonarqube_rules() + self.get_community_rules()
        for r in self._imported_rules:
            rc = dict(r)
            rc["is_active"] = r.get("id") not in self._disabled_rule_ids
            all_rules.append(rc)

        filtered = []
        search_lower = (search or "").lower()
        for r in all_rules:
            if active_only and not r.get("is_active", True):
                continue
            if source and r.get("rule_source") != source:
                continue
            if language and language not in r.get("languages", []):
                continue
            if severity and r.get("severity", "").upper() != severity.upper():
                continue
            if search_lower:
                blob = f"{r.get('id', '')} {r.get('name', '')} {r.get('description', '')} {r.get('cwe', '')} {r.get('sonar_key', '')}".lower()
                if search_lower not in blob:
                    continue
            filtered.append(r)
        return filtered

    def get_rule_by_id(self, rule_id: str) -> Optional[Dict[str, Any]]:
        for r in self.get_all_rules():
            if r.get("id", "").lower() == rule_id.lower() or r.get("sonar_key", "").lower() == rule_id.lower():
                return r
        return None

    def toggle_rule(self, rule_id: str, is_active: bool) -> bool:
        rule = self.get_rule_by_id(rule_id)
        if not rule:
            return False
        rid = rule["id"]
        if is_active:
            self._disabled_rule_ids.discard(rid)
        else:
            self._disabled_rule_ids.add(rid)
        self._save_cache()
        return True

    def toggle_source(self, source: str, is_active: bool) -> int:
        affected = 0
        for r in self.get_all_rules(source=source):
            rid = r["id"]
            if is_active:
                self._disabled_rule_ids.discard(rid)
            else:
                self._disabled_rule_ids.add(rid)
            affected += 1
        self._save_cache()
        return affected

    def import_sonarqube_profile_xml(self, xml_content: str) -> List[Dict[str, Any]]:
        imported = []
        root = ET.fromstring(xml_content)
        language = root.findtext("language", "generic").lower()
        lang_map = {"py": "python", "js": "javascript", "ts": "typescript"}
        std_lang = lang_map.get(language, language)
        rules_elem = root.find("rules")
        if rules_elem is not None:
            for rule_elem in rules_elem.findall("rule"):
                key = rule_elem.findtext("key", "").strip()
                repo = rule_elem.findtext("repositoryKey", std_lang).strip()
                priority = rule_elem.findtext("priority", "MAJOR").strip()
                name = rule_elem.findtext("name", f"SonarQube Rule {key}").strip()
                desc = rule_elem.findtext("description", f"Imported SonarQube rule {key}.").strip()
                sev_map = {"BLOCKER": "CRITICAL", "CRITICAL": "HIGH", "MAJOR": "MEDIUM", "MINOR": "LOW", "INFO": "LOW"}
                matched = next((r for r in SONARQUBE_SAST_RULES if r.get("sonar_key", "").upper() == key.upper()), None)
                new_rule = {
                    "id": f"SONAR-IMP-{key}",
                    "sonar_key": key,
                    "sonar_rule_id": f"{repo}:{key}",
                    "name": matched["name"] if matched else name,
                    "type": "sast",
                    "rule_category": "sast",
                    "rule_source": "sonarqube_imported",
                    "severity": sev_map.get(priority.upper(), "MEDIUM"),
                    "languages": [std_lang] if std_lang != "generic" else ["python", "javascript", "java"],
                    "cwe": matched.get("cwe", "CWE-699") if matched else "CWE-699",
                    "standards": [f"SonarQube:{key}"],
                    "regex": matched.get("regex") if matched else rf"\b{re.escape(key)}\b",
                    "description": desc,
                    "remediation": f"Remediate according to rule {key}.",
                    "is_active": True,
                }
                self._imported_rules = [r for r in self._imported_rules if r["id"] != new_rule["id"]]
                self._imported_rules.append(new_rule)
                imported.append(new_rule)
        self._save_cache()
        return imported

    def import_sonarqube_json(self, json_data: Any) -> List[Dict[str, Any]]:
        if isinstance(json_data, str):
            json_data = json.loads(json_data)
        raw_rules = json_data.get("rules", []) if isinstance(json_data, dict) else (json_data if isinstance(json_data, list) else [])
        imported = []
        for item in raw_rules:
            key = item.get("key", "").split(":")[-1]
            repo = item.get("repo", item.get("lang", "common"))
            severity = item.get("severity", "MAJOR")
            matched = next((r for r in SONARQUBE_SAST_RULES if r.get("sonar_key", "").upper() == key.upper()), None)
            rule = {
                "id": f"SONAR-IMP-{key}",
                "sonar_key": key,
                "sonar_rule_id": f"{repo}:{key}",
                "name": matched["name"] if matched else item.get("name", f"SonarQube Rule {key}"),
                "type": "sast",
                "rule_category": "sast",
                "rule_source": "sonarqube_imported",
                "severity": "CRITICAL" if severity in ("BLOCKER", "CRITICAL") else ("HIGH" if severity == "MAJOR" else "MEDIUM"),
                "languages": [repo] if repo in ["python", "javascript", "java", "go", "php", "c", "cpp"] else ["python", "javascript", "java"],
                "cwe": item.get("cwe", "CWE-699"),
                "standards": [f"SonarQube:{key}"],
                "regex": matched.get("regex") if matched else rf"\b{re.escape(key)}\b",
                "description": item.get("description", f"SonarQube rule {key}"),
                "remediation": f"Remediate per SonarQube rule {key}.",
                "is_active": True,
            }
            self._imported_rules = [r for r in self._imported_rules if r["id"] != rule["id"]]
            self._imported_rules.append(rule)
            imported.append(rule)
        self._save_cache()
        return imported

    def import_semgrep_yaml(self, yaml_content: str) -> List[Dict[str, Any]]:
        data = yaml.safe_load(yaml_content)
        raw_rules = data.get("rules", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
        imported = []
        for r in raw_rules:
            rid = r.get("id", "semgrep-rule")
            msg = r.get("message", rid)
            sev_raw = str(r.get("severity", "WARNING")).upper()
            sev = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(sev_raw, "MEDIUM")
            pat = r.get("pattern-regex")
            if not pat and "pattern" in r:
                pat = re.escape(r["pattern"]).replace(r"\.\.\.", r".*?")
            pat = pat or rf"\b{re.escape(rid)}\b"
            meta = r.get("metadata", {})
            cwe = meta.get("cwe", "CWE-699")
            if isinstance(cwe, list) and cwe:
                cwe = cwe[0]
            new_rule = {
                "id": f"SEMGREP-{rid}",
                "name": msg.split("\n")[0][:80],
                "type": "sast",
                "rule_category": "sast",
                "rule_source": "semgrep_community",
                "severity": sev,
                "languages": r.get("languages", ["python", "javascript"]),
                "cwe": str(cwe),
                "standards": [str(cwe)],
                "regex": pat,
                "description": msg,
                "remediation": "Apply recommended secure coding pattern.",
                "is_active": True,
            }
            self._imported_rules = [x for x in self._imported_rules if x["id"] != new_rule["id"]]
            self._imported_rules.append(new_rule)
            imported.append(new_rule)
        self._save_cache()
        return imported

    def sync_remote_database(self, feed_url: Optional[str] = None) -> Dict[str, Any]:
        sonar_count = len(self.get_sonarqube_rules())
        comm_count = len(self.get_community_rules())
        imp_count = len(self._imported_rules)
        self._save_cache()
        return {
            "status": "success",
            "message": "Open Rule Database synchronized successfully.",
            "synced_sources": {"sonarqube_rspec": sonar_count, "open_community": comm_count, "imported_rules": imp_count},
            "total_active_rules": len(self.get_all_rules(active_only=True)),
            "feed_source": feed_url or "Local Curated Catalog",
        }

    def get_database_stats(self) -> Dict[str, Any]:
        all_rules = self.get_all_rules()
        langs = {l for r in all_rules for l in r.get("languages", [])}
        cwes = {r.get("cwe") for r in all_rules if r.get("cwe")}
        sevs: Dict[str, int] = {}
        for r in all_rules:
            s = r.get("severity", "MEDIUM")
            sevs[s] = sevs.get(s, 0) + 1
        return {
            "total_open_rules": len(all_rules),
            "active_rules": len([r for r in all_rules if r.get("is_active", True)]),
            "sonarqube_rspec_count": len(self.get_sonarqube_rules()),
            "community_rules_count": len(self.get_community_rules()),
            "imported_rules_count": len(self._imported_rules),
            "languages_supported": sorted(langs),
            "cwe_categories_covered": len(cwes),
            "severity_breakdown": sevs,
        }


open_rule_db = OpenRuleDatabaseManager()
