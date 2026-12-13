"""Unified RuleManager bridging built-in, SonarQube, community, DB custom, and .sentinel/rules.yaml."""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

import yaml

from .open_rule_db import open_rule_db


class RuleManager:
    def __init__(self, store: Any = None) -> None:
        self._store = store

    def _get_store(self) -> Any:
        if self._store is not None:
            return self._store
        try:
            from nexus_db.sqlite_store import db
            return db
        except Exception:
            return None

    def list_rules(self, project_id: Optional[str] = None, include_global: bool = True) -> List[Dict[str, Any]]:
        store = self._get_store()
        return store.list_rules(project_id=project_id, include_global=include_global) if store else []

    def get_rule(self, rule_id: str) -> Optional[Dict[str, Any]]:
        store = self._get_store()
        return store.get_rule_by_id(rule_id) if store else None

    def save_rule(
        self,
        rule_data: Dict[str, Any],
        sync_to_yaml: bool = False,
        workspace_dir: Optional[str] = None,
        project_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        if project_id and not rule_data.get("project_id"):
            rule_data["project_id"] = project_id
        if rule_data.get("yaml_representation"):
            try:
                parsed = yaml.safe_load(rule_data["yaml_representation"])
                if isinstance(parsed, dict):
                    for k, v in parsed.items():
                        if k != "yaml_representation" and v is not None:
                            rule_data[k] = v
            except Exception:
                pass
        store = self._get_store()
        saved = store.save_rule(rule_data) if store else dict(rule_data)
        if sync_to_yaml:
            self.sync_rule_to_project_file(saved, workspace_dir)
        return saved

    def delete_rule(self, rule_id: str, workspace_dir: Optional[str] = None) -> bool:
        store = self._get_store()
        db_del = store.delete_rule(rule_id) if store else False
        yaml_del = self._delete_from_project_rules(rule_id, workspace_dir)
        open_del = open_rule_db.delete_rule(rule_id)
        return bool(db_del or yaml_del or open_del)

    def _delete_from_project_rules(self, rule_id: str, workspace_dir: Optional[str] = None) -> bool:
        target_dir = workspace_dir or os.getcwd()
        candidates = [
            os.path.join(target_dir, ".sentinel", "rules.yaml"),
            os.path.join(target_dir, ".sentinel", "rules.yml"),
            os.path.join(target_dir, ".aegissec", "rules.yaml"),
            os.path.join(target_dir, "sentinel.rules.yaml"),
        ]
        deleted_any = False
        for c in candidates:
            if os.path.exists(c):
                try:
                    with open(c, "r", encoding="utf-8") as f:
                        data = yaml.safe_load(f)
                    if isinstance(data, dict) and isinstance(data.get("rules"), list):
                        clean_id = rule_id.strip().lower()
                        orig = len(data["rules"])
                        data["rules"] = [
                            r for r in data["rules"]
                            if r.get("id", "").strip().lower() not in (clean_id, f"proj-{clean_id}")
                        ]
                        if len(data["rules"]) < orig:
                            with open(c, "w", encoding="utf-8") as f:
                                yaml.dump(data, f, sort_keys=False)
                            deleted_any = True
                except Exception:
                    pass
        return deleted_any

    def get_rules_yaml_content(self, workspace_dir: Optional[str] = None) -> Dict[str, Any]:
        target_dir = workspace_dir or os.getcwd()
        for c in [
            os.path.join(target_dir, ".sentinel", "rules.yaml"),
            os.path.join(target_dir, ".sentinel", "rules.yml"),
            os.path.join(target_dir, ".aegissec", "rules.yaml"),
            os.path.join(target_dir, "sentinel.rules.yaml"),
        ]:
            if os.path.exists(c):
                with open(c, "r", encoding="utf-8") as f:
                    return {"found": True, "file_path": os.path.relpath(c, target_dir), "filename": os.path.basename(c), "content": f.read()}

        catalog = self.get_complete_rule_catalog(workspace_dir)
        all_custom = catalog["rules"]["platform_custom"] + catalog["rules"]["project_custom"]
        return {
            "found": False,
            "file_path": ".sentinel/rules.yaml",
            "filename": "rules.yaml",
            "content": yaml.dump({"version": "1.0", "project": "sentinel-nexus", "rules": all_custom}, sort_keys=False),
        }

    def save_rules_yaml_content(self, content: str, workspace_dir: Optional[str] = None) -> Dict[str, Any]:
        target_dir = workspace_dir or os.getcwd()
        sentinel_dir = os.path.join(target_dir, ".sentinel")
        os.makedirs(sentinel_dir, exist_ok=True)
        rules_path = os.path.join(sentinel_dir, "rules.yaml")
        with open(rules_path, "w", encoding="utf-8") as f:
            f.write(content)
        return {"success": True, "file_path": os.path.relpath(rules_path, target_dir), "filename": "rules.yaml"}

    def sync_rule_to_project_file(self, rule: Dict[str, Any], workspace_dir: Optional[str] = None) -> bool:
        target_dir = workspace_dir or os.getcwd()
        sentinel_dir = os.path.join(target_dir, ".sentinel")
        os.makedirs(sentinel_dir, exist_ok=True)
        rules_path = os.path.join(sentinel_dir, "rules.yaml")
        data: Dict[str, Any] = {"version": "1.0", "project": "sentinel-nexus", "rules": []}
        if os.path.exists(rules_path):
            try:
                with open(rules_path, "r", encoding="utf-8") as f:
                    loaded = yaml.safe_load(f)
                if isinstance(loaded, dict) and isinstance(loaded.get("rules"), list):
                    data = loaded
            except Exception:
                pass
        entry = {
            "id": rule.get("id"),
            "name": rule.get("name"),
            "type": rule.get("type", "sast"),
            "severity": rule.get("severity", "HIGH"),
            "languages": rule.get("languages", ["python"]),
            "cwe": rule.get("cwe", "CWE-699"),
            "cvss": float(rule.get("cvss") or 7.5),
            "standards": rule.get("standards", ["ISO-27001:A.8.28"]),
            "regex": rule.get("regex", ""),
            "description": rule.get("description", ""),
            "remediation": rule.get("remediation", ""),
            "project_id": rule.get("project_id"),
            "project_name": rule.get("project_name"),
        }
        data["rules"] = [r for r in data["rules"] if r.get("id") != entry["id"]]
        data["rules"].append(entry)
        with open(rules_path, "w", encoding="utf-8") as f:
            yaml.dump(data, f, sort_keys=False)
        return True

    def get_active_sast_rules(self, project_id: Optional[str] = None, include_global: bool = True) -> List[Dict[str, Any]]:
        return [
            r for r in self.list_rules(project_id=project_id, include_global=include_global)
            if r.get("is_active", True)
            and not str(r.get("id", "")).upper().startswith("TEST-")
            and (str(r.get("rule_category", "")).lower() in ("sast", "sast_pattern", "secret") or str(r.get("type", "")).lower() in ("sast", "sast_pattern", "secret"))
        ]

    def get_active_sca_rules(self, project_id: Optional[str] = None, include_global: bool = True) -> List[Dict[str, Any]]:
        return [
            r for r in self.list_rules(project_id=project_id, include_global=include_global)
            if r.get("is_active", True) and (str(r.get("rule_category", "")).lower() == "sca" or str(r.get("type", "")).lower() == "sca")
        ]

    def get_active_iac_rules(self, project_id: Optional[str] = None, include_global: bool = True) -> List[Dict[str, Any]]:
        return [
            r for r in self.list_rules(project_id=project_id, include_global=include_global)
            if r.get("is_active", True) and (str(r.get("rule_category", "")).lower() == "iac" or str(r.get("type", "")).lower() == "iac")
        ]

    def load_project_rules(self, workspace_dir: Optional[str] = None) -> List[Dict[str, Any]]:
        target_dir = workspace_dir or os.getcwd()
        candidates = [
            os.path.join(target_dir, ".sentinel", "rules.yaml"),
            os.path.join(target_dir, ".sentinel", "rules.yml"),
            os.path.join(target_dir, ".sentinel", "rules.json"),
            os.path.join(target_dir, ".aegissec", "rules.yaml"),
            os.path.join(target_dir, ".aegissec", "rules.json"),
            os.path.join(target_dir, "sentinel.rules.yaml"),
        ]
        rules: List[Dict[str, Any]] = []
        for c in candidates:
            if os.path.exists(c):
                try:
                    with open(c, "r", encoding="utf-8") as f:
                        data = json.load(f) if c.endswith(".json") else yaml.safe_load(f)
                    raw_rules = data.get("rules", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
                    for r in raw_rules:
                        if isinstance(r, dict) and "id" in r and "name" in r:
                            if str(r.get("id", "")).upper().startswith("TEST-") or "test rule" in str(r.get("name", "")).lower():
                                continue
                            r["source"] = f"project:{os.path.relpath(c, target_dir)}"
                            r["is_project_custom"] = True
                            rules.append(r)
                    break
                except Exception:
                    pass
        return rules

    def get_complete_rule_catalog(self, workspace_dir: Optional[str] = None, project_id: Optional[str] = None) -> Dict[str, Any]:
        from nexus_detectors.sast import BUILTIN_SAST_RULES
        from nexus_detectors.iac import IAC_RULES
        from nexus_detectors.secrets import SecretScanner

        project_custom = [r for r in self.load_project_rules(workspace_dir)]
        platform_custom = [
            r for r in self.list_rules(project_id=project_id)
            if not (str(r.get("id", "")).upper().startswith("TEST-") or "test rule" in str(r.get("name", "")).lower())
        ]
        api_rules = [
            {"id": "API-BOLA-001", "name": "Broken Object Level Authorization (BOLA)", "type": "api", "severity": "HIGH", "cwe": "CWE-285", "standards": ["OWASP:API1:2023"]},
            {"id": "API-AUTH-001", "name": "Unauthenticated Administrative Endpoint", "type": "api", "severity": "CRITICAL", "cwe": "CWE-306", "standards": ["OWASP:API2:2023"]},
            {"id": "API-TRANS-001", "name": "Insecure Cleartext HTTP API Transport", "type": "api", "severity": "HIGH", "cwe": "CWE-319", "standards": ["OWASP:API7:2023"]},
            {"id": "API-MASS-001", "name": "Mass Assignment Vulnerability", "type": "api", "severity": "HIGH", "cwe": "CWE-915", "standards": ["OWASP:API3:2023"]},
            {"id": "API-DOS-001", "name": "Unbounded Collection Pagination", "type": "api", "severity": "MEDIUM", "cwe": "CWE-400", "standards": ["OWASP:API4:2023"]},
        ]
        secret_rules = [
            {
                "id": p["id"],
                "name": p["type"],
                "type": "secret",
                "severity": p["severity"],
                "cwe": p.get("cwe", "CWE-798"),
                "standards": p.get("standards", ["ISO-27001:A.8.12"]),
                "regex": p.get("regex", ""),
            }
            for p in SecretScanner.SECRET_PATTERNS
        ]
        sonar_rules = open_rule_db.get_sonarqube_rules(active_only=True)
        open_db_rules = open_rule_db.get_community_rules(active_only=True)

        all_ids = {
            r.get("id")
            for r in (BUILTIN_SAST_RULES + IAC_RULES + api_rules + secret_rules + platform_custom + project_custom + sonar_rules + open_db_rules)
            if r.get("id")
        }
        return {
            "summary": {
                "total_active_rules": len(all_ids),
                "sast_builtin": len(BUILTIN_SAST_RULES),
                "iac_builtin": len(IAC_RULES),
                "api_builtin": len(api_rules),
                "secret_builtin": len(secret_rules),
                "platform_custom": len(platform_custom),
                "project_custom": len(project_custom),
                "sonarqube_rules": len(sonar_rules),
                "open_database_rules": len(open_db_rules),
            },
            "rules": {
                "sast_builtin": BUILTIN_SAST_RULES,
                "iac_builtin": IAC_RULES,
                "api_builtin": api_rules,
                "secret_builtin": secret_rules,
                "platform_custom": platform_custom,
                "project_custom": project_custom,
                "sonarqube_rules": sonar_rules,
                "open_database_rules": open_db_rules,
            },
        }


rule_manager = RuleManager()
