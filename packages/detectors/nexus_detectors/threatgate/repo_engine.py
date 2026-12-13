"""Repository-wide STRIDE ThreatModelEngine + ThreatGate reconciliation."""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional

from .crypto import extract_seal_from_markdown, verify_payload


class ThreatModelEngine:
    STRIDE_CATEGORIES = {
        "S": {"name": "Spoofing", "description": "Authenticity violation", "color": "#f59e0b"},
        "T": {"name": "Tampering", "description": "Integrity violation", "color": "#ef4444"},
        "R": {"name": "Repudiation", "description": "Accountability violation", "color": "#8b5cf6"},
        "I": {"name": "Information Disclosure", "description": "Confidentiality violation", "color": "#ec4899"},
        "D": {"name": "Denial of Service", "description": "Availability violation", "color": "#f97316"},
        "E": {"name": "Elevation of Privilege", "description": "Authorization violation", "color": "#dc2626"},
    }

    @classmethod
    def analyze_repository(cls, repo_path: str, findings: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        findings = findings or []
        components = cls._discover_architecture_components(repo_path)
        threats = cls._generate_stride_threats(components, findings)
        dfd_graph = cls._build_data_flow_diagram(components, threats)
        tg_components = cls._discover_threatgate_models(repo_path)
        total = len(threats)
        avg_dread = round(sum(t.get("dread_score", 5.0) for t in threats) / max(total, 1), 1)
        counts = {cat: 0 for cat in cls.STRIDE_CATEGORIES}
        for t in threats:
            counts[t.get("stride_code", "S")] = counts.get(t.get("stride_code", "S"), 0) + 1
        return {
            "threat_model_version": "2.0",
            "stride_summary": {
                "total_threats": total,
                "average_dread_score": avg_dread,
                "highest_risk_category": max(counts.items(), key=lambda x: x[1])[0] if total else "None",
                "counts_by_category": counts,
                "threatgate_components_count": len(tg_components),
                "threatgate_verified_count": sum(1 for c in tg_components if c.get("is_verified")),
            },
            "components": components,
            "threats": threats,
            "data_flow_diagram": dfd_graph,
            "threatgate_components": tg_components,
        }

    @classmethod
    def _discover_threatgate_models(cls, repo_path: str) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        if not repo_path or not os.path.exists(repo_path):
            return results
        pub_key_file = os.path.join(repo_path, ".threatmodel", "public_key.pem")
        pub_pem = None
        if os.path.exists(pub_key_file):
            with open(pub_key_file, "rb") as f:
                pub_pem = f.read()
        for root, dirs, files in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "build", "dist"}]
            for fname in files:
                if fname.endswith(".threat.md"):
                    t_path = os.path.join(root, fname)
                    rel_threat = os.path.relpath(t_path, repo_path).replace("\\", "/")
                    base_name = fname[:-len(".threat.md")]
                    code_file = next((os.path.join(root, base_name + ext) for ext in (".py", ".js", ".ts", ".go", ".java", ".c", ".cpp") if os.path.exists(os.path.join(root, base_name + ext))), None)
                    rel_code = os.path.relpath(code_file, repo_path).replace("\\", "/") if code_file else "Unknown"
                    with open(t_path, "r", encoding="utf-8", errors="ignore") as tf:
                        t_content = tf.read()
                    body, seal = extract_seal_from_markdown(t_content)
                    is_verified = False
                    if pub_pem and code_file and seal:
                        with open(code_file, "r", encoding="utf-8", errors="ignore") as cf:
                            is_verified = verify_payload(cf.read(), body, seal, pub_pem)
                    results.append({
                        "threat_file": rel_threat,
                        "code_file": rel_code,
                        "has_seal": bool(seal),
                        "is_verified": is_verified,
                        "status": "VERIFIED_APPROVED" if is_verified else ("TAMPERED" if seal else "UNSEALED"),
                    })
        return results

    @classmethod
    def _discover_architecture_components(cls, repo_path: str) -> List[Dict[str, Any]]:
        detected_routes = []
        if os.path.exists(repo_path):
            for root, dirs, files in os.walk(repo_path):
                dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "__pycache__", "tests", "test"}]
                for file in files:
                    if os.path.splitext(file)[1].lower() in (".py", ".js", ".ts", ".go", ".java"):
                        try:
                            with open(os.path.join(root, file), "r", encoding="utf-8", errors="ignore") as f:
                                if re.search(r"(@app\.|@router\.|router\.(get|post)|app\.(get|post)|@GetMapping)", f.read(50000)):
                                    detected_routes.append(file)
                        except Exception:
                            pass
        return [
            {"id": "comp-client", "name": "External Client / Browser", "type": "external_interactor", "trust_zone": "Untrusted Public Internet"},
            {"id": "comp-api-gateway", "name": "REST API Gateway & Controllers", "type": "process", "trust_zone": "DMZ", "description": f"{len(detected_routes)} route files"},
            {"id": "comp-auth-service", "name": "Authentication & Session Manager", "type": "process", "trust_zone": "Trusted Core"},
            {"id": "comp-database", "name": "Primary Relational Store", "type": "data_store", "trust_zone": "Protected Internal Zone"},
        ]

    @classmethod
    def _generate_stride_threats(cls, components: List[Dict[str, Any]], findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        threats = [
            {"id": "THREAT-S-01", "stride_code": "S", "category": "Spoofing", "title": "JWT Signature or Session Token Forgery", "target_component": "comp-auth-service", "dread_score": 7.8, "status": "active"},
            {"id": "THREAT-T-01", "stride_code": "T", "category": "Tampering", "title": "SQL Injection & Parameter Tampering", "target_component": "comp-database", "dread_score": 8.6, "status": "active"},
            {"id": "THREAT-E-01", "stride_code": "E", "category": "Elevation of Privilege", "title": "Broken Object Level Authorization (BOLA/IDOR)", "target_component": "comp-auth-service", "dread_score": 8.4, "status": "active"},
        ]
        for f in findings[:4]:
            cat = "T" if "Injection" in f.get("title", "") else "I" if "Secret" in f.get("title", "") else "E"
            threats.append({
                "id": f"THREAT-LIVE-{str(f.get('id', 'X'))[:6]}",
                "stride_code": cat,
                "category": cls.STRIDE_CATEGORIES[cat]["name"],
                "title": f"Correlated Finding: {f.get('title', 'Vulnerability')}",
                "target_component": "comp-api-gateway",
                "dread_score": round(float(f.get("cvss_score", 7.0) or 7.0), 1),
                "status": "active",
            })
        return threats

    @classmethod
    def _build_data_flow_diagram(cls, components: List[Dict[str, Any]], threats: List[Dict[str, Any]]) -> Dict[str, Any]:
        return {
            "nodes": [{"id": c["id"], "label": c["name"], "type": c["type"], "trust_zone": c["trust_zone"]} for c in components],
            "edges": [
                {"from": "comp-client", "to": "comp-api-gateway", "protocol": "HTTPS", "label": "Client Requests"},
                {"from": "comp-api-gateway", "to": "comp-auth-service", "protocol": "Internal", "label": "Validate Claims"},
                {"from": "comp-api-gateway", "to": "comp-database", "protocol": "SQL/TLS", "label": "Queries"},
            ],
            "trust_boundaries": [
                {"name": "Internet Boundary", "separates": ["comp-client", "comp-api-gateway"]},
                {"name": "Internal Data Boundary", "separates": ["comp-api-gateway", "comp-database"]},
            ],
        }
