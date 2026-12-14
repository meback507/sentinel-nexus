"""S0-S8 Sentinel Nexus end-to-end scan pipeline."""

from __future__ import annotations

import datetime as dt
import logging
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from nexus_core.events import DomainEvent, event_bus
from nexus_core.models import (
    AnalysisDepth,
    CodeSlice,
    Exposure,
    Finding,
    LLMPolicy,
    ProjectMemory,
    Reachability,
    RiskContext,
    ScanContext,
    Severity,
    finding_to_legacy_dict,
)
from nexus_db.sqlite_store import SentinelDB
from nexus_db.sqlite_store import db as default_db
from nexus_detectors.registry import default_registry, dict_to_raw_finding
from nexus_fix.fixer import NexusFixer
from nexus_ingest.git_client import GitService
from nexus_ingest.workspace import (
    SKIP_DIRS,
    detect_languages,
    detect_material_changes,
    expand_incremental_scope,
    sanitize_workspace,
)
from nexus_integrations.ci_gate import QualityGate, policy_studio
from nexus_integrations.vault import VaultManager
from nexus_integrations.webhooks import WebhookNotifier
from nexus_llm.gateway import llm_gateway
from nexus_ml.features import build_feature_vector
from nexus_ml.fp_model import NexusFPModel
from nexus_ml.policy import apply_fp_decision_policy
from nexus_ml.trainer import TrainingJobService
from nexus_ml.triage import NexusTriager
from nexus_parse.joern_client import JoernClient
from nexus_parse.slicer import CodeSlicer, validate_evidence_against_slice
from nexus_reports.artifact_store import artifact_store
from nexus_reports.exporters import ReportGenerator
from nexus_reports.taxonomy import map_finding_to_standards
from nexus_risk.forecaster import IncidentForecaster
from nexus_risk.scorer import NexusRiskScorer
from nexus_variants.engine import NexusVariantEngine

logger = logging.getLogger("nexus.worker.pipeline")


@dataclass
class ScanPipelineResult:
    scan_id: str
    project_id: str
    status: str
    total_findings: int
    variants_discovered: int
    triaged_count: int
    patches_proposed: int
    gate_result: Dict[str, Any] = field(default_factory=dict)
    stage_timings_ms: Dict[str, int] = field(default_factory=dict)
    error_message: Optional[str] = None


def _emit(event_type: str, scan_id: str, project_id: str, payload: Dict[str, Any]) -> None:
    event_bus.publish(
        DomainEvent(
            event_type=event_type,
            scan_id=scan_id,
            project_id=project_id,
            payload=payload,
        )
    )


def _scan_learned_and_custom_rules(
    store: SentinelDB,
    project_id: str,
    workspace_path: str,
    ctx: ScanContext,
) -> List[Finding]:
    """Execute project custom rules and promoted learned rules against workspace files."""
    custom_rules = store.list_rules(project_id=project_id, include_global=True)
    learned_rules = [
        r for r in store.list_learned_rules(status="promoted")
        if r.get("project_id") in (None, "", project_id)
    ]

    compiled_rules: list[tuple[dict[str, Any], re.Pattern[str]]] = []
    for r in custom_rules:
        if not r.get("is_active", 1):
            continue
        pattern = r.get("regex") or ""
        if pattern:
            try:
                compiled_rules.append((r, re.compile(pattern)))
            except re.error:
                continue
    for lr in learned_rules:
        pattern = lr.get("pattern_regex") or ""
        if pattern:
            try:
                compiled_rules.append(
                    (
                        {
                            "id": lr["id"],
                            "name": lr["name"],
                            "severity": "HIGH",
                            "type": "sast",
                            "description": f"Learned rule match ({lr['name']})",
                            "remediation": "Review matched code variant against org security rule.",
                        },
                        re.compile(pattern),
                    )
                )
            except re.error:
                continue

    if not compiled_rules:
        return []

    raw_items: list[Any] = []
    for root, dirs, files in os.walk(workspace_path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            fpath = os.path.join(root, fname)
            rel_path = os.path.relpath(fpath, workspace_path).replace("\\", "/")
            try:
                if os.path.getsize(fpath) > 512 * 1024:
                    continue
                content = Path(fpath).read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            lines = content.splitlines()
            for rule_meta, rx in compiled_rules:
                for idx, line_text in enumerate(lines, start=1):
                    if "sentinel-ignore" in line_text or "nexus-ignore" in line_text:
                        continue
                    if rx.search(line_text):
                        raw_items.append(
                            dict_to_raw_finding(
                                {
                                    "rule_id": rule_meta.get("id", "custom-rule"),
                                    "type": rule_meta.get("type", "sast"),
                                    "title": rule_meta.get("name", "Custom Rule Match"),
                                    "description": rule_meta.get("description", ""),
                                    "remediation": rule_meta.get("remediation", ""),
                                    "severity": rule_meta.get("severity", "HIGH"),
                                    "cwe_id": rule_meta.get("cwe", "CWE-20"),
                                    "file_path": rel_path,
                                    "line_start": idx,
                                    "line_end": idx,
                                    "code_snippet": line_text.strip()[:240],
                                },
                                engine="custom-rules",
                                origin="custom_or_learned_rule",
                            )
                        )
    return default_registry().normalize_and_fingerprint(raw_items, ctx)


def _read_slice_for_finding(workspace_path: str, finding: Finding) -> CodeSlice:
    full_path = os.path.join(workspace_path, finding.file_path)
    if os.path.isfile(full_path):
        try:
            content = Path(full_path).read_text(encoding="utf-8", errors="ignore")
            return CodeSlicer.slice_from_content(
                file_path=finding.file_path,
                content=content,
                line_start=finding.line_start,
                line_end=finding.line_end,
            )
        except Exception:
            pass
    return CodeSlicer.slice_from_content(
        file_path=finding.file_path,
        content=finding.code_snippet or "",
        line_start=1,
        line_end=1,
    )


def _select_detectors_for_scan_type(scan_type: str) -> Optional[set[str]]:
    norm = (scan_type or "full").strip().lower()
    mapping: dict[str, Optional[set[str]]] = {
        "full": None,
        "sast": {"sast.rules"},
        "sca": {"sca.manifests"},
        "secrets": {"secrets.entropy"},
        "iac": {"iac.policy"},
        "api": {"apispec.openapi"},
        "llm": {"llm.guard", "llm.semantic"},
    }
    return mapping.get(norm)


def run_scan_pipeline(
    *,
    project_id: str,
    scan_id: Optional[str] = None,
    workspace_path: Optional[str] = None,
    scan_type: str = "full",
    ref: Optional[str] = None,
    base_sha: Optional[str] = None,
    changed_files: Optional[List[str]] = None,
    analysis_depth: AnalysisDepth = AnalysisDepth.AST,
    run_fixes: bool = True,
    store: Optional[SentinelDB] = None,
) -> ScanPipelineResult:
    """Execute S0-S8 Sentinel Nexus pipeline synchronously/deterministically."""
    db = store or default_db
    timings: Dict[str, int] = {}
    t_total_start = time.perf_counter()

    project = db.get_project_by_id(project_id)
    project_name = project["name"] if project else project_id
    if not scan_id:
        scan_id = db.create_scan(project_id=project_id, project_name=project_name, scan_type=scan_type, ref=ref)

    _emit("scan.started", scan_id, project_id, {"scan_type": scan_type, "depth": analysis_depth.value})

    cloned_tmp_dir: Optional[str] = None
    target_dir = workspace_path

    try:
        # ── S0: Ingest & Sandbox Hygiene ────────────────────────────────
        t0 = time.perf_counter()
        if target_dir and target_dir.strip().startswith(("http://", "https://", "ssh://", "git@")):
            git_url = target_dir.strip()
            git_branch = (ref or (project or {}).get("git_branch") or "main").strip()
            git_pat = VaultManager().unseal_secret((project or {}).get("git_pat") or "")
            ok, clone_res, _rev = GitService.clone_repository(git_url, git_branch, git_pat)
            if not ok:
                raise ValueError(f"Git clone failed: {clone_res}")
            cloned_tmp_dir = clone_res
            target_dir = cloned_tmp_dir
        elif not target_dir:
            if not project:
                raise ValueError(f"Project {project_id} not found and no workspace_path supplied")
            git_url = (project.get("git_url") or "").strip()
            git_branch = (ref or project.get("git_branch") or "main").strip()
            vault = VaultManager()
            git_pat = vault.unseal_secret(project.get("git_pat") or "")
            if git_url and os.path.isdir(git_url):
                target_dir = git_url
            elif git_url:
                ok, clone_res, _rev = GitService.clone_repository(git_url, git_branch, git_pat)
                if not ok:
                    raise ValueError(f"Git clone failed: {clone_res}")
                cloned_tmp_dir = clone_res
                target_dir = cloned_tmp_dir
            else:
                raise ValueError(f"Project {project_id} has no git_url or local workspace")

        if not os.path.isdir(target_dir):
            raise FileNotFoundError(f"Workspace path does not exist: {target_dir}")

        sanitized = sanitize_workspace(target_dir)
        languages = detect_languages(target_dir)

        raw_pol = str((project or {}).get("llm_policy") or "local_only").lower()
        if raw_pol == "redacted":
            raw_pol = "local_only"
        elif raw_pol == "disabled":
            raw_pol = "none"
        try:
            llm_policy = LLMPolicy(raw_pol)
        except ValueError:
            llm_policy = LLMPolicy.LOCAL_ONLY

        try:
            exposure = Exposure(str((project or {}).get("exposure") or "internal").lower())
        except ValueError:
            exposure = Exposure.INTERNAL

        scoped_files: list[str] = []
        raw_changed = list(changed_files or [])
        if not raw_changed and base_sha:
            raw_changed = GitService.get_changed_files_diff(target_dir, base_sha, ref or "HEAD")
        if raw_changed:
            scoped_files = expand_incremental_scope(target_dir, raw_changed, depth=2)

        ctx = ScanContext(
            project_id=project_id,
            scan_id=scan_id,
            workspace_path=target_dir,
            commit_sha=ref or (project or {}).get("git_branch") or "HEAD",
            base_sha=base_sha,
            changed_files=scoped_files,
            languages=languages,
            llm_policy=llm_policy,
            exposure=exposure,
            metadata={
                "sanitized_files": sanitized,
                "analysis_depth": analysis_depth.value,
                "critical_asset": float((project or {}).get("criticality") or 1.0) >= 1.4,
                "incremental": bool(scoped_files),
            },
        )
        timings["S0_ingest"] = int((time.perf_counter() - t0) * 1000)
        _emit("scan.stage_completed", scan_id, project_id, {"stage": "S0_ingest", "languages": sorted(languages), "incremental_files": len(scoped_files)})

        # ── S1: Parse & AST / Vector Indexing ───────────────────────────
        t1 = time.perf_counter()
        cpg_res = JoernClient().analyze_workspace(target_dir)
        variant_engine = NexusVariantEngine(llm_gateway=llm_gateway)
        indexed_chunks = variant_engine.index_workspace(project_id, target_dir, changed_files=scoped_files or None)
        # Persist D4 code vectors cleanly for cross-scan variant search
        for idx_entry in variant_engine._index.get(project_id, []):
            db.upsert_code_vector(
                project_id=project_id,
                file_path=idx_entry.file_path,
                symbol_name=idx_entry.symbol,
                ast_hash=idx_entry.flow_sig.serialize()[:64] if idx_entry.flow_sig else idx_entry.file_path,
                embedding=idx_entry.embedding,
                snippet_preview=" ".join(idx_entry.normalized_tokens[:20]),
            )
        timings["S1_parse"] = int((time.perf_counter() - t1) * 1000)
        _emit(
            "scan.stage_completed",
            scan_id,
            project_id,
            {"stage": "S1_parse", "indexed_chunks": indexed_chunks, "cpg_mode": cpg_res.analysis_depth.value},
        )

        # ── S2 & S3: Detect, Normalize, Fingerprint & Blame ─────────────
        t2 = time.perf_counter()
        enabled_detectors = _select_detectors_for_scan_type(scan_type)
        registry = default_registry()
        findings: List[Finding] = registry.run_all(ctx, enabled_ids=enabled_detectors)
        if getattr(cpg_res, "flows", None) and (enabled_detectors is None or "sast.rules" in enabled_detectors):
            cpg_raw = [
                dict_to_raw_finding(
                    {
                        "rule_id": fl.get("rule_id", "CPG-XFILE"),
                        "type": "sast",
                        "title": fl.get("title", "Cross-File Interprocedural Taint Flow"),
                        "description": " -> ".join(fl.get("flow_trace") or []),
                        "remediation": f"Validate/sanitize argument passed into `{fl.get('callee_symbol')}()` across modules.",
                        "severity": "HIGH",
                        "cwe_id": fl.get("cwe", "CWE-20"),
                        "language": fl.get("language", "python"),
                        "file_path": fl.get("caller_file", "app.py"),
                        "line_start": int(fl.get("caller_line", 1)),
                        "line_end": int(fl.get("caller_line", 1)),
                        "code_snippet": fl.get("source_snippet", ""),
                        "analysis_depth": AnalysisDepth.DEEP_CPG.value,
                        "details": fl,
                    },
                    engine="cpg.cross_file",
                    origin="taint",
                )
                for fl in cpg_res.flows
            ]
            cpg_findings = registry.normalize_and_fingerprint(cpg_raw, ctx)
            seen_init = {f.fingerprint for f in findings}
            for cf in cpg_findings:
                if cf.fingerprint not in seen_init:
                    findings.append(cf)
                    seen_init.add(cf.fingerprint)

        extra_rule_findings = _scan_learned_and_custom_rules(db, project_id, target_dir, ctx)
        if extra_rule_findings:
            seen_fps = {f.fingerprint for f in findings}
            for ef in extra_rule_findings:
                if ef.fingerprint not in seen_fps:
                    findings.append(ef)
                    seen_fps.add(ef.fingerprint)

        repo_committer = GitService.get_repo_committer(target_dir)
        blame_cache: dict[tuple[str, int], dict[str, Any]] = {}
        for f in findings:
            key = (f.file_path, f.line_start)
            if key not in blame_cache:
                blame_cache[key] = GitService.get_line_blame(target_dir, f.file_path, f.line_start)
            blame = blame_cache[key]
            if not f.author_email:
                f.author_email = blame.get("author_email") or repo_committer.get("author_email") or ""
            if not f.author_name or f.author_name == "Unknown":
                f.author_name = blame.get("author_name") or repo_committer.get("author_name") or "Unknown"
            if not f.commit_sha or f.commit_sha == "HEAD":
                f.commit_sha = blame.get("commit_hash") or repo_committer.get("commit_hash") or "HEAD"
            if blame.get("commit_date") and "commit_date" not in f.details:
                f.details["commit_date"] = blame.get("commit_date")
            if blame.get("commit_message") and "commit_message" not in f.details:
                f.details["commit_message"] = blame.get("commit_message")

        timings["S2_S3_detect_normalize"] = int((time.perf_counter() - t2) * 1000)
        _emit(
            "scan.stage_completed",
            scan_id,
            project_id,
            {"stage": "S2_S3_detect_normalize", "findings_count": len(findings)},
        )

        # ── S4: Variant Discovery ───────────────────────────────────────
        t4 = time.perf_counter()
        variants_discovered = 0
        variant_targets = [
            f for f in findings
            if f.severity in {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM} and f.engine.startswith("sast")
        ][:20]
        promoted_variant_findings: list[Finding] = []
        seen_fps = {f.fingerprint for f in findings}
        for f in variant_targets:
            variant_engine.index(f, confirmed=True)
            matches = variant_engine.find_variants(f, ctx)
            for m in matches:
                variants_discovered += 1
                cand_fid: Optional[str] = None
                if m.status == "likely_variant" or m.combined_score >= variant_engine.likely_threshold:
                    promoted = variant_engine.promote_variant_to_finding(f, m, scan_id=scan_id, project_id=project_id)
                    if promoted.fingerprint not in seen_fps:
                        promoted_variant_findings.append(promoted)
                        seen_fps.add(promoted.fingerprint)
                        cand_fid = promoted.id
                db.save_variant(
                    root_finding_id=f.id,
                    project_id=project_id,
                    file_path=m.candidate_file,
                    start_line=m.line_start,
                    end_line=m.line_end,
                    match_tier=m.tier.value,
                    similarity=m.combined_score,
                    candidate_finding_id=cand_fid,
                )
                _emit(
                    "variant.discovered",
                    scan_id,
                    project_id,
                    {
                        "root_finding_id": f.id,
                        "file_path": m.candidate_file,
                        "tier": m.tier.value,
                        "similarity": m.combined_score,
                        "promoted_finding_id": cand_fid,
                    },
                )
        if promoted_variant_findings:
            findings.extend(promoted_variant_findings)
        timings["S4_variants"] = int((time.perf_counter() - t4) * 1000)

        # ── S5: FP Reduction & LLM Evidence-Checked Triage ─────────────
        t5 = time.perf_counter()
        fp_model = NexusFPModel()
        shadow_fp_model = TrainingJobService.load_shadow_fp_model(db)
        triager = NexusTriager(llm_gateway=llm_gateway, llm_policy=llm_policy)
        memories = [
            ProjectMemory(
                id=str(m["id"]),
                project_id=project_id,
                scope=str(m["pattern_key"]),
                instruction=str(m["verdict_summary"]),
                created_by="system",
            )
            for m in db.list_project_memories(project_id, limit=10)
        ]

        triaged_count = 0
        slice_cache: dict[str, CodeSlice] = {}
        finding_eval_meta: dict[str, Dict[str, Any]] = {}
        llm_triage_budget = 15

        for f in findings:
            cslice = _read_slice_for_finding(target_dir, f)
            slice_cache[f.id] = cslice
            feats = build_feature_vector(
                f,
                code_slice=cslice,
                exposure=exposure,
            )
            fp_score = fp_model.score(f, feats)
            if shadow_fp_model is not None:
                sh_score = shadow_fp_model.score(f, feats)
                db.record_shadow_prediction(
                    model_id=f"fp_classifier:{shadow_fp_model.version}",
                    finding_id=f.id,
                    p_false_positive=sh_score.p_false_positive,
                    predicted_label=1 if sh_score.p_false_positive >= 0.92 else 0,
                )
            decision = apply_fp_decision_policy(f, fp_score)

            triage_verdict = None
            if decision.action == "needs_review" and llm_policy != LLMPolicy.NONE and llm_triage_budget > 0:
                llm_triage_budget -= 1
                raw_verdict = triager.triage(f, cslice, memories)
                triage_verdict = validate_evidence_against_slice(raw_verdict, cslice)
                triaged_count += 1
                _emit(
                    "triage.decided",
                    scan_id,
                    project_id,
                    {
                        "finding_id": f.id,
                        "verdict": triage_verdict.verdict,
                        "confidence": triage_verdict.confidence,
                        "evidence_valid": len(triage_verdict.evidence) > 0,
                    },
                )

            finding_eval_meta[f.id] = {
                "fp_prob": fp_score.p_false_positive,
                "fp_decision": decision.action,
                "fp_model_version": fp_score.model_version,
                "fp_explanation": fp_score.top_factors,
                "feature_snapshot": feats.model_dump(),
                "ai_confidence_score": round(1.0 - fp_score.p_false_positive, 4),
                "ai_confidence_label": decision.action,
                "ai_confidence_rationale": triage_verdict.rationale if triage_verdict else decision.reason,
                "triaged_by": f"llm:{llm_policy.value}" if triage_verdict else "ml-fp-prior",
            }
        timings["S5_ml_triage"] = int((time.perf_counter() - t5) * 1000)

        # ── S6: Risk Scoring & Incident Forecasting ─────────────────────
        t6 = time.perf_counter()
        risk_scorer = NexusRiskScorer()
        forecaster = IncidentForecaster()
        incident_links = db.count_incident_links(project_id=project_id)

        from nexus_detectors.runtime_plugins import rasp_engine

        for f in findings:
            rt_reach = rasp_engine.resolve_runtime_reachability(
                project_id=project_id,
                package_name=f.package_name,
                file_path=f.file_path,
                code_snippet=f.code_snippet,
            )
            eff_reach = (
                Reachability(rt_reach)
                if rt_reach in {"REACHABLE", "DORMANT"}
                else (Reachability.REACHABLE if f.engine.startswith("sast") else f.reachability)
            )
            f.reachability = eff_reach
            rctx = RiskContext(
                exposure=exposure,
                reachability=eff_reach,
                incident_links_count=incident_links,
            )
            rres = risk_scorer.score(f, rctx)
            fc = forecaster.forecast(f, rctx)
            stds = map_finding_to_standards(f.cwe or "", f.engine, f.title)

            emeta = finding_eval_meta.get(f.id, {})
            emeta.update(
                {
                    "cvss_score": rres.cvss,
                    "epss_score": rres.epss,
                    "epss_percentile": round(min(0.99, rres.epss * 1.15), 4),
                    "epss_version": rres.epss_model_version or risk_scorer.epss_service.active_model_version,
                    "cisa_kev": rres.in_kev,
                    "composite_risk_score": rres.risk_score,
                    "quadrant": rres.quadrant.value,
                    "urgency": rres.urgency,
                    "sla_days": rres.sla_days,
                    "breach_prob": fc.p_30d,
                    "forecast_basis": fc.basis,
                    "forecast_ci_low": fc.interval_90d[0],
                    "forecast_ci_high": fc.interval_90d[1],
                    "standards": stds,
                }
            )
            finding_eval_meta[f.id] = emeta
        timings["S6_risk_forecast"] = int((time.perf_counter() - t6) * 1000)

        # ── S7: Propose Fixes for Top Priority Findings ─────────────────
        t7 = time.perf_counter()
        patches_proposed = 0
        if run_fixes:
            fixer = NexusFixer(llm_gateway=llm_gateway, llm_policy=llm_policy)
            fix_candidates = [
                f for f in findings
                if f.severity in {Severity.CRITICAL, Severity.HIGH}
                and (f.engine.startswith("sast") or f.engine.startswith("iac"))
            ][:5]
            for fc_item in fix_candidates:
                fixer.register_finding(fc_item)
                patches = fixer.propose(fc_item, slice_cache[fc_item.id])
                if patches:
                    patches_proposed += len(patches)
                    finding_eval_meta[fc_item.id]["proposed_patches"] = [p.model_dump() for p in patches]
        timings["S7_fix_propose"] = int((time.perf_counter() - t7) * 1000)

        # ── S8: Persist, Gate, Audit & Notify ───────────────────────────
        t8 = time.perf_counter()
        serialized_findings: list[dict[str, Any]] = []
        for f in findings:
            ld = finding_to_legacy_dict(f)
            ld.update(finding_eval_meta.get(f.id, {}))
            if f.details.get("commit_date"):
                ld["commit_date"] = f.details["commit_date"]
            if f.details.get("commit_message"):
                ld["commit_message"] = f.details["commit_message"]
            serialized_findings.append(ld)

        proj_meta = project or {"id": project_id, "name": project_name}
        scan_meta = {"id": scan_id, "status": "completed"}
        sarif_meta = artifact_store.put_bytes(
            f"scans/{scan_id}/report.sarif.json",
            ReportGenerator.generate_sarif(proj_meta, scan_meta, serialized_findings).encode("utf-8"),
            content_type="application/sarif+json",
        )
        vex_meta = artifact_store.put_bytes(
            f"scans/{scan_id}/report.openvex.json",
            ReportGenerator.generate_openvex(proj_meta, serialized_findings).encode("utf-8"),
            content_type="application/json",
        )

        prior_scans = [s for s in db.list_scans(project_id) if s.get("id") != scan_id and s.get("status") == "completed"]
        prev_findings: list[dict[str, Any]] = []
        if prior_scans:
            prev_findings = db.get_findings(scan_id=prior_scans[0]["id"], project_id=project_id)
        material_change = detect_material_changes(prev_findings, serialized_findings)

        pipeline_summary = {
            "languages": sorted(languages),
            "indexed_chunks": indexed_chunks,
            "variants_discovered": variants_discovered,
            "promoted_variants": len(promoted_variant_findings),
            "incremental_scope_files": len(scoped_files),
            "material_change": material_change,
            "triaged_count": triaged_count,
            "patches_proposed": patches_proposed,
            "artifacts": {"sarif": sarif_meta, "openvex": vex_meta},
            "stage_timings_ms": timings,
            "completed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        }
        db.update_scan_results(
            scan_id=scan_id,
            project_id=project_id,
            findings=serialized_findings,
            pipeline_details=pipeline_summary,
        )
        retired_rules = db.evaluate_and_retire_learned_rules()
        if retired_rules:
            pipeline_summary["retired_learned_rules"] = retired_rules

        fp_to_db_id = {
            row.get("fingerprint"): row["id"]
            for row in db.list_findings(project_id=project_id)
            if row.get("fingerprint") and row.get("id")
        }
        for f in findings:
            em = finding_eval_meta.get(f.id, {})
            persisted_fid = fp_to_db_id.get(f.fingerprint)
            if persisted_fid and str(em.get("triaged_by", "")).startswith("llm:"):
                db.record_triage_event(
                    finding_id=persisted_fid,
                    actor_type="llm",
                    actor_id=str(em.get("triaged_by")),
                    old_status="open",
                    new_status=str(f.status.value),
                    reason=str(em.get("ai_confidence_rationale") or ""),
                    feature_snapshot=em.get("feature_snapshot"),
                    prompt_version="triage.v1",
                )

        gate_result = QualityGate.evaluate(serialized_findings, policy_studio.get_policy(project_id))
        timings["S8_publish"] = int((time.perf_counter() - t8) * 1000)
        timings["total_ms"] = int((time.perf_counter() - t_total_start) * 1000)

        db.append_audit_log(
            event_type="scan.completed",
            user="system-worker",
            details={"scan_id": scan_id, "findings": len(serialized_findings), "gate": gate_result["status"]},
            project_id=project_id,
        )
        _emit(
            "scan.completed",
            scan_id,
            project_id,
            {
                "total_findings": len(serialized_findings),
                "variants_discovered": variants_discovered,
                "material_change": material_change,
                "gate_status": gate_result["status"],
                "timings_ms": timings,
            },
        )
        if not gate_result["passed"]:
            WebhookNotifier().send_alert(
                "critical_finding",
                {"project_id": project_id, "scan_id": scan_id, "reasons": gate_result["reasons"]},
            )

        return ScanPipelineResult(
            scan_id=scan_id,
            project_id=project_id,
            status="completed",
            total_findings=len(serialized_findings),
            variants_discovered=variants_discovered,
            triaged_count=triaged_count,
            patches_proposed=patches_proposed,
            gate_result=gate_result,
            stage_timings_ms=timings,
        )
    except Exception as exc:
        logger.exception("Scan %s failed: %s", scan_id, exc)
        db.update_scan_results(scan_id=scan_id, project_id=project_id, findings=[], error_msg=str(exc))
        _emit("scan.failed", scan_id, project_id, {"error": str(exc)})
        return ScanPipelineResult(
            scan_id=scan_id,
            project_id=project_id,
            status="failed",
            total_findings=0,
            variants_discovered=0,
            triaged_count=0,
            patches_proposed=0,
            error_message=str(exc),
        )
    finally:
        if cloned_tmp_dir:
            GitService.cleanup_workspace(cloned_tmp_dir)
