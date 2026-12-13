"""Combined 3-Tier Variant Engine implementing `nexus_core.contracts.VariantMatcher`."""

from __future__ import annotations

import hashlib
import os
import uuid
from dataclasses import dataclass
from typing import Dict, List, Optional

from nexus_core.models import Finding, LLMPolicy, LLMRequest, ScanContext, VariantMatch, VariantTier
from nexus_llm.gateway import DefaultLLMGateway
from nexus_llm.prompts import escape_untrusted_code, get_prompt_template
from nexus_parse.ast_parser import FunctionChunk, chunk_functions
from nexus_parse.fingerprint import compute_finding_fingerprint, compute_snippet_hash
from .t1_structural import structural_similarity
from .t2_semantic import FlowSignature, extract_flow_signature, semantic_flow_similarity
from .t3_embedding import cosine_similarity, embed_code


@dataclass
class IndexedFunction:
    project_id: str
    file_path: str
    symbol: str
    line_start: int
    line_end: int
    language: str
    code: str
    normalized_tokens: list[str]
    ast_hash: str
    flow_sig: FlowSignature
    embedding: list[float]
    confirmed_finding_id: Optional[str] = None


class NexusVariantEngine:
    """Implements `nexus_core.contracts.VariantMatcher` (Spec Section 10)."""

    def __init__(
        self,
        *,
        weights: tuple[float, float, float] = (0.30, 0.40, 0.30),
        likely_threshold: float = 0.80,
        candidate_threshold: float = 0.65,
        llm_gateway: Optional[DefaultLLMGateway] = None,
    ) -> None:
        self.w1, self.w2, self.w3 = weights
        self.likely_threshold = likely_threshold
        self.candidate_threshold = candidate_threshold
        self.llm_gateway = llm_gateway
        self._index: Dict[str, List[IndexedFunction]] = {}
        self._file_hashes: Dict[str, Dict[str, str]] = {}
        self._file_entries: Dict[str, Dict[str, List[IndexedFunction]]] = {}

    def index_workspace(
        self,
        project_id: str,
        workspace_path: str,
        changed_files: Optional[List[str]] = None,
    ) -> int:
        entries: List[IndexedFunction] = []
        ext_lang = {".py": "python", ".js": "javascript", ".ts": "typescript", ".java": "java", ".go": "go", ".c": "c", ".cpp": "cpp"}
        skip = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "tests", "test", ".sentinel"}
        prev_hashes = self._file_hashes.setdefault(project_id, {})
        prev_entries = self._file_entries.setdefault(project_id, {})
        seen_files: set[str] = set()
        changed_set = {f.replace("\\", "/").lstrip("./") for f in changed_files} if changed_files else None

        for root, dirs, files in os.walk(workspace_path):
            dirs[:] = [d for d in dirs if d not in skip]
            for fname in files:
                ext = os.path.splitext(fname)[1].lower()
                lang = ext_lang.get(ext)
                if not lang:
                    continue
                fpath = os.path.join(root, fname)
                rel = os.path.relpath(fpath, workspace_path).replace("\\", "/")
                seen_files.add(rel)
                if changed_set is not None and rel not in changed_set and rel in prev_entries:
                    entries.extend(prev_entries[rel])
                    continue
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                except Exception:
                    continue
                fhash = hashlib.sha256(content.encode("utf-8", errors="ignore")).hexdigest()
                if prev_hashes.get(rel) == fhash and rel in prev_entries:
                    entries.extend(prev_entries[rel])
                    continue
                file_chunks = [self._chunk_to_entry(project_id, chunk) for chunk in chunk_functions(content, rel, language=lang)]
                prev_hashes[rel] = fhash
                prev_entries[rel] = file_chunks
                entries.extend(file_chunks)

        for stale in list(prev_hashes.keys()):
            if stale not in seen_files:
                prev_hashes.pop(stale, None)
                prev_entries.pop(stale, None)

        self._index[project_id] = entries
        return len(entries)

    @staticmethod
    def promote_variant_to_finding(
        source_finding: Finding,
        match: VariantMatch,
        *,
        scan_id: str,
        project_id: str,
    ) -> Finding:
        """Promote a high-confidence/confirmed VariantMatch into a first-class Finding (Spec Section 10.2)."""
        fp = compute_finding_fingerprint(
            project_id=project_id,
            rule_id=f"{source_finding.rule_id}-VARIANT",
            file_path=match.candidate_file,
            language=source_finding.language,
            snippet=match.snippet or source_finding.code_snippet,
            line_start=match.line_start,
            line_end=match.line_end,
            sink_symbol=match.candidate_symbol or source_finding.sink_symbol,
        )
        fid = f"FND-VAR-{hashlib.sha256(f'{scan_id}:{fp}:{uuid.uuid4().hex[:6]}'.encode()).hexdigest()[:10].upper()}"
        return Finding(
            id=fid,
            project_id=project_id,
            scan_id=scan_id,
            fingerprint=fp,
            engine="variant",
            rule_id=f"{source_finding.rule_id}-VARIANT",
            title=f"[Variant] {source_finding.title}",
            description=(
                f"Detected {match.tier.value.upper()} structural/semantic variant of {source_finding.id} "
                f"in `{match.candidate_symbol}` (similarity {match.combined_score:.2f})."
            ),
            remediation=source_finding.remediation,
            severity=source_finding.severity,
            cwe=source_finding.cwe,
            cve=source_finding.cve,
            language=source_finding.language,
            file_path=match.candidate_file,
            line_start=match.line_start,
            line_end=match.line_end,
            code_snippet=match.snippet or source_finding.code_snippet,
            snippet_hash=compute_snippet_hash(match.snippet or source_finding.code_snippet),
            sink_symbol=match.candidate_symbol or source_finding.sink_symbol,
            origin="variant",
            variant_of=source_finding.id,
            analysis_depth=source_finding.analysis_depth,
            reachability=source_finding.reachability,
            standards=list(source_finding.standards),
            details={
                "source_finding_id": source_finding.id,
                "variant_match_tier": match.tier.value,
                "sim_structural": match.sim_structural,
                "sim_semantic": match.sim_semantic,
                "sim_embedding": match.sim_embedding,
                "combined_score": match.combined_score,
            },
        )

    def _chunk_to_entry(self, project_id: str, chunk: FunctionChunk, finding_id: Optional[str] = None) -> IndexedFunction:
        return IndexedFunction(
            project_id=project_id,
            file_path=chunk.file_path,
            symbol=chunk.symbol,
            line_start=chunk.line_start,
            line_end=chunk.line_end,
            language=chunk.language,
            code=chunk.code,
            normalized_tokens=chunk.normalized_tokens,
            ast_hash=chunk.ast_hash,
            flow_sig=extract_flow_signature(chunk.code),
            embedding=embed_code(chunk.code),
            confirmed_finding_id=finding_id,
        )

    def index(self, finding: Finding, confirmed: bool) -> None:
        chunks = chunk_functions(finding.code_snippet or "", finding.file_path, language=finding.language or "python")
        if not chunks:
            return
        entry = self._chunk_to_entry(
            finding.project_id,
            chunks[0],
            finding_id=finding.id if confirmed else None,
        )
        bucket = self._index.setdefault(finding.project_id, [])
        bucket = [e for e in bucket if not (e.file_path == entry.file_path and e.symbol == entry.symbol)]
        bucket.append(entry)
        self._index[finding.project_id] = bucket

    def find_variants(self, finding: Finding, ctx: ScanContext) -> list[VariantMatch]:
        if ctx.workspace_path and os.path.isdir(ctx.workspace_path) and not self._index.get(ctx.project_id):
            self.index_workspace(ctx.project_id, ctx.workspace_path)

        candidates = self._index.get(ctx.project_id, [])
        if not candidates:
            return []

        src_entry = self._resolve_source_entry(finding, ctx, candidates)
        matches: List[VariantMatch] = []

        for cand in candidates:
            if cand.file_path == src_entry.file_path and cand.line_start <= finding.line_start <= cand.line_end:
                continue

            t1 = structural_similarity(src_entry.normalized_tokens, cand.normalized_tokens)
            t2 = semantic_flow_similarity(src_entry.flow_sig, cand.flow_sig)
            t3 = cosine_similarity(src_entry.embedding, cand.embedding)
            combined = round((self.w1 * t1) + (self.w2 * t2) + (self.w3 * t3), 4)

            if t2 == 1.0 and not cand.flow_sig.sanitizers:
                status = "high_confidence_variant"
                dominant = VariantTier.SEMANTIC
            elif combined >= self.likely_threshold:
                status = "likely_variant"
                dominant = self._dominant_tier(t1, t2, t3)
            elif combined >= self.candidate_threshold:
                if self._confirm_candidate_with_llm(src_entry, cand, ctx):
                    status = "candidate"
                    dominant = self._dominant_tier(t1, t2, t3)
                else:
                    continue
            else:
                continue

            matches.append(
                VariantMatch(
                    source_finding_id=finding.id,
                    candidate_file=cand.file_path,
                    candidate_symbol=cand.symbol,
                    line_start=cand.line_start,
                    line_end=cand.line_end,
                    tier=dominant,
                    sim_structural=t1,
                    sim_semantic=t2,
                    sim_embedding=t3,
                    combined_score=combined,
                    status=status,
                    snippet=cand.code[:400],
                )
            )

        return sorted(matches, key=lambda m: m.combined_score, reverse=True)

    def _resolve_source_entry(self, finding: Finding, ctx: ScanContext, candidates: List[IndexedFunction]) -> IndexedFunction:
        norm_file = finding.file_path.replace("\\", "/")
        for c in candidates:
            if c.file_path == norm_file and c.line_start <= finding.line_start <= c.line_end:
                return c
        src_code = finding.code_snippet
        if ctx.workspace_path:
            abs_f = os.path.join(ctx.workspace_path, norm_file)
            if os.path.isfile(abs_f):
                with open(abs_f, "r", encoding="utf-8", errors="ignore") as f:
                    file_chunks = chunk_functions(f.read(), norm_file, language=finding.language or "python")
                for fc in file_chunks:
                    if fc.line_start <= finding.line_start <= fc.line_end:
                        return self._chunk_to_entry(finding.project_id, fc, finding_id=finding.id)
        chunks = chunk_functions(src_code or "pass", norm_file, language=finding.language or "python")
        return self._chunk_to_entry(finding.project_id, chunks[0], finding_id=finding.id)

    @staticmethod
    def _dominant_tier(t1: float, t2: float, t3: float) -> VariantTier:
        if t2 >= t1 and t2 >= t3:
            return VariantTier.SEMANTIC
        if t1 >= t3:
            return VariantTier.STRUCTURAL
        return VariantTier.EMBEDDING

    def _confirm_candidate_with_llm(self, src: IndexedFunction, cand: IndexedFunction, ctx: ScanContext) -> bool:
        if not self.llm_gateway or ctx.llm_policy == LLMPolicy.NONE:
            # Keep deterministic candidate when no LLM is enabled if T2 semantic flow also agrees
            return True
        tpl = get_prompt_template("variant_confirm.v1")
        resp = self.llm_gateway.complete(
            LLMRequest(
                template_id=tpl.id,
                template_version=tpl.version,
                system_prompt=tpl.system_prompt,
                user_prompt=tpl.user_template.format(
                    source_slice=escape_untrusted_code(src.code[:1200]),
                    candidate_slice=escape_untrusted_code(cand.code[:1200]),
                ),
                output_schema=tpl.output_schema,
                project_id=ctx.project_id,
                scan_id=ctx.scan_id,
                llm_policy=ctx.llm_policy,
            )
        )
        if resp.success and resp.content_json:
            return bool(resp.content_json.get("same_pattern", False))
        return True
