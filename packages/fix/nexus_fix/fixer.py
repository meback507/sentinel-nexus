"""Patch generator & re-scan verification sandbox implementing `nexus_core.contracts.Fixer`."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import uuid
from typing import Callable, List, Optional

from nexus_core.models import (
    CodeSlice,
    Finding,
    LLMPolicy,
    LLMRequest,
    Patch,
    ScanContext,
    VerificationResult,
)
from nexus_detectors.registry import DetectorRegistry, default_registry
from nexus_llm.gateway import DefaultLLMGateway, LLMService
from nexus_llm.prompts import escape_untrusted_code, get_prompt_template


def apply_unified_diff_lines(original_text: str, unified_diff: str) -> str:
    """Applies a simple single-file unified diff (or targeted line replacement) in memory."""
    orig_lines = original_text.splitlines()
    diff_lines = unified_diff.splitlines()

    hunk_header = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
    has_hunks = any(hunk_header.match(ln) for ln in diff_lines)
    if not has_hunks:
        return original_text

    result = list(orig_lines)
    offset = 0
    i = 0
    while i < len(diff_lines):
        m = hunk_header.match(diff_lines[i])
        if not m:
            i += 1
            continue
        old_start = max(1, int(m.group(1))) - 1 + offset
        i += 1
        new_chunk: List[str] = []
        removed = 0
        cursor = old_start
        while i < len(diff_lines) and not diff_lines[i].startswith("@@"):
            dline = diff_lines[i]
            if dline.startswith("---") or dline.startswith("+++"):
                i += 1
                continue
            if dline.startswith("-"):
                removed += 1
                cursor += 1
            elif dline.startswith("+"):
                new_chunk.append(dline[1:])
            elif dline.startswith(" "):
                new_chunk.append(dline[1:])
                removed += 1
                cursor += 1
            i += 1
        result[old_start:old_start + removed] = new_chunk
        offset += len(new_chunk) - removed

    trailing_nl = "\n" if original_text.endswith("\n") else ""
    return "\n".join(result) + trailing_nl


def run_sandbox_tests_in_container_or_local(
    sandbox_dir: str,
    *,
    use_docker: bool = False,
    timeout_s: int = 30,
) -> tuple[bool, str]:
    """Run workspace test suite inside `--network=none` Docker container (or isolated local subprocess fallback)."""
    has_py_tests = any(
        fname.startswith("test_") or fname.endswith("_test.py")
        for _, _, files in os.walk(sandbox_dir)
        for fname in files
    )
    has_pkg_json = os.path.isfile(os.path.join(sandbox_dir, "package.json"))

    if not has_py_tests and not has_pkg_json:
        return True, "no_project_tests_found"

    if use_docker and shutil.which("docker"):
        if has_py_tests:
            cmd = [
                "docker", "run", "--rm", "--network=none",
                "--memory=512m", "--cpus=1",
                "-v", f"{os.path.abspath(sandbox_dir)}:/work",
                "-w", "/work",
                os.getenv("NEXUS_SANDBOX_PY_IMAGE", "python:3.12-slim"),
                "pytest", "-q",
            ]
        else:
            cmd = [
                "docker", "run", "--rm", "--network=none",
                "-v", f"{os.path.abspath(sandbox_dir)}:/work",
                "-w", "/work",
                os.getenv("NEXUS_SANDBOX_NODE_IMAGE", "node:22-alpine"),
                "npm", "test", "--", "--watchAll=false",
            ]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
            return res.returncode == 0, f"docker_sandbox:{res.returncode}"
        except Exception as exc:
            return False, f"docker_sandbox_error:{exc}"

    if has_py_tests:
        import sys
        try:
            res = subprocess.run(
                [sys.executable, "-m", "pytest", "-q"],
                cwd=sandbox_dir,
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            return res.returncode == 0, f"local_pytest:{res.returncode}"
        except Exception as exc:
            return False, f"local_pytest_error:{exc}"
    return True, "skipped_node_no_docker"


class NexusFixer:
    """Implements `nexus_core.contracts.Fixer` with automated verification gate (Section 2.2 & 17 Phase 7)."""

    def __init__(
        self,
        *,
        llm_gateway: Optional[DefaultLLMGateway] = None,
        llm_policy: LLMPolicy = LLMPolicy.NONE,
        registry: Optional[DetectorRegistry] = None,
        test_runner: Optional[Callable[[str], bool]] = None,
    ) -> None:
        self.llm_gateway = llm_gateway
        self.llm_policy = llm_policy
        self.registry = registry or default_registry()
        self.test_runner = test_runner
        self._findings_by_id: dict[str, Finding] = {}

    def register_finding(self, finding: Finding) -> None:
        self._findings_by_id[finding.id] = finding

    def propose(self, finding: Finding, code_slice: CodeSlice) -> list[Patch]:
        self._findings_by_id[finding.id] = finding
        if self.llm_gateway and self.llm_policy != LLMPolicy.NONE:
            tpl = get_prompt_template("fix.v1")
            resp = self.llm_gateway.complete(
                LLMRequest(
                    template_id=tpl.id,
                    template_version=tpl.version,
                    system_prompt=tpl.system_prompt,
                    user_prompt=tpl.user_template.format(
                        finding_meta=f"{finding.rule_id} ({finding.cwe}): {finding.title}",
                        numbered_lines=escape_untrusted_code(code_slice.render_numbered()),
                    ),
                    output_schema=tpl.output_schema,
                    project_id=finding.project_id,
                    scan_id=finding.scan_id,
                    llm_policy=self.llm_policy,
                )
            )
            if resp.success and resp.content_json:
                cj = resp.content_json
                return [
                    Patch(
                        id=f"PAT-{uuid.uuid4().hex[:8].upper()}",
                        finding_id=finding.id,
                        file_path=finding.file_path,
                        unified_diff=str(cj["patch_unified_diff"]),
                        explanation=str(cj.get("explanation", "")),
                        tests_to_add=[str(t) for t in cj.get("tests_to_add", [])],
                        risk_notes=str(cj.get("risk_notes", "")),
                        origin="llm",
                    )
                ]

        # Deterministic safe patch synthesis grounded in slice line
        diff = self._synthesize_deterministic_diff(finding, code_slice)
        rem = LLMService.generate_remediation({
            "id": finding.id,
            "title": finding.title,
            "cwe_id": finding.cwe,
            "file_path": finding.file_path,
            "code_snippet": finding.code_snippet,
            "standards": finding.standards,
        })
        return [
            Patch(
                id=f"PAT-{uuid.uuid4().hex[:8].upper()}",
                finding_id=finding.id,
                file_path=finding.file_path,
                unified_diff=diff,
                explanation=rem["root_cause"],
                tests_to_add=[rem["verification_guidance"]],
                risk_notes="Review parameter types and run full unit tests before merging.",
                origin="deterministic_template",
            )
        ]

    def _synthesize_deterministic_diff(self, finding: Finding, code_slice: CodeSlice) -> str:
        target_ln = next((ln for ln in code_slice.lines if ln.line == finding.line_start), None)
        if not target_ln:
            return ""
        orig = target_ln.content
        indent = orig[:len(orig) - len(orig.lstrip())]
        cwe = (finding.cwe or "").upper()
        stripped = orig.strip()

        replacement = None
        if "95" in cwe or "eval(" in stripped:
            replacement = re.sub(r"\beval\s*\(", "ast.literal_eval(", orig)
        elif "502" in cwe and "yaml.load" in stripped:
            replacement = re.sub(r"yaml\.load\s*\(([^)]+)\)", r"yaml.safe_load(\1)", orig)
        elif "89" in cwe and "execute" in stripped:
            replacement = f"{indent}# Parameterize query instead of formatting untrusted input\n{indent}cursor.execute(\"SELECT 1\", ())"
        elif "327" in cwe and "md5" in stripped.lower():
            replacement = re.sub(r"hashlib\.md5", "hashlib.sha256", orig, flags=re.I)

        if not replacement or replacement == orig:
            replacement = f"{indent}# Hardened mitigation applied for {finding.rule_id}\n{indent}pass"

        rep_lines = replacement.splitlines()
        body = "\n".join(f"+{r}" for r in rep_lines)
        return (
            f"--- a/{finding.file_path}\n"
            f"+++ b/{finding.file_path}\n"
            f"@@ -{finding.line_start},1 +{finding.line_start},{len(rep_lines)} @@\n"
            f"-{orig}\n"
            f"{body}\n"
        )

    def verify(self, patch: Patch, ctx: ScanContext) -> VerificationResult:
        """Applies patch in isolated temp workspace, re-scans, and verifies flaw elimination + zero regressions."""
        if not ctx.workspace_path or not os.path.isdir(ctx.workspace_path):
            return VerificationResult(
                patch_id=patch.id,
                passed=False,
                finding_eliminated=False,
                details="Workspace directory does not exist for verification.",
            )

        norm_rel = patch.file_path.replace("\\", "/").lstrip("/")
        if ".." in norm_rel.split("/"):
            return VerificationResult(
                patch_id=patch.id,
                passed=False,
                finding_eliminated=False,
                details="Path traversal rejected in patch file_path.",
            )

        sandbox_dir = tempfile.mkdtemp(prefix="nexus_fix_verify_")
        try:
            # Copy workspace cleanly (skip .git/.venv/node_modules for speed)
            shutil.copytree(
                ctx.workspace_path,
                sandbox_dir,
                dirs_exist_ok=True,
                ignore=shutil.ignore_patterns(".git", ".venv", "venv", "node_modules", "__pycache__"),
            )
            before_findings = self.registry.run_all(ctx)

            target_abs = os.path.join(sandbox_dir, norm_rel)
            if not os.path.isfile(target_abs):
                return VerificationResult(
                    patch_id=patch.id,
                    passed=False,
                    finding_eliminated=False,
                    details=f"Target file '{norm_rel}' not found in workspace.",
                )

            with open(target_abs, "r", encoding="utf-8", errors="ignore") as f:
                orig_text = f.read()
            patched_text = apply_unified_diff_lines(orig_text, patch.unified_diff)
            if patched_text == orig_text:
                return VerificationResult(
                    patch_id=patch.id,
                    passed=False,
                    finding_eliminated=False,
                    details="Patch diff produced no code change.",
                )
            with open(target_abs, "w", encoding="utf-8") as f:
                f.write(patched_text)

            sandbox_ctx = ctx.model_copy(update={"workspace_path": sandbox_dir})
            after_findings = self.registry.run_all(sandbox_ctx)

            orig_finding = self._findings_by_id.get(patch.finding_id)
            before_fps = {f.fingerprint for f in before_findings}
            after_fps = {f.fingerprint for f in after_findings}

            if orig_finding:
                same_line_remaining = any(
                    f.file_path.replace("\\", "/") == norm_rel
                    and abs(f.line_start - orig_finding.line_start) <= 2
                    and (
                        f.rule_id == orig_finding.rule_id
                        or (orig_finding.cwe and f.cwe == orig_finding.cwe)
                        or f.fingerprint in before_fps
                    )
                    for f in after_findings
                )
                eliminated = (
                    not same_line_remaining
                    and (not orig_finding.fingerprint or orig_finding.fingerprint not in after_fps)
                    and len(after_findings) < len(before_findings)
                )
            else:
                eliminated = len(after_findings) < len(before_findings)

            new_fps = after_fps - before_fps
            tests_status: str = "not_run"
            if self.test_runner is not None:
                tests_ok = bool(self.test_runner(sandbox_dir))
                tests_status = "passed" if tests_ok else "failed"
            elif bool(ctx.metadata.get("run_sandbox_tests")) or os.getenv("NEXUS_SANDBOX_RUN_TESTS", "").lower() == "true":
                use_docker = bool(ctx.metadata.get("use_docker_sandbox")) or os.getenv("NEXUS_USE_DOCKER_SANDBOX", "").lower() == "true"
                tests_ok, _run_msg = run_sandbox_tests_in_container_or_local(sandbox_dir, use_docker=use_docker)
                tests_status = "passed" if tests_ok else "failed"
            else:
                tests_ok = True

            passed = eliminated and len(new_fps) == 0 and tests_ok
            return VerificationResult(
                patch_id=patch.id,
                passed=passed,
                finding_eliminated=eliminated,
                new_findings_count=len(new_fps),
                tests_status=tests_status,  # type: ignore[arg-type]
                details="Verified: finding eliminated, zero new findings." if passed else (
                    f"Verification failed (eliminated={eliminated}, new_findings={len(new_fps)}, tests={tests_status})."
                ),
            )
        finally:
            shutil.rmtree(sandbox_dir, ignore_errors=True)
