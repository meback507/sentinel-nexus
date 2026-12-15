"""Unified Sentinel Nexus CLI (`nexus` & ThreatGate compatibility entrypoint)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from nexus_core.models import (
    Exposure,
    LLMPolicy,
    RiskContext,
    ScanContext,
    finding_to_legacy_dict,
)
from nexus_db.sqlite_store import db
from nexus_detectors.registry import default_registry
from nexus_detectors.threatgate import (
    ThreatEngine,
    extract_seal_from_markdown,
    generate_keypair,
    generate_security_regression_test,
    sign_payload,
    verify_payload,
)
from nexus_fix.fixer import NexusFixer
from nexus_ingest.workspace import detect_languages, sanitize_workspace
from nexus_integrations.ci_gate import QualityGate, policy_studio
from nexus_llm.gateway import llm_gateway
from nexus_parse.slicer import CodeSlicer
from nexus_reports.exporters import ReportGenerator
from nexus_risk.scorer import NexusRiskScorer
from nexus_rules.manager import rule_manager
from nexus_rules.open_rule_db import open_rule_db

app = typer.Typer(
    name="nexus",
    help="Sentinel Nexus — ML-Guided AppSec, Variant Discovery & ThreatGate CLI",
    add_completion=False,
)
hook_app = typer.Typer(help="Manage Git pre-commit / pre-push security hooks")
admin_app = typer.Typer(help="Bootstrap and administer local Sentinel Nexus instance")
app.add_typer(hook_app, name="hook")
app.add_typer(admin_app, name="admin")

console = Console()


def _changed_files_from_git(target: str, base_ref: str) -> Optional[list[str]]:
    """Collect changed file paths relative to `target` from Git diff against `base_ref`."""
    for diff_expr in (f"{base_ref}...HEAD", base_ref):
        try:
            proc = subprocess.run(
                ["git", "-C", target, "diff", "--name-only", diff_expr],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if proc.returncode == 0:
                files = [line.strip().replace("\\", "/") for line in proc.stdout.splitlines() if line.strip()]
                return files
        except Exception:
            continue
    return None


@app.command("scan")
def scan_cmd(
    path: str = typer.Argument(".", help="Local repository or directory to scan"),
    scan_type: str = typer.Option("full", "--type", "-t", help="Scan scope: full|sast|sca|secrets|iac|api|llm"),
    fmt: str = typer.Option("table", "--format", "-f", help="Output format: table|json|sarif|markdown"),
    fail_on_gate: bool = typer.Option(False, "--fail-on-gate", help="Exit 1 if CI Quality Gate fails"),
    diff_ref: Optional[str] = typer.Option(None, "--diff", "-d", help="Git base ref (e.g. origin/main) for diff-only baseline gating"),
    fail_on: Optional[str] = typer.Option(None, "--fail-on", help="Fail if findings match threshold: ACT_NOW|CRITICAL|HIGH|MEDIUM"),
    project_id: str = typer.Option("local-cli", "--project", "-p", help="Project identifier"),
    llm_policy: str = typer.Option("none", "--llm-policy", help="none|local_only|external_ok"),
) -> None:
    """Run local Sentinel Nexus multi-engine AppSec scan & risk prioritization."""
    target = os.path.abspath(path)
    if not os.path.exists(target):
        console.print(f"[red]Target path does not exist: {target}[/red]")
        raise typer.Exit(code=2)

    sanitize_workspace(target)
    languages = detect_languages(target)
    try:
        policy_enum = LLMPolicy(llm_policy)
    except ValueError:
        policy_enum = LLMPolicy.NONE

    ctx = ScanContext(
        project_id=project_id,
        scan_id="cli-scan",
        workspace_path=target,
        languages=languages,
        llm_policy=policy_enum,
        exposure=Exposure.INTERNAL,
    )

    enabled_map: dict[str, Optional[set[str]]] = {
        "full": None,
        "sast": {"sast.rules"},
        "sca": {"sca.manifests"},
        "secrets": {"secrets.entropy"},
        "iac": {"iac.policy"},
        "api": {"apispec.openapi"},
        "llm": {"llm.guard"},
    }
    findings = default_registry().run_all(ctx, enabled_ids=enabled_map.get(scan_type.lower()))
    changed_files: Optional[list[str]] = None
    if diff_ref:
        changed_files = _changed_files_from_git(target, diff_ref)
        if changed_files is not None:
            changed_set = set(changed_files)
            findings = [f for f in findings if str(f.file_path).replace("\\", "/") in changed_set]

    scorer = NexusRiskScorer()
    rctx = RiskContext(exposure=Exposure.INTERNAL)

    legacy_items = []
    for f in findings:
        res = scorer.score(f, rctx)
        d = finding_to_legacy_dict(f)
        d.update(
            {
                "cvss_score": res.cvss,
                "epss_score": res.epss,
                "composite_risk_score": res.risk_score,
                "quadrant": res.quadrant.value,
                "urgency": res.urgency,
                "sla_days": res.sla_days,
                "cisa_kev": res.in_kev,
            }
        )
        legacy_items.append(d)

    # Load .sentinel-policy.yaml from repo root if present
    sentinel_policy_file = Path(target) / ".sentinel-policy.yaml"
    if sentinel_policy_file.is_file():
        try:
            policy_studio.set_policy(sentinel_policy_file.read_text(encoding="utf-8"), project_id=project_id)
        except Exception:
            pass
    gate = policy_studio.evaluate_with_waivers(legacy_items, project_id=project_id, store=db, repo_path=target)

    threshold_failed = False
    if fail_on:
        want = fail_on.strip().upper()
        if want == "ACT_NOW":
            threshold_failed = any(str(x.get("quadrant") or "").upper() in {"ACT_NOW", "Q1"} for x in legacy_items)
        else:
            rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
            min_r = rank.get(want, 3)
            threshold_failed = any(rank.get(str(x.get("severity") or "MEDIUM").upper(), 0) >= min_r for x in legacy_items)

    if fmt.lower() == "json":
        typer.echo(
            json.dumps(
                {
                    "findings": legacy_items,
                    "gate": gate,
                    "diff_ref": diff_ref,
                    "changed_files": changed_files,
                    "fail_on": fail_on,
                    "threshold_failed": threshold_failed,
                },
                indent=2,
                default=str,
            )
        )
    elif fmt.lower() == "sarif":
        typer.echo(ReportGenerator.generate_sarif({"name": project_id}, {"id": "cli-scan"}, legacy_items))
    elif fmt.lower() == "vex":
        typer.echo(ReportGenerator.generate_openvex({"name": project_id}, legacy_items))
    elif fmt.lower() == "markdown":
        typer.echo(ReportGenerator.generate_markdown(legacy_items, project_id))
    else:
        table = Table(title=f"Sentinel Nexus Scan Results ({len(legacy_items)} findings)")
        table.add_column("Sev", width=10)
        table.add_column("Risk", width=6)
        table.add_column("Quad", width=15)
        table.add_column("File", width=36)
        table.add_column("Title")
        for item in sorted(legacy_items, key=lambda x: x["composite_risk_score"], reverse=True)[:50]:
            table.add_row(
                str(item["severity"]),
                str(item["composite_risk_score"]),
                str(item["quadrant"]),
                f"{item['file_path']}:{item['line_start']}",
                str(item["title"])[:64],
            )
        console.print(table)
        console.print(
            Panel(
                f"Gate Status: [bold]{gate['status']}[/bold] | Critical={gate['metrics']['critical']} "
                f"High={gate['metrics']['high']} Secrets={gate['metrics']['secrets']}",
                title="Quality Gate",
            )
        )

    if (fail_on_gate and not gate["passed"]) or threshold_failed:
        raise typer.Exit(code=1)


@app.command("fix")
def fix_cmd(
    path: str = typer.Argument(..., help="Target file or directory"),
    finding_title: Optional[str] = typer.Option(None, "--title", help="Filter findings by title substring"),
    apply_verified: bool = typer.Option(False, "--apply", help="Verify patch against workspace and print verified diff"),
) -> None:
    """Synthesize and verify remediation patches for detected findings."""
    target = os.path.abspath(path)
    ws = target if os.path.isdir(target) else os.path.dirname(target)
    ctx = ScanContext(
        project_id="cli-fix",
        scan_id="cli-fix",
        workspace_path=ws,
        languages=detect_languages(ws),
        llm_policy=LLMPolicy.NONE,
        exposure=Exposure.INTERNAL,
    )
    findings = default_registry().run_all(ctx, enabled_ids={"sast.rules"})
    if not os.path.isdir(target):
        rel = os.path.relpath(target, ws).replace("\\", "/")
        findings = [f for f in findings if f.file_path == rel]
    if finding_title:
        findings = [f for f in findings if finding_title.lower() in f.title.lower()]

    if not findings:
        console.print("[green]No SAST findings matched for auto-remediation.[/green]")
        return

    fixer = NexusFixer(llm_gateway=llm_gateway, llm_policy=LLMPolicy.NONE)
    for f in findings[:10]:
        full = os.path.join(ws, f.file_path)
        content = Path(full).read_text(encoding="utf-8", errors="ignore") if os.path.isfile(full) else f.code_snippet
        cslice = CodeSlicer.slice_from_content(
            file_path=f.file_path,
            content=content,
            line_start=f.line_start,
            line_end=f.line_end,
        )
        fixer.register_finding(f)
        patches = fixer.propose(f, cslice)
        for p in patches:
            ver = fixer.verify(p, ctx) if apply_verified else None
            console.print(Panel(p.unified_diff or p.explanation, title=f"{f.title} ({f.file_path}:{f.line_start})"))
            if ver:
                status_str = "[green]VERIFIED[/green]" if ver.passed else f"[red]BLOCKED: {ver.details}[/red]"
                console.print(f"Verification Gate: {status_str}")


@hook_app.command("install")
def hook_install_cmd(
    repo: str = typer.Option(".", "--repo", help="Git repository root"),
    hook_type: str = typer.Option("pre-commit", "--type", help="pre-commit or pre-push"),
) -> None:
    """Install a local Git pre-commit/pre-push hook invoking `nexus scan --fail-on-gate`."""
    git_dir = Path(repo) / ".git"
    if not git_dir.is_dir():
        console.print(f"[red]No .git directory found in {repo}[/red]")
        raise typer.Exit(code=1)
    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_file = hooks_dir / hook_type
    script = (
        "#!/bin/sh\n"
        "# Installed by Sentinel Nexus CLI\n"
        "python -m nexus_cli.main scan . --type secrets --fail-on-gate\n"
        "exit $?\n"
    )
    hook_file.write_text(script, encoding="utf-8")
    try:
        os.chmod(hook_file, 0o755)
    except Exception:
        pass
    console.print(f"[green]Installed Sentinel Nexus {hook_type} hook at {hook_file}[/green]")


@app.command("list-rules")
def list_rules_cmd(
    language: Optional[str] = typer.Option(None, "--lang", "-l", help="Filter rules by language"),
    as_json: bool = typer.Option(False, "--json", help="Emit JSON rule catalog summary"),
) -> None:
    """List built-in, SonarQube RSPEC, and custom rules."""
    catalog = rule_manager.get_complete_rule_catalog()
    if as_json:
        typer.echo(json.dumps(catalog, indent=2, default=str))
        return
    rules = open_rule_db.get_all_rules(language=language, active_only=False)
    table = Table(title=f"Sentinel Nexus Rules ({len(rules)} shown)")
    table.add_column("ID", width=18)
    table.add_column("Severity", width=10)
    table.add_column("Languages", width=20)
    table.add_column("Title")
    for r in rules[:40]:
        table.add_row(str(r.get("id")), str(r.get("severity")), ",".join(r.get("languages") or []), str(r.get("name"))[:60])
    console.print(table)


@app.command("init-sonar")
def init_sonar_cmd(out_dir: str = typer.Option(".sentinel", "--out-dir")) -> None:
    """Initialize SonarQube RSPEC local profile JSON exports."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    rules = open_rule_db.get_sonarqube_rules(active_only=True)
    out_file = target / "sonar-profile.json"
    out_file.write_text(json.dumps({"rules": rules, "count": len(rules)}, indent=2), encoding="utf-8")
    console.print(f"[green]Initialized SonarQube profile with {len(rules)} rules at {out_file}[/green]")


@app.command("init-keys")
def init_keys_cmd(out_dir: str = typer.Option(".threatmodel", "--out-dir", "-o")) -> None:
    """Initialize Ed25519 keypair for ThreatGate architectural signing."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    priv_f, pub_f = target / "private_key.pem", target / "public_key.pem"
    if priv_f.exists() and pub_f.exists():
        console.print(f"[yellow]Keys already exist in {out_dir}/[/yellow]")
        return
    priv, pub = generate_keypair()
    priv_f.write_bytes(priv)
    pub_f.write_bytes(pub)
    console.print(f"[green]Generated Ed25519 ThreatGate keypair in {out_dir}/[/green]")


@app.command("threat-model")
def threat_model_cmd(
    file_path: str = typer.Argument(..., help="Source file to threat-model"),
    sign: bool = typer.Option(True, "--sign/--no-sign"),
    key_path: str = typer.Option(".threatmodel/private_key.pem", "--key", "-k"),
    test_gen: bool = typer.Option(True, "--test-gen/--no-test-gen"),
) -> None:
    """Run ThreatGate STRIDE architectural modeling, Ed25519 sealing & test generation."""
    p = Path(file_path)
    if not p.is_file():
        console.print(f"[red]File not found: {file_path}[/red]")
        raise typer.Exit(code=1)
    code = p.read_text(encoding="utf-8")
    engine = ThreatEngine()
    report = engine.evaluate_code(file_path, code)
    if not report.is_approved:
        console.print(f"[red]ThreatGate Action Required for {file_path}: {report.summary}[/red]")
        raise typer.Exit(code=1)

    seal = None
    if sign:
        kf = Path(key_path)
        if not kf.exists():
            kf.parent.mkdir(parents=True, exist_ok=True)
            priv, pub = generate_keypair()
            kf.write_bytes(priv)
            (kf.parent / "public_key.pem").write_bytes(pub)
        body = engine.format_threat_model_markdown(file_path, report, code, digital_seal=None)
        seal = sign_payload(code, body, kf.read_bytes())

    out_md = p.with_suffix(".threat.md")
    out_md.write_text(engine.format_threat_model_markdown(file_path, report, code, digital_seal=seal), encoding="utf-8")
    console.print(f"[green]Sealed Threat Model saved: {out_md}[/green]")
    if test_gen and report.threats:
        mitigated = [t for t in report.threats if t.is_mitigated]
        if mitigated:
            generate_security_regression_test(mitigated[0])


@app.command("threat-graph")
def threat_graph_cmd(file_path: str = typer.Argument(...)) -> None:
    """Output Level-1 Data Flow Diagram Mermaid graph for a source file."""
    p = Path(file_path)
    if not p.is_file():
        console.print(f"[red]File not found: {file_path}[/red]")
        raise typer.Exit(code=1)
    report = ThreatEngine().evaluate_code(file_path, p.read_text(encoding="utf-8"))
    typer.echo(report.dfd_mermaid or "flowchart LR\nClient --> Controller --> DataStore")


@app.command("verify-pr")
def verify_pr_cmd(
    pub_key_path: str = typer.Option(".threatmodel/public_key.pem", "--key", "-k"),
    run_tests: bool = typer.Option(False, "--run-tests/--no-tests"),
) -> None:
    """Fast-Path ThreatGate PR verification (<2s) checking Ed25519 seals."""
    kf = Path(pub_key_path)
    if not kf.is_file():
        console.print(f"[red]Public key not found: {pub_key_path}[/red]")
        raise typer.Exit(code=1)
    pub_pem = kf.read_bytes()
    threat_files = [
        f for f in Path(".").glob("**/*.threat.md")
        if not any(seg in str(f) for seg in (".git", "node_modules", ".venv", "build", "dist"))
    ]
    console.print(f"ThreatGate Fast-Path CI Verification ({len(threat_files)} components)...")
    all_ok = True
    for tf in threat_files:
        stem = tf.name[:-len(".threat.md")]
        code_file = tf.with_name(stem + ".py")
        if not code_file.exists():
            for ext in (".js", ".ts", ".go", ".java", ".c", ".cpp"):
                cand = tf.with_name(stem + ext)
                if cand.exists():
                    code_file = cand
                    break
        if not code_file.exists():
            continue
        body, seal = extract_seal_from_markdown(tf.read_text(encoding="utf-8"))
        if not seal or not verify_payload(code_file.read_text(encoding="utf-8"), body, seal, pub_pem):
            console.print(f"[red]FAILED: {code_file}[/red]")
            all_ok = False
        else:
            console.print(f"[green]VERIFIED: {code_file}[/green]")
    if run_tests and Path("tests/security").exists():
        res = subprocess.run([sys.executable, "-m", "pytest", "tests/security", "-q"], capture_output=True, text=True)
        if res.returncode != 0:
            all_ok = False
    if not all_ok:
        raise typer.Exit(code=1)
    console.print("ThreatGate CI Status: APPROVED")


@admin_app.command("bootstrap")
def admin_bootstrap_cmd(
    username: str = typer.Option("admin", "--username"),
    email: str = typer.Option("admin@nexus.local", "--email"),
    password: str = typer.Option(..., "--password", prompt=True, hide_input=True, confirmation_prompt=True),
) -> None:
    """Explicitly bootstrap the initial admin account (no default password)."""
    user = db.bootstrap_admin(username=username, password=password, email=email)
    console.print(f"[green]Bootstrapped admin user '{user['username']}' (id={user['id']})[/green]")


def threatgate_compat_entry() -> None:
    """Legacy ThreatGate CLI entrypoint forwarding cleanly."""
    app()


if __name__ == "__main__":
    app()
