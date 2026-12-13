"""Scan status, live SSE stream, and report export endpoints (/api/v1/scans)."""

from __future__ import annotations

import json
from typing import Iterator

from fastapi import APIRouter, Depends, HTTPException, Query, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse

from nexus_api.deps import assert_project_access, get_current_actor, get_store, require_action
from nexus_api.security import decode_and_verify_token, payload_to_actor
from nexus_core.events import event_bus
from nexus_db.rls import ActorContext, AuthorizationPolicy
from nexus_db.sqlite_store import SentinelDB
from nexus_reports.exporters import ReportGenerator

router = APIRouter(prefix="/scans", tags=["scans"])


@router.get("")
def list_all_scans(
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> list[dict]:
    scans = store.list_scans()
    return [s for s in scans if AuthorizationPolicy.can_access_project(actor, str(s.get("project_id") or ""))]


@router.get("/{scan_id}")
def get_scan(
    scan_id: str,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    scan = store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    assert_project_access(actor, str(scan["project_id"]), store)
    return scan


@router.get("/{scan_id}/events")
def stream_scan_events(
    scan_id: str,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> StreamingResponse:
    """Server-Sent Events endpoint emitting real-time scan pipeline stage updates."""
    scan = store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    assert_project_access(actor, str(scan["project_id"]), store)

    def _event_stream() -> Iterator[str]:
        events = event_bus.recent_events(scan_id=scan_id, limit=100)
        for ev in reversed(events):
            yield f"event: {ev.event_type}\ndata: {json.dumps(ev.model_dump())}\n\n"
        yield f"event: scan.snapshot\ndata: {json.dumps({'scan_id': scan_id, 'status': scan.get('status'), 'total_findings': scan.get('total_findings', 0)})}\n\n"

    return StreamingResponse(_event_stream(), media_type="text/event-stream")


@router.websocket("/ws/{scan_id}")
async def websocket_scan_events(
    websocket: WebSocket,
    scan_id: str,
    token: str = Query(default=""),
    store: SentinelDB = Depends(get_store),
) -> None:
    """Real-time authenticated WebSocket stream of scan pipeline events (Diagram 01)."""
    try:
        payload = decode_and_verify_token(token)
        actor = payload_to_actor(payload, store=store)
    except HTTPException:
        await websocket.close(code=4401)
        return

    scan = store.get_scan(scan_id)
    if not scan or not AuthorizationPolicy.can_access_project(actor, str(scan.get("project_id") or "")):
        await websocket.close(code=4403)
        return

    await websocket.accept()
    try:
        events = event_bus.recent_events(scan_id=scan_id, limit=100)
        for ev in reversed(events):
            await websocket.send_json({"event_type": ev.event_type, **ev.model_dump()})
        await websocket.send_json(
            {
                "event_type": "scan.snapshot",
                "scan_id": scan_id,
                "status": scan.get("status"),
                "total_findings": scan.get("total_findings", 0),
            }
        )
    except WebSocketDisconnect:
        return
    await websocket.close(code=1000)


@router.get("/{scan_id}/export")
def export_scan_report(
    scan_id: str,
    fmt: str = "sarif",
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> Response:
    scan = store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    proj = assert_project_access(actor, str(scan["project_id"]), store)
    findings = store.list_findings(project_id=scan["project_id"], scan_id=scan_id)
    fmt_lower = fmt.lower()

    if fmt_lower == "sarif":
        content = ReportGenerator.generate_sarif(proj, scan, findings)
        return Response(content=content, media_type="application/sarif+json")
    if fmt_lower == "vex":
        content = ReportGenerator.generate_openvex(proj, findings)
        return Response(content=content, media_type="application/json")
    if fmt_lower == "pdf":
        pdf_bytes = ReportGenerator.generate_pdf_bytes(proj, scan, findings)
        return Response(content=pdf_bytes, media_type="application/pdf")
    if fmt_lower == "html":
        content = ReportGenerator.generate_html_report(proj, scan, findings)
        return Response(content=content, media_type="text/html")
    if fmt_lower == "csv":
        content = ReportGenerator.generate_csv(findings)
        return Response(content=content, media_type="text/csv")
    if fmt_lower in {"md", "markdown"}:
        content = ReportGenerator.generate_markdown(findings, proj["name"])
        return Response(content=content, media_type="text/markdown")
    if fmt_lower == "spdx":
        content = ReportGenerator.generate_spdx(proj, findings)
        return Response(content=content, media_type="application/json")
    return Response(content=json.dumps({"scan": scan, "findings": findings}, default=str), media_type="application/json")


@router.post("/{scan_id}/cancel")
def cancel_scan_run(
    scan_id: str,
    actor: ActorContext = Depends(require_action("scans:trigger")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    scan = store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    assert_project_access(actor, str(scan["project_id"]), store)
    cancelled = store.cancel_scan(scan_id)
    if cancelled:
        store.append_audit_log(
            event_type="scan.cancelled",
            user=actor.username,
            user_id=actor.user_id,
            org_id=actor.org_id,
            project_id=str(scan["project_id"]),
            details={"scan_id": scan_id},
        )
    return {"scan_id": scan_id, "cancelled": cancelled, "status": "cancelled" if cancelled else scan.get("status")}
