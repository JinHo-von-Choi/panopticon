"""이벤트 라우트 (Standardized)."""

from __future__ import annotations

import asyncio
import logging
import time
from collections import defaultdict
from typing import TYPE_CHECKING, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request, WebSocket, WebSocketDisconnect, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from netwatcher.web.rbac import Role, require_role
from fastapi.responses import JSONResponse, Response
from netwatcher.web.evidence_download import evidence_download
from netwatcher.web.local_evidence import LocalEvidenceReader

from netwatcher.storage.repositories import EventRepository

if TYPE_CHECKING:
    from netwatcher.alerts.dispatcher import AlertDispatcher
    from netwatcher.capture.pcap_writer import PCAPWriter
    from netwatcher.web.auth import AuthManager

logger = logging.getLogger("netwatcher.web.routes.events")

# WebSocket 연결 제한 상수
# 이 위치부터는 총건수를 먼저 세고 가까운 끝에서 읽는다. 앞쪽 쪽은 목록과 총건수를 동시에 읽는다.
DEEP_PAGE_OFFSET = 10000
_WS_MAX_CONNECTIONS_PER_IP = 5
_WS_RATE_LIMIT_MSG_PER_MIN = 100


def create_ws_router(
    dispatcher: AlertDispatcher,
    auth_manager: "AuthManager | None" = None,
) -> APIRouter:
    """WebSocket 실시간 이벤트 스트림 라우터 (/api/ws/events)."""
    router = APIRouter(prefix="/ws", tags=["websocket"])
    ws_connections_per_ip: dict[str, int] = defaultdict(int)

    @router.websocket("/events")
    async def ws_events(websocket: WebSocket, token: str | None = None):
        if auth_manager and auth_manager.enabled:
            from netwatcher.web.auth import AuthStateUnavailable
            try:
                verified = await auth_manager.verify_token_async(token) if token else None
            except AuthStateUnavailable:
                await websocket.close(code=1013)
                return
            if not verified:
                await websocket.close(code=1008)
                return

        client_ip = websocket.client.host if websocket.client else "unknown"

        # IP당 동시 연결 수 제한
        if ws_connections_per_ip[client_ip] >= _WS_MAX_CONNECTIONS_PER_IP:
            logger.warning("WebSocket connection limit exceeded for %s", client_ip)
            # 인증 실패(1008)와 구분한다. 브라우저는 1013을 받으면 로그아웃하지 않고 나중에 다시 연결한다.
            await websocket.close(code=1013)
            return

        await websocket.accept()
        ws_connections_per_ip[client_ip] += 1
        q = dispatcher.subscribe_ws()
        msg_count = 0
        gap_sent = False
        window_start = time.monotonic()
        async def wait_disconnect():
            received = 0
            started = time.monotonic()
            while True:
                message = await websocket.receive()
                if message['type'] == 'websocket.disconnect':
                    return
                if time.monotonic() - started >= 60:
                    received = 0
                    started = time.monotonic()
                received += 1
                if received > _WS_RATE_LIMIT_MSG_PER_MIN:
                    await websocket.close(code=1008)
                    return

        disconnect_task = asyncio.create_task(wait_disconnect())
        event_task = asyncio.create_task(q.get())
        try:
            while True:
                try:
                    done, _ = await asyncio.wait((event_task, disconnect_task), timeout=5 if auth_manager and auth_manager.multi_user else 30,
                                                 return_when=asyncio.FIRST_COMPLETED)
                    if disconnect_task in done:
                        disconnect_task.result()
                        break
                    if auth_manager and auth_manager.enabled:
                        try:
                            verified = await auth_manager.verify_token_async(token)
                        except AuthStateUnavailable:
                            await websocket.close(code=1013)
                            break
                        if not verified:
                            await websocket.close(code=1008)
                            break
                    if event_task not in done:
                        await websocket.send_text('{"type":"ping"}')
                        continue
                    msg = event_task.result()
                    event_task = asyncio.create_task(q.get())
                    # 메시지 전송 레이트 리밋
                    now = time.monotonic()
                    if now - window_start >= 60.0:
                        msg_count = 0
                        gap_sent = False
                        window_start = now
                    msg_count += 1
                    if msg_count > _WS_RATE_LIMIT_MSG_PER_MIN:
                        if not gap_sent:
                            await websocket.send_text('{"type":"stream_gap","reason":"websocket_rate_limit"}')
                            gap_sent = True
                        continue  # 초과분은 드롭
                    await websocket.send_text(msg)
                except asyncio.TimeoutError:
                    await websocket.send_text('{"type":"ping"}')
        except WebSocketDisconnect:
            pass
        except Exception as exc:
            logger.debug("WebSocket stream ended unexpectedly (%s)", type(exc).__name__)
        finally:
            disconnect_task.cancel()
            event_task.cancel()
            await asyncio.gather(disconnect_task, event_task, return_exceptions=True)
            dispatcher.unsubscribe_ws(q)
            ws_connections_per_ip[client_ip] = max(0, ws_connections_per_ip[client_ip] - 1)
            if ws_connections_per_ip[client_ip] == 0:
                del ws_connections_per_ip[client_ip]

    return router


class EvidencePinRequest(BaseModel):
    enabled: bool = True
    hours: int = Field(default=24, ge=1, le=24)
    reason: str = Field(min_length=3, max_length=500)

    @field_validator('reason')
    @classmethod
    def meaningful_reason(cls, value):
        value = value.strip()
        if len(value) < 3:
            raise ValueError('Review reason required')
        return value



def create_events_router(
    event_repo: EventRepository,
    dispatcher: AlertDispatcher,
    pcap_writer: PCAPWriter | None = None,
    auth_manager: "AuthManager | None" = None,
    device_repo=None,
    sensor_control=None,
) -> APIRouter:
    extraction_slot = asyncio.Semaphore(1)
    router = APIRouter(prefix="/events", tags=["events"])
    evidence_reader = LocalEvidenceReader(event_repo, pcap_writer)
    evidence_slots = asyncio.Semaphore(2)

    @router.get("")
    async def list_events(
        limit: int = Query(100, ge=1, le=1000),
        offset: int = Query(0, ge=0),
        severity: str | None = Query(None),
        engine: str | None = Query(None),
        since: str | None = Query(None),
        until: str | None = Query(None),
        q: str | None = Query(None),
        source_ip: str | None = Query(None),
        case_owner: str | None = Query(None, max_length=128),
        case_owner_id: UUID | None = Query(None),
        case_status: Literal["open", "investigating", "closed"] | None = Query(None),
    ):
        filters: dict[str, Any] = dict(severity=severity, engine=engine, since=since, until=until, search=q, source_ip=source_ip,
                       case_owner=case_owner, case_owner_id=case_owner_id, case_status=case_status)
        if offset < DEEP_PAGE_OFFSET:
            # 목록과 총건수는 서로 다른 연결에서 동시에 조회한다.
            events, total = await asyncio.gather(event_repo.list_recent(limit=limit, offset=offset, **filters),
                                                 event_repo.count(**filters))
        else:
            # OFFSET은 건너뛸 행을 모두 읽는다. 총건수를 먼저 세어, 끝이 더 가까우면
            # 끝에서부터 세어 오래된 순으로 읽고 뒤집는다.
            total = await event_repo.count(**filters)
            remaining = total - offset
            if remaining <= 0:
                events = []
            elif remaining >= offset:
                events = await event_repo.list_recent(limit=limit, offset=offset, **filters)
            else:
                size = min(limit, remaining)
                events = (await event_repo.list_recent(limit=size, offset=remaining - size,
                                                       oldest_first=True, **filters))[::-1]
        # 목록에서도 봉투를 함께 준다 — 목록에서 "근거 없는 탐지"를 걸러낼 수 있어야 한다
        return {"events": [_with_evidence(e) for e in events], "total": total}

    @router.get("/export")
    async def export_events(
        format: str = Query("json", pattern="^(json|csv|ecs)$"),
        limit: int = Query(10000, ge=1, le=100000),
        severity: str | None = Query(None),
        engine: str | None = Query(None),
        since: str | None = Query(None),
        until: str | None = Query(None),
        q: str | None = Query(None),
        case_owner: str | None = Query(None, max_length=128),
        case_owner_id: UUID | None = Query(None),
        case_status: Literal["open", "investigating", "closed"] | None = Query(None),
    ):
        events = await event_repo.list_recent(limit=limit, offset=0, severity=severity, engine=engine, since=since, until=until, search=q, case_owner=case_owner, case_owner_id=case_owner_id, case_status=case_status)
        if format == "csv":
            import csv, io
            from netwatcher.investigation.reports import safe_cell
            output = io.StringIO()
            if events:
                writer = csv.DictWriter(output, fieldnames=events[0].keys())
                writer.writeheader()
                for e in events:
                    row = {k: (str(v) if isinstance(v, dict) else v) for k, v in e.items()}
                    writer.writerow({key: safe_cell(value) for key, value in row.items()})
            return Response(content=output.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=events.csv"})
        if format == "ecs":
            import json
            from netwatcher.detection.models import Alert
            from netwatcher.integrations.ecs_mapper import alert_to_ecs
            lines = []
            for event in events:
                document = alert_to_ecs(Alert.from_event_row(event))
                document["event"]["id"] = str(event.get("id"))
                lines.append(json.dumps(document, ensure_ascii=False, default=str))
            return Response(content="\n".join(lines) + "\n" if lines else "", media_type="application/x-ndjson",
                            headers={"Content-Disposition": "attachment; filename=events.ecs.ndjson"})
        return {"events": events, "total": len(events)}

    @router.post('/{event_id}/evidence/pin', include_in_schema=sensor_control is None)
    async def pin_evidence(event_id: int, body: EvidencePinRequest,
                           actor: dict = Depends(require_role(Role.ADMIN))):
        if pcap_writer is None:
            raise HTTPException(503, 'Evidence storage unavailable')
        if not await event_repo.get_by_id(event_id):
            raise HTTPException(404, 'Event not found')
        try:
            return await asyncio.to_thread(pcap_writer.review_pin, event_id,
                actor=str(actor.get('sub') or 'local'), reason=body.reason,
                hours=body.hours, enabled=body.enabled)
        except FileNotFoundError:
            raise HTTPException(404, 'Evidence file unavailable') from None
        except ValueError:
            raise HTTPException(409, '증거 보존 상태 또는 보존 예산을 확인하세요.') from None

    @router.get('/{event_id}/evidence/file', include_in_schema=sensor_control is None)
    async def download_evidence(event_id: int, request: Request, actor: dict = Depends(require_role(Role.VIEWER))):
        manager = auth_manager or getattr(request.app.state, 'auth_manager', None)
        token = request.headers.get('authorization', '')[7:]

        async def authorize():
            if manager is not None and manager.enabled:
                from netwatcher.web.auth import AuthStateUnavailable
                try:
                    verified = await manager.verify_token_async(token)
                except AuthStateUnavailable:
                    raise HTTPException(503, '계정 상태를 확인하지 못했습니다.') from None
                if verified != actor:
                    raise HTTPException(401, '로그인 권한이 변경됐거나 만료됐습니다.')

        async def read_state():
            await authorize()
            return await evidence_reader.state(event_id)

        async def read_chunk(file_version, offset):
            await authorize()
            return await evidence_reader.chunk(event_id, file_version, offset)

        return await evidence_download(event_id, read_state, read_chunk, evidence_slots)

    @router.get('/{event_id}/evidence/extracted-files', include_in_schema=sensor_control is None)
    async def extracted_files(event_id: int, actor: dict = Depends(require_role(Role.ANALYST))):
        """보존 패킷에서 HTTP 전송 파일의 이름·크기·해시만 돌려준다. 파일 자체는 남기지 않는다."""
        import tempfile
        from netwatcher.analysis.pcap_analyzer import PcapAnalyzer
        if pcap_writer is None:
            raise HTTPException(503, 'Evidence storage unavailable')
        path = await asyncio.to_thread(pcap_writer.get_pcap_path, event_id)
        if not path:
            raise HTTPException(404, 'Evidence file unavailable')
        if extraction_slot.locked():
            raise HTTPException(429, '다른 추출이 진행 중입니다. 잠시 후 다시 시도하세요.')
        async with extraction_slot:
            with tempfile.TemporaryDirectory(prefix='panopticon-extract-') as workspace:
                analyzer = PcapAnalyzer(output_dir=workspace)
                if not analyzer.is_available():
                    raise HTTPException(503, 'tshark가 설치되어 있지 않습니다.')
                files = await analyzer.extract_files(path)
        return {'files': [{key: item[key] for key in ('filename', 'size', 'sha256')} for item in files]}

    @router.get("/{event_id}")
    async def get_event(event_id: int, actor: dict = Depends(require_role(Role.VIEWER))):
        event = await event_repo.get_by_id(event_id)
        if not event: return JSONResponse({"error": "Event not found"}, status_code=404)
        if pcap_writer is not None:
            event["pcap_availability"] = await asyncio.to_thread(pcap_writer.evidence_availability, event_id)
        elif sensor_control is not None:
            from netwatcher.web.routes.remote_evidence import evidence_call
            try:
                result = await evidence_call(lambda: sensor_control.read_evidence(event_id, actor))
                event["pcap_availability"] = {**result["evidence"], "control_process": "separate"}
            except HTTPException:
                event["pcap_availability"] = {"state": "unknown", "pin_state": "unknown", "pin": None,
                    "reason": "sensor_unavailable", "control_process": "separate"}
        if device_repo is not None:
            event['asset_context'] = await device_repo.context_for_source(
                event.get('source_ip'), event.get('source_mac'))
        return {"event": _with_evidence(event)}

    if sensor_control is not None:
        router.routes = [route for route in router.routes if not route.path.endswith(("/evidence/pin", "/evidence/file", "/evidence/extracted-files"))]
    return router


# ------------------------------------------------------------------
# 증거 봉투 (PR 09)
# ------------------------------------------------------------------

def _with_evidence(row: dict) -> dict:
    """이벤트 행에 증거 봉투(요약→근거→원자료)를 붙인다.

    ``metadata["evidence"]`` 를 그대로 신뢰하지 않고 **읽을 때 다시 판정**한다.
    계약이 도입되기 전에 저장된 행에도 같은 판정이 적용되어야 "이건 검증 가능한
    탐지인가" 를 과거 데이터에도 물을 수 있다.
    """
    from netwatcher.detection.evidence import classify_alert

    out = dict(row)
    metadata = out.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}

    # confidence 는 파이프라인이 저장을 위해 붙인 값이라 근거에서 제외한다
    evidence_metadata = {
        k: v for k, v in metadata.items() if k != "evidence"
    }

    class _Row:
        title = out.get("title", "")
        description = out.get("description", "")
        reasoning = out.get("reasoning")
        packet_info = out.get("packet_info") or {}
        metadata = evidence_metadata

    report = classify_alert(_Row)
    out["evidence"] = report.as_dict()
    return out
