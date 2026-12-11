"""분리 센서의 조회·설정 변경 API."""

import asyncio
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictBool

from netwatcher.services.sensor_control import SensorControlError
from netwatcher.web.rbac import Role, require_role
from netwatcher.utils.digest import BASE_VERSION_PATTERN


class EngineChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: UUID
    base_version: str = Field(pattern=BASE_VERSION_PATTERN.pattern)


class EngineToggle(EngineChange):
    enabled: StrictBool


class EngineConfiguration(EngineChange):
    config: dict


def sensor_error(error: SensorControlError, message: str) -> HTTPException:
    """센서 오류를 API 응답으로 바꾼다.

    분리 센서 경로마다 같은 모양의 오류 응답을 반복하지 않는다 — 모양이
    달라지면 소비자가 하나씩 따로 처리해야 한다.
    """
    return HTTPException(error.status, {"code": error.code, "message": message})


def sensor_unknown(message: str) -> HTTPException:
    """센서 응답을 확인하지 못한 경우의 응답."""
    return HTTPException(503, {"code": "sensor_result_unknown", "message": message})


async def sensor_call(operation, *, error_message, unknown_message, timeout=8):
    """분리 센서에 요청을 보내고 결과를 돌려준다.

    결과를 확인하지 못하면(시간 초과, status=unknown) 503 sensor_result_unknown으로,
    센서가 거부하면 그 상태 코드로 응답한다. error_message는 문자열이거나
    SensorControlError를 받아 문구를 고르는 함수다.
    """
    try:
        async with asyncio.timeout(timeout):
            result = await operation()
        if result.get("status") == "unknown":
            raise SensorControlError("sensor_result_unknown", 503)
        return result
    except SensorControlError as exc:
        message = error_message(exc) if callable(error_message) else error_message
        raise sensor_error(exc, message) from None
    except TimeoutError:
        raise sensor_unknown(unknown_message) from None


def create_remote_engines_router(control):
    router = APIRouter(prefix="/engines", tags=["engines"])

    async def run(operation):
        return await sensor_call(
            operation, timeout=20,
            error_message=lambda exc: ("센서의 응답을 확인할 수 없습니다. 최신 설정을 조회하세요." if exc.status >= 500
                                       else "설정 변경을 승인할 수 없습니다. 권한과 최신 설정을 확인하세요."),
            unknown_message="센서의 응답을 확인할 수 없습니다. 최신 설정을 조회하세요.")

    @router.get("")
    async def list_engines(actor=Depends(require_role(Role.VIEWER))):
        return await run(lambda: control.list(actor))

    @router.get("/{name}")
    async def get_engine(name: str, actor=Depends(require_role(Role.VIEWER))):
        return await run(lambda: control.read(name, actor))

    @router.patch("/{name}/toggle")
    async def toggle_engine(name: str, body: EngineToggle, actor=Depends(require_role(Role.ADMIN))):
        return await run(lambda: control.change("engine.toggle", name, actor, request_id=str(body.request_id),
                         base_version=body.base_version, updates={"enabled": body.enabled}))

    @router.put("/{name}/config")
    async def configure_engine(name: str, body: EngineConfiguration, actor=Depends(require_role(Role.ADMIN))):
        return await run(lambda: control.change("engine.configure", name, actor, request_id=str(body.request_id),
                         base_version=body.base_version, updates=body.config))

    return router
