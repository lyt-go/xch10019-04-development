"""威胁评估签发流程路由：提交签发请求、签发处理、重签入口、等级复算。

通用资源路由只负责标准 CRUD/动作；涉及判定单与交接单的跨模块流程走这里，
路由层不做业务判断，全部委派 ThreatAssessmentService。
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field

from app.schemas import ActionResult
from app.services import service_for
from app.services.threat_assessment import ThreatAssessmentService

router = APIRouter(prefix="/api/threat_assessment", tags=["威胁评估签发流程"])


class SubmitIssuancePayload(BaseModel):
    habitat_survey_id: int | None = None
    region: str | None = None
    intensity: float | str | None = None
    basis_date: str | None = None


def _threat_service() -> ThreatAssessmentService:
    service = service_for("threat_assessment")
    assert isinstance(service, ThreatAssessmentService)
    return service


def _result(entry: dict[str, Any] | None, message: str, extra: dict[str, Any] | None) -> ActionResult:
    result = ActionResult(ok=entry is not None, message=message, entry=entry)
    if extra:
        result.detail = extra
    return result


@router.post("/{entry_id}/submit-issuance", response_model=ActionResult)
def submit_issuance(entry_id: int, payload: SubmitIssuancePayload) -> ActionResult:
    """评估人提交签发请求：关联栖息地调查并生成干扰判定单。"""
    entry, message, determination = _threat_service().submit_for_issuance(
        entry_id,
        habitat_survey_id=payload.habitat_survey_id,
        region=payload.region,
        intensity=payload.intensity,
        basis_date=payload.basis_date,
    )
    return _result(entry, message, {"判定单": determination} if determination else None)


@router.post("/{entry_id}/issue", response_model=ActionResult)
def issue(entry_id: int) -> ActionResult:
    """经办人签发处理：规则切换校验，通过则签发并生成巡护交接条目。"""
    entry, message, handoff = _threat_service().issue(entry_id)
    return _result(entry, message, {"交接单": handoff} if handoff else None)


@router.post("/{entry_id}/reissue", response_model=ActionResult)
def reissue(entry_id: int) -> ActionResult:
    """需重签报告的重签入口：回到评估签发中。"""
    entry, message, _ = _threat_service().reissue(entry_id)
    return _result(entry, message, None)


@router.get("/{entry_id}/recompute")
def recompute(entry_id: int) -> dict[str, Any]:
    """接班人打开已签发报告时复算同一干扰等级。"""
    result, message = _threat_service().recompute(entry_id)
    if result is None:
        return {"ok": False, "message": message}
    return {"ok": True, "result": result}
