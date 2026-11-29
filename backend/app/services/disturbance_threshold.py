"""干扰阈值规则领域服务：按区域归属维护带生效日期的规则版本。"""
from __future__ import annotations

from decimal import Decimal, InvalidOperation

from app.domain.interference import to_decimal
from app.services.base import BaseModuleService
from app.store import store


class DisturbanceThresholdService(BaseModuleService):
    MODULE = "disturbance_threshold"
    ENTITY = "干扰阈值规则"
    OPERATION_TERM = "登记规则"
    ACTION_HOLD = None
    LIST_FIELDS = [
        "规则编号", "调查区域", "干扰阈值", "版本号", "生效日期",
        "发布人", "发布时间", "备注说明",
    ]
    REQUIRED_FIELDS = ["调查区域", "干扰阈值", "版本号", "生效日期"]
    STATUS_ORDER = ["待发布", "已发布", "已停用"]
    ACTION_RULES = {"发布规则": "已发布", "停用规则": "已停用"}
    NEGATIVE_ACTIONS = []

    def _create_entry(self, values):
        try:
            to_decimal(values.get("干扰阈值"), "干扰阈值")
        except ValueError as exc:
            return None, [str(exc)]
        entry, missing = super()._create_entry(values)
        if entry is None:
            return None, missing
        entry["规则编号"] = entry.get("规则编号") or f"RULE-{entry['id']}"
        entry.setdefault("发布时间", "")
        entry.setdefault("发布人", "")
        return entry, []

    def _run_action(self, entry_id, action):
        entry = store.find(self.MODULE, entry_id)
        if entry is None:
            return None, f"{self.ENTITY} {entry_id} 不存在或已归档"
        target = self.ACTION_RULES.get(action)
        if target is None:
            return None, f"动作「{action}」不属于{self.MODULE}可执行范围"
        if action == "发布规则":
            try:
                threshold = to_decimal(entry.get("干扰阈值"), "干扰阈值")
            except ValueError as exc:
                return None, str(exc)
            entry["干扰阈值"] = float(threshold)
            # 同区域同一生效日期只允许一个生效版本；重复发布要显式停用旧版。
            duplicate = next(
                (
                    row for row in store.rows(self.MODULE)
                    if row["id"] != entry_id
                    and row.get("调查区域") == entry.get("调查区域")
                    and row.get("生效日期") == entry.get("生效日期")
                    and row.get("status") == "已发布"
                ),
                None,
            )
            if duplicate is not None:
                return None, (
                    f"区域「{entry.get('调查区域')}」在 {entry.get('生效日期')} 已有生效规则"
                    f"（{duplicate.get('规则编号')}），请先停用旧版本再发布"
                )
        entry["status"] = target
        entry["状态"] = target
        entry["pending"] = target not in ("已发布", "已停用", self.STATUS_ORDER[-1])
        entry["abnormal"] = action in self.NEGATIVE_ACTIONS
        return entry, f"{self.ENTITY}已{action}"
