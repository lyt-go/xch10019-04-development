"""巡护交接领域服务：交接条目由评估签发产生，接班人领取排查区域。"""
from __future__ import annotations

from app.services.base import BaseModuleService
from app.store import store


class PatrolHandoffService(BaseModuleService):
    MODULE = "patrol_handoff"
    ENTITY = "巡护交接条目"
    OPERATION_TERM = "生成交接"
    ACTION_HOLD = None
    LIST_FIELDS = [
        "交接单号", "排查区域", "威胁程度", "干扰等级", "关联评估报告ID",
        "判定单ID", "规则凭据编号", "规则版本号", "签发人", "签发时间",
        "接班人", "交接说明", "备注说明",
    ]
    REQUIRED_FIELDS = ["交接单号", "排查区域", "关联评估报告ID"]
    STATUS_ORDER = ["待领取", "已领取", "待重签", "已关闭"]
    ACTION_RULES = {"领取排查": "已领取", "退回重签": "待重签", "关闭交接": "已关闭"}
    NEGATIVE_ACTIONS = ["退回重签"]

    def _run_action(self, entry_id, action):
        entry = store.find(self.MODULE, entry_id)
        if entry is None:
            return None, f"{self.ENTITY} {entry_id} 不存在或已归档"
        target = self.ACTION_RULES.get(action)
        if target is None:
            return None, f"动作「{action}」不属于{self.MODULE}可执行范围"
        if action == "领取排查" and entry.get("status") == "待重签":
            return None, "交接单处于待重签状态，不能直接领取，需先回到评估重签"
        entry["status"] = target
        entry["状态"] = target
        entry["pending"] = target == "待领取"
        entry["abnormal"] = action in self.NEGATIVE_ACTIONS
        return entry, f"{self.ENTITY}已{action}"
