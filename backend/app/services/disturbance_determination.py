"""干扰判定单领域服务：判定单由威胁评估签发流程创建，本服务负责查询与复算。"""
from __future__ import annotations

from app.domain.interference import recompute_level
from app.services.base import BaseModuleService
from app.store import store


class DisturbanceDeterminationService(BaseModuleService):
    MODULE = "disturbance_determination"
    ENTITY = "干扰判定单"
    OPERATION_TERM = "生成判定单"
    ACTION_HOLD = None
    LIST_FIELDS = [
        "判定单号", "调查区域", "观测强度", "干扰阈值", "干扰等级",
        "规则版本号", "规则生效日期", "规则凭据编号", "判定依据",
        "基准日期", "栖息地调查ID", "关联评估报告ID", "备注说明",
    ]
    REQUIRED_FIELDS = ["调查区域", "观测强度", "干扰阈值", "干扰等级"]
    STATUS_ORDER = ["已判定", "已引用", "已作废"]
    ACTION_RULES = {"标记引用": "已引用", "作废判定单": "已作废"}
    NEGATIVE_ACTIONS = []

    def _run_action(self, entry_id, action):
        entry = store.find(self.MODULE, entry_id)
        if entry is None:
            return None, f"{self.ENTITY} {entry_id} 不存在或已归档"
        target = self.ACTION_RULES.get(action)
        if target is None:
            return None, f"动作「{action}」不属于{self.MODULE}可执行范围"
        entry["status"] = target
        entry["状态"] = target
        entry["pending"] = False
        entry["abnormal"] = False
        return entry, f"{self.ENTITY}已{action}"

    def recompute(self, entry_id: int):
        entry = store.find(self.MODULE, entry_id)
        if entry is None:
            return None, f"{self.ENTITY} {entry_id} 不存在或已归档"
        return recompute_level(entry), ""
