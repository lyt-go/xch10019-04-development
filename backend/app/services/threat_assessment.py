"""威胁评估领域服务。

签发流程分两段，并把干扰判定单与巡护交接串起来：

1. 评估人在威胁评估页「提交签发请求」：按栖息地调查的区域与调查日期选取阈值规则，
   生成干扰判定单（含规则凭据与冻结的规则快照），报告进入「签发中」；
   旧报告没有判定单时，保留原人工填写的威胁程度。
2. 经办人执行「签发报告」：用当前生效规则复核规则切换。若引用版本已不是当前版本且
   当前规则下复算等级不同，则不能交给下一班巡护，报告转「需重签」并给出重签入口；
   否则签发为「已签发」并同步生成下一班使用的巡护交接条目。

一份已签发结果的严重度始终与其引用的规则版本一致；接班人可按判定单快照复算同一等级。
"""
from __future__ import annotations

from datetime import date
from typing import Any

from app.domain.interference import (
    DETERMINATION_MODULE,
    HANDOFF_MODULE,
    LEVEL_HIGH,
    LEVEL_LOW,
    THRESHOLD_MODULE,
    build_determination_values,
    classify,
    current_rule,
    recompute_level,
    to_decimal,
)
from app.services.base import BaseModuleService
from app.store import store

# 干扰等级到报告严重度（威胁程度）的固定映射。
LEVEL_TO_SEVERITY = {LEVEL_HIGH: "严重", LEVEL_LOW: "一般"}


class ThreatAssessmentService(BaseModuleService):
    MODULE = "threat_assessment"
    ENTITY = "评估报告"
    OPERATION_TERM = "开始评估"
    ACTION_HOLD = None
    LIST_FIELDS = [
        "评估对象", "威胁类别", "威胁程度", "原始威胁程度", "影响范围",
        "关联调查区域", "栖息地调查ID", "判定单ID", "规则凭据编号", "规则版本号",
        "签发处理结论", "评估人", "评估日期", "备注说明",
    ]
    REQUIRED_FIELDS = ["评估对象", "威胁类别", "威胁程度"]
    STATUS_ORDER = ["待评估", "评估中", "签发中", "已签发", "需重签"]
    ACTION_RULES = {
        "开始评估": "评估中",
        "提交签发请求": "签发中",
        "签发报告": "已签发",
        "申请更新": "需重签",
        "重新签发": "评估中",
    }
    NEGATIVE_ACTIONS = ["申请更新"]

    def run_action(self, entry_id: int, action: str) -> tuple[dict[str, Any] | None, str]:
        """统一动作入口：流程类动作转专用方法，避免通用动作绕过判定单与交接单。"""
        if action == "签发报告":
            entry, message, _ = self.issue(entry_id)
            return entry, message
        if action == "提交签发请求":
            entry, message, _ = self.submit_for_issuance(entry_id)
            return entry, message
        if action == "重新签发":
            entry, message, _ = self.reissue(entry_id)
            return entry, message
        return super().run_action(entry_id, action)

    # ---------- 栖息地调查取值 ----------
    @staticmethod
    def _resolve_habitat_survey(survey_id: Any, region: str):
        rows = store.rows("habitat_survey")
        if survey_id not in (None, ""):
            survey = next((row for row in rows if int(row["id"]) == int(survey_id)), None)
            if survey is None:
                raise ValueError(f"栖息地调查 {survey_id} 不存在，无法取得干扰观测强度")
            return survey
        if region:
            scoped = [row for row in rows if row.get("调查区域") == region]
            if scoped:
                return scoped[-1]
        return None

    def submit_for_issuance(
        self,
        entry_id: int,
        *,
        habitat_survey_id: Any = None,
        region: str | None = None,
        intensity: Any = None,
        basis_date: str | None = None,
    ) -> tuple[dict[str, Any] | None, str, dict[str, Any] | None]:
        """评估人提交签发请求：生成干扰判定单并把报告置为「签发中」。"""
        with store.edit_many((self.MODULE, DETERMINATION_MODULE)):
            entry = store.find(self.MODULE, entry_id)
            if entry is None:
                return None, f"{self.ENTITY} {entry_id} 不存在或已归档", None
            if entry.get("status") not in ("评估中", "需重签"):
                return None, (
                    f"当前状态为「{entry.get('status')}」，只有评估中或需重签的报告才能提交签发请求"
                ), None

            survey = self._resolve_habitat_survey(
                habitat_survey_id, (region or entry.get("关联调查区域") or "").strip()
            )
            # 旧报告没有判定单时仍保留原人工填写的威胁程度：无调查可关联则不强制阻断，
            # 由经办人决定是否继续走无判定单的人工签发。
            if survey is None and not region:
                entry["status"] = "签发中"
                entry["pending"] = True
                entry["签发处理结论"] = "未关联栖息地调查，沿用人工填写威胁程度"
                return entry, "报告已进入签发中（无判定单，保留人工威胁程度）", None

            survey_region = (region or (survey.get("调查区域") if survey else "") or "").strip()
            # 首次签发按栖息地调查日期选版；被退回重签后重新提交时，默认按当前日期选版，
            # 使重签判定落在最新生效规则上（调用方仍可显式传 basis_date 覆盖）。
            if basis_date:
                survey_date = basis_date
            elif entry.get("重签标记"):
                survey_date = str(date.today())
            else:
                survey_date = (survey.get("调查日期") if survey else "") or str(date.today())
            raw_intensity = intensity
            if raw_intensity in (None, "") and survey is not None:
                raw_intensity = survey.get("人为干扰")
            try:
                values = build_determination_values(
                    survey_region,
                    raw_intensity,
                    str(survey_date),
                    habitat_survey_id=int(survey["id"]) if survey else None,
                    source_report_id=entry_id,
                )
            except ValueError as exc:
                return None, f"干扰判定单生成失败：{exc}", None

            # 重签时旧判定单作废，保证一份报告在任一时刻只引用一张有效判定单。
            for row in store.rows(DETERMINATION_MODULE):
                if row.get("关联评估报告ID") == entry_id and row.get("status") != "已作废":
                    row["status"] = "已作废"
                    row["状态"] = "已作废"
                    row["备注说明"] = (row.get("备注说明") or "") + "｜重签后由新判定单替代"

            determinations = store.rows(DETERMINATION_MODULE)
            new_id = max((int(row.get("id", 0)) for row in determinations), default=0) + 1
            determination = {"id": new_id, "status": "已判定", "状态": "已判定",
                             "pending": True, "abnormal": False}
            determination.update(values)
            determinations.append(determination)

            entry["关联调查区域"] = survey_region
            if survey is not None:
                entry["栖息地调查ID"] = int(survey["id"])
            entry["判定单ID"] = new_id
            entry["规则凭据编号"] = determination["规则凭据编号"]
            entry["规则版本号"] = determination["规则版本号"]
            entry["签发处理结论"] = (
                f"已生成判定单 {determination['判定单号']}，依据 {determination['规则凭据编号']} "
                f"归类为{determination['干扰等级']}，待经办人签发处理"
            )
            # 首次提交时冻结人工填写值；严重度随后由判定等级驱动。
            entry.setdefault("原始威胁程度", entry.get("威胁程度") or "")
            entry["威胁程度"] = LEVEL_TO_SEVERITY[determination["干扰等级"]]
            entry["status"] = "签发中"
            entry["pending"] = True
            return entry, f"签发请求已提交，干扰判定单 {new_id} 已生成", determination

    def issue(self, entry_id: int) -> tuple[dict[str, Any] | None, str, dict[str, Any] | None]:
        """经办人签发处理：规则切换校验，通过则签发并生成巡护交接条目。"""
        with store.edit_many((self.MODULE, DETERMINATION_MODULE, HANDOFF_MODULE, THRESHOLD_MODULE)):
            entry = store.find(self.MODULE, entry_id)
            if entry is None:
                return None, f"{self.ENTITY} {entry_id} 不存在或已归档", None
            if entry.get("status") != "签发中":
                return None, f"当前状态为「{entry.get('status')}」，只有签发中的报告才能执行签发处理", None

            determination_id = entry.get("判定单ID")
            # 无判定单的旧报告：保留人工填写的威胁程度，仍可交接给下一班。
            if not determination_id:
                handoff = self._create_handoff(entry, determination=None, rule_switch="无判定单，沿用人工威胁程度")
                entry["status"] = "已签发"
                entry["pending"] = False
                entry["签发处理结论"] = "无干扰判定单，保留原人工填写威胁程度并完成交接"
                return entry, "报告已签发（人工威胁程度），巡护交接条目已生成", handoff

            determination = store.find(DETERMINATION_MODULE, int(determination_id))
            if determination is None:
                return None, f"关联判定单 {determination_id} 不存在，无法签发", None

            region = determination["调查区域"]
            today = str(date.today())
            latest = current_rule(region, today)
            check = recompute_level(determination)
            switch_note = ""
            if latest is not None and latest["id"] != determination["规则快照"]["规则ID"]:
                # 规则切换：同一地区出现了更新的已发布版本。
                new_threshold = to_decimal(latest.get("干扰阈值"), "新规则干扰阈值")
                intensity = to_decimal(determination.get("观测强度"), "观测强度")
                new_level = classify(intensity, new_threshold)
                if new_level != determination["干扰等级"]:
                    entry["status"] = "需重签"
                    entry["pending"] = True
                    entry["abnormal"] = True
                    entry["签发处理结论"] = (
                        f"规则切换：引用 {determination['规则凭据编号']}（阈值 "
                        f"{determination['规则快照']['干扰阈值']}）与当前生效 RULE-{latest['id']}"
                        f"（阈值 {float(new_threshold)}）下归类不同（"
                        f"{determination['干扰等级']}→{new_level}），不能直接交给下一班，需回到评估重签"
                    )
                    handoff = self._create_handoff(
                        entry, determination,
                        rule_switch=(
                            f"规则切换阻断：{determination['规则凭据编号']} → RULE-{latest['id']}，"
                            f"等级 {determination['干扰等级']}→{new_level}"
                        ),
                        blocked=True,
                    )
                    return entry, (
                        "规则切换后干扰等级发生变化，该单不能直接交给下一班巡护，"
                        "已转「需重签」并在交接单标注重签入口"
                    ), handoff
                switch_note = (
                    f"规则已切换为 RULE-{latest['id']}（阈值 {latest.get('干扰阈值')}），"
                    "但当前观测强度在新旧规则下归类一致，可直接交接"
                )

            if not check["一致"]:
                return None, "判定单快照复算等级与记录等级不一致，禁止签发", None
            determination["status"] = "已引用"
            determination["状态"] = "已引用"
            determination["pending"] = False
            handoff = self._create_handoff(entry, determination, rule_switch=switch_note or "规则版本未切换")
            entry["status"] = "已签发"
            entry["pending"] = False
            entry["abnormal"] = False
            entry["威胁程度"] = LEVEL_TO_SEVERITY[determination["干扰等级"]]
            entry["签发处理结论"] = (
                f"已按 {determination['规则凭据编号']} 签发，严重度与引用规则版本一致；"
                f"交接单 {handoff['交接单号']} 已生成"
                + (f"；{switch_note}" if switch_note else "")
            )
            return entry, "报告已签发，巡护交接条目已生成，可交给下一班巡护", handoff

    def _create_handoff(self, entry, determination, *, rule_switch: str, blocked: bool = False):
        handoffs = store.rows(HANDOFF_MODULE)
        new_id = max((int(row.get("id", 0)) for row in handoffs), default=0) + 1
        region = (
            determination["调查区域"] if determination
            else entry.get("关联调查区域") or entry.get("影响范围") or "未指定区域"
        )
        handoff = {
            "id": new_id,
            "交接单号": f"JH-{entry['id']}-{new_id}",
            "排查区域": region,
            "威胁程度": entry.get("威胁程度") or "",
            "干扰等级": determination["干扰等级"] if determination else "无判定单",
            "关联评估报告ID": int(entry["id"]),
            "判定单ID": determination["id"] if determination else None,
            "规则凭据编号": determination["规则凭据编号"] if determination else "",
            "规则版本号": determination["规则版本号"] if determination else "",
            "签发人": entry.get("评估人") or "",
            "签发时间": str(date.today()),
            "接班人": "",
            "状态": "待重签" if blocked else "待领取",
            "status": "待重签" if blocked else "待领取",
            "交接说明": rule_switch,
            "备注说明": "",
            "pending": not blocked,
            "abnormal": blocked,
        }
        handoffs.append(handoff)
        return handoff

    def reissue(self, entry_id: int):
        """重签入口：需重签的报告回到评估中，评估人重新核对调查后再次提交签发请求。"""
        with store.edit_many((self.MODULE, HANDOFF_MODULE)):
            entry = store.find(self.MODULE, entry_id)
            if entry is None:
                return None, f"{self.ENTITY} {entry_id} 不存在或已归档", None
            if entry.get("status") != "需重签":
                return None, f"当前状态为「{entry.get('status')}」，只有需重签的报告才能走重签入口", None
            for row in store.rows(HANDOFF_MODULE):
                if row.get("关联评估报告ID") == entry_id and row.get("status") == "待重签":
                    row["交接说明"] = (row.get("交接说明") or "") + "｜已回到评估重签"
            # 回到评估：评估人据此重新核对调查数据并再次提交签发请求。
            entry["status"] = "评估中"
            entry["pending"] = True
            entry["重签标记"] = True
            entry["签发处理结论"] = (entry.get("签发处理结论") or "") + "｜经办人退回，评估人重新评估中"
            return entry, "报告已回到评估中，请重新提交签发请求", None

    def recompute(self, entry_id: int):
        """打开已签发报告时按判定单快照复算，应得到同一个等级。"""
        entry = store.find(self.MODULE, entry_id)
        if entry is None:
            return None, f"{self.ENTITY} {entry_id} 不存在或已归档"
        determination_id = entry.get("判定单ID")
        if not determination_id:
            return {
                "评估报告ID": entry_id,
                "有无判定单": False,
                "威胁程度": entry.get("威胁程度"),
                "说明": "旧报告无判定单，保留人工填写威胁程度，无可复算等级",
            }, ""
        determination = store.find(DETERMINATION_MODULE, int(determination_id))
        if determination is None:
            return None, f"关联判定单 {determination_id} 不存在"
        result = recompute_level(determination)
        result["评估报告ID"] = entry_id
        result["报告威胁程度"] = entry.get("威胁程度")
        result["严重度与规则版本一致"] = (
            entry.get("威胁程度") == LEVEL_TO_SEVERITY[result["复算等级"]]
        )
        return result, ""
