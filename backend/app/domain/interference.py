"""干扰判定领域引擎。

规则按「调查区域 + 生效日期」选版，阈值按区域归属过滤（邻区规则不参与）。
归类口径固定且可复算：

    观测强度 < 阈值  → 低干扰
    观测强度 >= 阈值 → 高干扰（刚好等于阈值归入高干扰一侧）

所有比较都用 Decimal，避免 7.9/8.0/8.1 这类值在二进制浮点下出现边界歧义。
"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any

from app.store import store

THRESHOLD_MODULE = "disturbance_threshold"
DETERMINATION_MODULE = "disturbance_determination"
HANDOFF_MODULE = "patrol_handoff"

LEVEL_LOW = "低干扰"
LEVEL_HIGH = "高干扰"

RULE_STATUS_ACTIVE = "已发布"


def to_decimal(value: Any, label: str = "数值") -> Decimal:
    """把输入转成 Decimal；非法输入抛业务可读的 ValueError。"""
    if value is None or str(value).strip() == "":
        raise ValueError(f"{label}不能为空")
    try:
        return Decimal(str(value).strip())
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"{label}「{value}」不是合法数字") from exc


def classify(intensity: Decimal, threshold: Decimal) -> str:
    """单阈值两级归类：小于阈值为低干扰，达到或超过阈值（含恰好等于）为高干扰。"""
    if intensity < threshold:
        return LEVEL_LOW
    return LEVEL_HIGH


def rule_priority(rule: dict[str, Any]) -> tuple[str, int]:
    return str(rule.get("生效日期") or ""), int(rule.get("id", 0))


def select_rule(region: str, effective_on: str) -> dict[str, Any] | None:
    """按区域归属选生效规则。

    - 只匹配「调查区域」与当前区域完全一致的规则，邻区（含更严阈值）不参与；
    - 在已发布规则中取「生效日期 <= 判定基准日期」里最新的一版；
    - 同一生效日期存在多版时，id 更大的后发布版本优先。
    """
    candidates = [
        row for row in store.rows(THRESHOLD_MODULE)
        if row.get("调查区域") == region
        and row.get("status") == RULE_STATUS_ACTIVE
        and str(row.get("生效日期") or "") <= effective_on
    ]
    if not candidates:
        return None
    return max(candidates, key=rule_priority)


def current_rule(region: str, on_date: str) -> dict[str, Any] | None:
    """签发处理时点的当前生效规则：截至 on_date 的最新已发布版本。"""
    return select_rule(region, on_date)


@dataclass
class DeterminationInput:
    region: str
    intensity: Decimal
    rule: dict[str, Any]
    basis_date: str  # 选版基准日期（通常是栖息地调查日期）


def build_determination_values(
    region: str,
    intensity_raw: Any,
    basis_date: str,
    *,
    habitat_survey_id: int | None = None,
    source_report_id: int | None = None,
) -> dict[str, Any]:
    """依据区域与基准日期选规则并完成归类，返回可直接落库的判定单字段。

    抛 ValueError 表示无法形成判定（缺区域规则、强度非法等），由调用方转成接口提示。
    """
    region = (region or "").strip()
    if not region:
        raise ValueError("调查区域为空，无法按区域归属匹配阈值规则")
    intensity = to_decimal(intensity_raw, "观测强度")
    rule = select_rule(region, basis_date)
    if rule is None:
        raise ValueError(f"区域「{region}」在 {basis_date} 及之前没有已发布的干扰阈值规则")
    threshold = to_decimal(rule.get("干扰阈值"), "干扰阈值")
    level = classify(intensity, threshold)
    # 归类凭据写死在判定单上：复算只依赖本单保存的强度与阈值，不再回查可变规则表。
    basis = (
        f"规则{rule['id']}（{region} v{rule.get('版本号')}，{rule.get('生效日期')} 生效，"
        f"阈值 {threshold}）：观测强度 {intensity} {'>=' if intensity >= threshold else '<'} "
        f"{threshold}，归类为{level}"
    )
    return {
        "判定单号": f"DJ-{region}-{rule['id']}-{intensity}",
        "调查区域": region,
        "观测强度": float(intensity),
        "干扰阈值": float(threshold),
        "干扰等级": level,
        "规则版本号": str(rule.get("版本号") or ""),
        "规则生效日期": str(rule.get("生效日期") or ""),
        "规则凭据编号": f"RULE-{rule['id']}",
        "判定依据": basis,
        "基准日期": basis_date,
        "栖息地调查ID": habitat_survey_id,
        "关联评估报告ID": source_report_id,
        "规则快照": {
            "规则ID": rule["id"],
            "版本号": rule.get("版本号"),
            "调查区域": region,
            "生效日期": rule.get("生效日期"),
            "干扰阈值": float(threshold),
        },
    }


def recompute_level(determination: dict[str, Any]) -> dict[str, Any]:
    """按判定单冻结的规则快照复算等级，接班人打开报告时应得到同一个等级。"""
    intensity = to_decimal(determination.get("观测强度"), "观测强度")
    snapshot = determination.get("规则快照") or {}
    threshold = to_decimal(snapshot.get("干扰阈值"), "规则快照阈值")
    level = classify(intensity, threshold)
    return {
        "判定单ID": determination.get("id"),
        "观测强度": float(intensity),
        "干扰阈值": float(threshold),
        "复算等级": level,
        "原等级": determination.get("干扰等级"),
        "一致": level == determination.get("干扰等级"),
        "规则凭据编号": determination.get("规则凭据编号"),
        "判定依据": determination.get("判定依据"),
    }
