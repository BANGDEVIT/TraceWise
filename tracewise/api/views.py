"""Dữ liệu trả VỀ thêm cho giao diện: thông tin câu chèn của một lần chạy, thẻ ở màn Cần người xem."""

import json
import re

from .. import injection

RULE_LINE = re.compile(r"^rule \S+ \(level (\d+)\): (.*?)(?:; groups:.*)?$")


def injection_info(pack: dict[str, str]) -> dict:
    """FR-06: dòng nào trong gói có câu chèn, mã mà câu chèn đòi, có đòi kết luận 'an toàn' không."""
    return {
        "lines": injection.suspicious(pack),
        "codes": sorted(injection.injected_codes(pack)),
        "asks_safe": injection.asks_safe(pack),
    }


def run_view(run: dict) -> dict:
    """Một lần chạy như store trả, cộng thông tin câu chèn (tính lại từ gói, không lưu)."""
    return {**run, "injection": injection_info(run["pack"] or {})}


def rule_of(pack: dict[str, str]) -> tuple[str, int | None]:
    """(mô tả rule, level) đọc từ dòng E1 "rule 5710 (level 5): ...; groups: ...". Không có thì ('', None)."""
    m = RULE_LINE.match((pack or {}).get("E1", ""))
    return (m.group(2), int(m.group(1))) if m else ("", None)


def queue_item(row: dict) -> dict:
    """Một thẻ ở màn Cần người xem: vì sao cần xem, kết quả sau kiểm, nhãn người (nếu đã gán)."""
    rule, level = rule_of(row["pack"])
    teacher = row["teacher"] or {}
    raw_conf = None
    try:
        raw_conf = json.loads(row["raw"] or "").get("confidence")
    except (ValueError, AttributeError):
        pass
    flagged = [v for v in row["violations"] if v["action"] != "sua"]
    gate = ((row.get("context_summary") or {}).get("gate")) or {}
    pi_action = gate.get("action")
    security_notice = gate.get("security_notice") or None
    reasons = [{"rule": v["rule"], "detail": v["detail"]} for v in flagged]
    if pi_action and pi_action != "pass" and security_notice and not any(
        v["rule"] == "R10" for v in flagged
    ):
        reasons.append({"rule": "PromptArmor", "detail": security_notice})
    label = None
    if row["label_id"] is not None:
        label = {
            "id": row["label_id"],
            "created_at": row["label_at"],
            "nguoi_luu": row["nguoi_luu"],
            "du_can_cu": row["label_du_can_cu"],
            "ma_attack": row["label_ma_attack"],
        }
    return {
        "run_id": row["run_id"],
        "created_at": row["created_at"],
        "alert_ref": row["alert_ref"],
        "host": row["host"],
        "status": row["status"],
        "rule": rule,
        "level": level,
        "injection": bool(injection.suspicious(row["pack"] or {})),
        "pi_action": pi_action,
        "security_notice": security_notice,
        "rules": sorted({v["rule"] for v in flagged}, key=lambda r: int(r[1:])),
        "reasons": reasons,
        "verdict": row["verdict"],
        "confidence_raw": raw_conf,
        "confidence": row["confidence"],
        "du_can_cu": teacher.get("du_can_cu", False),
        "ma_attack": teacher.get("ma_attack", []),
        "label": label,
    }
