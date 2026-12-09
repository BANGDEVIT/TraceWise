"""Chạy các luật theo đúng thứ tự, chuyển kết quả sang khuôn của thầy, ghi vi phạm ra file."""

import json
from datetime import datetime, timezone
from pathlib import Path

from .codes import r2_valid_codes, r7_consistency, r8_names, r9_baseline, r10_injection
from .common import CITE
from .context import Context
from .evidence import r3_real_evidence, r4_has_evidence
from .limits import r6_limits
from .models import r1_schema
from .summary import r5_no_new_facts, r11_summary_checks

# Thứ tự chạy SAU luật 1. R2 và R10 loại mã sai TRƯỚC khi R6 cắt còn 3 mã, để mã đúng không bị cắt oan.
# R7 chạy sau các luật loại mã; R8 gắn tên cho mã còn lại. Thêm luật mới: viết hàm (res, ctx) -> list
# trong file nhóm phù hợp rồi đặt vào danh sách này.
RULES = [
    r2_valid_codes,
    r10_injection,
    r3_real_evidence,
    r4_has_evidence,
    r6_limits,
    r5_no_new_facts,
    r11_summary_checks,
    r7_consistency,
    r8_names,
    r9_baseline,
]


def validate(raw: str, ctx: Context) -> dict:
    """Đầu ra thô của LLM -> báo cáo: hợp lệ không, kết quả đã sửa, cần người xem, vi phạm."""
    res, violations = r1_schema(raw)
    if res is None:
        return {
            "valid": False,
            "needs_review": True,
            "result": None,
            "violations": violations,
        }
    for rule in RULES:
        violations += rule(res, ctx)
    return {
        "valid": True,
        "needs_review": bool(violations),
        "result": res,
        "violations": violations,
    }


def log_violations(alert_id, report, path):
    """Ghi thêm mỗi vi phạm thành một dòng JSON để thống kê sau."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with open(path, "a", encoding="utf-8") as f:
        for v in report["violations"]:
            f.write(
                json.dumps({"ts": now, "alert_id": alert_id, **v}, ensure_ascii=False)
                + "\n"
            )


def to_teacher(report: dict) -> dict | None:
    """Báo cáo -> khuôn của thầy (tom_tat, du_can_cu, ma_attack, bang_chung) để chấm theo nhãn.

    Kết quả không hợp lệ (luật 1) trả None: không ép một đầu ra hỏng vào khuôn của thầy.
    """
    res = report["result"]
    if res is None:
        return None
    codes = [t["id"] for t in res["techniques"]]
    evidence = {e for t in res["techniques"] for e in t["evidence"]} or set(
        CITE.findall(res["summary"])
    )  # không còn mã: lấy [E…] trong tóm tắt
    evidence = sorted(evidence, key=lambda e: int(e[1:]))
    return {
        "tom_tat": res["summary"],
        "du_can_cu": bool(codes) and not res["insufficient_evidence"],
        "ma_attack": codes,
        "bang_chung": evidence,
    }
