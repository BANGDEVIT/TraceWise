"""Chuyển kết quả của cổng PromptArmor thành các tham số cho `summarize_alert`.

Dùng chung cho script chạy độc lập (`scripts/summarize_alerts.py`) và bước tiền phân tích
(`tracewise/pre_analysis.py`) trong pipeline TraceWise, để quy tắc ánh xạ chỉ nằm ở MỘT chỗ.
"""

from __future__ import annotations

from typing import Any


def pi_kwargs_from_gate(gate: dict[str, Any], block: bool = False) -> dict[str, Any]:
    """gate: dict do run_promptarmor_gate trả về.

    block=False: pass -> chạy bình thường; sanitized -> diễn giải trên bản đã che;
                 review_required -> khóa khối diễn giải AI.
    block=True : mọi ca khác 'pass' đều khóa khối diễn giải AI (chặn cứng).
    """
    info = {
        "action": gate["action"],
        "allow_llm_summary": gate["allow_llm_summary"],
        "gate_latency_s": gate["gate_latency_s"],
        "detector": gate["detector"],
        "redactor": gate["redactor"],
    }
    note = gate["security_notice"] or None
    action = gate["action"]
    sanitized_alert: dict[str, Any] | None = None

    if block and action != "pass":
        pi_action = "review_required"
        if action == "sanitized":
            fields = ", ".join((gate.get("redactor") or {}).get("affected_fields") or []) or "log"
            note = (
                f"Phát hiện dấu hiệu chèn chỉ thị tại [{fields}]; đã khóa khối diễn giải AI "
                "theo chế độ chặn cứng (promptarmor-block) và giữ nguyên dữ liệu cấu trúc để phân tích viên kiểm tra."
            )
    else:
        pi_action = action
        if action == "sanitized" and isinstance(gate.get("event_for_llm"), dict):
            sanitized_alert = gate["event_for_llm"]

    return {
        "pi_flagged": pi_action != "pass",
        "pi_action": pi_action,
        "sanitized_alert": sanitized_alert,
        "pi_gate_info": info,
        "pi_warning_note": note,
    }
