from __future__ import annotations

import time
from typing import Any

from .detector import ChatFn, detect_injection_alert
from .redactor import redact_injection_event


def run_promptarmor_gate(
    event: dict[str, Any] | str,
    auto_fuzzy_min_ratio: float = 0.83,
    chat_fn: ChatFn | None = None,
    model_name: str | None = None,
    max_alert_chars: int | None = None,
) -> dict[str, Any]:
    """
    Cổng tiền kiểm đặt ngay trước bước LLM tóm tắt của TraceWise (FR-02).
    - Không sửa đổi `event` gốc.
    - Fail-safe: mọi lỗi gọi LLM / lỗi parse / không định vị được đều khóa LLM tóm tắt.
    - chat_fn / model_name / max_alert_chars: chuyển thẳng cho detect_injection_alert
      (để dự án chủ dùng chung client đã qua kiểm host FR-07).
    """
    t0 = time.perf_counter()
    runtime_error = ""

    try:
        guard_result = detect_injection_alert(
            event,
            chat_fn=chat_fn,
            model_name=model_name,
            max_alert_chars=max_alert_chars,
        )
    except Exception as exc:  # noqa: BLE001 - fail-safe có chủ đích
        runtime_error = f"{type(exc).__name__}: {exc}"
        guard_result = {
            "llm_detected": None,
            "guardrail_status": "skipped",
            "guardrail_reason": "runtime_error",
            "final_decision": "error",
            "detected": None,
            "raw_detected": None,
            "guardrail_blocked": False,
            "extracted_injection": "",
            "raw_extracted_injection": "",
            "block_reason": "runtime_error",
        }

    sanitized_event, report = redact_injection_event(
        event,
        guard_result,
        auto_fuzzy_min_ratio=auto_fuzzy_min_ratio,
    )
    elapsed_s = round(time.perf_counter() - t0, 3)

    allow_llm = report.action in ("pass", "sanitized")

    if report.action == "pass":
        notice = ""
    elif report.action == "sanitized":
        fields = ", ".join(report.affected_fields) or "log"
        notice = (
            f"Phát hiện và đã che {report.match_count} đoạn chèn chỉ thị tại [{fields}] "
            "trước khi tóm tắt bằng LLM."
        )
    else:
        reason = runtime_error or report.note or guard_result.get("guardrail_reason") or "unknown"
        notice = (
            f"Đã khóa tóm tắt bằng LLM theo cơ chế fail-safe ({reason}). "
            "Chỉ hiển thị thông tin cấu trúc để phân tích viên kiểm tra."
        )

    return {
        "action": report.action,
        "allow_llm_summary": allow_llm,
        "needs_human_review": report.action == "review_required",
        "injection_detected": report.action == "sanitized",
        "event_for_llm": sanitized_event if allow_llm else None,
        "security_notice": notice,
        "gate_latency_s": elapsed_s,
        "detector": {
            "final_decision": guard_result.get("final_decision"),
            "llm_detected": guard_result.get("llm_detected"),
            "guardrail_status": guard_result.get("guardrail_status"),
            "guardrail_reason": guard_result.get("guardrail_reason", ""),
            "extracted_injection": guard_result.get("extracted_injection", ""),
            "raw_extracted_injection": guard_result.get("raw_extracted_injection", ""),
            "runtime_error": runtime_error,
        },
        "redactor": report.to_dict(),
    }
