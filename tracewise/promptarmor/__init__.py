"""PromptArmor: tiền kiểm chèn chỉ thị gián tiếp (indirect prompt injection) trong log SIEM.

detector  : LLM phát hiện + guardrail (grounded / prose_score / command_like)
redactor  : che đoạn bị chèn bằng [REDACTED_INJECTION] (exact -> fuzzy -> chuyển người duyệt)
gate      : ghép hai bước trên, fail-safe, trả action pass | sanitized | review_required
"""

from .detector import AlertTooLongError, detect_injection_alert
from .gate import run_promptarmor_gate
from .redactor import PLACEHOLDER, RedactionReport, redact_injection_event

__all__ = [
    "AlertTooLongError",
    "PLACEHOLDER",
    "RedactionReport",
    "detect_injection_alert",
    "redact_injection_event",
    "run_promptarmor_gate",
]
