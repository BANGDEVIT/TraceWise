"""Bước tiền phân tích trong pipeline: cổng PromptArmor (tiền kiểm chèn chỉ thị) rồi tóm tắt ngữ cảnh 3 khối.

Nguyên tắc:
- Mọi lời gọi LLM đi qua OpenAICompatClient của TraceWise, nên host đã được kiểm allowlist lúc tạo client (FR-07).
- Bước này KHÔNG BAO GIỜ ném lỗi ra ngoài: hỏng thì ghi nhật ký và trả bản ghi status="error",
  phân tích ATT&CK vẫn chạy tiếp.
- Cổng lỗi thì khóa khối diễn giải AI (fail-closed), không để log chưa kiểm đi vào prompt.
- Token của bước này nằm riêng trong bản ghi, KHÔNG cộng vào prompt_tokens/completion_tokens của lần chạy,
  để số đo cũ của phân tích ATT&CK vẫn so sánh được.
"""

from __future__ import annotations

import re
import time
from typing import Any, Callable

from .adapter import LLMError, OpenAICompatClient
from .context_summary.guard_bridge import pi_kwargs_from_gate
from .context_summary.summarizer import LLMReply, summarize_alert
from .promptarmor.detector import SCHEMA as DETECTOR_SCHEMA
from .promptarmor.gate import run_promptarmor_gate
from .settings import Settings

# log(name, t0, **detail): chính là hàm event() trong pipeline.analyze
LogFn = Callable[..., None]
_CITE = re.compile(r"\[(E\d+)\]")

class _LLMTransportError(OSError):
    """LLMError đổi thành OSError để summarize_alert coi là lỗi đường truyền và hạ về khối tất định (B1)."""


def make_detector_chat(client: OpenAICompatClient, max_tokens: int):
    """chat_fn cho PromptArmor: ép đầu ra theo SCHEMA của bộ phát hiện, temperature do bộ phát hiện quyết định."""

    def chat(prompt: str, temperature: float = 0.0) -> str:
        reply = client.chat(
            [{"role": "user", "content": prompt}],
            DETECTOR_SCHEMA,
            max_tokens=max_tokens,
            temperature=temperature,
        )
        return reply.content

    return chat


def make_summary_caller(client: OpenAICompatClient):
    """llm_caller cho summarize_alert: (prompt, max_tokens) -> LLMReply, văn bản tự do (không schema)."""

    def call(prompt: str, max_tokens: int) -> LLMReply:
        try:
            r = client.chat([{"role": "user", "content": prompt}], None, max_tokens=max_tokens)
        except LLMError as e:
            raise _LLMTransportError(str(e)) from e
        return LLMReply(
            content=r.content,
            model=r.model,
            finish_reason=r.finish_reason,
            # máy chủ có thể không trả usage (None); summarizer cộng dồn nên phải là số
            prompt_tokens=r.prompt_tokens or 0,
            completion_tokens=r.completion_tokens or 0,
        )

    return call


def _failed_gate(exc: Exception, elapsed_s: float) -> dict[str, Any]:
    """Cổng tự nó nổ (lỗi lập trình, không phải lỗi LLM): coi như review_required, khóa khối diễn giải."""
    msg = f"{type(exc).__name__}: {exc}"
    return {
        "action": "review_required",
        "allow_llm_summary": False,
        "needs_human_review": True,
        "injection_detected": False,
        "event_for_llm": None,
        "security_notice": (
            f"Đã khóa tóm tắt bằng LLM theo cơ chế fail-safe ({msg}). "
            "Chỉ hiển thị thông tin cấu trúc để phân tích viên kiểm tra."
        ),
        "gate_latency_s": round(elapsed_s, 3),
        "detector": {"final_decision": "error", "runtime_error": msg},
        "redactor": {"action": "review_required", "note": msg},
    }


def _gate_event(gate: dict[str, Any]) -> dict[str, Any]:
    det, red = gate["detector"], gate["redactor"]
    return {
        "action": gate["action"],
        "final_decision": det.get("final_decision"),
        "llm_detected": det.get("llm_detected"),
        "guardrail_reason": det.get("guardrail_reason", ""),
        "runtime_error": det.get("runtime_error", ""),
        "match_count": red.get("match_count", 0),
        "affected_fields": red.get("affected_fields", []),
        "methods_used": red.get("methods_used", []),
        "extracted_injection": (det.get("extracted_injection") or "")[:300],
    }


def prepare_pre_analysis(
    alert: dict,
    client: OpenAICompatClient,
    settings: Settings,
    with_rule: bool,
    log: LogFn,
) -> tuple[dict[str, Any] | None, dict, bool]:
    """Chạy cổng PromptArmor (nếu bật) rồi tóm tắt ngữ cảnh 3 khối (nếu bật).

    Trả về (bản ghi lưu vào analysis_run.context_summary, cảnh báo dùng cho luồng ATT&CK, cờ khóa LLM ATT&CK).
    - Nếu PromptArmor ở chế độ sanitize và đã che thành công: trả bản đã che (event_for_llm)
      để RAG và LLM phân tích ATT&CK cũng được bảo vệ.
    - Nếu PromptArmor trả review_required (hoặc mode=block khi có nghi vấn): bật cờ khóa LLM ATT&CK (fail-closed).
    """
    pa, cs = settings.promptarmor, settings.context_summary
    if not (pa.enabled or cs.enabled):
        return None, alert, False

    out: dict[str, Any] = {"status": "ok", "gate": None, "summary": None, "escalate": False, "error": None}
    gate: dict[str, Any] | None = None
    alert_for_attack: dict = alert
    block_attack = False

    # ---- 1. cổng PromptArmor ----
    if pa.enabled:
        t0 = time.perf_counter()
        try:
            gate = run_promptarmor_gate(
                alert,
                auto_fuzzy_min_ratio=pa.fuzzy_min_ratio,
                chat_fn=make_detector_chat(client, pa.max_tokens),
                model_name=client.llm.model,
                max_alert_chars=pa.max_alert_chars,
            )
        except Exception as exc:  # noqa: BLE001 - cổng hỏng thì khóa, không làm sập pipeline
            gate = _failed_gate(exc, time.perf_counter() - t0)
        log("pi_gate", t0, **_gate_event(gate))
        out["gate"] = {k: v for k, v in gate.items() if k != "event_for_llm"}
        out["escalate"] = bool(pa.escalate_review and gate["action"] != "pass")

        if gate["action"] == "review_required" or (pa.mode == "block" and gate["action"] != "pass"):
            block_attack = True
        elif gate["action"] == "sanitized" and isinstance(gate.get("event_for_llm"), dict):
            alert_for_attack = gate["event_for_llm"]

    if not cs.enabled:
        return out, alert_for_attack, block_attack

    # ---- 2. tóm tắt ngữ cảnh ----
    t0 = time.perf_counter()
    try:
        pi_kwargs: dict[str, Any] = (
            pi_kwargs_from_gate(gate, block=settings.promptarmor.mode == "block") if gate else {}
        )
        res = summarize_alert(
            alert,
            full_log_mode=cs.full_log,
            output_format=cs.output_format,
            include_interpretation=cs.interpretation,
            verify_interpretation=cs.verify,
            # with_rule=False là lần đo chèn prompt: không đưa mô tả rule vào prompt diễn giải
            rule_context_mode=cs.rule_mode if with_rule else "hidden",
            llm_caller=make_summary_caller(client) if cs.interpretation else None,
            max_tokens=cs.max_tokens,
            max_retries=cs.retries,
            **pi_kwargs,
        )
        summary = res.to_dict()
        if cs.interpretation and not pa.enabled:
            summary.setdefault("warnings", []).append(
                "PromptArmor đang tắt: khối diễn giải AI chạy trên log chưa qua tiền kiểm chèn chỉ thị."
            )
        out["summary"] = summary
        log(
            "context_summary",
            t0,
            mode=res.mode,
            review_status=res.review_status,
            llm_called=res.llm_called,
            model=res.model,
            finish_reason=res.finish_reason,
            prompt_tokens=res.prompt_tokens,
            completion_tokens=res.completion_tokens,
            pi_action=pi_kwargs.get("pi_action"),
            warnings=len(summary.get("warnings") or []),
        )
    except Exception as exc:  # noqa: BLE001 - tóm tắt ngữ cảnh là phần phụ, không được làm hỏng phân tích chính
        out["status"] = "error"
        out["error"] = f"{type(exc).__name__}: {exc}"
        log("context_summary_error", t0, message=out["error"])
    return out, alert_for_attack, block_attack


def run_pre_analysis(
    alert: dict,
    client: OpenAICompatClient,
    settings: Settings,
    with_rule: bool,
    log: LogFn,
) -> dict[str, Any] | None:
    """Chạy cổng PromptArmor (nếu bật) rồi tóm tắt ngữ cảnh (nếu bật). Trả bản ghi để lưu vào analysis_run.context_summary."""
    out, _, _ = prepare_pre_analysis(alert, client, settings, with_rule, log)
    return out

def _pack_eid_for_field(field: str, pack: dict[str, str]) -> str | None:
    """Trường tóm tắt ngữ cảnh -> mã E# của dòng tương ứng trong gói bằng chứng (srs.alert_lines); không có thì None."""
    if field.startswith("rule."):
        prefix = "rule "
    elif field == "agent.name":
        prefix = "agent: "
    elif field == "full_log" or field.startswith("full_log.line_"):
        prefix = "full_log: "
    elif field.startswith("data."):
        prefix = f"data.{field.split('.')[1]}: "
    else:
        return None
    return next((eid for eid, line in pack.items() if line.startswith(prefix)), None)


def align_summary_eids(summary: dict[str, Any], pack: dict[str, str]) -> None:
    """Đổi E# riêng của khối tóm tắt ngữ cảnh sang E# của gói bằng chứng (cùng số với ATT&CK và nhãn analyst).

    Trường không có trong gói (timestamp, rule.id lẻ khi with_rule=False, ...) đổi thành C# (ngữ cảnh),
    để analyst không chép nhầm vào ô bằng chứng. Sửa trực tiếp `summary`.
    """
    mapping: dict[str, str] = {}
    for ev in summary.get("normalized_evidence") or []:
        new = _pack_eid_for_field(ev["field"], pack) or "C" + ev["eid"][1:]
        mapping[ev["eid"]] = new
        ev["eid"] = new
    if not mapping:
        return

    def fix(obj: Any) -> Any:
        if isinstance(obj, str):
            return _CITE.sub(lambda m: f"[{mapping.get(m.group(1), m.group(1))}]", obj)
        if isinstance(obj, list):
            return [fix(x) for x in obj]
        if isinstance(obj, dict):
            return {k: fix(v) for k, v in obj.items()}
        return obj

    for key, val in list(summary.items()):
        if key in ("normalized_evidence",):
            continue
        summary[key] = fix(val)
    summary["citation_eids"] = sorted(
        {mapping.get(e, e) for e in summary.get("citation_eids") or []}
    )    