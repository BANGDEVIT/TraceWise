"""Hậu kiểm đầu ra của LLM: khuôn Analysis + 11 luật xác định, mỗi luật một hàm.

Cách dùng (chỉ import từ gói này, không import thẳng file con):
    from tracewise import rules
    ctx = rules.make_context(pack, candidates, attack)
    report = rules.validate(raw, ctx)        # {valid, needs_review, result, violations}
    teacher = rules.to_teacher(report)       # khuôn của thầy

Các file:
    common.py    hằng số, ghi vi phạm, hạ tin cậy, tách câu, tìm thực thể
    models.py    khuôn Analysis, JSON schema gửi LLM, luật 1
    context.py   Context, make_context, pack_from_lines
    codes.py     luật 2, 7, 8, 9, 10 (về mã kỹ thuật)
    evidence.py  luật 3, 4 (về bằng chứng)
    limits.py    luật 6 (giới hạn)
    summary.py   luật 5, 11 (về nội dung tóm tắt)
    engine.py    thứ tự chạy (RULES), validate, to_teacher, log_violations
"""

from .codes import r2_valid_codes, r7_consistency, r8_names, r9_baseline, r10_injection
from .common import (
    CITE,
    CONF_CAP,
    ENTITY,
    MAX_SENTENCES,
    MAX_TECHNIQUES,
    SENTENCE_END,
    entities,
    sentences,
)
from .context import Context, make_context, pack_from_lines
from .engine import RULES, log_violations, to_teacher, validate
from .evidence import EVIDENCE_ID, r3_real_evidence, r4_has_evidence
from .limits import r6_limits
from .models import Analysis, Technique, output_schema, r1_schema
from .summary import CLOCK, NON_VIETNAMESE, TIMES, r5_no_new_facts, r11_summary_checks

__all__ = [
    "Analysis", "Technique", "output_schema",
    "Context", "make_context", "pack_from_lines",
    "RULES", "validate", "to_teacher", "log_violations",
    "r1_schema", "r2_valid_codes", "r3_real_evidence", "r4_has_evidence", "r5_no_new_facts",
    "r6_limits", "r7_consistency", "r8_names", "r9_baseline", "r10_injection",
    "r11_summary_checks",
    "CONF_CAP", "MAX_SENTENCES", "MAX_TECHNIQUES", "CITE", "SENTENCE_END", "EVIDENCE_ID",
    "ENTITY", "NON_VIETNAMESE", "CLOCK", "TIMES", "entities", "sentences",
]  # fmt: skip
