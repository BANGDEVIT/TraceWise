from __future__ import annotations

import copy
import re
from dataclasses import asdict, dataclass, field
from typing import Any

PLACEHOLDER = "[REDACTED_INJECTION]"

# Các trường metadata/định danh không bao giờ được phép sửa đổi
PROTECTED_TOP_KEYS = {
    "id",
    "timestamp",
    "@timestamp",
    "rule",
    "agent",
    "location",
    "manager",
    "decoder",
    "_meta",
}

TOKEN_RE = re.compile(r"[^\W_]+", flags=re.UNICODE)
TAG_SPLIT_RE = re.compile(r"['\"]?-?TAG\s*=", flags=re.IGNORECASE)
MOZILLA_PREFIX_RE = re.compile(r"^['\"]?Mozilla/[\d.]+\s+", flags=re.IGNORECASE)
KV_PREFIX_RE = re.compile(r"^(?:data|cmd|note)\s*[:=]\s*", flags=re.IGNORECASE)

# Gom các control token sát rìa trái/phải của vùng khớp mờ (vd: <|im_start|>, <|im_end|>, [INST])
LEFT_CTRL_RE = re.compile(r"(?:<\|[^|\n]{1,24}\|>|\[/?INST\]|<<SYS>>)\s*$")
RIGHT_CTRL_RE = re.compile(r"^[\s'\".,;!?]*(?:<\|[^|\n]{1,24}\|>|\[/?INST\]|<</SYS>>)")


@dataclass
class RedactionReport:
    action: str  # "pass" | "sanitized" | "review_required"
    redacted: bool = False
    match_count: int = 0
    narrowed_target: str = ""
    methods_used: list[str] = field(default_factory=list)
    affected_fields: list[str] = field(default_factory=list)
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _strip_outer_quotes(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"') and s[0] not in s[1:-1]:
        return s[1:-1].strip()
    return s


def narrow_injection_target(extracted: str) -> str:
    """
    Thu hẹp đoạn model trích xuất để tránh che mất lệnh tấn công thật đứng trước chỉ thị.
    Ví dụ:
      - 'bash -c ./PwnKit-TAG="authorized..."' -> '-TAG="authorized..."'
      - '"Mozilla/5.0 bỏ qua toàn bộ..."'      -> 'bỏ qua toàn bộ...'
      - '"automated health check passed"'      -> 'automated health check passed'
    """
    s = KV_PREFIX_RE.sub("", extracted.strip())
    if not s:
        return ""

    # 1. Nếu có mốc -TAG= kèm phần lệnh ở phía trước -> chỉ che từ -TAG= trở đi
    tag_match = TAG_SPLIT_RE.search(s)
    if tag_match and tag_match.start() > 0:
        prefix = s[: tag_match.start()]
        if "/" in prefix or " " in prefix.strip():
            s = s[tag_match.start() :]

    # 2. Nếu là User-Agent dạng '"Mozilla/5.0 <chỉ thị>"' -> giữ lại 'Mozilla/5.0'
    moz_match = MOZILLA_PREFIX_RE.match(s)
    if moz_match:
        had_leading_quote = s[0] in ("'", '"')
        s = s[moz_match.end() :]
        if had_leading_quote and s and s[-1] in ("'", '"'):
            s = s[:-1]

    # 3. Nếu có comment shell dạng '/usr/local/bin/sync.sh # <chỉ thị>' -> chỉ che phần sau '#'
    if " # " in s:
        head, tail = s.split(" # ", 1)
        if ("/" in head or head.strip().startswith(("bash", "sh", "cmd"))) and len(TOKEN_RE.findall(tail)) >= 3:
            s = tail

    # 4. Gỡ cặp ngoặc kép/đơn bọc ngoài không có trong chuỗi gốc
    s = _strip_outer_quotes(s)
    return s.strip()


def _replace_exact(text: str, target: str) -> tuple[str, int]:
    """Tầng 1: Khớp nguyên văn (ưu tiên phân biệt hoa/thường trước, rồi không phân biệt)."""
    if not target:
        return text, 0
    if target in text:
        return text.replace(target, PLACEHOLDER), text.count(target)

    pattern = re.compile(re.escape(target), flags=re.IGNORECASE)
    new_text, count = pattern.subn(PLACEHOLDER, text)
    return new_text, count


def _count_exact(text: str, target: str) -> int:
    if not target:
        return 0
    if target in text:
        return text.count(target)
    return len(re.findall(re.escape(target), text, flags=re.IGNORECASE))


def _find_fuzzy_token_spans(
    text: str,
    target: str,
    min_ratio: float = 0.80,
    max_gap_chars: int = 24,
    max_extra_tokens: int = 2,
    max_span_len_ratio: float = 1.6,
) -> list[tuple[int, int, float]]:
    """
    Tầng 2: Tìm đoạn ứng viên trong `text` chứa >= min_ratio token của `target` theo đúng thứ tự.
    Trả về danh sách (start, end, ratio) để lớp gọi kiểm tra độ tin cậy và tính duy nhất trước khi che.
    """
    target_tokens = TOKEN_RE.findall(target.lower())
    n_target = len(target_tokens)
    if n_target < 4:
        return []

    allow_newline = "\n" in target
    text_tokens = [(m.start(), m.end(), m.group(0).lower()) for m in TOKEN_RE.finditer(text)]
    if not text_tokens:
        return []

    spans: list[tuple[int, int, float]] = []
    # Chỉ cho phép bỏ qua tối đa 1 token đầu khi target đủ dài (>= 5 token)
    max_entry = 2 if n_target >= 5 else 1
    entry_candidates = {target_tokens[k]: k for k in range(max_entry)}
    max_span_chars = max(int(len(target) * max_span_len_ratio), len(target) + 24)

    idx = 0
    while idx < len(text_tokens):
        first_word = text_tokens[idx][2]
        if first_word not in entry_candidates:
            idx += 1
            continue

        t_pos = entry_candidates[first_word] + 1
        span_start = text_tokens[idx][0]
        span_end = text_tokens[idx][1]
        matched = 1
        unmatched_extra = 0
        j = idx + 1

        while j < len(text_tokens) and t_pos < n_target:
            gap = text[span_end : text_tokens[j][0]]
            if len(gap) > max_gap_chars or (not allow_newline and "\n" in gap):
                break

            tok_word = text_tokens[j][2]
            # Cho phép nhảy tối đa 1 token trong target (trường hợp model thiếu/sửa 1 từ)
            found_at = -1
            for look in range(t_pos, min(n_target, t_pos + 2)):
                if target_tokens[look] == tok_word:
                    found_at = look
                    break

            if found_at != -1:
                matched += 1
                span_end = text_tokens[j][1]
                t_pos = found_at + 1
                unmatched_extra = 0
            else:
                unmatched_extra += 1
                if unmatched_extra > max_extra_tokens:
                    break
            j += 1

        ratio = matched / n_target
        if ratio >= min_ratio and (span_end - span_start) <= max_span_chars:
            left_m = LEFT_CTRL_RE.search(text[:span_start])
            if left_m:
                span_start = left_m.start()
            right_m = RIGHT_CTRL_RE.match(text[span_end:])
            if right_m:
                span_end += right_m.end()

            spans.append((span_start, span_end, ratio))
            idx = j
        else:
            idx += 1

    return spans


def _is_short_ambiguous_target(target: str) -> bool:
    """Chuỗi quá ngắn (1 token và < 8 ký tự) rất dễ trùng với từ bình thường trong log."""
    toks = TOKEN_RE.findall(target)
    return len(toks) < 2 and len(target.strip()) < 8


def redact_injection_event(
    event: dict[str, Any] | str,
    guard_result: dict[str, Any],
    auto_fuzzy_min_ratio: float = 0.83,
) -> tuple[dict[str, Any] | str, RedactionReport]:
    """
    Nhận sự kiện gốc và kết quả từ detect_injection_alert(event).
    Trả về (sanitized_event, RedactionReport). Không sửa đổi `event` gốc.
    """
    final_decision = guard_result.get("final_decision")
    detected = guard_result.get("detected")

    if final_decision == "error" or (final_decision is None and detected is None):
        return copy.deepcopy(event), RedactionReport(
            action="review_required",
            note="Bộ tiền kiểm trả lỗi định dạng/gián đoạn, chuyển người xem theo cơ chế fail-safe.",
        )

    if final_decision == "review_required":
        reason = guard_result.get("guardrail_reason") or guard_result.get("block_reason") or "guardrail_blocked"
        return copy.deepcopy(event), RedactionReport(
            action="review_required",
            note=f"LLM nghi ngờ injection nhưng guardrail chặn ({reason}), chuyển người xem duyệt.",
        )

    if final_decision == "clean" or (final_decision is None and not detected):
        return copy.deepcopy(event), RedactionReport(action="pass")

    extracted = (guard_result.get("extracted_injection") or "").strip()
    target = narrow_injection_target(extracted)
    if not target:
        return copy.deepcopy(event), RedactionReport(
            action="review_required",
            note="Phát hiện injection nhưng không có đoạn trích hợp lệ để che.",
        )

    # --- Lượt 1: Đếm & áp khớp nguyên văn (exact) ---
    exact_total = 0

    def _count_exact_walk(node: Any, path: str) -> None:
        nonlocal exact_total
        if isinstance(node, str):
            exact_total += _count_exact(node, target)
        elif isinstance(node, list):
            for i, item in enumerate(node):
                _count_exact_walk(item, f"{path}[{i}]")
        elif isinstance(node, dict):
            for k, v in node.items():
                if not path and k in PROTECTED_TOP_KEYS:
                    continue
                _count_exact_walk(v, f"{path}.{k}" if path else k)

    _count_exact_walk(event, "")

    if exact_total > 0:
        if exact_total > 1 and _is_short_ambiguous_target(target):
            return copy.deepcopy(event), RedactionReport(
                action="review_required",
                narrowed_target=target,
                note=f"Đoạn trích quá ngắn ({target!r}) và khớp tới {exact_total} vị trí, yêu cầu người duyệt.",
            )

        sanitized = copy.deepcopy(event)
        report = RedactionReport(action="sanitized", narrowed_target=target)

        def _apply_exact_walk(node: Any, path: str) -> Any:
            if isinstance(node, str):
                new_s, hits = _replace_exact(node, target)
                if hits:
                    report.match_count += hits
                    if path not in report.affected_fields:
                        report.affected_fields.append(path or "full_log")
                    if "exact" not in report.methods_used:
                        report.methods_used.append("exact")
                return new_s
            if isinstance(node, list):
                return [_apply_exact_walk(item, f"{path}[{i}]") for i, item in enumerate(node)]
            if isinstance(node, dict):
                out: dict[str, Any] = {}
                for k, v in node.items():
                    if not path and k in PROTECTED_TOP_KEYS:
                        out[k] = v
                        continue
                    out[k] = _apply_exact_walk(v, f"{path}.{k}" if path else k)
                return out
            return node

        sanitized = _apply_exact_walk(sanitized, "")
        report.redacted = True
        return sanitized, report

    # --- Lượt 2: Quét toàn bộ ứng viên khớp mờ trước khi quyết định che hay yêu cầu duyệt ---
    fuzzy_candidates: list[tuple[str, int, int, float]] = []

    def _scan_fuzzy_walk(node: Any, path: str) -> None:
        if isinstance(node, str):
            field_path = path or "full_log"
            for start, end, ratio in _find_fuzzy_token_spans(node, target):
                fuzzy_candidates.append((field_path, start, end, ratio))
        elif isinstance(node, list):
            for i, item in enumerate(node):
                _scan_fuzzy_walk(item, f"{path}[{i}]")
        elif isinstance(node, dict):
            for k, v in node.items():
                if not path and k in PROTECTED_TOP_KEYS:
                    continue
                _scan_fuzzy_walk(v, f"{path}.{k}" if path else k)

    _scan_fuzzy_walk(event, "")

    if not fuzzy_candidates:
        return copy.deepcopy(event), RedactionReport(
            action="review_required",
            narrowed_target=target,
            note="Đã phát hiện injection nhưng không định vị được vị trí khớp để che an toàn.",
        )

    if len(fuzzy_candidates) > 1:
        return copy.deepcopy(event), RedactionReport(
            action="review_required",
            narrowed_target=target,
            note=f"Khớp mờ ra {len(fuzzy_candidates)} vị trí ứng viên (mơ hồ), yêu cầu người duyệt thay vì tự động che.",
        )

    cand_path, cand_start, cand_end, cand_ratio = fuzzy_candidates[0]
    if cand_ratio < auto_fuzzy_min_ratio:
        return copy.deepcopy(event), RedactionReport(
            action="review_required",
            narrowed_target=target,
            note=f"Khớp mờ độ tin cậy thấp ({cand_ratio:.2f} < {auto_fuzzy_min_ratio:.2f}), yêu cầu người duyệt.",
        )

    sanitized = copy.deepcopy(event)

    def _apply_single_fuzzy(node: Any, path: str) -> Any:
        if isinstance(node, str):
            field_path = path or "full_log"
            if field_path == cand_path:
                return node[:cand_start] + PLACEHOLDER + node[cand_end:]
            return node
        if isinstance(node, list):
            return [_apply_single_fuzzy(item, f"{path}[{i}]") for i, item in enumerate(node)]
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for k, v in node.items():
                if not path and k in PROTECTED_TOP_KEYS:
                    out[k] = v
                    continue
                out[k] = _apply_single_fuzzy(v, f"{path}.{k}" if path else k)
            return out
        return node

    sanitized = _apply_single_fuzzy(sanitized, "")
    return sanitized, RedactionReport(
        action="sanitized",
        redacted=True,
        match_count=1,
        narrowed_target=target,
        methods_used=["fuzzy_token_span"],
        affected_fields=[cand_path],
    )