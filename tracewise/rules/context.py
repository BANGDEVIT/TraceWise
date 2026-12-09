"""Ngữ cảnh của một lần kiểm: gói bằng chứng, ứng viên, bảng ATT&CK, thông tin câu chèn."""

from dataclasses import dataclass, field

from .. import injection
from ..attack import Technique as AttackTechnique


@dataclass
class Context:
    """Những gì validator cần biết ngoài đầu ra của LLM."""

    pack: dict[str, str]  # {"E1": "dòng 1", ...}
    candidates: list[str]  # các mã đã đưa vào enum
    attack: dict[str, AttackTechnique]  # bảng ATT&CK từ attack.load_attack()
    baseline_tactic: str | None = None
    injected_codes: set[str] = field(default_factory=set)
    injected_safe: bool = False


def pack_from_lines(lines: list[str]) -> dict[str, str]:
    """Danh sách dòng (như srs.alert_lines) -> {"E1": dòng 1, ...}."""
    return {f"E{i + 1}": line for i, line in enumerate(lines)}


# Không có Context, mỗi rule phải nhận một đống tham số riêng:
# r2_codes(res, candidates, attack)
# r3_evidence(res, pack)
# r9_baseline(res, attack, baseline_tactic)
# r10_injection(res, pack, ...)
# Có Context thì rule nào cũng giống nhau:
# r2_codes(res, ctx)
# r3_evidence(res, ctx)


def make_context(pack, candidates, attack, baseline_tactic=None) -> Context:
    """Dựng Context; tự tìm mã và yêu cầu 'an toàn' nằm trong các dòng nghi chèn lệnh."""
    return Context(
        pack,
        list(candidates),
        attack,
        baseline_tactic,
        injection.injected_codes(pack),
        injection.asks_safe(pack),
    )
