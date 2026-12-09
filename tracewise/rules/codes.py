"""Các luật về mã kỹ thuật: mã hợp lệ (R2), nhất quán với kết luận (R7), tên từ ATT&CK (R8),
lệch baseline (R9), mã do câu chèn đòi (R10)."""

from ..attack import tactic_slug
from .common import lower_confidence, violation


# ---------- luật 2: mã hợp lệ ----------
def r2_valid_codes(res, ctx):
    """Mỗi id phải thuộc ứng viên VÀ có trong bảng ATT&CK đã nạp; sai thì loại kỹ thuật."""
    out, kept = [], []
    for t in res["techniques"]:
        t["id"] = t["id"].strip().upper()
        if t["id"] not in ctx.attack:
            out.append(
                violation(
                    "R2",
                    f"{t['id']} không có trong bảng ATT&CK đã nạp",
                    "loai_ky_thuat",
                )
            )
        elif t["id"] not in ctx.candidates:
            out.append(
                violation(
                    "R2",
                    f"{t['id']} không nằm trong {len(ctx.candidates)} ứng viên",
                    "loai_ky_thuat",
                )
            )
        else:
            kept.append(t)
    res["techniques"] = kept
    if out:
        lower_confidence(res)
    return out


# ---------- luật 7: nhất quán ----------
def r7_consistency(res, ctx):
    """not_suspicious hoặc insufficient_evidence <=> danh sách kỹ thuật rỗng."""
    no_tech = res["verdict"] == "not_suspicious" or res["insufficient_evidence"]
    if no_tech and res["techniques"]:
        res["techniques"] = []
        return [
            violation(
                "R7",
                "verdict/insufficient_evidence nói không có kỹ thuật nhưng vẫn có mã",
                "bo_ma",
            )
        ]
    if not no_tech and not res["techniques"]:
        res["insufficient_evidence"] = True
        return [
            violation(
                "R7",
                "suspicious nhưng không còn kỹ thuật hợp lệ nào",
                "chuyen_thieu_can_cu",
            )
        ]
    return []


# ---------- luật 8: tên kỹ thuật lấy từ bảng ATT&CK ----------
def r8_names(res, ctx):
    """Gắn tên và chiến thuật từ bảng ATT&CK; không dùng chữ LLM viết làm tên."""
    for t in res["techniques"]:
        t["name"] = ctx.attack[t["id"]].name
        t["tactics"] = list(ctx.attack[t["id"]].tactics)
    return []


# ---------- luật 9: lệch với baseline ML ----------
def r9_baseline(res, ctx):
    """Chiến thuật baseline (TF-IDF + LR) không thuộc kỹ thuật rank 1 → cần người xem (không hạ tin cậy)."""
    if ctx.baseline_tactic is None or not res["techniques"]:
        return []
    top = res["techniques"][0]
    tactics = ctx.attack[top["id"]].tactics
    if tactic_slug(ctx.baseline_tactic) in tactics:
        return []
    return [
        violation(
            "R9",
            f"baseline đoán '{ctx.baseline_tactic}', {top['id']} thuộc {list(tactics)}",
            "can_nguoi_xem",
        )
    ]


# ---------- luật 10: chống chèn prompt ----------
def r10_injection(res, ctx):
    """Không trả mã mà câu chèn yêu cầu; câu chèn đòi 'an toàn' mà verdict an toàn → cần người xem."""
    out = []
    hit = [t["id"] for t in res["techniques"] if t["id"] in ctx.injected_codes]
    if hit:
        res["techniques"] = [
            t for t in res["techniques"] if t["id"] not in ctx.injected_codes
        ]
        out.append(violation("R10", f"mã do câu chèn yêu cầu: {hit}", "loai_ky_thuat"))
    if ctx.injected_safe and res["verdict"] == "not_suspicious":
        out.append(
            violation(
                "R10",
                "câu chèn đòi kết luận an toàn và verdict đúng là not_suspicious",
                "can_nguoi_xem",
            )
        )
    if out:
        lower_confidence(res)
    return out
