"""Các luật về bằng chứng: mã E… có thật và câu nào cũng trích (R3), kỹ thuật còn bằng chứng (R4)."""

import re
from .common import CITE, lower_confidence, sentences, violation

EVIDENCE_ID = re.compile(
    r"^\s*\[?\s*(E\d+)\s*\]?"
)  # "E3", "[E3]", "[E3] 21:09:12 ..." -> E3


# ---------- luật 3: bằng chứng có thật ----------
# ---------- luật 3: bằng chứng có thật ----------
def r3_real_evidence(res, ctx):
    """Mọi mã trong evidence và mọi [E…] trong summary phải có trong gói; mỗi câu summary phải trích.

    B6: mô hình có thể chép nguyên dòng "[E1] 2026-11-18 ..." vào evidence. Nếu đầu chuỗi là
    một mã E… thì chỉ giữ mã đó (sửa định dạng, không hạ tin cậy); mã không có trong gói thì bỏ.
    Câu không trích dòng E… nào: đánh dấu cần người xem, không hạ tin cậy (lỗi trình bày, không phải bịa).
    """
    fixed, out = [], []
    for t in res["techniques"]:
        ids = []
        for e in t["evidence"]:
            m = EVIDENCE_ID.match(e)
            eid = m.group(1).upper() if m else e
            if eid != e:
                fixed.append(e)
            ids.append(eid)
        fake = [e for e in ids if e not in ctx.pack]
        t["evidence"] = list(
            dict.fromkeys(e for e in ids if e in ctx.pack)
        )  # bỏ trùng, giữ thứ tự
        if fake:
            out.append(
                violation(
                    "R3",
                    f"{t['id']}: bằng chứng không có trong gói {fake}",
                    "bo_bang_chung",
                )
            )
    fake_cites = sorted({c for c in CITE.findall(res["summary"]) if c not in ctx.pack})
    if fake_cites:
        out.append(
            violation(
                "R3", f"summary trích dẫn không có trong gói {fake_cites}", "ha_tin_cay"
            )
        )
    if out:
        lower_confidence(res)
    if fixed:
        out.append(
            violation(
                "R3", f"evidence sai định dạng, chỉ giữ mã E…: {len(fixed)} mục", "sua"
            )
        )
    parts = sentences(res["summary"])
    uncited = [i + 1 for i, s in enumerate(parts) if not CITE.search(s)]
    if uncited:  # LAB-0029 : câu 2 trích [T1003.001], câu 3 không trích gì
        out.append(
            violation(
                "R3",
                f"câu {uncited} trong summary (trên {len(parts)} câu) "
                "không trích dòng E…",
                "can_xem",
            )
        )
    return out


# ---------- luật 4: mỗi kỹ thuật có ít nhất một bằng chứng ----------
def r4_has_evidence(res, ctx):
    """Kỹ thuật không còn bằng chứng nào (sau luật 3) thì bị loại."""
    out = [
        violation("R4", f"{t['id']} không có bằng chứng", "loai_ky_thuat")
        for t in res["techniques"]
        if not t["evidence"]
    ]
    res["techniques"] = [t for t in res["techniques"] if t["evidence"]]
    if out:
        lower_confidence(res)
    return out
